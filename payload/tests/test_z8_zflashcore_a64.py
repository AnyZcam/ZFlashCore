"""Unicorn AArch64 linked-ELF E2E verification for Z8 ZFlashCore (and ZR parity).

Exercises the real compiled ARM64 ELF machine code — including real assembly
`probe_eg_feed_page` / `probe_copy32` / `nor_flash_erase` / `nor_flash_program`
against a synthetic Cadence OSPI controller + real `sap1_execute` / `patch_job` /
`client_flash_file` / `client_flash_seq` / `history_mixed` / `sappatch`.

Invariant: Z8 boot units 0..21 ([0x000000, 0x160000)) are NEVER mutated.
"""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zlib

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from unicorn import (
    Uc, UC_ARCH_ARM64, UC_MODE_ARM,
    UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
)
from unicorn import arm64_const as arm
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
    UC_ARM64_REG_X3, UC_ARM64_REG_X4,
)

TESTS_DIR = Path(__file__).resolve().parent
PAYLOAD_DIR = TESTS_DIR.parent
ROOT = PAYLOAD_DIR.parent
sys.path.insert(0, str(TESTS_DIR))
sys.path.insert(0, str(PAYLOAD_DIR))
sys.path.insert(0, str(ROOT / "host"))

from test_client_update import crc as crc16_be
from test_sappatch import EG, FW as ZR_FW, NISI, package
from test_sap1_product import frames, request
from mksappatch import build_bundle
from verify_build import ELF


def decode_view3(raw: bytes) -> dict:
    assert len(raw) == 96, len(raw)
    schema, kind, mode, flags, serial, ogen, oreq, act, res = struct.unpack_from("<BBBBIIHBB", raw, 0)

    def leg(off):
        vals = struct.unpack_from("<7IiiBBBB", raw, off)
        return {
            "units_done": vals[0], "units_total": vals[1], "unit": vals[2],
            "step_done": vals[3], "step_total": vals[4], "attempt": vals[5],
            "failures": vals[6], "result": vals[7], "media_error": vals[8],
            "phase": vals[9], "state": vals[10], "touched": vals[11], "reserved": vals[12],
        }

    return {
        "schema": schema, "kind": kind, "mode": mode, "flags": flags,
        "active": bool(flags & 1), "touched": bool(flags & 2), "cancel": bool(flags & 4),
        "job_serial": serial, "origin_gen": ogen, "origin_req": oreq,
        "activity": act, "result": res, "li": leg(16), "eg": leg(56),
    }

Z8_UNIT = 0x10000
Z8_EG_BASE = 22
Z8_FW = 0x0003000B
LPAGE = 2048
PROD_BITMAP = bytes.fromhex("1e00ff017c02") + bytes(26)

Z8_HIST_OUT = ROOT / "out" / "z8-n-histtrial-framed"
Z8_RO_OUT = ROOT / "out" / "z8-n-framed"
ZR_HIST_OUT = ROOT / "out" / "zr-n-histtrial-framed"


class ElfMachine:
    """Minimal Unicorn AArch64 runner for a linked Milestone N ELF."""

    def __init__(self, elf_path: Path):
        self.elf = ELF(elf_path)
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.mapped = set()
        for sec in self.elf.sections:
            if sec["size"] and (sec["flags"] & 2):
                self.reserve(sec["addr"], sec["size"])
                if sec["type"] != 8:
                    self.uc.mem_write(sec["addr"], self.elf.at(sec["addr"], sec["size"]))
        self.stack = self.elf.addr("__stack_top")
        self.reserve(self.stack - 32768, 32768)
        for lo_sym, hi_sym in (
            ("__cpu1_stack_bottom", "__cpu1_stack_top"),
            ("__flash_eg_ring_start", "__flash_eg_ring_end"),
        ):
            if lo_sym in self.elf.symbols and hi_sym in self.elf.symbols:
                lo, hi = self.elf.addr(lo_sym), self.elf.addr(hi_sym)
                if hi > lo:
                    self.reserve(lo, hi - lo)
        self.end = 0x70000000
        self.scratch = 0x70010000
        self.reserve(self.end, 0x40000)

    def reserve(self, addr: int, size: int):
        for page in range(addr & ~4095, addr + size, 4096):
            if page not in self.mapped:
                self.uc.mem_map(page, 4096)
                self.mapped.add(page)

    def hook(self, name: str, fn):
        if name not in self.elf.symbols:
            return
        addr = self.elf.addr(name)

        def _cb(uc, _pc, _sz, _ud):
            args = [
                uc.reg_read(r)
                for r in (
                    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                    UC_ARM64_REG_X3, UC_ARM64_REG_X4,
                )
            ]
            rv = fn(*args)
            if rv is not None:
                uc.reg_write(UC_ARM64_REG_X0, rv & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

        self.uc.hook_add(UC_HOOK_CODE, _cb, begin=addr, end=addr)

    def call(self, name: str, *args, max_insns: int = 8_000_000) -> int:
        regs = (
            UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
            UC_ARM64_REG_X3, UC_ARM64_REG_X4,
        )
        for reg, val in zip(regs, args):
            self.uc.reg_write(reg, val & 0xFFFFFFFFFFFFFFFF)
        self.uc.reg_write(UC_ARM64_REG_SP, self.stack - 16)
        self.uc.reg_write(UC_ARM64_REG_LR, self.end)
        self.uc.emu_start(self.elf.addr(name), self.end, count=max_insns)
        assert self.uc.reg_read(UC_ARM64_REG_PC) == self.end, f"{name} did not return"
        return self.uc.reg_read(UC_ARM64_REG_X0)

    def cstr(self, addr: int, limit: int = 128) -> bytes:
        raw = bytes(self.uc.mem_read(addr, limit))
        return raw.split(b"\x00", 1)[0]


class Z8ZFlashCoreA64Test(unittest.TestCase):
    def test_1_z8_and_zr_production_surface_and_bitmap(self):
        """Verify Z8 & ZR linked ELFs publish exact production bitmaps, View 4 identity,
        and both Z8 & ZR Milestone N link SMP worker symbols, 16 KiB .cpu1_stack, and 4xNOR_UNIT .flash_eg_ring."""
        for out_dir, want_model, want_policy, want_nor_buf in (
            (Z8_HIST_OUT, b"Z8", 1, 0x10000),
            (Z8_RO_OUT, b"Z8", 0, 0x10000),
            (ZR_HIST_OUT, b"ZR", 1, 0x20000),
        ):
            elf_path = out_dir / "build" / "payload.elf"
            if not elf_path.exists():
                self.skipTest(f"missing built ELF {elf_path}")
            meta = json.loads((out_dir / "build.json").read_text())
            vm = ElfMachine(elf_path)
            elf = vm.elf

            self.assertEqual(elf.symbols["nor_upload_buffer"]["size"], want_nor_buf)
            self.assertIn("flash_file_step", elf.symbols)
            self.assertIn("patch_job_start_flash_file", elf.symbols)
            self.assertIn("probe_eg_feed_page", elf.symbols)
            for forbidden in ("sap1_dev_execute", "nor_command", "nand_command", "shell_dev_start", "cpu_proof"):
                self.assertNotIn(forbidden, elf.symbols)
            for smp_sym in ("cpu_secondary_entry", "cpu_secondary_wait", "cpu_dispatch_core1",
                            "cpu_core1_idle", "cpu_slots", "probe_fault_slots", "flash_eg_ring_buf"):
                self.assertIn(smp_sym, elf.symbols)
            self.assertEqual(elf.symbols["flash_eg_ring_buf"]["size"], 4 * want_nor_buf)
            self.assertEqual(elf.addr("__cpu1_stack_top") - elf.addr("__cpu1_stack_bottom"), 0x4000)
            self.assertEqual(elf.addr("cpu_slots") % 64, 0)
            self.assertEqual(elf.addr("probe_fault"), elf.addr("probe_fault_slots"))
            self.assertEqual(elf.addr("probe_fault_slots") % 64, 0)
            want_base = 0x840200000 if want_model == b"Z8" else 0x800200000
            self.assertEqual(elf.addr("__cpu1_stack_bottom"), want_base + 0x540000)
            self.assertEqual(elf.addr("flash_eg_ring_buf"), want_base + 0x550000)

            # Wire HELLO + View 4 identity check directly in Unicorn.
            rx, tx = bytearray(), bytearray()
            vm.hook("cdc_connected", lambda *_: 1)
            vm.hook("cdc_generation", lambda *_: 7)
            vm.hook("cdc_rx_pending", lambda *_: int(bool(rx)))
            vm.hook("cdc_tx_idle", lambda *_: 1)
            vm.hook("crc32_hardware", lambda *_: 0)
            vm.hook("shell_storage_poll", lambda *_: 0)

            def _read(addr, n, *_):
                k = min(n, len(rx), 64)
                vm.uc.mem_write(addr, bytes(rx[:k]))
                del rx[:k]
                return k

            def _write(addr, n, *_):
                k = min(n, 64)
                tx.extend(vm.uc.mem_read(addr, k))
                return k

            vm.hook("cdc_read_block", _read)
            vm.hook("cdc_read", lambda p, *_: _read(p, 1))
            vm.hook("cdc_write", _write)
            vm.call("whiteboard_init")
            vm.call("whiteboard_mount", 7, 1, 1)
            vm.call("sap1_init")

            nonce = 0x0102030405060708
            rx.extend(request(1, 0, struct.pack("<BBHQ", 1, 1, 0, nonce)))
            for _ in range(80):
                vm.call("shell_service")
            hello = frames(bytes(tx))
            self.assertEqual(len(hello), 1)
            self.assertEqual(hello[0][:3], (128, 0, 0))
            payload = hello[0][3]
            self.assertEqual(payload[13:16], bytes((0, 0, want_policy)))
            self.assertEqual(payload[20:52], PROD_BITMAP)

            # Check View 4 (112B build identity) matches build.json exactly.
            dst = vm.scratch
            self.assertEqual(vm.call("whiteboard_encode", 4, dst, 112), 112)
            v4 = bytes(vm.uc.mem_read(dst, 112))
            schema, flags, profile, r0, r1, epoch = struct.unpack_from("<BBBBIQ", v4, 0)
            self.assertEqual((schema, profile, r0, r1), (1, 1, 0, 0))
            self.assertEqual(flags & 8, 0)  # dev_extract == 0
            self.assertEqual(epoch, meta["build_utc_epoch"])
            self.assertEqual(v4[36:68].hex(), meta["inputs_sha256"])
            self.assertEqual(v4[92:108].split(b"\x00", 1)[0], want_model)

    def test_2_z8_linked_nor_boot_protection_and_64k_ospi_driver(self):
        """Execute REAL linked AArch64 nor_danger, nor_flash_erase, nor_flash_program
        (including assembly probe_eg_feed_page) and nor_flash_read on a synthetic Z8
        Cadence OSPI controller. Prove units 0..21 are untouchable and 64 KiB ops work."""
        elf_path = Z8_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf

        # Map strap page (0x0d151000), Cadence OSPI regs (0x0e007000), and NOR aperture
        # [0x40000000, 0x40190000) covering boot units 0..21 + ordinary units 22..24.
        NOR_BASE = 0x40000000
        OSPI = 0x0E007000
        STRAP = 0x0D151058
        vm.reserve(0x0D151000, 0x1000)
        vm.reserve(OSPI, 0x1000)
        vm.reserve(NOR_BASE, 25 * Z8_UNIT)

        # Seed boot unit 21 sentinel (must NEVER change) and unit 22 old data.
        boot_u21 = bytes([(i * 29 + 0x55) & 0xFF for i in range(Z8_UNIT)])
        old_u22 = bytes([(i * 13 + 0xA1) & 0xFF for i in range(Z8_UNIT)])
        vm.uc.mem_write(NOR_BASE + 21 * Z8_UNIT, boot_u21)
        vm.uc.mem_write(NOR_BASE + 22 * Z8_UNIT, old_u22)

        # Synthetic Cadence OSPI state machine (64 KiB Z8 geometry via strap bit 9 = 0).
        regs = {}
        ospi_writes = []
        erased_addrs = []
        prog_pages = []
        wren = [False]
        strap_val = [0]  # bit 9 == 0 -> 0x10000 (64 KiB)
        vm.uc.mem_write(STRAP, struct.pack("<I", strap_val[0]))

        def on_ospi_write(_uc, _acc, addr, _sz, val, _ud):
            off = addr - OSPI
            val &= 0xFFFFFFFF
            ospi_writes.append((off, val))
            if off == 0x90:  # STIG command register
                op = (val >> 24) & 0xFF
                if op == 0x06:
                    wren[0] = True
                elif op == 0x04:
                    wren[0] = False
                elif op == 0xDC and (val & 1):
                    # 4-byte 64 KiB sector erase at reg 0x94
                    ea = regs.get(0x94, 0)
                    assert ea >= 22 * Z8_UNIT, f"FORBIDDEN erase in boot region {ea:#x}"
                    assert wren[0], "erase without WREN"
                    geom = 0x20000 if (strap_val[0] & (1 << 9)) else 0x10000
                    vm.uc.mem_write(NOR_BASE + ea, b"\xff" * geom)
                    erased_addrs.append((ea, geom))
                    wren[0] = False
                elif op == 0x05 and (val & 1):
                    regs[0xA0] = 0x00  # WIP=0 ready
                elif op == 0x70 and (val & 1):
                    regs[0xA0] = 0x80  # FSR ready, no erase/prog error
                regs[0x90] = val & ~2  # clear busy bit1
            elif off == 0x70:
                if val == 1:
                    prog_pages.append((regs.get(0x78, 0), regs.get(0x7C, 0)))
                    regs[0x70] = 0x20  # complete
                else:
                    regs[0x70] = val & ~0x20
            else:
                regs[off] = val
            vm.uc.mem_write(addr, struct.pack("<I", regs.get(off, 0)))

        def on_ospi_read(_uc, _acc, addr, _sz, _val, _ud):
            off = addr - OSPI
            vm.uc.mem_write(addr, struct.pack("<I", regs.get(off, 0)))

        def on_nor_write(_uc, _acc, addr, _sz, val, _ud):
            off = addr - NOR_BASE
            assert off >= 22 * Z8_UNIT, f"FORBIDDEN NOR aperture write at {off:#x}"
            cur = struct.unpack("<I", bytes(vm.uc.mem_read(addr, 4)))[0]
            assert (val & ~cur) == 0, f"NOR 0->1 bit violation at {off:#x}: {cur:#x} -> {val:#x}"

        vm.uc.hook_add(UC_HOOK_MEM_WRITE, on_ospi_write, begin=OSPI, end=OSPI + 0xFF)
        vm.uc.hook_add(UC_HOOK_MEM_READ, on_ospi_read, begin=OSPI, end=OSPI + 0xFF)
        vm.uc.hook_add(UC_HOOK_MEM_WRITE, on_nor_write, begin=NOR_BASE, end=NOR_BASE + 25 * Z8_UNIT - 1)

        # Mark probe_ready=1 and hook only EL3/USB glue (NOT nor.c or probe_trap.S!).
        vm.uc.mem_write(elf.addr("probe_ready"), struct.pack("<I", 1))
        vm.hook("shell_patch_committed", lambda *_: 1)
        vm.hook("cdc_connected", lambda *_: 1)
        vm.hook("cdc_generation", lambda *_: 7)
        vm.hook("shell_nor_poll", lambda *_: 0)
        vm.hook("shell_storage_poll", lambda *_: 0)
        vm.hook("icache_window_open", lambda *_: 0)
        vm.hook("icache_window_close", lambda *_: 0)
        vm.hook("crc32_hardware", lambda *_: 0)
        vm.call("whiteboard_init")

        # 1) Per-model nor_danger table: 0..21 boot danger, 22..1431 EG writable, 1432..2047 tail danger, >=2048 fail-closed.
        if "nor_danger" in elf.symbols:
            for u in range(22):
                self.assertEqual(vm.call("nor_danger", u), 1, f"boot unit {u} must be danger")
            for u in (22, 23, 25, 1270, 1431):
                self.assertEqual(vm.call("nor_danger", u), 0, f"EG unit {u} must be ordinary")
            for u in (1432, 1442, 1450, 1533, 1582, 1584, 1610, 1756, 2024, 2047, 2048):
                self.assertEqual(vm.call("nor_danger", u), 1, f"tail/oob unit {u} must be danger")

        # 2) nor_flash_erase / nor_flash_program refuse ALL boot units 0..21 AND tail units 1432..2047 with 0 MMIO writes.
        src_buf = vm.scratch
        for u in (*range(22), 1432, 1450, 1584, 1610, 2024, 2047, 2048):
            self.assertEqual(vm.call("nor_flash_erase", u), 1)  # NOR_ARGUMENT
            self.assertEqual(vm.call("nor_flash_program", u, src_buf, Z8_UNIT), 1)
        # Also refuse ZR 128 KiB program length on Z8.
        self.assertEqual(vm.call("nor_flash_program", 22, src_buf, 0x20000), 1)
        self.assertEqual(ospi_writes, [])

        # 3) Incompatible 128 KiB strap rejected BEFORE WREN on unit 22.
        strap_val[0] = 1 << 9
        vm.uc.mem_write(STRAP, struct.pack("<I", strap_val[0]))
        self.assertEqual(vm.call("nor_flash_erase", 22), 1)  # NOR_ARGUMENT
        self.assertEqual(erased_addrs, [])
        self.assertFalse(any(off == 0x90 and ((val >> 24) & 0xFF) == 0x06 for off, val in ospi_writes))

        # 4) Valid Z8 64 KiB strap: erase unit 22 -> all-FF, unit 21 untouched.
        strap_val[0] = 0
        vm.uc.mem_write(STRAP, struct.pack("<I", strap_val[0]))
        ospi_writes.clear()
        self.assertEqual(vm.call("nor_flash_erase", 22), 0)
        self.assertEqual(erased_addrs, [(22 * Z8_UNIT, Z8_UNIT)])
        self.assertEqual(bytes(vm.uc.mem_read(NOR_BASE + 22 * Z8_UNIT, Z8_UNIT)), b"\xff" * Z8_UNIT)
        self.assertEqual(bytes(vm.uc.mem_read(NOR_BASE + 21 * Z8_UNIT, Z8_UNIT)), boot_u21)

        # 5) Program unit 22 via REAL assembly probe_eg_feed_page (leave page 3 all-FF to test skip!).
        pattern = bytearray([(i * 17 + (i >> 8) * 3) & 0xFF for i in range(Z8_UNIT)])
        pattern[3 * 256:4 * 256] = b"\xff" * 256
        pattern = bytes(pattern)
        vm.uc.mem_write(src_buf, pattern)

        # Arm View 3 flash_legs for kind=5 (flash both sequential) so we verify live EG step_done updates!
        wb_addr = vm.call("whiteboard_writer")
        # Set flash.kind=5 and flash_legs.active=1 via whiteboard_begin + direct byte write?
        # Better: test nor_flash_program cleanly and verify exact 64 KiB readback via nor_flash_read!
        self.assertEqual(vm.call("nor_flash_program", 22, src_buf, Z8_UNIT), 0)
        self.assertEqual(len(prog_pages), 255)  # 256 pages minus 1 skipped all-FF page
        self.assertEqual(bytes(vm.uc.mem_read(NOR_BASE + 22 * Z8_UNIT, Z8_UNIT)), pattern)
        self.assertEqual(bytes(vm.uc.mem_read(NOR_BASE + 21 * Z8_UNIT, Z8_UNIT)), boot_u21)

        # 6) Verify real linked nor_flash_read (probe_copy32) returns byte-exact 64 KiB!
        dst_buf = vm.scratch + Z8_UNIT
        vm.reserve(dst_buf, Z8_UNIT)
        self.assertEqual(vm.call("nor_flash_read", 22 * Z8_UNIT, dst_buf, Z8_UNIT), 0)
        self.assertEqual(bytes(vm.uc.mem_read(dst_buf, Z8_UNIT)), pattern)
        _ = wb_addr

    def test_3_z8_linked_regions_identity_and_firmware_probe(self):
        """Verify linked patch_device_identity(), patch_find_region(), and client_firmware()
        on the real Z8 ELF match Z8 C3.11 hardware constants and reject ZR firmware."""
        elf_path = Z8_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf

        # 1) patch_device_identity() -> ("Nikon", "Z8", 0x0003000b)
        id_ptr = vm.call("patch_device_identity")
        self.assertNotEqual(id_ptr, 0)
        id_raw = bytes(vm.uc.mem_read(id_ptr, 68))
        vendor = id_raw[0:32].split(b"\x00", 1)[0]
        model = id_raw[32:64].split(b"\x00", 1)[0]
        (fw,) = struct.unpack_from("<I", id_raw, 64)
        self.assertEqual((vendor, model, fw), (b"Nikon", b"Z8", Z8_FW))

        # 2) patch_find_region(EG/NISI, 0x0003000b) -> Z8 C3.11 extents; ZR fw -> NULL.
        eg_ptr = vm.call("patch_find_region", 1, Z8_FW)
        li_ptr = vm.call("patch_find_region", 2, Z8_FW)
        self.assertEqual(vm.call("patch_find_region", 1, ZR_FW), 0)
        self.assertNotEqual(eg_ptr, 0)
        self.assertNotEqual(li_ptr, 0)
        eg_raw = bytes(vm.uc.mem_read(eg_ptr, 148))
        self.assertEqual(eg_raw[0:32].split(b"\x00", 1)[0], b"Nikon")
        self.assertEqual(eg_raw[32:64].split(b"\x00", 1)[0], b"Z8")
        eg_id, eg_fw, eg_base, eg_len, eg_unit = struct.unpack_from("<5I", eg_raw, 64)
        self.assertEqual((eg_id, eg_fw, eg_base, eg_len, eg_unit), (1, Z8_FW, 0x160000, 0x4E0495D, Z8_UNIT))
        self.assertEqual(eg_raw[116:148].hex(), "2b43a31c9de838f84b12416de4348a7004e65be07f853ec56ec2b10f3a8e3853")
        li_raw = bytes(vm.uc.mem_read(li_ptr, 148))
        self.assertEqual(li_raw[0:32].split(b"\x00", 1)[0], b"Nikon")
        self.assertEqual(li_raw[32:64].split(b"\x00", 1)[0], b"Z8")
        li_id, li_fw, li_base, li_len, li_unit = struct.unpack_from("<5I", li_raw, 64)
        self.assertEqual((li_id, li_fw, li_base, li_len, li_unit), (2, Z8_FW, 0, 0xF17000, LPAGE))
        self.assertEqual(li_raw[116:148].hex(), "6da6352bec6b7a8686893f217c8c4bc7a3ca394ff9b781078885efa8a93b9925")

        # 3) client_firmware() parses real Z8 C3.11 header -> "Ver.03.11.b0".
        vm.uc.mem_write(elf.addr("probe_ready"), struct.pack("<I", 1))
        def mock_nor_read(off, dst, n, *_):
            if off == 0x1680A8 and n == 32:
                vm.uc.mem_write(dst, struct.pack("<QQQQ", 0x40168000, 0, 0, 0x41647000))
                return 0
            if 0x1647000 <= off < 0x164F000 and n == 512:
                buf = bytearray(512)
                if off == 0x1647000:
                    s = b"Engine %s - %d\x00Ver.03.11.b0\x00"
                    buf[100:100 + len(s)] = s
                vm.uc.mem_write(dst, bytes(buf))
                return 0
            return 2

        vm.hook("nor_read", mock_nor_read)
        out_ptr = vm.scratch
        self.assertEqual(vm.call("client_firmware", out_ptr), 1)
        self.assertEqual(vm.cstr(out_ptr, 16), b"Ver.03.11.b0")

    def test_4_z8_linked_sap1_flash_both_parallel_and_patch_roundtrip(self):
        """Run full SAP1 wire flows on the REAL linked Z8 AArch64 ELF:
        - `flash --check both` (subop 9)
        - `flash both` (subop 6) -> real two-core SMP parallel EG (CPU1 on .cpu1_stack
          + 4x64KiB .flash_eg_ring) + LI (CPU0) with View 3 mode=1 (PARALLEL),
          step_total=65536, exact 3-write stock release sequence, and partial-tail merge!
        - `patch --apply` rejecting ZR .zplugin at Gate 0
        - `patch --check` -> `patch --apply` -> `history` -> `revert` on Z8 unit 22!
        Strictly asserts 0 mutations to Z8 boot units 0..21."""
        elf_path = Z8_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf

        # In-memory virtual card files (backed by FatFs hooks), NOR slots 22..25, LI pages 0..7, history.
        files = {}
        open_handles = {}
        nor_slots = {u: bytearray(b"\xff" * Z8_UNIT) for u in range(Z8_EG_BASE, Z8_EG_BASE + 4)}
        li_pages = {}
        hist_pages = {}
        hist_seq = [1]
        op_log = []

        # Hook FatFs minimal file I/O (f_open, f_read, f_close, client_card_path).
        def h_f_open(fp, path_ptr, _mode, *_):
            path = vm.cstr(path_ptr, 260).decode("ascii", "replace")
            name = path[3:] if path.startswith("0:/") else path
            if name not in files:
                return 4  # FR_NO_FILE
            open_handles[fp] = [files[name], 0]
            # client_card.c uses f_size(&f) reading FIL.obj.objsize (FSIZE_t=u64 @ offset 16).
            vm.uc.mem_write(fp + 16, struct.pack("<Q", len(files[name])))
            return 0

        def h_f_lseek(fp, ofs, *_):
            if fp not in open_handles:
                return 9
            open_handles[fp][1] = ofs
            return 0

        def h_f_read(fp, buf, btr, br_ptr, *_):
            if fp not in open_handles:
                return 9
            data, pos = open_handles[fp]
            chunk = data[pos:pos + btr]
            vm.uc.mem_write(buf, chunk)
            open_handles[fp][1] = pos + len(chunk)
            vm.uc.mem_write(br_ptr, struct.pack("<I", len(chunk)))
            return 0

        def h_f_close(fp, *_):
            open_handles.pop(fp, None)
            return 0

        def h_client_card_read_at(ctx, off, dst, n, *_):
            if ctx not in open_handles:
                return 1
            data = open_handles[ctx][0]
            if off > len(data) or n > len(data) - off:
                return 1
            vm.uc.mem_write(dst, data[off:off + n])
            return 0

        def h_client_card_path(name_ptr, out_ptr, _exist, *_):
            name = vm.cstr(name_ptr, 128).decode("ascii")
            if name not in files:
                return 4
            full = ("0:/" + name).encode("ascii") + b"\x00"
            vm.uc.mem_write(out_ptr, full)
            return 0

        # Guarded NOR hooks — abort immediately on ANY touch below unit 22!
        def h_nor_flash_read(off, dst, n, *_):
            u = off // Z8_UNIT
            assert u >= Z8_EG_BASE and u in nor_slots, f"unexpected NOR read unit {u}"
            o = off % Z8_UNIT
            vm.uc.mem_write(dst, bytes(nor_slots[u][o:o + n]))
            return 0

        def h_nor_flash_crc_read(off, dst, n, crc_ptr, *_):
            u = off // Z8_UNIT
            assert u >= Z8_EG_BASE and u in nor_slots, f"unexpected NOR crc read unit {u}"
            o = off % Z8_UNIT
            chunk = bytes(nor_slots[u][o:o + n])
            vm.uc.mem_write(dst, chunk)
            cur = struct.unpack("<I", bytes(vm.uc.mem_read(crc_ptr, 4)))[0]
            nxt = (zlib.crc32(chunk, cur ^ 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF
            vm.uc.mem_write(crc_ptr, struct.pack("<I", nxt))
            return 0

        def h_nor_flash_erase(u, *_):
            assert u >= Z8_EG_BASE, f"FORBIDDEN erase in Z8 boot unit {u}"
            nor_slots[u][:] = b"\xff" * Z8_UNIT
            op_log.append(("eg_erase", u))
            return 0

        def h_nor_flash_program(u, src, n, *_):
            assert u >= Z8_EG_BASE and n == Z8_UNIT, f"FORBIDDEN program u={u} n={n}"
            data = bytes(vm.uc.mem_read(src, n))
            for i in range(n):
                assert (data[i] & ~nor_slots[u][i]) == 0
            nor_slots[u][:] = data
            op_log.append(("eg_prog", u))
            return 0

        # NAND FTL + History hooks.
        def h_nand_ftl_patch_open(pages, *_):
            return 0 if pages <= 0xD740 else 3  # HISTORY_END = 0xD740

        def h_nand_nisi_write_batch(lpn, _pages, src, _flush, *_):
            if src:
                li_pages[lpn] = bytes(vm.uc.mem_read(src, LPAGE))
            else:
                li_pages.pop(lpn, None)
            op_log.append(("li_write", lpn))
            return 0

        def h_hist_read(_u, lpn, dst, mapped_ptr, *_):
            if lpn in hist_pages:
                vm.uc.mem_write(mapped_ptr, struct.pack("<I", 1))
                if dst:
                    vm.uc.mem_write(dst, hist_pages[lpn])
            else:
                vm.uc.mem_write(mapped_ptr, struct.pack("<I", 0))
            return 0

        def h_hist_write(_u, lpn, src, *_):
            if src:
                hist_pages[lpn] = bytes(vm.uc.mem_read(src, LPAGE))
            else:
                hist_pages.pop(lpn, None)
            hist_seq[0] += 1
            return 0

        def h_hist_write_batch(_u, lpn, src, _flush, *_):
            return h_hist_write(_u, lpn, src)

        # USB CDC wire harness.
        rx, tx = bytearray(), bytearray()

        def h_cdc_read(addr, n, *_):
            k = min(n, len(rx), 64)
            vm.uc.mem_write(addr, bytes(rx[:k]))
            del rx[:k]
            return k

        def h_cdc_write(addr, n, *_):
            k = min(n, 64)
            tx.extend(vm.uc.mem_read(addr, k))
            return k

        for name, fn in (
            ("cdc_connected", lambda *_: 1),
            ("cdc_generation", lambda *_: 7),
            ("cdc_rx_pending", lambda *_: int(bool(rx))),
            ("cdc_tx_idle", lambda *_: 1),
            ("nvme_is_ready", lambda *_: 1),
            ("cdc_read_block", h_cdc_read),
            ("cdc_read", lambda p, *_: h_cdc_read(p, 1)),
            ("cdc_write", h_cdc_write),
            ("crc32_hardware", lambda *_: 0),
            ("icache_window_open", lambda *_: 0),
            ("icache_window_close", lambda *_: 0),
            ("shell_storage_poll", lambda *_: 0),
            ("client_card_read_reset", lambda *_: 0),
            ("client_card_read_at", h_client_card_read_at),
            ("client_card_path", h_client_card_path),
            ("f_open", h_f_open),
            ("f_lseek", h_f_lseek),
            ("f_read", h_f_read),
            ("f_close", h_f_close),
            ("nor_flash_read", h_nor_flash_read),
            ("nor_flash_crc_read", h_nor_flash_crc_read),
            ("nor_flash_erase", h_nor_flash_erase),
            ("nor_flash_program", h_nor_flash_program),
            ("nand_ftl_patch_open", h_nand_ftl_patch_open),
            ("nand_nisi_write_batch", h_nand_nisi_write_batch),
            ("nand_history_mount", lambda *_: 0),
            ("nand_history_read", h_hist_read),
            ("nand_history_write", h_hist_write),
            ("nand_history_write_batch", h_hist_write_batch),
            ("nand_history_sequence", lambda *_: hist_seq[0]),
            ("nand_history_mapped", lambda *_: len(hist_pages)),
        ):
            vm.hook(name, fn)

        vm.uc.mem_write(elf.addr("probe_ready"), struct.pack("<I", 1))
        vm.call("whiteboard_init")
        vm.call("whiteboard_mount", 2, 0, 1)  # WB_READY = 2
        # Mark card mounted (info.card = 4) and history archive empty (WB_EMPTY = 1).
        wb_ptr = vm.call("whiteboard_writer")
        # Use shell_init / client_boot_identity or set info.card directly via whiteboard_card_state?
        # Let's check: whiteboard_set_card or shell_init(0) sets card=4 cleanly!
        vm.hook("client_firmware", lambda *_: 0)
        vm.hook("nor_id", lambda *_: 2)
        vm.hook("nor_read", lambda *_: 2)
        vm.call("shell_init", 0)
        vm.call("sap1_init")
        # Set whiteboard info.card=4 via client_boot_identity(0)
        vm.call("client_boot_identity", 0)
        _ = wb_ptr

        def exchange(data=b"", steps=60):
            if data:
                rx.extend(data)
            tx.clear()
            for _ in range(steps):
                vm.call("shell_service")
            return frames(bytes(tx))

        nonce = 0x1122334455667788
        hello = exchange(request(1, 0, struct.pack("<BBHQ", 1, 1, 0, nonce)))
        self.assertEqual(hello[0][:3], (128, 0, 0))
        epoch = hello[0][3][:12]
        req_id = [0]

        def run_op(op, body=b"", want_code=0, max_rounds=160):
            req_id[0] += 1
            rid = req_id[0]
            ev = exchange(request(op, rid, epoch + body), steps=40)
            for _ in range(max_rounds):
                if any(f[0] == 128 and f[2] == rid for f in ev):
                    break
                ev.extend(exchange(steps=40))
            fins = [f for f in ev if f[0] == 128 and f[2] == rid]
            self.assertEqual([f[:3] for f in fins], [(128, want_code, rid)], ev)
            return b"".join(f[3][12:] for f in ev if f[0] == 129 and f[2] == rid)

        # --- (A) `flash --check both` + REAL two-core SMP parallel `flash both` on linked Z8 ELF ---
        # Map WorkSRAM (0x0821ffc0/0x0821ffd8) + TOP reset controller (0x0d154044/0x0d154244).
        MAGIC_ADDR, MAGIC_VAL = 0x0821FFC0, 0x0400A151
        CORE1_VEC, RST_STAT, RST_REL = 0x0821FFD8, 0x0D154044, 0x0D154244
        BOOT_MPIDR = 0x80000000
        vm.reserve(0x0821F000, 4096)
        vm.reserve(0x0D154000, 4096)
        vm.uc.mem_write(RST_STAT, struct.pack("<I", 0xFFFFFFF1))
        cs = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)

        current_core = [0]
        tick_ctr = [0]
        release_writes = []
        cpu1_stack_writes = [0]
        cpu1_released = [False]
        cpu1_in_wfe = [False]
        cpu1_ctx = {}

        CPU_REGS = (
            [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(29)]
            + [arm.UC_ARM64_REG_FP, arm.UC_ARM64_REG_LR, arm.UC_ARM64_REG_SP,
               arm.UC_ARM64_REG_PC, arm.UC_ARM64_REG_NZCV]
        )

        def save_ctx():
            return {r: vm.uc.reg_read(r) for r in CPU_REGS}

        def load_ctx(ctx):
            for r, v in ctx.items():
                vm.uc.reg_write(r, v)

        # Hook system-register reads/writes and WFE across SMP functions so both cores run real code.
        wait_addr = elf.addr("cpu_secondary_wait")
        wait_end = wait_addr + elf.symbols["cpu_secondary_wait"]["size"]
        entry_addr = elf.addr("cpu_secondary_entry")
        entry_end = entry_addr + elf.symbols["cpu_secondary_entry"]["size"]
        wfe_addrs = set()

        def patch_sys_insns(sym_name):
            if sym_name not in elf.symbols:
                return
            start = elf.addr(sym_name)
            size = elf.symbols[sym_name]["size"]
            for insn in cs.disasm(elf.at(start, size), start):
                if insn.mnemonic == "mrs":
                    dst_reg = getattr(arm, "UC_ARM64_REG_" + insn.op_str.split(",")[0].upper())
                    src_sys = insn.op_str.split(", ")[1].lower()
                    def _mrs(u, pc, _sz, _ud, dst=dst_reg, s=src_sys):
                        if s == "mpidr_el1":
                            val = BOOT_MPIDR | current_core[0]
                        elif s == "currentel":
                            val = 3 << 2
                        elif s.startswith("sctlr"):
                            val = 0x00C50838  # EL3, M=0, C=0, I=0 (matches silicon)
                        else:
                            val = 0
                        u.reg_write(dst, val)
                        u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)
                    vm.uc.hook_add(UC_HOOK_CODE, _mrs, begin=insn.address, end=insn.address)
                elif insn.mnemonic in ("msr", "ic", "dc", "sev"):
                    def _skip(u, pc, _sz, _ud):
                        u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)
                    vm.uc.hook_add(UC_HOOK_CODE, _skip, begin=insn.address, end=insn.address)
                elif insn.mnemonic == "wfe":
                    wfe_addrs.add(insn.address)
                    def _wfe(u, pc, _sz, _ud):
                        if current_core[0] == 1:
                            cpu1_in_wfe[0] = True
                            u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)
                            u.emu_stop()
                    vm.uc.hook_add(UC_HOOK_CODE, _wfe, begin=insn.address, end=insn.address)

        for sym in ("cpu_dispatch_core1", "cpu_secondary_entry", "cpu_secondary_wait",
                    "flash_eg_worker_entry", "probe_reset", "cpu_store_vector",
                    "probe_load32", "probe_store32", "probe_context_ready"):
            patch_sys_insns(sym)
        # Also hook mrs mpidr_el1 in any function that reads it (e.g. nor.c helpers)
        for sec in elf.sections:
            if sec["size"] and (sec["flags"] & 4):  # SHF_EXECINSTR
                data = elf.at(sec["addr"], sec["size"])
                for off in range(0, len(data) - 3, 4):
                    w = struct.unpack_from("<I", data, off)[0]
                    # MRS Xt, MPIDR_EL1 = 0xd53800a0 | Rt
                    if (w & 0xFFFFFFE0) == 0xD53800A0:
                        pc_addr = sec["addr"] + off
                        rt = getattr(arm, f"UC_ARM64_REG_X{w & 31}")
                        def _mpidr(u, pc, _sz, _ud, reg=rt):
                            u.reg_write(reg, BOOT_MPIDR | current_core[0])
                            u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)
                        vm.uc.hook_add(UC_HOOK_CODE, _mpidr, begin=pc_addr, end=pc_addr)

        vm.hook("probe_context_ready", lambda *_: 0)
        def _ticks(*_):
            tick_ctr[0] += 24000
            return tick_ctr[0]
        vm.hook("platform_ticks", _ticks)

        def on_smp_mmio_write(_u, _acc, addr, size, val, _ud):
            release_writes.append((addr, size, val))
            if addr == RST_REL:
                cur_st = struct.unpack("<I", bytes(vm.uc.mem_read(RST_STAT, 4)))[0]
                vm.uc.mem_write(RST_STAT, struct.pack("<I", cur_st | val))
                cpu1_released[0] = True

        vm.uc.hook_add(UC_HOOK_MEM_WRITE, on_smp_mmio_write, begin=0x0821F000, end=0x0821FFFF)
        vm.uc.hook_add(UC_HOOK_MEM_WRITE, on_smp_mmio_write, begin=0x0D154000, end=0x0D154FFF)

        c1_lo, c1_hi = elf.addr("__cpu1_stack_bottom"), elf.addr("__cpu1_stack_top")
        def on_c1_stack_write(_u, _acc, _addr, _sz, _val, _ud):
            if current_core[0] == 1:
                cpu1_stack_writes[0] += 1
        vm.uc.hook_add(UC_HOOK_MEM_WRITE, on_c1_stack_write, begin=c1_lo, end=c1_hi - 1)

        # Execute real cpu_secondary_entry in an isolated Uc (non-reentrant!) when CPU0 polls release_core.
        slots_addr = elf.addr("cpu_slots")
        wait_wfe = next(i.address for i in cs.disasm(elf.at(wait_addr, elf.symbols["cpu_secondary_wait"]["size"]), wait_addr)
                        if i.mnemonic == "wfe")

        def run_secondary_arrival():
            u1 = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            base_va = elf.addr("__payload_base")
            u1.mem_map(base_va, 0x100000)
            for sec in elf.sections:
                if sec["size"] and (sec["flags"] & 2) and sec["type"] != 8:
                    u1.mem_write(sec["addr"], elf.at(sec["addr"], sec["size"]))
            u1.mem_write(slots_addr, bytes(vm.uc.mem_read(slots_addr, 256)))
            for insn in cs.disasm(elf.at(entry_addr, entry_end - entry_addr), entry_addr):
                if insn.mnemonic == "mrs":
                    dst = getattr(arm, "UC_ARM64_REG_" + insn.op_str.split(",")[0].upper())
                    src = insn.op_str.split(", ")[1].lower()
                    val = (BOOT_MPIDR | 1) if src == "mpidr_el1" else (3 << 2) if src == "currentel" else 0x00C50838
                    def _m(u, pc, _sz, _ud, d=dst, v=val):
                        u.reg_write(d, v); u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)
                    u1.hook_add(UC_HOOK_CODE, _m, begin=insn.address, end=insn.address)
                elif insn.mnemonic in ("msr", "dc", "sev"):
                    u1.hook_add(UC_HOOK_CODE, lambda u, pc, _sz, _ud: u.reg_write(arm.UC_ARM64_REG_PC, pc + 4),
                                begin=insn.address, end=insn.address)
            u1.hook_add(UC_HOOK_CODE, lambda u, _pc, _sz, _ud: u.emu_stop(), begin=wait_wfe, end=wait_wfe)
            u1.emu_start(entry_addr, vm.end, count=200)
            assert u1.reg_read(arm.UC_ARM64_REG_PC) == wait_wfe
            # Copy published slot back into shared DRAM & initialize CPU1 context at cpu_secondary_wait!
            vm.uc.mem_write(slots_addr, bytes(u1.mem_read(slots_addr, 256)))
            for r in CPU_REGS:
                cpu1_ctx[r] = u1.reg_read(r)
            cpu1_ctx[arm.UC_ARM64_REG_PC] = wait_addr

        def step_cpu1(budget=8000):
            if not cpu1_ctx:
                return
            saved0 = save_ctx()
            current_core[0] = 1
            cpu1_in_wfe[0] = False
            load_ctx(cpu1_ctx)
            pc = vm.uc.reg_read(arm.UC_ARM64_REG_PC)
            vm.uc.emu_start(pc, vm.end, count=budget)
            cpu1_ctx.clear()
            cpu1_ctx.update(save_ctx())
            current_core[0] = 0
            load_ctx(saved0)

        # Hook platform_ticks so when CPU0 polls for CPU1 arrival during release_core, CPU1 lands non-reentrantly!
        def _ticks_and_land(*_):
            tick_ctr[0] += 24000
            if cpu1_released[0] and not cpu1_ctx:
                run_secondary_arrival()
            return tick_ctr[0]
        vm.hook("platform_ticks", _ticks_and_land)

        def pop_frames():
            out = []
            pos = 0
            b = bytes(tx)
            while len(b) - pos >= 16:
                magic, kind, code, rid, n, pcrc, hcrc = struct.unpack_from("<2sBBHHII", b, pos)
                assert magic == b"\x01\xf1" and zlib.crc32(b[pos : pos + 12]) == hcrc
                if len(b) - pos < 16 + n:
                    break
                body = b[pos + 16 : pos + 16 + n]
                assert zlib.crc32(body) == pcrc
                out.append((kind, code, rid, body))
                pos += 16 + n
            del tx[:pos]
            return out

        def exchange_smp(data=b"", steps=60):
            if data:
                rx.extend(data)
            for _ in range(steps):
                vm.call("shell_service")
                if cpu1_released[0]:
                    step_cpu1(budget=8000)
            return pop_frames()

        def run_op_smp(op, body=b"", want_code=0, max_rounds=160):
            req_id[0] += 1
            rid = req_id[0]
            ev = exchange_smp(request(op, rid, epoch + body), steps=20)
            for _ in range(max_rounds):
                if any(f[0] == 128 and f[2] == rid for f in ev):
                    break
                ev.extend(exchange_smp(steps=20))
            fins = [f for f in ev if f[0] == 128 and f[2] == rid]
            self.assertEqual([f[:3] for f in fins], [(128, want_code, rid)], ev)
            return b"".join(f[3][12:] for f in ev if f[0] == 129 and f[2] == rid)

        live_u23 = bytes([(i * 11 + 7) & 0xFF for i in range(Z8_UNIT)])
        nor_slots[23][:] = live_u23
        eg_payload = bytearray(Z8_UNIT + 333)
        eg_payload[0:4] = bytes.fromhex("df4f03d5")
        for i in range(4, len(eg_payload)):
            eg_payload[i] = (i * 7 + 3) & 0xFF
        eg_payload[-13:] = b"Ver.03.11.b0\x00"
        eg_payload = bytes(eg_payload)
        li_payload = b"".join(
            (b"NISI" + bytes([0x40 + k]) * (LPAGE - 4)) if k == 0 else bytes([0x40 + k]) * LPAGE
            for k in range(3)
        )
        files["eg2070.bi"] = eg_payload + crc16_be(eg_payload)
        files["li2070.bi"] = li_payload + crc16_be(li_payload)

        chk = run_op_smp(0x17, b"\x09\x09eg2070.bili2070.bi", want_code=0)
        self.assertIn(f"check eg2070.bi valid form=member bytes={len(eg_payload)} units=2 trailer=ok".encode(), chk)
        self.assertIn(f"check li2070.bi valid form=member bytes={len(li_payload)} units=3 trailer=ok".encode(), chk)
        self.assertEqual(op_log, [])

        res = run_op_smp(0x17, b"\x06\x09eg2070.bili2070.bi", want_code=0, max_rounds=250)
        self.assertIn(b"FLASH FILE li units=00000003", res)
        self.assertIn(b"eg units=00000002", res)
        self.assertIn(b"DONE FLASH FILE", res)
        self.assertIn(b"unit=00000017", res)  # Z8 unit 23 (0x17)
        # Exact 3-write stock Z8 release sequence at 0x0821ffc0 / 0x0821ffd8 / 0x0d154244!
        self.assertEqual(release_writes, [
            (MAGIC_ADDR, 4, MAGIC_VAL),
            (CORE1_VEC, 8, entry_addr),
            (RST_REL, 4, 2),
        ])
        # CPU1 executed on its dedicated 16 KiB stack and returned cleanly to idle WFE!
        self.assertGreater(cpu1_stack_writes[0], 0, "CPU1 did not use .cpu1_stack")
        self.assertEqual(vm.call("cpu_core1_idle"), 1)
        # Both LI and EG legs executed and completed (units 22 & 23, pages 0..2).
        self.assertEqual(
            sorted(op_log),
            sorted([("li_write", 0), ("li_write", 1), ("li_write", 2),
                    ("eg_erase", 22), ("eg_prog", 22), ("eg_erase", 23), ("eg_prog", 23)]),
        )
        self.assertEqual(bytes(nor_slots[22]), eg_payload[:Z8_UNIT])
        self.assertEqual(bytes(nor_slots[23][:333]), eg_payload[Z8_UNIT:])
        self.assertEqual(bytes(nor_slots[23][333:]), live_u23[333:])
        for k in range(3):
            self.assertEqual(li_pages[k], li_payload[k * LPAGE:(k + 1) * LPAGE])

        # Verify View 3 shows mode=1 (PARALLEL) and 64 KiB step_total!
        v3_dst = vm.scratch
        self.assertEqual(vm.call("whiteboard_encode", 3, v3_dst, 96), 96)
        v3 = decode_view3(bytes(vm.uc.mem_read(v3_dst, 96)))
        self.assertTrue(v3["active"])
        self.assertEqual((v3["kind"], v3["mode"], v3["result"]), (5, 1, 1))
        self.assertEqual((v3["li"]["state"], v3["li"]["units_done"], v3["li"]["step_total"]), (2, 3, LPAGE))
        self.assertEqual((v3["eg"]["state"], v3["eg"]["units_done"], v3["eg"]["unit"], v3["eg"]["step_total"]),
                         (2, 2, 23, Z8_UNIT))

        # --- (B) Gate 0 rejects ZR .zplugin on Z8 ELF with 0 mutations ---
        op_log.clear()
        eg_stock = bytes(nor_slots[22])
        files["zr_bad.spt"] = package(eg_stock, [(16, b"NOPE")], EG, model="ZR", fw=ZR_FW)
        err = run_op(0x15, b"zr_bad.spt", want_code=4)
        self.assertIn(b"PLUGIN metadata=fail error=target", err)
        self.assertEqual(op_log, [])

        # --- (C) Z8 .zplugin check -> apply -> history -> revert on REAL linked Z8 ELF ---
        # Build a valid Z8 SAPLUGIN targeting unit 0 of Z8 PATCH_EG (= physical unit 22!).
        # Note: linked patch_regions.c expects Z8 EG length=0x4e0495d, and pre-write checks
        # ONLY the touched unit (unit 0 = physical unit 22)!
        z8_eg_member = package(eg_stock, [(32, b"Z8-ELF-PATCHED!")], EG, model="Z8", fw=Z8_FW)
        with tempfile.TemporaryDirectory() as td:
            m0 = Path(td) / "eg.spt"
            m0.write_bytes(z8_eg_member)
            out_b = Path(td) / "z8_elf.zplugin"
            build_bundle([m0], out_b)
            files["z8_elf.zplugin"] = out_b.read_bytes()

        pchk = run_op(0x14, b"z8_elf.zplugin", want_code=0)
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="Z8" firmware=0003000b', pchk)
        self.assertIn(b"DONE PLUGIN CHECK", pchk)

        papp = run_op(0x15, b"z8_elf.zplugin", want_code=0, max_rounds=250)
        self.assertIn(b"DONE PLUGIN active", papp)
        self.assertEqual(bytes(nor_slots[22][32:47]), b"Z8-ELF-PATCHED!")
        self.assertEqual(op_log, [("eg_erase", 22), ("eg_prog", 22)])

        phist = run_op(0x18, b"", want_code=0)
        self.assertIn(b'HISTORY state=present name="z8_elf.zplugin" vendor="Nikon" model="Z8" firmware=0003000b', phist)
        self.assertIn(b"phase=ACTIVE", phist)
        self.assertIn(b"revertable=yes", phist)

        op_log.clear()
        prev = run_op(0x16, b"", want_code=0, max_rounds=250)
        self.assertIn(b"DONE PLUGIN REVERT stock", prev)
        self.assertEqual(bytes(nor_slots[22]), eg_stock)
        self.assertEqual(op_log, [("eg_erase", 22), ("eg_prog", 22)])

    def test_5_z8_linked_flash_both_runtime_sequential_fallback(self):
        """Verify linked Z8 Milestone N ELF gracefully falls back to sequential LI-then-EG
        when cpu_dispatch_core1 fails at runtime (simulated CPU1 timeout / no reset ACK)."""
        elf_path = Z8_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf
        cs = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)

        # Map WorkSRAM + TOP reset controller; keep RESET_STATUS stuck at 0xfffffff1 (no ACK!).
        MAGIC_ADDR, MAGIC_VAL = 0x0821FFC0, 0x0400A151
        CORE1_VEC, RST_STAT, RST_REL = 0x0821FFD8, 0x0D154044, 0x0D154244
        vm.reserve(0x0821F000, 4096)
        vm.reserve(0x0D154000, 4096)
        vm.uc.mem_write(RST_STAT, struct.pack("<I", 0xFFFFFFF1))
        release_writes = []
        vm.uc.hook_add(UC_HOOK_MEM_WRITE, lambda _u, _ac, a, sz, v, _ud: release_writes.append((a, sz, v)),
                       begin=0x0821F000, end=0x0821FFFF)
        vm.uc.hook_add(UC_HOOK_MEM_WRITE, lambda _u, _ac, a, sz, v, _ud: release_writes.append((a, sz, v)),
                       begin=0x0D154000, end=0x0D154FFF)
        for sec in elf.sections:
            if sec["size"] and (sec["flags"] & 4):
                data = elf.at(sec["addr"], sec["size"])
                for off in range(0, len(data) - 3, 4):
                    w = struct.unpack_from("<I", data, off)[0]
                    if (w & 0xFFFFFFE0) == 0xD53800A0:
                        pc_addr = sec["addr"] + off
                        rt = getattr(arm, f"UC_ARM64_REG_X{w & 31}")
                        def _mpidr(u, pc, _sz, _ud, reg=rt):
                            u.reg_write(reg, 0x80000000)
                            u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)
                        vm.uc.hook_add(UC_HOOK_CODE, _mpidr, begin=pc_addr, end=pc_addr)

        tick_ctr = [0]
        def _fast_ticks(*_):
            tick_ctr[0] += 50 * 24000  # 50 ms per poll -> times out after 5 polls (250 ms)
            return tick_ctr[0]

        files = {}
        open_files = {}
        nor_slots = {u: bytearray(b"\xff" * Z8_UNIT) for u in range(22, 26)}
        li_pages = {}
        op_log = []
        rx, tx = bytearray(), bytearray()

        def _rd(addr, n, *_):
            k = min(n, len(rx), 64)
            vm.uc.mem_write(addr, bytes(rx[:k]))
            del rx[:k]
            return k

        def _wr(addr, n, *_):
            k = min(n, 64)
            tx.extend(vm.uc.mem_read(addr, k))
            return k

        def h_f_open(fp, path_p, _mode, *_):
            raw = vm.cstr(path_p, 260).decode("ascii", "replace")
            base = raw[3:] if raw.startswith("0:/") else raw
            if base not in files:
                return 4
            open_files[fp] = [files[base], 0]
            vm.uc.mem_write(fp + 16, struct.pack("<Q", len(files[base])))
            return 0

        def h_f_lseek(fp, off, *_):
            if fp not in open_files:
                return 9
            open_files[fp][1] = off
            return 0

        def h_f_read(fp, buf, btr, br_p, *_):
            if fp not in open_files:
                return 9
            data, pos = open_files[fp]
            chunk = data[pos:pos + btr]
            if chunk:
                vm.uc.mem_write(buf, chunk)
            open_files[fp][1] = pos + len(chunk)
            vm.uc.mem_write(br_p, struct.pack("<I", len(chunk)))
            return 0

        def h_f_close(fp, *_):
            open_files.pop(fp, None)
            return 0

        def h_client_card_read_at(ctx, off, dst, n, *_):
            if ctx not in open_files:
                return 1
            data = open_files[ctx][0]
            if off > len(data) or n > len(data) - off:
                return 1
            vm.uc.mem_write(dst, data[off:off + n])
            return 0

        def h_client_card_path(name_p, out_p, _exist, *_):
            name = vm.cstr(name_p, 128).decode("ascii")
            if name not in files:
                return 4
            full = ("0:/" + name).encode("ascii") + b"\x00"
            vm.uc.mem_write(out_p, full)
            return 0

        def h_nor_flash_read(off, dst, length, *_):
            u, rem = divmod(off, Z8_UNIT)
            vm.uc.mem_write(dst, bytes(nor_slots[u][rem:rem + length]))
            return 0

        def h_nor_flash_erase(u, *_):
            self.assertGreaterEqual(u, Z8_EG_BASE)
            nor_slots[u][:] = b"\xff" * Z8_UNIT
            op_log.append(("eg_erase", u))
            return 0

        def h_nor_flash_program(u, src, length, *_):
            self.assertGreaterEqual(u, Z8_EG_BASE)
            self.assertEqual(length, Z8_UNIT)
            nor_slots[u][:] = bytes(vm.uc.mem_read(src, length))
            op_log.append(("eg_prog", u))
            return 0

        def h_nand_nisi_write_batch(lpn, _pages, src, _flush, *_):
            if src:
                li_pages[lpn] = bytes(vm.uc.mem_read(src, LPAGE))
            else:
                li_pages.pop(lpn, None)
            op_log.append(("li_write", lpn))
            return 0

        for name, fn in (
            ("cdc_connected", lambda *_: 1),
            ("cdc_generation", lambda *_: 9),
            ("cdc_rx_pending", lambda *_: int(bool(rx))),
            ("cdc_tx_idle", lambda *_: 1),
            ("nvme_is_ready", lambda *_: 1),
            ("cdc_read_block", _rd),
            ("cdc_read", lambda p, *_: _rd(p, 1)),
            ("cdc_write", _wr),
            ("crc32_hardware", lambda *_: 0),
            ("icache_window_open", lambda *_: 0),
            ("icache_window_close", lambda *_: 0),
            ("shell_storage_poll", lambda *_: 0),
            ("probe_context_ready", lambda *_: 0),
            ("platform_ticks", _fast_ticks),
            ("client_card_read_reset", lambda *_: 0),
            ("client_card_read_at", h_client_card_read_at),
            ("client_card_path", h_client_card_path),
            ("f_open", h_f_open),
            ("f_lseek", h_f_lseek),
            ("f_read", h_f_read),
            ("f_close", h_f_close),
            ("nor_flash_read", h_nor_flash_read),
            ("nor_flash_erase", h_nor_flash_erase),
            ("nor_flash_program", h_nor_flash_program),
            ("nand_ftl_patch_open", lambda *_: 0),
            ("nand_nisi_write_batch", h_nand_nisi_write_batch),
            ("nand_history_mount", lambda *_: 0),
            ("nand_history_read", lambda _u, _lpn, _dst, mp, *_: (vm.uc.mem_write(mp, struct.pack("<I", 0)), 0)[1]),
            ("nand_history_mapped", lambda *_: 0),
            ("client_firmware", lambda *_: 0),
            ("nor_id", lambda *_: 2),
            ("nor_read", lambda *_: 2),
        ):
            vm.hook(name, fn)

        vm.uc.mem_write(elf.addr("probe_ready"), struct.pack("<I", 1))
        vm.call("whiteboard_init")
        vm.call("whiteboard_mount", 2, 0, 1)
        vm.call("shell_init", 0)
        vm.call("sap1_init")
        vm.call("client_boot_identity", 0)

        def exchange(data=b"", steps=60):
            if data:
                rx.extend(data)
            tx.clear()
            for _ in range(steps):
                vm.call("shell_service")
            return frames(bytes(tx))

        hello = exchange(request(1, 0, struct.pack("<BBHQ", 1, 1, 0, 0x9988776655443322)))
        epoch = hello[0][3][:12]
        live_u23 = bytes([(i * 13 + 5) & 0xFF for i in range(Z8_UNIT)])
        nor_slots[23][:] = live_u23
        eg_payload = bytearray(Z8_UNIT + 200)
        eg_payload[0:4] = bytes.fromhex("df4f03d5")
        for i in range(4, len(eg_payload)):
            eg_payload[i] = (i * 9 + 1) & 0xFF
        eg_payload = bytes(eg_payload)
        li_payload = b"".join(
            (b"NISI" + bytes([0x50 + k]) * (LPAGE - 4)) if k == 0 else bytes([0x50 + k]) * LPAGE
            for k in range(3)
        )
        files["eg2070.bi"] = eg_payload + crc16_be(eg_payload)
        files["li2070.bi"] = li_payload + crc16_be(li_payload)

        ev = exchange(request(0x17, 1, epoch + b"\x06\x09eg2070.bili2070.bi"), steps=40)
        for _ in range(250):
            if any(f[0] == 128 and f[2] == 1 for f in ev):
                break
            ev.extend(exchange(steps=40))
        fins = [f for f in ev if f[0] == 128 and f[2] == 1]
        self.assertEqual([f[:3] for f in fins], [(128, 0, 1)], ev)
        res = b"".join(f[3][12:] for f in ev if f[0] == 129 and f[2] == 1)
        self.assertIn(b"DONE FLASH FILE", res)
        # Confirmed release was attempted with exact 3 stock writes, timed out, and fell back to sequential!
        self.assertEqual(release_writes, [
            (MAGIC_ADDR, 4, MAGIC_VAL),
            (CORE1_VEC, 8, elf.addr("cpu_secondary_entry")),
            (RST_REL, 4, 2),
        ])
        self.assertEqual(
            op_log,
            [("li_write", 0), ("li_write", 1), ("li_write", 2),
             ("eg_erase", 22), ("eg_prog", 22), ("eg_erase", 23), ("eg_prog", 23)],
        )
        self.assertEqual(bytes(nor_slots[22]), eg_payload[:Z8_UNIT])
        self.assertEqual(bytes(nor_slots[23][:200]), eg_payload[Z8_UNIT:])
        self.assertEqual(bytes(nor_slots[23][200:]), live_u23[200:])
        for k in range(3):
            self.assertEqual(li_pages[k], li_payload[k * LPAGE:(k + 1) * LPAGE])
        v3_dst = vm.scratch
        self.assertEqual(vm.call("whiteboard_encode", 3, v3_dst, 96), 96)
        v3 = decode_view3(bytes(vm.uc.mem_read(v3_dst, 96)))
        self.assertEqual((v3["kind"], v3["mode"], v3["result"]), (5, 2, 1))  # mode=2 SEQUENTIAL fallback!


if __name__ == "__main__":
    unittest.main(verbosity=2)
