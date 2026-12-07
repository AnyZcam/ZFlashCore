"""Unicorn AArch64 linked-ELF E2E verification for Nikon Z5II (Model 5) ZFlashCore.

Exercises the real compiled ARM64 ELF machine code — including:
  1. Production surface, bitmap, View 4 identity ("Z5II"), NVMe-free SDH30 layout
     (.sd_adma @0x840744000, .cpu1_stack @0x840740000, 4x64KiB .flash_eg_ring @0x840750000).
  2. Real assembly `probe_eg_feed_page` / `probe_copy32` / `nor_flash_erase` /
     `nor_flash_program` / `nor_danger` on a synthetic 64 KiB GigaDevice Cadence OSPI
     controller — asserting Z5II boot units 0..21 ([0x000000, 0x160000)) and
     calibration/identity tail units 1432..2047 ([0x05980000, 0x08000000)) are NEVER mutated.
  3. Real `patch_device_identity()`, `patch_find_region(EG & NISI)`, and
     `client_firmware()` against REAL Z5II C1.10 `eg2270_011000.bi` ("Ver.01.10.00").
  4. Full SAP1 wire flows on linked Z5II Milestone N ELF:
     - `flash --check both` (subop 9) on `eg2270.bi` + `li2270.bi`
     - `flash both` (subop 6): real two-core SMP parallel EG (CPU1 on .cpu1_stack +
       4x64KiB .flash_eg_ring) + LI (CPU0), View 3 mode=1, step_total=65536, exact 3-write
       stock Z5II CPU release sequence, and partial-tail merge on unit 23!
     - Gate 0 rejecting ZR, Z8, Z6III, and Zf `.zplugin` bundles with 0 mutations.
     - Z5II `.zplugin` `patch --check` -> `patch --apply` -> `history` -> `revert` on unit 22.
     - `history purge` (0x18 subop 1) reaching WB_EMPTY with 0 NOR writes, plus `flash eg`
       auto-wiping occupied patch history.
  5. Runtime sequential fallback when `cpu_dispatch_core1` fails (no RESET_STATUS ACK).
  6. Real compiled ARM64 `sd_init_after_asm()`, `sd_card_info()`, `blk_write()`,
     `blk_read()`, and `blk_sync()` (128 KiB 256-sector ADMA2 multi-block round-trip)
     directly against a synthetic Unicorn F_SDH30 (`0x17820000`) + EXS (`0x17a0000c`) +
     GPIO18 (`0x0d151048`) + SoC clock (`0x0d1520a0`/`0x0d152000`) MMIO model.
"""
import json
import os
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


Z5II_UNIT = 0x10000
Z5II_EG_BASE = 22
Z5II_TAIL_START = 1432
Z5II_FW = 0x0001000A
ZF_FW = 0x00030001
Z8_FW = 0x0003000B
Z6_FW = 0x00020000
LPAGE = 2048
PROD_BITMAP = bytes.fromhex("1e00ff017c02") + bytes(26)

Z5II_HIST_OUT = ROOT / "out" / "z5ii-n-histtrial-framed"
Z5II_DEV_HIST_OUT = ROOT / "out" / "z5ii-n-dev-histtrial-framed"
Z5II_RO_OUT = ROOT / "out" / "z5ii-n-framed"


class ElfMachine:
    """Minimal Unicorn AArch64 runner for a linked Z5II Milestone N ELF."""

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
            ("__sd_adma_start", "__sd_adma_end"),
            ("__flash_eg_ring_start", "__flash_eg_ring_end"),
        ):
            if lo_sym in self.elf.symbols and hi_sym in self.elf.symbols:
                lo, hi = self.elf.addr(lo_sym), self.elf.addr(hi_sym)
                if hi > lo:
                    self.reserve(lo, hi - lo)
        self.end = 0x70000000
        self.scratch = 0x70010000
        self.reserve(self.end, 0x60000)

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


class Z5IIZFlashCoreA64Test(unittest.TestCase):
    def test_1_z5ii_production_surface_bitmap_sdh30_and_smp_layout(self):
        """Verify Z5II Milestone N production ELFs publish exact production bitmap,
        View 4 identity ("Z5II"), discriminator 7, NVMe-free SDH30 layout (.sd_adma
        @0x840744000), 64 KiB NOR staging, 16 KiB .cpu1_stack @0x840740000, and
        4x64 KiB (256 KiB) .flash_eg_ring @0x840750000."""
        for out_dir, want_policy in (
            (Z5II_HIST_OUT, 1),
            (Z5II_RO_OUT, 0),
        ):
            elf_path = out_dir / "build" / "payload.elf"
            if not elf_path.exists():
                self.skipTest(f"missing built ELF {elf_path}")
            meta = json.loads((out_dir / "build.json").read_text())
            vm = ElfMachine(elf_path)
            elf = vm.elf

            self.assertEqual(elf.addr("__payload_base"), 0x840200000)
            self.assertEqual(elf.addr("_start"), 0x840201600)
            self.assertEqual(elf.addr("__sapp_discriminator"), 7)
            self.assertEqual(elf.symbols["nor_upload_buffer"]["size"], Z5II_UNIT)
            self.assertIn("flash_file_step", elf.symbols)
            self.assertIn("patch_job_start_flash_file", elf.symbols)
            self.assertIn("probe_eg_feed_page", elf.symbols)
            for sd_sym in ("sd_init_after_asm", "sd_is_ready", "sd_dma_retired",
                           "blk_read", "blk_write", "blk_sync", "sd_adma_table"):
                self.assertIn(sd_sym, elf.symbols)
            for forbidden in ("sap1_dev_execute", "nor_command", "nand_command",
                              "shell_dev_start", "cpu_proof",
                              "nvme_init_after_asm", "nvme_is_ready", "nvme_dma_retired"):
                self.assertNotIn(forbidden, elf.symbols)
            for smp_sym in ("cpu_secondary_entry", "cpu_secondary_wait", "cpu_dispatch_core1",
                            "cpu_core1_idle", "cpu_slots", "probe_fault_slots", "flash_eg_ring_buf"):
                self.assertIn(smp_sym, elf.symbols)
            self.assertEqual(elf.symbols["flash_eg_ring_buf"]["size"], 4 * Z5II_UNIT)
            self.assertEqual(elf.addr("__cpu1_stack_top") - elf.addr("__cpu1_stack_bottom"), 0x4000)
            self.assertEqual(elf.addr("__cpu1_stack_bottom"), 0x840740000)
            self.assertEqual(elf.addr("__sd_adma_start"), 0x840744000)
            self.assertEqual(elf.addr("sd_adma_table"), 0x840744000)
            self.assertEqual(elf.addr("sd_adma_table") % 4096, 0)
            self.assertEqual(elf.addr("flash_eg_ring_buf"), 0x840750000)
            self.assertEqual(elf.addr("cpu_slots") % 64, 0)
            self.assertEqual(elf.addr("probe_fault"), elf.addr("probe_fault_slots"))
            self.assertEqual(elf.addr("probe_fault_slots") % 64, 0)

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

            dst = vm.scratch
            self.assertEqual(vm.call("whiteboard_encode", 4, dst, 112), 112)
            v4 = bytes(vm.uc.mem_read(dst, 112))
            schema, flags, profile, r0, r1, epoch = struct.unpack_from("<BBBBIQ", v4, 0)
            self.assertEqual((schema, profile, r0, r1), (1, 1, 0, 0))
            self.assertEqual(flags & 8, 0)
            self.assertEqual(epoch, meta["build_utc_epoch"])
            self.assertEqual(v4[36:68].hex(), meta["inputs_sha256"])
            self.assertEqual(v4[92:108].split(b"\x00", 1)[0], b"Z5II")

    def test_2_z5ii_linked_nor_protection_and_64k_gigadevice_ospi_driver(self):
        """Execute REAL linked AArch64 nor_danger, nor_flash_erase, nor_flash_program
        (assembly probe_eg_feed_page) and nor_flash_read (probe_copy32) on a synthetic
        Z5II 64 KiB fail-closed Cadence OSPI controller. Prove boot units 0..21 and tail
        units 1432..2047 are untouchable and 64 KiB ops work cleanly on Unit 22."""
        elf_path = Z5II_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf

        NOR_BASE = 0x40000000
        OSPI = 0x0E007000
        STRAP = 0x0D151058
        vm.reserve(0x0D151000, 0x1000)
        vm.reserve(OSPI, 0x1000)
        vm.reserve(NOR_BASE, 25 * Z5II_UNIT)

        boot_u21 = bytes([(i * 29 + 0x55) & 0xFF for i in range(Z5II_UNIT)])
        old_u22 = bytes([(i * 13 + 0xA1) & 0xFF for i in range(Z5II_UNIT)])
        vm.uc.mem_write(NOR_BASE + 21 * Z5II_UNIT, boot_u21)
        vm.uc.mem_write(NOR_BASE + 22 * Z5II_UNIT, old_u22)

        regs = {}
        ospi_writes = []
        erased_addrs = []
        prog_pages = []
        wren = [False]
        strap_val = [0xF1CC]  # Z5II 64 KiB strap value (bit 9 == 0 -> 64 KiB)
        vm.uc.mem_write(STRAP, struct.pack("<I", strap_val[0]))

        def on_ospi_write(_uc, _acc, addr, _sz, val, _ud):
            off = addr - OSPI
            val &= 0xFFFFFFFF
            ospi_writes.append((off, val))
            if off == 0x90:
                op = (val >> 24) & 0xFF
                if op == 0x06:
                    wren[0] = True
                elif op == 0x04:
                    wren[0] = False
                elif op == 0xDC and (val & 1):
                    ea = regs.get(0x94, 0)
                    assert ea >= Z5II_EG_BASE * Z5II_UNIT, f"FORBIDDEN erase in Z5II boot region {ea:#x}"
                    assert wren[0], "erase without WREN"
                    geom = 0x20000 if (strap_val[0] & (1 << 9)) else 0x10000
                    vm.uc.mem_write(NOR_BASE + ea, b"\xff" * geom)
                    erased_addrs.append((ea, geom))
                    wren[0] = False
                elif op == 0x05 and (val & 1):
                    regs[0xA0] = 0x00
                elif op == 0x70 and (val & 1):
                    regs[0xA0] = 0x80
                regs[0x90] = val & ~2
            elif off == 0x70:
                if val == 1:
                    prog_pages.append((regs.get(0x78, 0), regs.get(0x7C, 0)))
                    regs[0x70] = 0x20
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
            assert off >= Z5II_EG_BASE * Z5II_UNIT, f"FORBIDDEN NOR aperture write at {off:#x}"
            cur = struct.unpack("<I", bytes(vm.uc.mem_read(addr, 4)))[0]
            assert (val & ~cur) == 0, f"NOR 0->1 bit violation at {off:#x}: {cur:#x} -> {val:#x}"

        vm.uc.hook_add(UC_HOOK_MEM_WRITE, on_ospi_write, begin=OSPI, end=OSPI + 0xFF)
        vm.uc.hook_add(UC_HOOK_MEM_READ, on_ospi_read, begin=OSPI, end=OSPI + 0xFF)
        vm.uc.hook_add(UC_HOOK_MEM_WRITE, on_nor_write, begin=NOR_BASE, end=NOR_BASE + 25 * Z5II_UNIT - 1)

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

        # 1) Per-model nor_danger table: 0..21 boot danger, 22..1431 EG writable, 1432..2047 tail danger, >=2048 OOB.
        if "nor_danger" in elf.symbols:
            for u in range(Z5II_EG_BASE):
                self.assertEqual(vm.call("nor_danger", u), 1, f"Z5II boot unit {u} must be danger")
            for u in (22, 23, 600, 1431):
                self.assertEqual(vm.call("nor_danger", u), 0, f"Z5II EG unit {u} must be ordinary")
            for u in (1432, 1433, 1584, 2047, 2048):
                self.assertEqual(vm.call("nor_danger", u), 1, f"Z5II tail/oob unit {u} must be danger")

        # 2) Refuse ALL boot units 0..21 and tail units 1432..2047 with 0 MMIO writes; refuse 128 KiB length.
        src_buf = vm.scratch
        for u in (*range(Z5II_EG_BASE), 1432, 1600, 2047, 2048):
            self.assertEqual(vm.call("nor_flash_erase", u), 1)
            self.assertEqual(vm.call("nor_flash_program", u, src_buf, Z5II_UNIT), 1)
        self.assertEqual(vm.call("nor_flash_program", 22, src_buf, 0x20000), 1)
        self.assertEqual(ospi_writes, [])

        # 3) Incompatible 128 KiB strap rejected BEFORE WREN on unit 22.
        strap_val[0] = 0xF1CC | (1 << 9)
        vm.uc.mem_write(STRAP, struct.pack("<I", strap_val[0]))
        self.assertEqual(vm.call("nor_flash_erase", 22), 1)
        self.assertEqual(erased_addrs, [])
        self.assertFalse(any(off == 0x90 and ((val >> 24) & 0xFF) == 0x06 for off, val in ospi_writes))

        # 4) Valid Z5II 64 KiB strap (0xf1cc): erase unit 22 -> all-FF, unit 21 untouched.
        strap_val[0] = 0xF1CC
        vm.uc.mem_write(STRAP, struct.pack("<I", strap_val[0]))
        ospi_writes.clear()
        self.assertEqual(vm.call("nor_flash_erase", 22), 0)
        self.assertEqual(erased_addrs, [(22 * Z5II_UNIT, Z5II_UNIT)])
        self.assertEqual(bytes(vm.uc.mem_read(NOR_BASE + 22 * Z5II_UNIT, Z5II_UNIT)), b"\xff" * Z5II_UNIT)
        self.assertEqual(bytes(vm.uc.mem_read(NOR_BASE + 21 * Z5II_UNIT, Z5II_UNIT)), boot_u21)

        # 5) Program unit 22 via REAL assembly probe_eg_feed_page (leave page 4 all-FF -> 255 programmed pages).
        pattern = bytearray([(i * 19 + (i >> 8) * 5) & 0xFF for i in range(Z5II_UNIT)])
        pattern[4 * 256:5 * 256] = b"\xff" * 256
        pattern = bytes(pattern)
        vm.uc.mem_write(src_buf, pattern)
        self.assertEqual(vm.call("nor_flash_program", 22, src_buf, Z5II_UNIT), 0)
        self.assertEqual(len(prog_pages), 255)
        self.assertEqual(bytes(vm.uc.mem_read(NOR_BASE + 22 * Z5II_UNIT, Z5II_UNIT)), pattern)
        self.assertEqual(bytes(vm.uc.mem_read(NOR_BASE + 21 * Z5II_UNIT, Z5II_UNIT)), boot_u21)

        # 6) Verify real linked nor_flash_read (probe_copy32) returns byte-exact 64 KiB.
        dst_buf = vm.scratch + Z5II_UNIT
        vm.reserve(dst_buf, Z5II_UNIT)
        self.assertEqual(vm.call("nor_flash_read", 22 * Z5II_UNIT, dst_buf, Z5II_UNIT), 0)
        self.assertEqual(bytes(vm.uc.mem_read(dst_buf, Z5II_UNIT)), pattern)

    def test_3_z5ii_linked_regions_identity_and_real_c110_firmware_probe(self):
        """Verify linked patch_device_identity(), patch_find_region(EG & NISI), and
        client_firmware() against REAL Z5II C1.10 eg2270_011000.bi ("Ver.01.10.00")."""
        elf_path = Z5II_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf

        # 1) patch_device_identity() -> ("Nikon", "Z5II", 0x0001000a)
        id_ptr = vm.call("patch_device_identity")
        self.assertNotEqual(id_ptr, 0)
        id_raw = bytes(vm.uc.mem_read(id_ptr, 68))
        vendor = id_raw[0:32].split(b"\x00", 1)[0]
        model = id_raw[32:64].split(b"\x00", 1)[0]
        (fw,) = struct.unpack_from("<I", id_raw, 64)
        self.assertEqual((vendor, model, fw), (b"Nikon", b"Z5II", Z5II_FW))
        # Verify patch_model_compat_id("Z5II") == 5 and ("Z50II") == 6
        s_z5 = vm.scratch + 256
        vm.uc.mem_write(s_z5, b"Z5II\x00")
        self.assertEqual(vm.call("patch_model_compat_id", s_z5), 5)
        vm.uc.mem_write(s_z5, b"Z50II\x00")
        self.assertEqual(vm.call("patch_model_compat_id", s_z5), 6)

        # 2) patch_find_region(EG/NISI, 0x0001000a) -> Z5II C1.10 extents; Z8/Z6III/Zf fw -> NULL.
        eg_ptr = vm.call("patch_find_region", 1, Z5II_FW)
        li_ptr = vm.call("patch_find_region", 2, Z5II_FW)
        self.assertEqual(vm.call("patch_find_region", 1, ZF_FW), 0)
        self.assertEqual(vm.call("patch_find_region", 1, Z8_FW), 0)
        self.assertEqual(vm.call("patch_find_region", 1, Z6_FW), 0)
        self.assertNotEqual(eg_ptr, 0)
        self.assertNotEqual(li_ptr, 0)

        eg_raw = bytes(vm.uc.mem_read(eg_ptr, 148))
        self.assertEqual(eg_raw[0:32].split(b"\x00", 1)[0], b"Nikon")
        self.assertEqual(eg_raw[32:64].split(b"\x00", 1)[0], b"Z5II")
        eg_id, eg_fw, eg_base, eg_len, eg_unit = struct.unpack_from("<5I", eg_raw, 64)
        self.assertEqual((eg_id, eg_fw, eg_base, eg_len, eg_unit), (1, Z5II_FW, 0x160000, 0x4C57975, Z5II_UNIT))
        self.assertEqual(eg_raw[84:116].hex(), "e1f04695d28d57e780e26d3768d9b67dc28e33e952a32527dc57932eab5f0f7c")
        self.assertEqual(eg_raw[116:148].hex(), "88cf8cff4db6f6627c3f988b51284049a0b4f4a6e11ed9af26ba881fe7ab4124")

        li_raw = bytes(vm.uc.mem_read(li_ptr, 148))
        self.assertEqual(li_raw[0:32].split(b"\x00", 1)[0], b"Nikon")
        self.assertEqual(li_raw[32:64].split(b"\x00", 1)[0], b"Z5II")
        li_id, li_fw, li_base, li_len, li_unit = struct.unpack_from("<5I", li_raw, 64)
        self.assertEqual((li_id, li_fw, li_base, li_len, li_unit), (2, Z5II_FW, 0, 0x1A1C800, LPAGE))
        self.assertEqual(li_raw[84:116].hex(), "e1f04695d28d57e780e26d3768d9b67dc28e33e952a32527dc57932eab5f0f7c")
        self.assertEqual(li_raw[116:148].hex(), "953fa91c76cc8376e84eaecf8a90dd557c6325fa2038c77e9e3dd71b608d04bf")

        # 3) client_firmware() against REAL Z5II C1.10 eg2270_011000.bi (if present; else exact header).
        vm.uc.mem_write(elf.addr("probe_ready"), struct.pack("<I", 1))
        lab_dir = Path(os.environ.get("SAPP_LAB_ANALYSIS", Path(__file__).resolve().parents[2] / "analysis"))
        eg_file = lab_dir / "z5ii-20261103" / "main-derive" / "eg2270_011000.bi"
        if eg_file.exists():
            eg_bytes = eg_file.read_bytes()

            def real_nor_read(off, dst, n, *_):
                if off < 0x160000 or off - 0x160000 + n > len(eg_bytes):
                    return 2
                vm.uc.mem_write(dst, eg_bytes[off - 0x160000 : off - 0x160000 + n])
                return 0

            vm.hook("nor_read", real_nor_read)
        else:
            def mock_nor_read(off, dst, n, *_):
                if off == 0x1680A8 and n == 32:
                    vm.uc.mem_write(dst, struct.pack("<QQQQ", 0x40168000, 0, 0, 0x41647000))
                    return 0
                if 0x1647000 <= off < 0x164F000 and n == 512:
                    buf = bytearray(512)
                    if off == 0x1647000 + 0x3A00:
                        s = b"Engine %s - %d\x00Ver.01.10.00\x00"
                        buf[0x7D : 0x7D + len(s)] = s
                    vm.uc.mem_write(dst, bytes(buf))
                    return 0
                return 2

            vm.hook("nor_read", mock_nor_read)

        out_ptr = vm.scratch
        self.assertEqual(vm.call("client_firmware", out_ptr), 1)
        self.assertEqual(vm.cstr(out_ptr, 16), b"Ver.01.10.00")

    def test_4_z5ii_linked_sap1_flash_both_parallel_and_patch_roundtrip(self):
        """Run full SAP1 wire flows on the REAL linked Z5II AArch64 ELF:
        - `flash --check both` (subop 9)
        - `flash both` (subop 6) -> real two-core SMP parallel EG (CPU1 on .cpu1_stack
          + 4x64KiB .flash_eg_ring) + LI (CPU0) with View 3 mode=1 (PARALLEL),
          step_total=65536, exact 3-write stock Z5II release sequence, and partial-tail merge!
        - `patch --apply` rejecting ZR, Z8, Z6III, and Zf .zplugin at Gate 0 with 0 mutations
        - `patch --check` -> `patch --apply` -> `history` -> `revert` on Z5II unit 22
        - `history purge` (0x18 subop 1) with 0 NOR writes + `flash eg` auto-wiping history.
        Strictly asserts 0 mutations to Z5II boot units 0..21 and tail units 1432..2047."""
        elf_path = Z5II_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf

        files = {}
        open_handles = {}
        nor_slots = {u: bytearray(b"\xff" * Z5II_UNIT) for u in range(Z5II_EG_BASE, Z5II_EG_BASE + 4)}
        li_pages = {}
        hist_pages = {}
        hist_seq = [1]
        op_log = []

        def h_f_open(fp, path_ptr, _mode, *_):
            path = vm.cstr(path_ptr, 260).decode("ascii", "replace")
            name = path[3:] if path.startswith("0:/") else path
            if name not in files:
                return 4
            open_handles[fp] = [files[name], 0]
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
            chunk = data[pos : pos + btr]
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
            vm.uc.mem_write(dst, data[off : off + n])
            return 0

        def h_client_card_path(name_ptr, out_ptr, _exist, *_):
            name = vm.cstr(name_ptr, 128).decode("ascii")
            if name not in files:
                return 4
            vm.uc.mem_write(out_ptr, ("0:/" + name).encode("ascii") + b"\x00")
            return 0

        def h_nor_flash_read(off, dst, n, *_):
            u = off // Z5II_UNIT
            assert u >= Z5II_EG_BASE and u in nor_slots, f"unexpected Z5II NOR read unit {u}"
            o = off % Z5II_UNIT
            vm.uc.mem_write(dst, bytes(nor_slots[u][o : o + n]))
            return 0

        def h_nor_flash_crc_read(off, dst, n, crc_ptr, *_):
            u = off // Z5II_UNIT
            assert u >= Z5II_EG_BASE and u in nor_slots, f"unexpected Z5II NOR crc read unit {u}"
            o = off % Z5II_UNIT
            chunk = bytes(nor_slots[u][o : o + n])
            vm.uc.mem_write(dst, chunk)
            cur = struct.unpack("<I", bytes(vm.uc.mem_read(crc_ptr, 4)))[0]
            nxt = (zlib.crc32(chunk, cur ^ 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF
            vm.uc.mem_write(crc_ptr, struct.pack("<I", nxt))
            return 0

        def h_nor_flash_erase(u, *_):
            assert u >= Z5II_EG_BASE and u < Z5II_TAIL_START, f"FORBIDDEN erase in Z5II protected unit {u}"
            nor_slots[u][:] = b"\xff" * Z5II_UNIT
            op_log.append(("eg_erase", u))
            return 0

        def h_nor_flash_program(u, src, n, *_):
            assert u >= Z5II_EG_BASE and u < Z5II_TAIL_START and n == Z5II_UNIT, f"FORBIDDEN program u={u} n={n}"
            data = bytes(vm.uc.mem_read(src, n))
            for i in range(n):
                assert (data[i] & ~nor_slots[u][i]) == 0
            nor_slots[u][:] = data
            op_log.append(("eg_prog", u))
            return 0

        def h_nand_ftl_patch_open(pages, *_):
            return 0 if pages <= 0xD740 else 3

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
            ("sd_is_ready", lambda *_: 1),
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
            ("nand_history_write_batch", lambda u, lpn, src, _f, *_: h_hist_write(u, lpn, src)),
            ("nand_history_sequence", lambda *_: hist_seq[0]),
            ("nand_history_mapped", lambda *_: len(hist_pages)),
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

        wait_addr = elf.addr("cpu_secondary_wait")
        entry_addr = elf.addr("cpu_secondary_entry")
        entry_end = entry_addr + elf.symbols["cpu_secondary_entry"]["size"]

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
                            val = 0x00C50838
                        else:
                            val = 0
                        u.reg_write(dst, val)
                        u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

                    vm.uc.hook_add(UC_HOOK_CODE, _mrs, begin=insn.address, end=insn.address)
                elif insn.mnemonic in ("msr", "ic", "dc", "sev"):
                    vm.uc.hook_add(
                        UC_HOOK_CODE,
                        lambda u, pc, _sz, _ud: u.reg_write(arm.UC_ARM64_REG_PC, pc + 4),
                        begin=insn.address, end=insn.address,
                    )
                elif insn.mnemonic == "wfe":
                    def _wfe(u, pc, _sz, _ud):
                        if current_core[0] == 1:
                            u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)
                            u.emu_stop()

                    vm.uc.hook_add(UC_HOOK_CODE, _wfe, begin=insn.address, end=insn.address)

        for sym in ("cpu_dispatch_core1", "cpu_secondary_entry", "cpu_secondary_wait",
                    "flash_eg_worker_entry", "probe_reset", "cpu_store_vector",
                    "probe_load32", "probe_store32", "probe_context_ready"):
            patch_sys_insns(sym)

        for sec in elf.sections:
            if sec["size"] and (sec["flags"] & 4):
                data = elf.at(sec["addr"], sec["size"])
                for off in range(0, len(data) - 3, 4):
                    w = struct.unpack_from("<I", data, off)[0]
                    if (w & 0xFFFFFFE0) == 0xD53800A0:
                        pc_addr = sec["addr"] + off
                        rt = getattr(arm, f"UC_ARM64_REG_X{w & 31}")

                        def _mpidr(u, pc, _sz, _ud, reg=rt):
                            u.reg_write(reg, BOOT_MPIDR | current_core[0])
                            u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

                        vm.uc.hook_add(UC_HOOK_CODE, _mpidr, begin=pc_addr, end=pc_addr)

        vm.hook("probe_context_ready", lambda *_: 0)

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

        slots_addr = elf.addr("cpu_slots")
        wait_wfe = next(
            i.address
            for i in cs.disasm(elf.at(wait_addr, elf.symbols["cpu_secondary_wait"]["size"]), wait_addr)
            if i.mnemonic == "wfe"
        )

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
                        u.reg_write(d, v)
                        u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

                    u1.hook_add(UC_HOOK_CODE, _m, begin=insn.address, end=insn.address)
                elif insn.mnemonic in ("msr", "dc", "sev"):
                    u1.hook_add(
                        UC_HOOK_CODE,
                        lambda u, pc, _sz, _ud: u.reg_write(arm.UC_ARM64_REG_PC, pc + 4),
                        begin=insn.address, end=insn.address,
                    )
            u1.hook_add(UC_HOOK_CODE, lambda u, _pc, _sz, _ud: u.emu_stop(), begin=wait_wfe, end=wait_wfe)
            u1.emu_start(entry_addr, vm.end, count=200)
            assert u1.reg_read(arm.UC_ARM64_REG_PC) == wait_wfe
            vm.uc.mem_write(slots_addr, bytes(u1.mem_read(slots_addr, 256)))
            for r in CPU_REGS:
                cpu1_ctx[r] = u1.reg_read(r)
            cpu1_ctx[arm.UC_ARM64_REG_PC] = wait_addr

        def step_cpu1(budget=12000):
            if not cpu1_ctx:
                return
            saved0 = save_ctx()
            current_core[0] = 1
            load_ctx(cpu1_ctx)
            pc = vm.uc.reg_read(arm.UC_ARM64_REG_PC)
            vm.uc.emu_start(pc, vm.end, count=budget)
            cpu1_ctx.clear()
            cpu1_ctx.update(save_ctx())
            current_core[0] = 0
            load_ctx(saved0)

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
                    step_cpu1(budget=12000)
            return pop_frames()

        hello = exchange_smp(request(1, 0, struct.pack("<BBHQ", 1, 1, 0, 0x1122334455667788)))
        self.assertEqual(hello[0][:3], (128, 0, 0))
        epoch = hello[0][3][:12]
        req_id = [0]

        def run_op_smp(op, body=b"", want_code=0, max_rounds=220):
            req_id[0] += 1
            rid = req_id[0]
            ev = exchange_smp(request(op, rid, epoch + body), steps=25)
            for _ in range(max_rounds):
                if any(f[0] == 128 and f[2] == rid for f in ev):
                    break
                ev.extend(exchange_smp(steps=25))
            fins = [f for f in ev if f[0] == 128 and f[2] == rid]
            self.assertEqual([f[:3] for f in fins], [(128, want_code, rid)], ev)
            return b"".join(f[3][12:] for f in ev if f[0] == 129 and f[2] == rid)

        # --- (A) `flash --check both` + REAL two-core SMP parallel `flash both` on linked Z5II ELF ---
        live_u23 = bytes([(i * 11 + 7) & 0xFF for i in range(Z5II_UNIT)])
        nor_slots[23][:] = live_u23
        eg_payload = bytearray(Z5II_UNIT + 555)
        eg_payload[0:4] = bytes.fromhex("df4f03d5")
        for i in range(4, len(eg_payload)):
            eg_payload[i] = (i * 7 + 3) & 0xFF
        eg_payload[-13:] = b"Ver.01.10.00\x00"
        eg_payload = bytes(eg_payload)
        li_payload = b"".join(
            (b"NISI" + bytes([0x40 + k]) * (LPAGE - 4)) if k == 0 else bytes([0x40 + k]) * LPAGE
            for k in range(3)
        )
        files["eg2270.bi"] = eg_payload + crc16_be(eg_payload)
        files["li2270.bi"] = li_payload + crc16_be(li_payload)

        chk = run_op_smp(0x17, b"\x09\x09eg2270.bili2270.bi", want_code=0)
        self.assertIn(f"check eg2270.bi valid form=member bytes={len(eg_payload)} units=2 trailer=ok".encode(), chk)
        self.assertIn(f"check li2270.bi valid form=member bytes={len(li_payload)} units=3 trailer=ok".encode(), chk)
        self.assertEqual(op_log, [])

        res = run_op_smp(0x17, b"\x06\x09eg2270.bili2270.bi", want_code=0, max_rounds=300)
        self.assertIn(b"FLASH FILE li units=00000003", res)
        self.assertIn(b"eg units=00000002", res)
        self.assertIn(b"DONE FLASH FILE", res)
        self.assertIn(b"unit=00000017", res)  # Z5II final unit 23 (0x17)
        self.assertEqual(release_writes, [
            (MAGIC_ADDR, 4, MAGIC_VAL),
            (CORE1_VEC, 8, entry_addr),
            (RST_REL, 4, 2),
        ])
        self.assertGreater(cpu1_stack_writes[0], 0, "CPU1 did not use .cpu1_stack")
        self.assertEqual(vm.call("cpu_core1_idle"), 1)
        self.assertEqual(
            sorted(op_log),
            sorted([("li_write", 0), ("li_write", 1), ("li_write", 2),
                    ("eg_erase", 22), ("eg_prog", 22), ("eg_erase", 23), ("eg_prog", 23)]),
        )
        self.assertEqual(bytes(nor_slots[22]), eg_payload[:Z5II_UNIT])
        self.assertEqual(bytes(nor_slots[23][:555]), eg_payload[Z5II_UNIT:])
        self.assertEqual(bytes(nor_slots[23][555:]), live_u23[555:])
        for k in range(3):
            self.assertEqual(li_pages[k], li_payload[k * LPAGE : (k + 1) * LPAGE])

        v3_dst = vm.scratch
        self.assertEqual(vm.call("whiteboard_encode", 3, v3_dst, 96), 96)
        v3 = decode_view3(bytes(vm.uc.mem_read(v3_dst, 96)))
        self.assertTrue(v3["active"])
        self.assertEqual((v3["kind"], v3["mode"], v3["result"]), (5, 1, 1))
        self.assertEqual((v3["li"]["state"], v3["li"]["units_done"], v3["li"]["step_total"]), (2, 3, LPAGE))
        self.assertEqual((v3["eg"]["state"], v3["eg"]["units_done"], v3["eg"]["unit"], v3["eg"]["step_total"]),
                         (2, 2, 23, Z5II_UNIT))

        # --- (B) Gate 0 rejects ZR (same fw!), Z8, Z6III, and Zf .zplugin on Z5II ELF with 0 mutations ---
        op_log.clear()
        eg_stock = bytes(nor_slots[22])
        for bad_name, bad_model, bad_fw in (
            ("zr_bad.spt", "ZR", ZR_FW),
            ("z8_bad.spt", "Z8", Z8_FW),
            ("z6_bad.spt", "Z6III", Z6_FW),
            ("zf_bad.spt", "Zf", ZF_FW),
        ):
            files[bad_name] = package(eg_stock, [(16, b"NOPE")], EG, model=bad_model, fw=bad_fw)
            err = run_op_smp(0x15, bad_name.encode("ascii"), want_code=4)
            self.assertIn(b"PLUGIN metadata=fail error=target", err)
        self.assertEqual(op_log, [])

        # --- (C) Zf .zplugin check -> apply -> history -> revert on REAL linked Z5II ELF ---
        z5_eg_member = package(eg_stock, [(32, b"Z5-PATCHED-OK!!")], EG, model="Z5II", fw=Z5II_FW)
        with tempfile.TemporaryDirectory() as td:
            m0 = Path(td) / "eg.spt"
            m0.write_bytes(z5_eg_member)
            out_b = Path(td) / "z5ii_elf.zplugin"
            build_bundle([m0], out_b)
            files["z5ii_elf.zplugin"] = out_b.read_bytes()

        pchk = run_op_smp(0x14, b"z5ii_elf.zplugin", want_code=0)
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="Z5II" firmware=0001000a', pchk)
        self.assertIn(b"DONE PLUGIN CHECK", pchk)

        papp = run_op_smp(0x15, b"z5ii_elf.zplugin", want_code=0, max_rounds=300)
        self.assertIn(b"DONE PLUGIN active", papp)
        self.assertEqual(bytes(nor_slots[22][32:47]), b"Z5-PATCHED-OK!!")
        self.assertEqual(op_log, [("eg_erase", 22), ("eg_prog", 22)])

        phist = run_op_smp(0x18, b"", want_code=0)
        self.assertIn(b'HISTORY state=present name="z5ii_elf.zplugin" vendor="Nikon" model="Z5II" firmware=0001000a', phist)
        self.assertIn(b"phase=ACTIVE", phist)
        self.assertIn(b"revertable=yes", phist)

        op_log.clear()
        prev = run_op_smp(0x16, b"", want_code=0, max_rounds=300)
        self.assertIn(b"DONE PLUGIN REVERT stock", prev)
        self.assertEqual(bytes(nor_slots[22]), eg_stock)
        self.assertEqual(op_log, [("eg_erase", 22), ("eg_prog", 22)])

        # --- (D) `history purge` (0x18 subop 1) with 0 NOR writes + `flash eg` auto-wipe ---
        op_log.clear()
        self.assertIn(b"DONE PLUGIN active", run_op_smp(0x15, b"z5ii_elf.zplugin", want_code=0, max_rounds=300))
        self.assertGreater(len(hist_pages), 0)
        op_log.clear()
        ppurge = run_op_smp(0x18, b"\x01", want_code=0, max_rounds=300)
        self.assertIn(b"HISTORY state=empty purged=1", ppurge)
        self.assertEqual(len(hist_pages), 0)
        self.assertEqual(op_log, [])
        self.assertEqual(bytes(nor_slots[22][32:47]), b"Z5-PATCHED-OK!!")

        nor_slots[22][:] = eg_stock
        self.assertIn(b"DONE PLUGIN active", run_op_smp(0x15, b"z5ii_elf.zplugin", want_code=0, max_rounds=300))
        self.assertGreater(len(hist_pages), 0)
        pf = run_op_smp(0x17, b"\x04eg2270.bi", want_code=0, max_rounds=300)
        self.assertIn(b"FLASH history_purged=", pf)
        self.assertIn(b"DONE FLASH FILE", pf)
        self.assertEqual(len(hist_pages), 0)
        self.assertIn(b"HISTORY state=empty", run_op_smp(0x18, b"", want_code=0))

    def test_5_z5ii_linked_flash_both_runtime_sequential_fallback(self):
        """Verify linked Z5II Milestone N ELF gracefully falls back to sequential
        LI-then-EG when cpu_dispatch_core1 fails at runtime (no RESET_STATUS ACK)."""
        elf_path = Z5II_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf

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
            tick_ctr[0] += 50 * 24000
            return tick_ctr[0]

        files = {}
        open_files = {}
        nor_slots = {u: bytearray(b"\xff" * Z5II_UNIT) for u in range(Z5II_EG_BASE, Z5II_EG_BASE + 4)}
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
            chunk = data[pos : pos + btr]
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
            vm.uc.mem_write(dst, data[off : off + n])
            return 0

        def h_client_card_path(name_p, out_p, _exist, *_):
            name = vm.cstr(name_p, 128).decode("ascii")
            if name not in files:
                return 4
            vm.uc.mem_write(out_p, ("0:/" + name).encode("ascii") + b"\x00")
            return 0

        def h_nor_flash_read(off, dst, length, *_):
            u, rem = divmod(off, Z5II_UNIT)
            vm.uc.mem_write(dst, bytes(nor_slots[u][rem : rem + length]))
            return 0

        def h_nor_flash_erase(u, *_):
            self.assertGreaterEqual(u, Z5II_EG_BASE)
            nor_slots[u][:] = b"\xff" * Z5II_UNIT
            op_log.append(("eg_erase", u))
            return 0

        def h_nor_flash_program(u, src, length, *_):
            self.assertGreaterEqual(u, Z5II_EG_BASE)
            self.assertEqual(length, Z5II_UNIT)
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
            ("sd_is_ready", lambda *_: 1),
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
        live_u23 = bytes([(i * 13 + 5) & 0xFF for i in range(Z5II_UNIT)])
        nor_slots[23][:] = live_u23
        eg_payload = bytearray(Z5II_UNIT + 250)
        eg_payload[0:4] = bytes.fromhex("df4f03d5")
        for i in range(4, len(eg_payload)):
            eg_payload[i] = (i * 9 + 1) & 0xFF
        eg_payload = bytes(eg_payload)
        li_payload = b"".join(
            (b"NISI" + bytes([0x50 + k]) * (LPAGE - 4)) if k == 0 else bytes([0x50 + k]) * LPAGE
            for k in range(3)
        )
        files["eg2270.bi"] = eg_payload + crc16_be(eg_payload)
        files["li2270.bi"] = li_payload + crc16_be(li_payload)

        ev = exchange(request(0x17, 1, epoch + b"\x06\x09eg2270.bili2270.bi"), steps=40)
        for _ in range(300):
            if any(f[0] == 128 and f[2] == 1 for f in ev):
                break
            ev.extend(exchange(steps=40))
        fins = [f for f in ev if f[0] == 128 and f[2] == 1]
        self.assertEqual([f[:3] for f in fins], [(128, 0, 1)], ev)
        res = b"".join(f[3][12:] for f in ev if f[0] == 129 and f[2] == 1)
        self.assertIn(b"DONE FLASH FILE", res)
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
        self.assertEqual(bytes(nor_slots[22]), eg_payload[:Z5II_UNIT])
        self.assertEqual(bytes(nor_slots[23][:250]), eg_payload[Z5II_UNIT:])
        self.assertEqual(bytes(nor_slots[23][250:]), live_u23[250:])
        for k in range(3):
            self.assertEqual(li_pages[k], li_payload[k * LPAGE : (k + 1) * LPAGE])
        v3_dst = vm.scratch
        self.assertEqual(vm.call("whiteboard_encode", 3, v3_dst, 96), 96)
        v3 = decode_view3(bytes(vm.uc.mem_read(v3_dst, 96)))
        self.assertEqual((v3["kind"], v3["mode"], v3["result"]), (5, 2, 1))

    def test_6_z5ii_linked_sdh30_adma2_driver(self):
        """Execute REAL linked AArch64 sd_init_after_asm(), sd_card_info(), blk_write(),
        blk_read(), and blk_sync() directly against a synthetic Unicorn F_SDH30
        (0x17820000) + EXS (0x17a0000c) + GPIO18 (0x0d151048) + Clock (0x0d1520a0/2000)
        MMIO model, proving 128 KiB (256-sector) ADMA2 round-trip and CPU->bus
        translation (-0x7c0000000) on compiled AArch64 machine code."""
        elf_path = Z5II_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf

        SD_BASE = 0x17820000
        EXS_CD = 0x17A0000C
        GPIO_PWR = 0x0D151048
        CLK_SEL = 0x0D152000
        CLK_GATE = 0x0D1520A0
        CPU_BIAS = 0x7C0000000

        vm.reserve(SD_BASE, 0x1000)
        vm.reserve(0x17A00000, 0x1000)
        vm.reserve(0x0D151000, 0x2000)
        # Map 512 KiB of Z5II DRAM for DMA source/dest buffers (bus = cpu - 0x7c0000000).
        dma_tx_buf = 0x840800000
        dma_rx_buf = 0x840840000
        vm.reserve(dma_tx_buf, 0x80000)

        # Patch `mrs Xt, cntpct_el0` (0xd53be020 | Rt) across text so timeout polls advance cleanly.
        tick_ctr = [0]
        for sec in elf.sections:
            if sec["size"] and (sec["flags"] & 4):
                data = elf.at(sec["addr"], sec["size"])
                for off in range(0, len(data) - 3, 4):
                    w = struct.unpack_from("<I", data, off)[0]
                    if (w & 0xFFFFFFE0) == 0xD53BE020:
                        pc_addr = sec["addr"] + off
                        rt = getattr(arm, f"UC_ARM64_REG_X{w & 31}")

                        def _cntpct(u, pc, _sz, _ud, reg=rt):
                            tick_ctr[0] += 100
                            u.reg_write(reg, tick_ctr[0])
                            u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

                        vm.uc.hook_add(UC_HOOK_CODE, _cntpct, begin=pc_addr, end=pc_addr)

        vm.hook("platform_delay_us", lambda *_: 0)
        vm.hook("shell_storage_poll", lambda *_: 0)
        vm.hook("client_card_file_io", lambda *_: 0)
        vm.hook("shell_patch_active", lambda *_: 0)

        card_sectors = 1024
        card_mem = bytearray(card_sectors * 512)
        # Seed leftover loader-1.10.bin UHS-I 1.8V + SDR104 tuning state to prove recovery.
        sd_regs = {
            0x24: 0x001F0000,  # CARD_INS + DAT0..3 high
            0x3C: 0x000B0000,  # leftover 1.8V signaling + SDR104
            0x40: 0x25EC32B2,  # CAPS0
            0x108: 0x00010101,  # leftover SDR104 tuning
            0x114: 0x00040000,  # leftover 1.8V IO pad regulator
            0x204: 0x00030300,  # leftover SDR104 clock taps
        }
        app_cmd = [False]
        acmd41_count = [0]
        pio_words = []
        pio_idx = [0]
        cmd_log = []
        gpio_writes = []
        clk_writes = []
        wrapper_writes = {}
        sdh_before_clk = [False]
        sw_reset_seen = [False]
        dll_after_reset = [False]

        def exec_adma2(is_write: bool, lba: int, blk_cnt: int):
            desc_bus = sd_regs.get(0x58, 0)
            self.assertEqual(desc_bus, elf.addr("sd_adma_table") - CPU_BIAS)
            desc_cpu = desc_bus + CPU_BIAS
            total_bytes = blk_cnt * 512
            done = 0
            idx = 0
            while True:
                attr, dlen, daddr = struct.unpack("<HHI", bytes(vm.uc.mem_read(desc_cpu + idx * 8, 8)))
                self.assertEqual(attr & 0x31, 0x21, f"bad ADMA2 attr {attr:#x}")
                n = 65536 if dlen == 0 else dlen
                buf_cpu = daddr + CPU_BIAS
                off = lba * 512 + done
                if is_write:
                    card_mem[off : off + n] = bytes(vm.uc.mem_read(buf_cpu, n))
                else:
                    vm.uc.mem_write(buf_cpu, bytes(card_mem[off : off + n]))
                done += n
                idx += 1
                if attr & 0x02:  # END bit
                    break
            self.assertEqual(done, total_bytes)

        def on_sd_write(_uc, _acc, addr, _sz, val, _ud):
            off = addr - SD_BASE
            val &= 0xFFFFFFFF
            if not clk_writes:
                sdh_before_clk[0] = True
            if off >= 0x100:
                wrapper_writes[off] = val
            if off == 0x1E4 and sw_reset_seen[0] and val == 0x000F0101:
                dll_after_reset[0] = True
            if off == 0x2C:
                if val & 0x01000000:
                    sw_reset_seen[0] = True
                    sd_regs[0x1E4] = 0
                    sd_regs[0x100] = sd_regs.get(0x100, 0) | 0x40
                    sd_regs[0x124] = sd_regs.get(0x124, 0) & ~0x200
                # Internal clock stable bit 1 immediately when internal clk bit 0 set; resets self-clear.
                v = val & ~0x07000000
                if v & 1:
                    v |= 2
                else:
                    v &= ~2
                sd_regs[0x2C] = v
                vm.uc.mem_write(addr, struct.pack("<I", v))
                return
            if off == 0x30:
                sd_regs[0x30] = sd_regs.get(0x30, 0) & ~val
                vm.uc.mem_write(addr, struct.pack("<I", sd_regs[0x30]))
                return
            sd_regs[off] = val
            if off == 0x0C:
                tm = val & 0xFFFF
                cmd_idx = (val >> 24) & 0x3F
                arg = sd_regs.get(0x08, 0)
                is_app = app_cmd[0]
                app_cmd[0] = False
                cmd_log.append((("ACMD" if is_app else "CMD") + str(cmd_idx), arg, tm))
                if not is_app and cmd_idx == 55:
                    app_cmd[0] = True
                    sd_regs[0x10] = 0x00000920
                    sd_regs[0x30] = 0x00000001
                elif not is_app and cmd_idx == 0:
                    sd_regs[0x30] = 0x00000001
                elif not is_app and cmd_idx == 8:
                    sd_regs[0x10] = arg & 0xFFF
                    sd_regs[0x30] = 0x00000001
                elif is_app and cmd_idx == 41:
                    acmd41_count[0] += 1
                    sd_regs[0x10] = 0xC0FF8000 if acmd41_count[0] >= 2 else 0x00FF8000
                    sd_regs[0x30] = 0x00000001
                elif not is_app and cmd_idx == 2:
                    # CID (shifted >>8 in SDHCI RESP[0..3]): OID="SD", PNM="ZFSD!", PRV=0x23, PSN=0x11223344
                    sd_regs[0x1C] = 0x00035344
                    sd_regs[0x18] = 0x5A465344
                    sd_regs[0x14] = 0x21231122
                    sd_regs[0x10] = 0x33440100
                    sd_regs[0x30] = 0x00000001
                elif not is_app and cmd_idx == 3:
                    sd_regs[0x10] = 0x12340500
                    sd_regs[0x30] = 0x00000001
                elif not is_app and cmd_idx == 9:
                    # CSD v2.0 (C_SIZE=0 -> 1024 sectors)
                    sd_regs[0x1C] = 0x00400E00
                    sd_regs[0x18] = 0x325B5900
                    sd_regs[0x14] = 0x0000007F
                    sd_regs[0x10] = 0x800A4000
                    sd_regs[0x30] = 0x00000001
                elif not is_app and cmd_idx == 7:
                    sd_regs[0x10] = 0x00000700
                    sd_regs[0x30] = 0x00000003
                elif is_app and cmd_idx == 6:
                    sd_regs[0x10] = 0x00000920
                    sd_regs[0x30] = 0x00000001
                elif not is_app and cmd_idx == 6:
                    # CMD6 High-Speed switch status (64 B PIO; st[4] low nibble == 1)
                    pio_words[:] = [0] * 16
                    pio_words[4] = 0x00000001
                    pio_idx[0] = 0
                    sd_regs[0x10] = 0x00000900
                    sd_regs[0x30] = 0x00000023  # CMD_DONE | BUF_RD | XFER_DONE
                elif not is_app and cmd_idx in (17, 18, 24, 25):
                    blk_cnt = (sd_regs.get(0x04, 0) >> 16) & 0xFFFF
                    if blk_cnt == 0:
                        blk_cnt = 1
                    exec_adma2(cmd_idx in (24, 25), arg, blk_cnt)
                    sd_regs[0x10] = 0x00000900
                    sd_regs[0x30] = 0x00000003  # CMD_DONE | XFER_DONE
                else:
                    raise AssertionError(f"unexpected SD cmd {cmd_idx} app={is_app}")
            vm.uc.mem_write(addr, struct.pack("<I", sd_regs.get(off, 0)))

        def on_sd_read(_uc, _acc, addr, _sz, _val, _ud):
            off = addr - SD_BASE
            if off == 0x20:  # PIO data port
                v = pio_words[pio_idx[0]] if pio_idx[0] < len(pio_words) else 0
                pio_idx[0] += 1
                vm.uc.mem_write(addr, struct.pack("<I", v))
                return
            vm.uc.mem_write(addr, struct.pack("<I", sd_regs.get(off, 0)))

        vm.uc.hook_add(UC_HOOK_MEM_WRITE, on_sd_write, begin=SD_BASE, end=SD_BASE + 0x2FF)
        vm.uc.hook_add(UC_HOOK_MEM_READ, on_sd_read, begin=SD_BASE, end=SD_BASE + 0x2FF)
        vm.uc.hook_add(UC_HOOK_MEM_WRITE, lambda _u, _a, a, _s, v, _d: gpio_writes.append(v & 0xFFFFFFFF),
                       begin=GPIO_PWR, end=GPIO_PWR + 3)
        vm.uc.hook_add(UC_HOOK_MEM_WRITE, lambda _u, _a, a, _s, v, _d: clk_writes.append((a, v & 0xFFFFFFFF)),
                       begin=0x0D152000, end=0x0D1520FF)

        # 1) No card present (EXS CD bit 0 == 1) -> SD_E_NO_CARD (-4 = 0xFFFFFFFC) with 0 power cycles,
        #    AND sd_dma_retired() == 1 so NF/NAND is never blocked by absent SD card.
        vm.uc.mem_write(EXS_CD, struct.pack("<I", 1))
        self.assertEqual(vm.call("sd_init_after_asm") & 0xFFFFFFFF, 0xFFFFFFFC)
        self.assertEqual(vm.call("sd_is_ready"), 0)
        self.assertEqual(vm.call("sd_dma_retired"), 1)
        self.assertEqual(gpio_writes, [])

        # 2) Card present (EXS CD bit 0 == 0) -> recovers leftover UHS-I 1.8V + full 50 MHz High-Speed cold init!
        vm.uc.mem_write(EXS_CD, struct.pack("<I", 0))
        self.assertEqual(vm.call("sd_init_after_asm"), 0)
        self.assertEqual(vm.call("sd_is_ready"), 1)
        self.assertEqual(vm.call("sd_dma_retired"), 1)
        self.assertFalse(sdh_before_clk[0], "F_SDH30 touched before SoC SD clocks enabled")
        self.assertTrue(sw_reset_seen[0] and dll_after_reset[0], "missing post-SW-reset DLL re-init")
        self.assertEqual(sd_regs.get(0x114, 0) & 0x000C0000, 0)
        self.assertEqual(sd_regs.get(0x3C, 0) & 0x003F0000, 0x00100000)
        self.assertEqual(sd_regs.get(0x204, 0) & 0x000F0F00, 0)
        self.assertEqual(sd_regs.get(0x108, 0), 0)
        self.assertEqual(vm.call("blk_sector_count"), 1024)
        self.assertEqual(gpio_writes, [0x00100000, 0x00100010])
        self.assertEqual(clk_writes, [
            (CLK_GATE, 0x03), (CLK_GATE, 0x0C), (CLK_SEL, 0x8000), (CLK_GATE, 0x08), (CLK_GATE, 0xA8),
        ])
        self.assertEqual(wrapper_writes.get(0x224), 0x01120010)
        self.assertEqual(wrapper_writes.get(0x250), 0x00003200)
        self.assertEqual(wrapper_writes.get(0x1E4), 0x000F0101)
        self.assertEqual(wrapper_writes.get(0x1E0), 0x00000000)
        self.assertTrue(sd_regs.get(0x124, 0) & 0x200)
        self.assertEqual(sd_regs.get(0x100, 0) & 0x4F, 0x0F)
        self.assertGreaterEqual(sum(1 for c in cmd_log if c[0] == "CMD0"), 2)

        # Verify sd_diag fields (rca, ccs, high_speed, bus_width, clock_khz, cid + pre_hc2/pre_v114/caps0).
        diag_raw = bytes(vm.uc.mem_read(elf.addr("sd_diag"), 116))
        d_err, d_stage, d_rca, d_ccs, d_hs, d_bw, d_khz, d_ocr, cid0, cid1, cid2, cid3 = struct.unpack_from("<i11I", diag_raw, 0)
        pre_hc2, pre_v114, pre_prs, post_prs, post_clk, post_pwr, caps0 = struct.unpack_from("<7I", diag_raw, 88)
        self.assertEqual((d_err, d_rca, d_ccs, d_hs, d_bw, d_khz), (0, 0x1234, 1, 1, 4, 50000))
        self.assertEqual((cid0, cid1, cid2, cid3), (0x33440100, 0x21231122, 0x5A465344, 0x00035344))
        self.assertEqual((pre_hc2, pre_v114, caps0), (0x000B0000, 0x00040000, 0x25EC32B2))
        if "sd_card_info" in elf.symbols:
            m_ptr, s_ptr, f_ptr = vm.scratch, vm.scratch + 64, vm.scratch + 96
            self.assertEqual(vm.call("sd_card_info", m_ptr, s_ptr, f_ptr), 1)
            self.assertEqual(vm.cstr(m_ptr, 40), b"SD SD ZFSD!")
            self.assertEqual(vm.cstr(s_ptr, 20), b"11223344")
            self.assertEqual(vm.cstr(f_ptr, 8), b"2.3")

        # 3) Write-floor protection (LBA < 0x58 refused with SD_E_PROTECTED = -10 = 0xFFFFFFF6).
        self.assertEqual(vm.call("blk_write", 0, 1, dma_tx_buf) & 0xFFFFFFFF, 0xFFFFFFF6)
        self.assertEqual(vm.call("blk_write", 0x57, 1, dma_tx_buf) & 0xFFFFFFFF, 0xFFFFFFF6)

        # 4) 128 KiB (256-sector, 2x64KiB ADMA2 descriptors) multi-block write + readback at LBA 0x58!
        pattern = bytes((i * 37 + (i >> 9) * 13 + 0x5A) & 0xFF for i in range(256 * 512))
        vm.uc.mem_write(dma_tx_buf, pattern)
        vm.uc.mem_write(dma_rx_buf, b"\x00" * len(pattern))
        self.assertEqual(vm.call("blk_write", 0x58, 256, dma_tx_buf), 0)
        self.assertEqual(vm.call("blk_sync"), 0)
        self.assertEqual(vm.call("blk_read", 0x58, 256, dma_rx_buf), 0)
        self.assertEqual(bytes(vm.uc.mem_read(dma_rx_buf, len(pattern))), pattern)
        self.assertEqual(vm.call("sd_dma_retired"), 1)
        self.assertIn("CMD25", [c[0] for c in cmd_log])
        self.assertIn("CMD18", [c[0] for c in cmd_log])

    def test_7_z5ii_dev_info_diagnostics_and_nf_decoupled_from_sd_failure(self):
        """On the linked Z5II dev-histtrial-framed ELF:
        1) When SD cold-init fails (no card -> ready=0), sd_dma_retired() == 1 so
           nf_init_run(1) is NOT rejected with NF_BUSY (1) — fixing Session-1 Failure 2.
        2) shell_boot_info(-4) populates View 2 card_model/card_serial/card_fw with
           the compact sd_diag_summary when !ready.
        3) SAP1 INFO (0x11) emits sd_diag=, sd_regs=, and boot_diag= lines purely from
           RAM without calling sd_is_ready() or nf_read_ready()."""
        elf_path = Z5II_DEV_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf

        EXS_CD = 0x17A0000C
        vm.reserve(0x17A00000, 0x1000)
        vm.uc.mem_write(EXS_CD, struct.pack("<I", 1))  # no card -> sd_init_after_asm() == -4

        self.assertEqual(vm.call("sd_init_after_asm") & 0xFFFFFFFF, 0xFFFFFFFC)
        self.assertEqual(vm.call("sd_is_ready"), 0)
        self.assertEqual(vm.call("sd_dma_retired"), 1)

        # Verify nf_init_run(1) passes admission (does NOT return NF_BUSY=1) when probe_ready=1!
        vm.uc.mem_write(elf.addr("probe_ready"), struct.pack("<I", 1))
        vm.hook("probe_context_ready", lambda *_: 0)
        vm.hook("nor_read", lambda *_: 2)
        vm.hook("probe_read32", lambda *_: 1)
        vm.hook("client_firmware", lambda *_: 0)
        vm.hook("crc32_hardware", lambda *_: 0)
        vm.hook("platform_ticks", lambda *_: 24000)
        vm.hook("platform_console_ticks", lambda *_: 24000)
        vm.hook("shell_storage_poll", lambda *_: 0)
        vm.hook("cdc_connected", lambda *_: 1)
        vm.hook("cdc_generation", lambda *_: 7)
        vm.hook("cdc_tx_idle", lambda *_: 1)

        # Call nf_init_run(1): admission passes sd_dma_retired()==1 and fails only at mock probe_read32 (NF_FAULT=5), NOT NF_BUSY=1!
        nf_res = vm.call("nf_init_run", 1)
        self.assertNotEqual(nf_res, 1, "nf_init_run returned NF_BUSY(1) despite no SD DMA in flight!")

        # Populate whiteboard with boot info after failed SD init (-4).
        vm.call("whiteboard_init")
        vm.call("shell_init", -4 & 0xFFFFFFFF)
        vm.call("client_boot_identity", -4 & 0xFFFFFFFF)
        vm.call("sap1_init")

        # View 2 must contain sd_diag_summary in card_model/card_serial/card_fw.
        v2_dst = vm.scratch
        self.assertEqual(vm.call("whiteboard_encode", 2, v2_dst, 200), 200)
        v2 = bytes(vm.uc.mem_read(v2_dst, 200))
        self.assertTrue(v2[76:116].split(b"\x00", 1)[0].startswith(b"SD e=-4 s=01 "), v2[76:116])
        self.assertTrue(v2[116:136].split(b"\x00", 1)[0].startswith(b"r1="), v2[116:136])
        self.assertTrue(v2[136:144].split(b"\x00", 1)[0].startswith(b"h="), v2[136:144])

        # Trap storage observers before SAP1 INFO (0x11) to prove pure RAM observation.
        def _trap(*_):
            raise AssertionError("SAP1 INFO touched storage/MMIO!")

        for fn in ("sd_is_ready", "nf_read_ready"):
            vm.hook(fn, _trap)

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

        vm.hook("cdc_rx_pending", lambda *_: int(bool(rx)))
        vm.hook("cdc_read_block", _rd)
        vm.hook("cdc_read", lambda p, *_: _rd(p, 1))
        vm.hook("cdc_write", _wr)

        def exchange(data):
            rx.extend(data)
            tx.clear()
            for _ in range(120):
                vm.call("shell_service")
            return frames(bytes(tx))

        hello = exchange(request(1, 0, struct.pack("<BBHQ", 1, 1, 0, 0x0102030405060708)))
        self.assertEqual(hello[0][:3], (128, 0, 0))
        epoch = hello[0][3][:12]
        info_ev = exchange(request(0x11, 1, epoch))
        self.assertEqual(info_ev[-1][:3], (128, 0, 1))
        info_txt = b"".join(f[3][12:] for f in info_ev if f[0] == 129 and f[2] == 1)
        self.assertIn(b"sd_diag=err=-4 st=1 ", info_txt)
        self.assertIn(b"sd_regs=pre_hc2=", info_txt)
        self.assertIn(b"boot_diag=probe=1 ", info_txt)
        self.assertIn(b"fs=-4 blk_rdy=0 nf_st=", info_txt)
        self.assertIn(b"usb_diag=row=", info_txt)
        self.assertIn(b" pp=0 ", info_txt)
        self.assertLess(len(info_txt), 1024)


if __name__ == "__main__":
    unittest.main(verbosity=2)
