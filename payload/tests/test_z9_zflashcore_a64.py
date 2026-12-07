"""Unicorn AArch64 linked-ELF E2E verification for Z9 ZFlashCore.

Exercises the real compiled ARM64 ELF machine code — including real assembly
`probe_eg_feed_page` / `probe_copy32` / `nor_flash_erase` / `nor_flash_program`
against a synthetic Cadence OSPI controller + real `sap1_execute` / `patch_job` /
`client_flash_file` / `client_flash_seq` / `client_update` / `history_mixed` / `sappatch`.

Invariants:
- Z9 boot units 0..10 ([0x000000, 0x160000)) including DDR SAVE u4 (0x080000) are NEVER mutated.
- Every packed Z9 SAPP image is padded with zeros to an exact 4,096-byte multiple
  (mandatory workaround for BootFW 0x400e0548 sxtw #3 fill bug).
- Z9 links nvme_c (CFe Slot 1 PCIE10) and excludes sd_c.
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

from test_client_update import crc as crc16_be, package as update_package
from test_sappatch import EG, FW as ZR_FW, package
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


Z9_UNIT = 0x20000
Z9_EG_BASE = 11
Z9_FW = 0x0005001E
Z9_BASE = 0x840200000
LPAGE = 2048
PROD_BITMAP = bytes.fromhex("1e00ff017c02") + bytes(26)

Z9_HIST_OUT = ROOT / "out" / "z9-n-histtrial-framed"
Z9_RO_OUT = ROOT / "out" / "z9-n-framed"
Z9_DEV_HIST_OUT = ROOT / "out" / "z9-n-dev-histtrial-framed"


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


class Z9ZFlashCoreA64Test(unittest.TestCase):
    def test_1_z9_production_surface_bitmap_padding_nvme_and_smp_layout(self):
        """Verify Z9 linked ELFs & packed BINs enforce 4096-byte padding, discriminator 0x01,
        NVMe-only linking (no sd_c), exact production bitmap, View 4 identity, and SMP arenas."""
        for out_dir, want_policy, want_dev in (
            (Z9_HIST_OUT, 1, 0),
            (Z9_RO_OUT, 0, 0),
            (Z9_DEV_HIST_OUT, 1, 1),
        ):
            elf_path = out_dir / "build" / "payload.elf"
            if not elf_path.exists():
                self.skipTest(f"missing built ELF {elf_path}")
            meta = json.loads((out_dir / "build.json").read_text())
            raw_bin = (out_dir / meta["image"]).read_bytes()
            vm = ElfMachine(elf_path)
            elf = vm.elf

            # 1) Mandatory 4096-byte padding + SAPP header discriminator 0x01.
            linked_len = elf.addr("__image_end") - Z9_BASE
            want_padded = (linked_len + 0xFFF) & ~0xFFF
            self.assertEqual(len(raw_bin) % 4096, 0)
            self.assertEqual(len(raw_bin), want_padded)
            self.assertLessEqual(len(raw_bin), elf.addr("__sapp_image_limit"))
            self.assertEqual(raw_bin[linked_len:], bytes(want_padded - linked_len))
            self.assertEqual(struct.unpack_from("<Q", raw_bin, 0x1500)[0], Z9_BASE)
            self.assertEqual(raw_bin[0x1510:0x1514], b"SAPP")
            self.assertEqual(raw_bin[0x1524], 0x04)
            self.assertEqual(raw_bin[0x1525], 0x01)

            # 2) NVMe CFe backend (no sd_c), 128 KiB NOR staging, SMP arenas.
            self.assertIn("nvme_init_after_asm", elf.symbols)
            self.assertNotIn("sd_init_after_asm", elf.symbols)
            self.assertEqual(elf.symbols["nor_upload_buffer"]["size"], Z9_UNIT)
            self.assertIn("flash_file_step", elf.symbols)
            self.assertIn("patch_job_start_flash_file", elf.symbols)
            self.assertIn("probe_eg_feed_page", elf.symbols)
            if not want_dev:
                for forbidden in ("sap1_dev_execute", "nor_command", "nand_command", "shell_dev_start", "cpu_proof"):
                    self.assertNotIn(forbidden, elf.symbols)
            for smp_sym in ("cpu_secondary_entry", "cpu_secondary_wait", "cpu_dispatch_core1",
                            "cpu_core1_idle", "cpu_slots", "probe_fault_slots", "flash_eg_ring_buf"):
                self.assertIn(smp_sym, elf.symbols)
            self.assertEqual(elf.symbols["flash_eg_ring_buf"]["size"], 4 * Z9_UNIT)
            self.assertEqual(elf.addr("__cpu1_stack_top") - elf.addr("__cpu1_stack_bottom"), 0x4000)
            self.assertEqual(elf.addr("cpu_slots") % 64, 0)
            self.assertEqual(elf.addr("probe_fault"), elf.addr("probe_fault_slots"))
            self.assertEqual(elf.addr("probe_fault_slots") % 64, 0)
            self.assertEqual(elf.addr("__cpu1_stack_bottom"), Z9_BASE + 0x540000)
            self.assertEqual(elf.addr("flash_eg_ring_buf"), Z9_BASE + 0x550000)

            # 3) Wire HELLO + View 4 identity check directly in Unicorn.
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
            self.assertEqual(payload[13:16], bytes((want_dev, 0, want_policy)))
            if not want_dev:
                self.assertEqual(payload[20:52], PROD_BITMAP)

            dst = vm.scratch
            self.assertEqual(vm.call("whiteboard_encode", 4, dst, 112), 112)
            v4 = bytes(vm.uc.mem_read(dst, 112))
            schema, flags, profile, r0, r1, epoch = struct.unpack_from("<BBBBIQ", v4, 0)
            self.assertEqual((schema, profile, r0, r1), (1, 1, 0, 0))
            self.assertEqual(bool(flags & 8), bool(want_dev))
            self.assertEqual(epoch, meta["build_utc_epoch"])
            self.assertEqual(v4[36:68].hex(), meta["inputs_sha256"])
            self.assertEqual(v4[92:108].split(b"\x00", 1)[0], b"Z9")

    def test_2_z9_linked_nor_protection_and_128k_ospi_driver(self):
        """Execute REAL linked AArch64 nor_danger, nor_danger_label, nor_flash_erase,
        nor_flash_program (assembly probe_eg_feed_page), and nor_flash_read on a synthetic
        Z9 Cadence OSPI controller. Prove u0..10 (incl. DDR SAVE u4 @ 0x080000) are
        protected, live 128 KiB strap (bit9=1) does 1x 128 KiB erase, and 64 KiB strap
        does 2x 64 KiB erases."""
        elf_path = Z9_DEV_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf

        NOR_BASE = 0x40000000
        OSPI = 0x0E007000
        STRAP = 0x0D151058
        vm.reserve(0x0D151000, 0x1000)
        vm.reserve(OSPI, 0x1000)
        vm.reserve(NOR_BASE, 14 * Z9_UNIT)

        boot_u10 = bytes([(i * 29 + 0x55) & 0xFF for i in range(Z9_UNIT)])
        old_u11 = bytes([(i * 13 + 0xA1) & 0xFF for i in range(Z9_UNIT)])
        vm.uc.mem_write(NOR_BASE + 10 * Z9_UNIT, boot_u10)
        vm.uc.mem_write(NOR_BASE + 11 * Z9_UNIT, old_u11)

        regs = {}
        ospi_writes = []
        erased_addrs = []
        prog_pages = []
        wren = [False]
        strap_val = [1 << 9]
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
                    assert ea >= 11 * Z9_UNIT, f"FORBIDDEN erase in Z9 boot region {ea:#x}"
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
            assert off >= 11 * Z9_UNIT, f"FORBIDDEN NOR aperture write at {off:#x}"
            cur = struct.unpack("<I", bytes(vm.uc.mem_read(addr, 4)))[0]
            assert (val & ~cur) == 0, f"NOR 0->1 bit violation at {off:#x}: {cur:#x} -> {val:#x}"

        vm.uc.hook_add(UC_HOOK_MEM_WRITE, on_ospi_write, begin=OSPI, end=OSPI + 0xFF)
        vm.uc.hook_add(UC_HOOK_MEM_READ, on_ospi_read, begin=OSPI, end=OSPI + 0xFF)
        vm.uc.hook_add(UC_HOOK_MEM_WRITE, on_nor_write, begin=NOR_BASE, end=NOR_BASE + 14 * Z9_UNIT - 1)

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

        # 1) Z9 per-model nor_danger & label table (128 KiB; DDR SAVE at u4 = 0x080000).
        for u in range(11):
            self.assertEqual(vm.call("nor_danger", u), 1, f"boot unit {u} must be danger")
        for u in (11, 12, 63, 635, 715):
            self.assertEqual(vm.call("nor_danger", u), 0, f"EG unit {u} must be ordinary")
        for u in (716, 800, 1023, 1024):
            self.assertEqual(vm.call("nor_danger", u), 1, f"tail/oob unit {u} must be danger")
        self.assertEqual(vm.cstr(vm.call("nor_danger_label", 0)), b"firststage/bootloader")
        self.assertEqual(vm.cstr(vm.call("nor_danger_label", 4)), b"boot parameters")
        self.assertEqual(vm.cstr(vm.call("nor_danger_label", 5)), b"bootloader")
        self.assertEqual(vm.cstr(vm.call("nor_danger_label", 10)), b"bootloader")
        self.assertEqual(vm.call("nor_danger_label", 11), 0)
        self.assertEqual(vm.cstr(vm.call("nor_danger_label", 716)), b"calibration/identity tail")

        # 2) nor_flash_erase / nor_flash_program refuse boot u0..10 & tail u716..1024 with 0 MMIO writes.
        src_buf = vm.scratch
        for u in (*range(11), 716, 800, 1023, 1024):
            self.assertEqual(vm.call("nor_flash_erase", u), 1)
            self.assertEqual(vm.call("nor_flash_program", u, src_buf, Z9_UNIT), 1)
        self.assertEqual(vm.call("nor_flash_program", 11, src_buf, 0x10000), 1)
        self.assertEqual(ospi_writes, [])

        # 3) Live 128 KiB strap (bit9=1): single 128 KiB erase u11, program 511 pages (skip 1 all-FF), verify.
        strap_val[0] = 0x0000828d
        vm.uc.mem_write(STRAP, struct.pack("<I", strap_val[0]))
        ospi_writes.clear()
        self.assertEqual(vm.call("nor_flash_erase", 11), 0)
        self.assertEqual(erased_addrs, [(11 * Z9_UNIT, Z9_UNIT)])
        self.assertEqual(bytes(vm.uc.mem_read(NOR_BASE + 10 * Z9_UNIT, Z9_UNIT)), boot_u10)

        pattern = bytearray([(i * 19 + (i >> 8) * 5) & 0xFF for i in range(Z9_UNIT)])
        pattern[3 * 256:4 * 256] = b"\xff" * 256
        pattern = bytes(pattern)
        vm.uc.mem_write(src_buf, pattern)
        self.assertEqual(vm.call("nor_flash_program", 11, src_buf, Z9_UNIT), 0)
        self.assertEqual(len(prog_pages), 511)
        self.assertEqual(bytes(vm.uc.mem_read(NOR_BASE + 11 * Z9_UNIT, Z9_UNIT)), pattern)
        self.assertEqual(bytes(vm.uc.mem_read(NOR_BASE + 10 * Z9_UNIT, Z9_UNIT)), boot_u10)

        dst_buf = vm.scratch + Z9_UNIT
        vm.reserve(dst_buf, Z9_UNIT)
        self.assertEqual(vm.call("nor_flash_read", 11 * Z9_UNIT, dst_buf, Z9_UNIT), 0)
        self.assertEqual(bytes(vm.uc.mem_read(dst_buf, Z9_UNIT)), pattern)

        # 4) 64 KiB strap (bit9=0): erases u11 via two 64 KiB sub-erases.
        strap_val[0] = 0x0000808d
        vm.uc.mem_write(STRAP, struct.pack("<I", strap_val[0]))
        erased_addrs.clear()
        self.assertEqual(vm.call("nor_flash_erase", 11), 0)
        self.assertEqual(erased_addrs, [(11 * Z9_UNIT, 0x10000), (11 * Z9_UNIT + 0x10000, 0x10000)])

    def test_3_z9_linked_regions_identity_compat_and_real_c530_firmware_probe(self):
        """Verify linked patch_device_identity(), patch_model_compat_id(), patch_find_region(),
        and client_firmware() against real Z9 C5.30 eg1990_0530p0.bi -> 'Ver.05.30.p0'."""
        elf_path = Z9_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf

        # 1) patch_device_identity() -> ("Nikon", "Z9", 0x0005001e)
        id_ptr = vm.call("patch_device_identity")
        self.assertNotEqual(id_ptr, 0)
        id_raw = bytes(vm.uc.mem_read(id_ptr, 68))
        vendor = id_raw[0:32].split(b"\x00", 1)[0]
        model = id_raw[32:64].split(b"\x00", 1)[0]
        (fw,) = struct.unpack_from("<I", id_raw, 64)
        self.assertEqual((vendor, model, fw), (b"Nikon", b"Z9", Z9_FW))

        # 2) patch_model_compat_id() -> Z9=7 (no collision with Z50II=6).
        for name, want_id in ((b"ZR", 1), (b"Z8", 2), (b"Z6III", 3), (b"Zf", 4),
                              (b"Z5II", 5), (b"Z50II", 6), (b"Z9", 7), (b"UNKNOWN", 0)):
            p = vm.scratch
            vm.uc.mem_write(p, name + b"\x00")
            self.assertEqual(vm.call("patch_model_compat_id", p), want_id)

        # 3) patch_find_region(EG/NISI, 0x0005001e) -> Z9 C5.30 extents; ZR fw -> NULL.
        eg_ptr = vm.call("patch_find_region", 1, Z9_FW)
        li_ptr = vm.call("patch_find_region", 2, Z9_FW)
        self.assertEqual(vm.call("patch_find_region", 1, ZR_FW), 0)
        self.assertNotEqual(eg_ptr, 0)
        self.assertNotEqual(li_ptr, 0)
        eg_raw = bytes(vm.uc.mem_read(eg_ptr, 148))
        self.assertEqual(eg_raw[0:32].split(b"\x00", 1)[0], b"Nikon")
        self.assertEqual(eg_raw[32:64].split(b"\x00", 1)[0], b"Z9")
        eg_id, eg_fw, eg_base, eg_len, eg_unit = struct.unpack_from("<5I", eg_raw, 64)
        self.assertEqual((eg_id, eg_fw, eg_base, eg_len, eg_unit), (1, Z9_FW, 0x160000, 0x4E0878D, Z9_UNIT))
        self.assertEqual(eg_raw[84:116].hex(), "7912453b132378de16c694d0c6f2a3233112aa671e8c7dc2b1da94afbe3bf00a")
        self.assertEqual(eg_raw[116:148].hex(), "e65e4726c34ea60716ec6c74f18dd502c7d194faa2247cacc0a33e344721add7")
        li_raw = bytes(vm.uc.mem_read(li_ptr, 148))
        self.assertEqual(li_raw[0:32].split(b"\x00", 1)[0], b"Nikon")
        self.assertEqual(li_raw[32:64].split(b"\x00", 1)[0], b"Z9")
        li_id, li_fw, li_base, li_len, li_unit = struct.unpack_from("<5I", li_raw, 64)
        self.assertEqual((li_id, li_fw, li_base, li_len, li_unit), (2, Z9_FW, 0, 0x111C000, LPAGE))
        self.assertEqual(li_raw[116:148].hex(), "425f7621fe54da5dd426bcbd9c0e720ea7a75945834f056894a449998cca64d5")

        # 4) client_firmware() parses real Z9 C5.30 eg1990_0530p0.bi -> "Ver.05.30.p0".
        lab_dir = Path(os.environ.get("SAPP_LAB_ANALYSIS", ROOT / "analysis"))
        eg_file = lab_dir / "z9-20261104" / "components" / "eg1990_0530p0.bi"
        real_eg = eg_file.read_bytes() if eg_file.is_file() else None

        vm.uc.mem_write(elf.addr("probe_ready"), struct.pack("<I", 1))

        def mock_nor_read(off, dst, n, *_):
            if real_eg is not None and off >= 0x160000 and off - 0x160000 + n <= len(real_eg):
                vm.uc.mem_write(dst, real_eg[off - 0x160000:off - 0x160000 + n])
                return 0
            if off == 0x1680A8 and n == 32:
                vm.uc.mem_write(dst, struct.pack("<QQQQ", 0x40168000, 0, 0, 0x41601000))
                return 0
            if 0x1601000 <= off < 0x1609000 and n == 512:
                buf = bytearray(512)
                if off == 0x1604A00:
                    s = b"Engine %s - %d\x00Ver.05.30.p0\x00"
                    buf[0x7D:0x7D + len(s)] = s
                vm.uc.mem_write(dst, bytes(buf))
                return 0
            return 2

        vm.hook("nor_read", mock_nor_read)
        out_ptr = vm.scratch
        self.assertEqual(vm.call("client_firmware", out_ptr), 1)
        self.assertEqual(vm.cstr(out_ptr, 16), b"Ver.05.30.p0")

    def test_4_z9_linked_sap1_flash_both_parallel_verify_and_patch_roundtrip(self):
        """Run full SAP1 wire flows on the REAL linked Z9 AArch64 ELF:
        - `flash verify` (subop 1) on a 6-member Z9 decoded package incl. `_gst00_0017.bin`
        - `flash --check both` (subop 9)
        - `flash both` (subop 6) -> two-core SMP parallel EG (CPU1 on .cpu1_stack +
          4x64KiB .flash_eg_ring) + LI (CPU0) with View 3 mode=1 (PARALLEL),
          exact 3-write stock Z9 release sequence, and partial-tail merge on u23
        - `patch --apply` rejecting ZR .zplugin at Gate 0
        - `patch --check` -> `patch --apply` -> `history` -> `revert` on Z9 u22!"""
        elf_path = Z9_HIST_OUT / "build" / "payload.elf"
        if not elf_path.exists():
            self.skipTest(f"missing built ELF {elf_path}")
        vm = ElfMachine(elf_path)
        elf = vm.elf

        files = {}
        open_handles = {}
        nor_slots = {u: bytearray(b"\xff" * Z9_UNIT) for u in range(Z9_EG_BASE, Z9_EG_BASE + 4)}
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

        def h_nor_flash_read(off, dst, n, *_):
            u = off // Z9_UNIT
            assert u >= Z9_EG_BASE and u in nor_slots, f"unexpected NOR read unit {u}"
            o = off % Z9_UNIT
            vm.uc.mem_write(dst, bytes(nor_slots[u][o:o + n]))
            return 0

        def h_nor_flash_crc_read(off, dst, n, crc_ptr, *_):
            u = off // Z9_UNIT
            assert u >= Z9_EG_BASE and u in nor_slots, f"unexpected NOR crc read unit {u}"
            o = off % Z9_UNIT
            chunk = bytes(nor_slots[u][o:o + n])
            vm.uc.mem_write(dst, chunk)
            cur = struct.unpack("<I", bytes(vm.uc.mem_read(crc_ptr, 4)))[0]
            nxt = (zlib.crc32(chunk, cur ^ 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF
            vm.uc.mem_write(crc_ptr, struct.pack("<I", nxt))
            return 0

        def h_nor_flash_erase(u, *_):
            assert u >= Z9_EG_BASE, f"FORBIDDEN erase in Z9 boot unit {u}"
            nor_slots[u][:] = b"\xff" * Z9_UNIT
            op_log.append(("eg_erase", u))
            return 0

        def h_nor_flash_program(u, src, n, *_):
            assert u >= Z9_EG_BASE and n == Z9_UNIT, f"FORBIDDEN program u={u} n={n}"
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

        def h_hist_write_batch(_u, lpn, src, _flush, *_):
            return h_hist_write(_u, lpn, src)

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
        vm.call("whiteboard_mount", 2, 0, 1)
        vm.hook("client_firmware", lambda *_: 0)
        vm.hook("nor_id", lambda *_: 2)
        vm.hook("nor_read", lambda *_: 2)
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

        # --- (A0) `flash verify` (subop 1) on 6-member Z9 decoded package incl. GPS role ---
        files["Z9PKG.DEC"] = update_package(model=5, large=256, wrapped=True, roles=(3, 1, 4, 0, 5, 2))
        ver_txt = run_op(0x17, b"\x01Z9PKG.DEC", want_code=0, max_rounds=160)
        self.assertIn(b"PLAN GPS _gst00_0017.bin", ver_txt)
        self.assertIn(b"PLAN EG eg1990_0530p0.bi", ver_txt)
        self.assertIn(b"DONE FLASH VERIFY members=6", ver_txt)

        # --- (A) `flash --check both` + REAL two-core SMP parallel `flash both` on linked Z9 ELF ---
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
                    vm.uc.hook_add(UC_HOOK_CODE, lambda u, pc, _sz, _ud: u.reg_write(arm.UC_ARM64_REG_PC, pc + 4),
                                   begin=insn.address, end=insn.address)
                elif insn.mnemonic == "wfe":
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
        wait_wfe = next(i.address for i in cs.disasm(elf.at(wait_addr, elf.symbols["cpu_secondary_wait"]["size"]), wait_addr)
                        if i.mnemonic == "wfe")

        def run_secondary_arrival():
            u1 = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            u1.mem_map(Z9_BASE, 0x100000)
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
                    u1.hook_add(UC_HOOK_CODE, lambda u, pc, _sz, _ud: u.reg_write(arm.UC_ARM64_REG_PC, pc + 4),
                                begin=insn.address, end=insn.address)
            u1.hook_add(UC_HOOK_CODE, lambda u, _pc, _sz, _ud: u.emu_stop(), begin=wait_wfe, end=wait_wfe)
            u1.emu_start(entry_addr, vm.end, count=200)
            assert u1.reg_read(arm.UC_ARM64_REG_PC) == wait_wfe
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
                assert magic == b"\x01\xf1" and zlib.crc32(b[pos:pos + 12]) == hcrc
                if len(b) - pos < 16 + n:
                    break
                body = b[pos + 16:pos + 16 + n]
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

        live_u12 = bytes([(i * 11 + 7) & 0xFF for i in range(Z9_UNIT)])
        nor_slots[12][:] = live_u12
        eg_payload = bytearray(Z9_UNIT + 333)
        eg_payload[0:4] = bytes.fromhex("df4f03d5")
        for i in range(4, len(eg_payload)):
            eg_payload[i] = (i * 7 + 3) & 0xFF
        eg_payload[-13:] = b"Ver.05.30.p0\x00"
        eg_payload = bytes(eg_payload)
        li_payload = b"".join(
            (b"NISI" + bytes([0x40 + k]) * (LPAGE - 4)) if k == 0 else bytes([0x40 + k]) * LPAGE
            for k in range(3)
        )
        files["eg1990.bi"] = eg_payload + crc16_be(eg_payload)
        files["li1990.bi"] = li_payload + crc16_be(li_payload)

        chk = run_op_smp(0x17, b"\x09\x09eg1990.bili1990.bi", want_code=0)
        self.assertIn(f"check eg1990.bi valid form=member bytes={len(eg_payload)} units=2 trailer=ok".encode(), chk)
        self.assertIn(f"check li1990.bi valid form=member bytes={len(li_payload)} units=3 trailer=ok".encode(), chk)
        self.assertEqual(op_log, [])

        res = run_op_smp(0x17, b"\x06\x09eg1990.bili1990.bi", want_code=0, max_rounds=250)
        self.assertIn(b"check li1990.bi valid form=member", res)
        self.assertIn(b"check eg1990.bi valid form=member", res)
        self.assertIn(b"FLASH FILE li units=00000003", res)
        self.assertIn(b"eg units=00000002", res)
        self.assertIn(b"FLASH stage=flash status=done", res)
        self.assertIn(b"FLASH stage=purge status=start", res)
        self.assertIn(b"FLASH stage=purge status=done", res)
        self.assertIn(b"DONE FLASH FILE", res)
        self.assertIn(b"unit=0000000c", res)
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
                    ("eg_erase", 11), ("eg_prog", 11), ("eg_erase", 12), ("eg_prog", 12)]),
        )
        self.assertEqual(bytes(nor_slots[11]), eg_payload[:Z9_UNIT])
        self.assertEqual(bytes(nor_slots[12][:333]), eg_payload[Z9_UNIT:])
        self.assertEqual(bytes(nor_slots[12][333:]), live_u12[333:])
        for k in range(3):
            self.assertEqual(li_pages[k], li_payload[k * LPAGE:(k + 1) * LPAGE])

        v3_dst = vm.scratch
        self.assertEqual(vm.call("whiteboard_encode", 3, v3_dst, 96), 96)
        v3 = decode_view3(bytes(vm.uc.mem_read(v3_dst, 96)))
        self.assertTrue(v3["active"])
        self.assertEqual((v3["kind"], v3["mode"], v3["result"]), (5, 1, 1))
        self.assertEqual((v3["li"]["state"], v3["li"]["units_done"], v3["li"]["step_total"]), (2, 3, LPAGE))
        self.assertEqual((v3["eg"]["state"], v3["eg"]["units_done"], v3["eg"]["unit"], v3["eg"]["step_total"]),
                         (2, 2, 12, Z9_UNIT))

        # --- (B) Gate 0 rejects ZR .zplugin on Z9 ELF with 0 mutations ---
        op_log.clear()
        eg_stock = bytes(nor_slots[11])
        files["zr_bad.spt"] = package(eg_stock, [(16, b"NOPE")], EG, model="ZR", fw=ZR_FW)
        err = run_op(0x15, b"zr_bad.spt", want_code=4)
        self.assertIn(b"PLUGIN metadata=fail error=target", err)
        self.assertEqual(op_log, [])

        # --- (C) Z9 .zplugin check -> apply -> history -> revert on REAL linked Z9 ELF ---
        z9_eg_member = package(eg_stock, [(32, b"Z9-ELF-PATCHED!")], EG, model="Z9", fw=Z9_FW)
        with tempfile.TemporaryDirectory() as td:
            m0 = Path(td) / "eg.spt"
            m0.write_bytes(z9_eg_member)
            out_b = Path(td) / "z9_elf.zplugin"
            build_bundle([m0], out_b)
            files["z9_elf.zplugin"] = out_b.read_bytes()

        pchk = run_op(0x14, b"z9_elf.zplugin", want_code=0)
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="Z9" firmware=0005001e', pchk)
        self.assertIn(b"DONE PLUGIN CHECK", pchk)

        papp = run_op(0x15, b"z9_elf.zplugin", want_code=0, max_rounds=250)
        self.assertIn(b"DONE PLUGIN active", papp)
        self.assertEqual(bytes(nor_slots[11][32:47]), b"Z9-ELF-PATCHED!")
        self.assertEqual(op_log, [("eg_erase", 11), ("eg_prog", 11)])

        phist = run_op(0x18, b"", want_code=0)
        self.assertIn(b'HISTORY state=present name="z9_elf.zplugin" vendor="Nikon" model="Z9" firmware=0005001e', phist)
        self.assertIn(b"phase=ACTIVE", phist)
        self.assertIn(b"revertable=yes", phist)

        op_log.clear()
        prev = run_op(0x16, b"", want_code=0, max_rounds=250)
        self.assertIn(b"DONE PLUGIN REVERT stock", prev)
        self.assertEqual(bytes(nor_slots[11]), eg_stock)
        self.assertEqual(op_log, [("eg_erase", 11), ("eg_prog", 11)])

        # --- (D) Real linked A64 Z9 flash-verb restructure: default verify+purge vs --force raw ---
        op_log.clear()
        self.assertIn(b"DONE PLUGIN active", run_op(0x15, b"z9_elf.zplugin", want_code=0, max_rounds=250))
        self.assertIn(b"HISTORY state=present", run_op(0x18, b"", want_code=0))
        files["bad_raw.bi"] = bytes([0x22]) * Z9_UNIT  # invalid AArch64 first word

        # Default flash eg rejects invalid input with zero writes and keeps history intact.
        op_log.clear()
        ferr = run_op(0x17, b"\x04bad_raw.bi", want_code=4, max_rounds=160)
        self.assertIn(b"check bad_raw.bi invalid bad header", ferr)
        self.assertIn(b"changed_possible=00000000", ferr)
        self.assertNotIn(b"stage=purge", ferr)
        self.assertEqual(op_log, [])
        self.assertIn(b"HISTORY state=present", run_op(0x18, b"", want_code=0))

        # flash --force eg (subop 10) skips verify AND skips history purge (View 3 flags bit 3 = 1).
        op_log.clear()
        fraw = run_op(0x17, b"\x0abad_raw.bi", want_code=0, max_rounds=250)
        self.assertNotIn(b"check ", fraw)
        self.assertNotIn(b"stage=verify", fraw)
        self.assertNotIn(b"stage=purge", fraw)
        self.assertNotIn(b"FLASH history_purged=", fraw)
        self.assertIn(b"FLASH stage=flash status=done", fraw)
        self.assertIn(b"DONE FLASH FILE", fraw)
        self.assertEqual(bytes(nor_slots[11]), files["bad_raw.bi"])
        self.assertEqual(vm.call("whiteboard_encode", 3, v3_dst, 96), 96)
        self.assertTrue(bytes(vm.uc.mem_read(v3_dst, 96))[3] & 0x08)
        self.assertIn(b"HISTORY state=present", run_op(0x18, b"", want_code=0))

        # Default flash eg (subop 4) on valid eg1990.bi verifies, flashes, AND purges history to empty!
        op_log.clear()
        fok = run_op(0x17, b"\x04eg1990.bi", want_code=0, max_rounds=250)
        self.assertIn(b"check eg1990.bi valid form=member", fok)
        self.assertIn(b"FLASH stage=flash status=done", fok)
        self.assertIn(b"FLASH stage=purge status=start", fok)
        self.assertIn(b"FLASH stage=purge status=done", fok)
        self.assertIn(b"FLASH history_purged=", fok)
        self.assertIn(b"DONE FLASH FILE", fok)
        self.assertEqual(vm.call("whiteboard_encode", 3, v3_dst, 96), 96)
        self.assertFalse(bytes(vm.uc.mem_read(v3_dst, 96))[3] & 0x08)
        self.assertIn(b"HISTORY state=empty", run_op(0x18, b"", want_code=0))

    def test_5_z9_linked_flash_both_runtime_sequential_fallback(self):
        """Verify linked Z9 Milestone N ELF gracefully falls back to sequential LI-then-EG
        when cpu_dispatch_core1 fails at runtime (simulated CPU1 timeout / no reset ACK)."""
        elf_path = Z9_HIST_OUT / "build" / "payload.elf"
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
        nor_slots = {u: bytearray(b"\xff" * Z9_UNIT) for u in range(Z9_EG_BASE, Z9_EG_BASE + 4)}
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
            u, rem = divmod(off, Z9_UNIT)
            vm.uc.mem_write(dst, bytes(nor_slots[u][rem:rem + length]))
            return 0

        def h_nor_flash_erase(u, *_):
            self.assertGreaterEqual(u, Z9_EG_BASE)
            nor_slots[u][:] = b"\xff" * Z9_UNIT
            op_log.append(("eg_erase", u))
            return 0

        def h_nor_flash_program(u, src, length, *_):
            self.assertGreaterEqual(u, Z9_EG_BASE)
            self.assertEqual(length, Z9_UNIT)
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
        live_u12 = bytes([(i * 13 + 5) & 0xFF for i in range(Z9_UNIT)])
        nor_slots[12][:] = live_u12
        eg_payload = bytearray(Z9_UNIT + 200)
        eg_payload[0:4] = bytes.fromhex("df4f03d5")
        for i in range(4, len(eg_payload)):
            eg_payload[i] = (i * 9 + 1) & 0xFF
        eg_payload = bytes(eg_payload)
        li_payload = b"".join(
            (b"NISI" + bytes([0x50 + k]) * (LPAGE - 4)) if k == 0 else bytes([0x50 + k]) * LPAGE
            for k in range(3)
        )
        files["eg1990.bi"] = eg_payload + crc16_be(eg_payload)
        files["li1990.bi"] = li_payload + crc16_be(li_payload)

        ev = exchange(request(0x17, 1, epoch + b"\x06\x09eg1990.bili1990.bi"), steps=40)
        for _ in range(250):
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
             ("eg_erase", 11), ("eg_prog", 11), ("eg_erase", 12), ("eg_prog", 12)],
        )
        self.assertEqual(bytes(nor_slots[11]), eg_payload[:Z9_UNIT])
        self.assertEqual(bytes(nor_slots[12][:200]), eg_payload[Z9_UNIT:])
        self.assertEqual(bytes(nor_slots[12][200:]), live_u12[200:])
        for k in range(3):
            self.assertEqual(li_pages[k], li_payload[k * LPAGE:(k + 1) * LPAGE])
        v3_dst = vm.scratch
        self.assertEqual(vm.call("whiteboard_encode", 3, v3_dst, 96), 96)
        v3 = decode_view3(bytes(vm.uc.mem_read(v3_dst, 96)))
        self.assertEqual((v3["kind"], v3["mode"], v3["result"]), (5, 2, 1))

    def test_6_z9_usb_switch_preconnect_i2c2_sequence(self):
        """Verify linked Z9 usb_board_init() reproduces Z9 MAIN 0x40316064..0x4031743c
        (VBUS check, PI3USB9201 init + CLIENT_STS + readback, >=475 ms settle, CC
        orientation -> TCA portparam) and leaves Z8 completely untouched."""
        def run_board_init(elf_path: Path, i2c_scripts, intb_high_reads: int, cc_reg: int = 0x828d):
            vm = ElfMachine(elf_path)
            elf = vm.elf
            dma_lo = elf.addr("__usb_dma_start")
            dma_hi = elf.addr("__usb_dma_end")
            vm.reserve(dma_lo, dma_hi - dma_lo)
            usb_sym = elf.addr("usb")
            vm.uc.mem_write(usb_sym, struct.pack("<QQQ", dma_lo, dma_lo, dma_hi - dma_lo))
            for base, sz in (
                (0x0d000000, 0x1000),
                (0x0d151000, 0x2000),
                (0x0e005000, 0x1000),
                (0x17a00000, 0x1000),
                (0x17a40000, 0x1000),
                (0x17a60000, 0x1000),
            ):
                vm.reserve(base, sz)

            # Live VBUS HIGH (0x0d151038 bit 10) + CC orientation strap (0x0d151058)
            vm.uc.mem_write(0x0d151038, struct.pack("<I", 0x00000400))
            vm.uc.mem_write(0x0d151058, struct.pack("<I", cc_reg))
            vm.uc.mem_write(0x0d1520a4, struct.pack("<I", 1))

            events = []
            i2c_txns = []
            i2c_regs = {0x20: 0x2ff, 0x04: 0x20}
            i2c_fifo = []
            i2c_q_seq = []
            i2c_rx_byte = 0x0e
            intb_reads = 0
            phy_phase = 0
            sim_us = 0
            phase2_us = 0
            gpio_out = 0

            def on_delay(us, *_):
                nonlocal sim_us
                us = int(us & 0xFFFFFFFF)
                sim_us += us
                events.append(("D", us))
                if phy_phase == 2 and sim_us - phase2_us >= 10000:
                    vm.uc.mem_write(0x0d000210, struct.pack("<I", 0x2000))
                return 0

            vm.hook("platform_delay_us", on_delay)
            if "platform_console_ticks" in elf.symbols:
                vm.hook("platform_console_ticks", lambda *_: sim_us * 24)

            def on_write(uc, _access, addr, _size, value, _ud):
                nonlocal phy_phase, phase2_us, i2c_q_seq, i2c_rx_byte, gpio_out
                val = value & 0xFFFFFFFF
                events.append(("W", addr, val))
                if addr == 0x0d1520a4 and (val & 2):
                    uc.mem_write(addr, struct.pack("<I", 0))
                elif addr == 0x0d151200:
                    cur = struct.unpack("<I", uc.mem_read(addr, 4))[0]
                    mask = (val >> 16) & 0xFFFF
                    uc.mem_write(addr, struct.pack("<I", (cur & ~mask) | (val & mask)))
                elif addr == 0x0d151020:
                    if val & 0x10000:
                        gpio_out = val & 1
                elif 0x0e005800 <= addr < 0x0e005830:
                    off = addr - 0x0e005800
                    if off == 0x00:
                        i2c_regs[0x00] = val & ~0x40
                        if val & 0x40:
                            i2c_fifo.clear()
                    elif off == 0x0c:
                        i2c_fifo.append(val & 0xFF)
                    elif off == 0x10:
                        i2c_regs[0x10] = i2c_regs.get(0x10, 0) & ~val
                    elif off == 0x24:
                        i2c_regs[0x20] = i2c_regs.get(0x20, 0x2ff) & ~val
                    elif off == 0x28:
                        i2c_regs[0x20] = i2c_regs.get(0x20, 0x2ff) | val
                    elif off == 0x08:
                        i2c_regs[0x08] = val
                        is_rx = bool(i2c_regs.get(0x00, 0) & 1)
                        idx = len(i2c_txns)
                        i2c_txns.append((val, "R" if is_rx else "W", tuple(i2c_fifo)))
                        if not is_rx and len(i2c_fifo) == 1:
                            i2c_rx_byte = 0x04 if i2c_fifo[0] == 0x02 else 0x0e
                        i2c_fifo.clear()
                        i2c_q_seq = list(i2c_scripts[idx]) if idx < len(i2c_scripts) else [1]
                    else:
                        i2c_regs[off] = val
                elif addr == 0x17a40004:
                    phy_phase = 1
                    uc.mem_write(0x0d000210, struct.pack("<I", 0x2000))
                elif addr == 0x17a40008:
                    uc.mem_write(0x0d000210, struct.pack("<I", 0))
                    if phy_phase == 2:
                        phy_phase = 3
                elif addr == 0x17a40014:
                    phy_phase = 2
                    phase2_us = sim_us

            def on_read(uc, _access, addr, _size, _value, _ud):
                nonlocal intb_reads
                if addr == 0x0d151020:
                    if len(i2c_txns) >= 2:
                        intb_reads += 1
                        level = (2 if intb_reads <= intb_high_reads else 0) | gpio_out
                    else:
                        level = 2 | gpio_out
                    uc.mem_write(addr, struct.pack("<I", level))
                    events.append(("R", addr, level))
                elif 0x0e005800 <= addr < 0x0e005830:
                    off = addr - 0x0e005800
                    if off == 0x10 and i2c_q_seq:
                        i2c_regs[0x10] = i2c_q_seq.pop(0)
                    elif off == 0x0c:
                        i2c_regs[0x0c] = i2c_rx_byte
                    val = i2c_regs.get(off, 0)
                    uc.mem_write(addr, struct.pack("<I", val))
                    events.append(("R", addr, val))
                elif addr == 0x17a00010:
                    events.append(("EXS_START", addr, 0))

            for lo, hi in (
                (0x0d151000, 0x0d152fff),
                (0x0e005800, 0x0e00583f),
                (0x17a00000, 0x17a60fff),
            ):
                vm.uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=lo, end=hi)
                vm.uc.hook_add(UC_HOOK_MEM_READ, on_read, begin=lo, end=hi)

            rv = vm.call("usb_board_init", 0)
            tca_writes = [e[2] for e in events if e[0] == "W" and e[1] == 0x17a40014]
            return rv, events, i2c_txns, intb_reads, sim_us, tca_writes

        # Case 1: Normal Z9 cold attach (CC bit7=1 -> portparam=0 -> TCA 0x11)
        rv, events, txns, intb_reads, sim_us, tca = run_board_init(
            Z9_DEV_HIST_OUT / "build" / "payload.elf",
            i2c_scripts=[[2, 1], [0, 1], [1], [1], [3], [1], [1]],
            intb_high_reads=3,
            cc_reg=0x828d,
        )
        self.assertEqual(rv, 0)
        self.assertEqual(txns, [
            (0x5f, "W", (0x00, 0x08)),
            (0x5f, "W", (0x01, 0x08)),
            (0x5f, "W", (0x02,)),
            (0x5f, "R", ()),
            (0x5f, "W", (0x00, 0x0e)),
            (0x5f, "W", (0x00,)),
            (0x5f, "R", ()),
        ])
        self.assertGreaterEqual(sim_us, 475000)
        self.assertEqual(tca, [0x11])

        # Case 2: Flipped CC orientation (bit7=0 -> portparam=1 -> TCA 0x15)
        rv2, _, _, _, _, tca2 = run_board_init(
            Z9_DEV_HIST_OUT / "build" / "payload.elf",
            i2c_scripts=[[1]] * 7,
            intb_high_reads=0,
            cc_reg=0x820d,
        )
        self.assertEqual(rv2, 0)
        self.assertEqual(tca2, [0x15])

        # Case 3: Zero impact on non-Z9 models (Z8 linked ELF has no z9_i2c2_tx2 and zero I2C/GPIO writes).
        z8_elf_path = ROOT / "out" / "z8-n-framed" / "build" / "payload.elf"
        if z8_elf_path.exists():
            z8_elf = ELF(z8_elf_path)
            self.assertNotIn("z9_i2c2_tx2", z8_elf.symbols)
            rv_z8, ev_z8, txns_z8, intb_z8, _, _ = run_board_init(z8_elf_path, [], 0)
            self.assertEqual(rv_z8, 0)
            self.assertEqual(txns_z8, [])
            self.assertEqual(intb_z8, 0)
            self.assertFalse(any(
                e[0] == "W" and (e[1] in (0x0d1520a4, 0x0d151200, 0x0d151020) or 0x0e005800 <= e[1] < 0x0e005830)
                for e in ev_z8
            ))


if __name__ == "__main__":
    unittest.main(verbosity=2)
