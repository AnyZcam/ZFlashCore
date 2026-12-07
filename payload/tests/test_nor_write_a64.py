#!/usr/bin/env python3
"""Execute framed NOR primitive verbs (0x36..0x3b) end-to-end in linked AArch64 ELFs via Unicorn.

Exercises the real sap1_service -> sap1_dev_execute -> shell_dev_start ->
nor_step / xfer_step -> nor_sfdp_probe / nor_erase / nor_program path on real
Z8 (64 KiB unit), ZR (128 KiB unit), and Z6III (128 KiB unit) dev and prod ELFs,
including the per-model nor_danger table (boot + calibration/identity tail),
table-driven region warning labels, --no-confirm hard rejection on protected
ranges, live-CRC recovery writes on boot and tail units, and interactive
2-step CRC confirmation on dual text-shell builds.
"""
from pathlib import Path
import struct
import sys
import zlib

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
try:
    import unicorn
except ImportError:
    for parent in HERE.parents:
        hits = list((parent / ".venv/lib").glob("python*/site-packages"))
        if hits:
            sys.path.insert(0, str(hits[0]))
            break
    import unicorn

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm64_const as a
from test_sap1_product import frames, request
from verify_build import ELF

NOR_BASE = 0x40000000
NOR_BOUND = 0x08000000
NOR_CONTROL = 0x0E007000
STRAP_ADDR = 0x0D151058
NOCONFIRM = 0x80

MODEL_GEOM = {
    "z8":    dict(unit=0x10000, free=22, param=14, tail=1432, last=2047),
    "zf":    dict(unit=0x10000, free=22, param=14, tail=1432, last=2047),
    "z5ii":  dict(unit=0x10000, free=22, param=14, tail=1432, last=2047),
    "z9":    dict(unit=0x10000, free=22, param=8,  tail=1432, last=2047),
    "zr":    dict(unit=0x20000, free=11, param=7,  tail=800,  last=1023),
    "z6iii": dict(unit=0x20000, free=11, param=7,  tail=716,  last=1023),
}


def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


class CadenceNORModel:
    """Sparse full-128MiB Cadence OSPI + flash array model matching payload/tests/nor_model.c."""

    def __init__(self, unit_bytes: int, jedec9f: int = 0x101B5B2C):
        self.unit_bytes = unit_bytes
        self.units: dict[int, bytearray] = {}
        self.reg = [0] * 64
        self.wren = False
        self.page_off = 0
        self.page_len = 0
        self.page_written = 0
        self.erases = 0
        self.prog_words = 0
        self.cmd_count = 0
        self.sfdp = [0xFFFFFFFF] * 512
        self.sfdp[0] = 0x50444653
        self.sfdp[1] = 0xFF010106
        self.sfdp[2] = 0x10010600
        self.sfdp[3] = 0xFF000050
        self.sfdp[0x54 // 4] = 0x3FFFFFFF
        self.vcr0 = 0xE7E7
        self.jedec9f = jedec9f

    def get_unit(self, unit: int) -> bytearray:
        buf = self.units.get(unit)
        if buf is None:
            buf = bytearray(b"\xff" * self.unit_bytes)
            self.units[unit] = buf
        return buf

    def unit_bytes_view(self, unit: int) -> bytes:
        buf = self.units.get(unit)
        return bytes(buf) if buf is not None else (b"\xff" * self.unit_bytes)

    def set_unit(self, unit: int, data: bytes) -> None:
        assert len(data) == self.unit_bytes
        self.units[unit] = bytearray(data)

    def unit_crc(self, unit: int) -> int:
        return crc32(self.unit_bytes_view(unit))

    def read32(self, addr: int) -> int:
        if addr == STRAP_ADDR:
            return 0x200 if self.unit_bytes == 0x20000 else 0
        if NOR_BASE <= addr < NOR_BASE + NOR_BOUND:
            off = addr - NOR_BASE
            u, uoff = divmod(off, self.unit_bytes)
            buf = self.units.get(u)
            if buf is None:
                return 0xFFFFFFFF
            return struct.unpack_from("<I", buf, uoff)[0]
        if NOR_CONTROL <= addr < NOR_CONTROL + 0x100:
            off = addr - NOR_CONTROL
            return self.reg[off // 4]
        raise AssertionError(f"unexpected read32 at {addr:#x}")

    def write32(self, addr: int, val: int) -> None:
        val &= 0xFFFFFFFF
        if NOR_BASE <= addr < NOR_BASE + NOR_BOUND:
            assert self.wren and self.reg[0] == 0x010000C9 and (self.reg[0x70 // 4] & 1), (
                f"unarmed flash write at {addr:#x}"
            )
            off = addr - NOR_BASE
            assert self.page_len and off == self.page_off + self.page_written, (
                f"out-of-sequence page write {off:#x} vs {self.page_off + self.page_written:#x}"
            )
            u, uoff = divmod(off, self.unit_bytes)
            buf = self.get_unit(u)
            for i in range(4):
                buf[uoff + i] &= (val >> (8 * i)) & 0xFF
            self.page_written += 4
            self.prog_words += 1
            if self.page_written == self.page_len:
                self.reg[0x70 // 4] |= 0x20
                self.page_len = 0
                self.page_written = 0
            return
        if NOR_CONTROL <= addr < NOR_CONTROL + 0x100:
            off = addr - NOR_CONTROL
            if off == 0x70 and val == 1:
                self.page_off = self.reg[0x78 // 4]
                self.page_len = self.reg[0x7C // 4]
                self.page_written = 0
                self.reg[0x70 // 4] = 1
                return
            if off == 0x70 and (val & 0x20):
                self.reg[0x70 // 4] &= ~0x21
                return
            self.reg[off // 4] = val
            if off == 0x90 and (val & 1):
                self._exec_cmd(val)
                self.reg[0x90 // 4] &= ~2
            return
        raise AssertionError(f"unexpected write32 at {addr:#x} = {val:#x}")

    def _exec_cmd(self, val: int) -> None:
        self.cmd_count += 1
        op = (val >> 24) & 0xFF
        if op == 0x06:
            self.wren = True
        elif op == 0x04:
            self.wren = False
        elif op == 0x9E:
            self.reg[0xA0 // 4] = 0x001B68C8 if self.unit_bytes == 0x10000 else 0x001B5B2C
        elif op == 0x05:
            self.reg[0xA0 // 4] = 0
        elif op == 0x70:
            self.reg[0xA0 // 4] = 0x80
        elif op == 0x50:
            pass
        elif op == 0xDC:
            assert self.wren, "erase without WREN"
            base = self.reg[0x94 // 4]
            assert (base % self.unit_bytes) == 0 and base + self.unit_bytes <= NOR_BOUND
            self.units[base // self.unit_bytes] = bytearray(b"\xff" * self.unit_bytes)
            self.erases += 1
        elif op == 0x5A:
            at = self.reg[0x94 // 4]
            n = ((val >> 20) & 7) + 1
            ddr_expected = (0x5A << 24) | (1 << 23) | ((n - 1) << 20) | (1 << 19) | (3 << 16) | (8 << 7) | 1
            ok = val == ddr_expected
            self.reg[0xA0 // 4] = self.sfdp[at // 4] if ok else 0xFFFFFFFF
            if n == 8:
                self.reg[0xA4 // 4] = self.sfdp[at // 4 + 1] if ok else 0xFFFFFFFF
        elif op == 0x85:
            ddr_expected = (0x85 << 24) | (1 << 23) | (1 << 20) | (1 << 19) | (3 << 16) | (8 << 7) | 1
            self.reg[0xA0 // 4] = self.vcr0 if val == ddr_expected else 0xFFFF
        elif op == 0x9F:
            ddr_expected = (0x9F << 24) | (1 << 23) | (3 << 20) | (3 << 16) | (8 << 7) | 1
            self.reg[0xA0 // 4] = self.jedec9f if val == ddr_expected else 0xFFFFFFFF


def decode_stream(buf: bytes):
    """Parse one or more SAP1 frames; return (frames_list, remaining_bytes)."""
    out = []
    pos = 0
    while len(buf) - pos >= 16:
        magic, kind, code, rid, n, pcrc, hcrc = struct.unpack_from("<2sBBHHII", buf, pos)
        assert magic == b"\x01\xf1" and zlib.crc32(buf[pos : pos + 12]) == hcrc
        if len(buf) - pos < 16 + n:
            break
        body = buf[pos + 16 : pos + 16 + n]
        assert zlib.crc32(body) == pcrc
        out.append((kind, code, rid, body))
        pos += 16 + n
    return out, buf[pos:]


def verify_elf(path: Path, model: str):
    elf = ELF(path)
    cap = elf.at(elf.addr("sapp_wire_policy"), 12)
    is_dev = bool(cap[8])
    is_text = bool(cap[9])
    g = MODEL_GEOM[model]
    unit_bytes = g["unit"]
    free_unit = g["free"]
    param_unit = g["param"]
    tail_unit = g["tail"]
    last_eg_unit = tail_unit - 1
    last_unit = g["last"]
    nor = CadenceNORModel(unit_bytes, jedec9f=0x101B68C8 if model in ("zf", "z5ii") else 0x101B5B2C)

    m = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mapped = set()

    def reserve(addr: int, size: int):
        for p in range(addr & ~4095, addr + size, 4096):
            if p not in mapped:
                m.mem_map(p, 4096)
                mapped.add(p)

    for sec in elf.sections:
        if sec["size"] and (sec["flags"] & 2):
            reserve(sec["addr"], sec["size"])
            if sec["type"] != 8:
                m.mem_write(sec["addr"], elf.at(sec["addr"], sec["size"]))
    for sym_a, sym_b in (("__usb_dma_start", "__usb_dma_end"), ("__nor_upload_start", "__nor_upload_end")):
        if sym_a in elf.symbols and sym_b in elf.symbols:
            s, e = elf.addr(sym_a), elf.addr(sym_b)
            if e > s:
                reserve(s, e - s)

    stack = elf.addr("__stack_top")
    reserve(stack - 32768, 32768)
    stop = 0x70000000
    reserve(stop, 4096)

    rx = bytearray()
    tx = bytearray()
    rx_stream_active = [False]

    def hook_fn(name, fn):
        if name not in elf.symbols:
            return
        addr = elf.addr(name)

        def wrapper(u, pc, size, _):
            v = fn(
                u.reg_read(a.UC_ARM64_REG_X0),
                u.reg_read(a.UC_ARM64_REG_X1),
                u.reg_read(a.UC_ARM64_REG_X2),
                u.reg_read(a.UC_ARM64_REG_X3),
            )
            u.reg_write(a.UC_ARM64_REG_X0, v & 0xFFFFFFFFFFFFFFFF)
            u.reg_write(a.UC_ARM64_REG_PC, u.reg_read(a.UC_ARM64_REG_LR))

        m.hook_add(UC_HOOK_CODE, wrapper, begin=addr, end=addr)

    def read_cdc(addr, n, *_):
        cap_n = 1000 if rx_stream_active[0] else 64
        k = min(n, len(rx), cap_n)
        if k:
            m.mem_write(addr, bytes(rx[:k]))
            del rx[:k]
        return k

    def write_cdc(addr, n, *_):
        k = min(n, 256)
        tx.extend(m.mem_read(addr, k))
        return k

    def rx_begin(total, *_):
        rx_stream_active[0] = True
        return 0

    def rx_end(*_):
        rx_stream_active[0] = False
        return 0

    def h_load32(addr, dst, *_):
        m.mem_write(dst, struct.pack("<I", nor.read32(addr)))
        return 0

    def h_store32(addr, val, *_):
        nor.write32(addr, val)
        return 0

    def h_copy32(src, dst, words, *_):
        out = bytearray(words * 4)
        for i in range(words):
            struct.pack_into("<I", out, i * 4, nor.read32(src + i * 4))
        m.mem_write(dst, bytes(out))
        return 0

    cdc_conn = [1]
    cdc_gen = [11]
    hook_fn("cdc_connected", lambda *_: cdc_conn[0])
    hook_fn("cdc_generation", lambda *_: cdc_gen[0])
    hook_fn("cdc_rx_pending", lambda *_: int(bool(rx)))
    hook_fn("cdc_rx_blocked", lambda *_: 0)
    hook_fn("cdc_rx_begin", rx_begin)
    hook_fn("cdc_rx_end", rx_end)
    hook_fn("cdc_tx_idle", lambda *_: 1)
    hook_fn("cdc_read_block", read_cdc)
    hook_fn("cdc_read", lambda p, *_: read_cdc(p, 1))
    hook_fn("cdc_write", write_cdc)
    hook_fn("crc32_hardware", lambda *_: 0)
    hook_fn("perf_clock", lambda *_: 0)
    hook_fn("usb_trb", lambda *_: elf.addr("__usb_dma_start"))
    hook_fn("cdc_rx_space", lambda *_: 0)
    hook_fn("icache_window_open", lambda *_: 0)
    hook_fn("icache_window_close", lambda *_: 0)
    hook_fn("shell_storage_poll", lambda *_: 0)
    hook_fn("shell_nor_poll", lambda *_: 0)
    hook_fn("probe_reset", lambda *_: 0)
    hook_fn("probe_load32", h_load32)
    hook_fn("probe_store32", h_store32)
    hook_fn("probe_copy32", h_copy32)

    def call(name, *args):
        for reg, val in zip((a.UC_ARM64_REG_X0, a.UC_ARM64_REG_X1, a.UC_ARM64_REG_X2), args):
            m.reg_write(reg, val)
        m.reg_write(a.UC_ARM64_REG_SP, stack - 16)
        m.reg_write(a.UC_ARM64_REG_LR, stop)
        m.emu_start(elf.addr(name), stop, count=5_000_000)
        assert m.reg_read(a.UC_ARM64_REG_PC) == stop, f"{name} stopped at {m.reg_read(a.UC_ARM64_REG_PC):#x}"
        return m.reg_read(a.UC_ARM64_REG_X0)

    call("whiteboard_init")
    call("whiteboard_mount", 7, 1, 1)
    call("sap1_init")
    if "probe_ready" in elf.symbols:
        m.mem_write(elf.addr("probe_ready"), struct.pack("<I", 1))
    if "usb" in elf.symbols and "__usb_dma_start" in elf.symbols:
        m.mem_write(elf.addr("usb"), struct.pack("<Q", elf.addr("__usb_dma_start")))

    # Interactive text-shell 2-step CRC confirm + --no-confirm tail guard before api 1 upgrade
    if is_text:
        def text_cmd(line: str, steps: int = 800) -> bytes:
            tx.clear()
            rx.extend(line.encode("ascii"))
            for _ in range(steps):
                call("shell_service")
                if not rx and (bytes(tx).endswith(b"> ") or bytes(tx).endswith(b"confirm:\r\n") or bytes(tx).endswith(b"OK API 1\r\n")):
                    break
            return bytes(tx)

        # Drain banner
        for _ in range(40):
            call("shell_service")
        tx.clear()
        if is_dev:
            tail_seed = bytes((i * 11 + 0x42) & 0xFF for i in range(unit_bytes))
            nor.set_unit(tail_unit, tail_seed)
            tail_crc = nor.unit_crc(tail_unit)
            erases_before = nor.erases
            # --no-confirm hard rejected on tail unit with region label
            reply = text_cmd(f"nor erase --no-confirm {tail_unit}\n")
            assert b"WARNING calibration/identity tail" in reply and b"danger/poisoned unit requires confirmation" in reply, reply
            assert nor.erases == erases_before
            # Interactive 2-step CRC confirm on tail unit
            reply1 = text_cmd(f"nor erase {tail_unit} {tail_crc:08x}\n")
            assert b"WARNING calibration/identity tail" in reply1 and b"type the unit hash again to confirm:" in reply1, reply1
            assert nor.erases == erases_before
            reply2 = text_cmd(f"{tail_crc:08x}\n", steps=4000)
            assert b"OK NOR verified" in reply2 and nor.erases == erases_before + 1, reply2
            assert nor.unit_bytes_view(tail_unit) == b"\xff" * unit_bytes
        assert text_cmd("api 1\n").endswith(b"OK API 1\r\n")

    nonce = 0x55667788AABBCCDD
    epoch = struct.pack("<IQ", 11, nonce)
    rid = [0]

    def step_until(pred, limit=20000):
        for _ in range(limit):
            call("shell_service")
            if pred():
                return
        raise AssertionError(f"timeout waiting for predicate; rx={len(rx)} tx={len(tx)}")

    def run_simple(op: int, args: bytes = b""):
        rid[0] += 1
        cur = rid[0]
        rx.extend(request(op, cur, epoch + args))
        tx.clear()
        got = []

        def done():
            nonlocal got
            fs, rem = decode_stream(bytes(tx))
            if not rem and fs and fs[-1][0] == 0x80:
                got = fs
                return True
            return False

        step_until(done)
        assert not rx
        text = b"".join(f[3][12:] for f in got if f[0] == 0x81)
        fin = got[-1]
        assert fin[0] == 0x80 and fin[2] == cur and fin[3][12] == op
        detail = struct.unpack_from("<i", fin[3], 16)[0]
        return fin[1], detail, text, fin[3]

    def run_stream_h2d(op: int, args: bytes, body: bytes):
        rid[0] += 1
        cur = rid[0]
        rx.extend(request(op, cur, epoch + args))
        tx.clear()
        ready_frame = []
        early_fin = []
        pre_text = []

        def saw_ready_or_fin():
            fs, rem = decode_stream(bytes(tx))
            if rem:
                return False
            for f in fs:
                if f[0] == 0x82 and f[1] == 0x04:  # READY_STREAM
                    ready_frame.append(f)
                    pre_text.append(b"".join(x[3][12:] for x in fs if x[0] == 0x81))
                    return True
                if f[0] == 0x80:  # FIN (refused before stream)
                    early_fin.extend(fs)
                    return True
            return False

        step_until(saw_ready_or_fin)
        if early_fin:
            text = b"".join(f[3][12:] for f in early_fin if f[0] == 0x81)
            fin = early_fin[-1]
            detail = struct.unpack_from("<i", fin[3], 16)[0]
            return False, fin[1], detail, text, fin[3]

        fs0, _ = decode_stream(bytes(tx))
        assert not any(f[0] == 0x82 and f[1] == 0x03 for f in fs0), "unexpected CHALLENGE emitted!"
        rd = ready_frame[0][3]
        assert rd[:12] == epoch
        r_dir, r_fmt, r_flags, r_rev, _job, r_bytes = struct.unpack_from("<BBBBIQ", rd, 12)
        assert (r_dir, r_fmt, r_flags, r_rev, r_bytes) == (1, 1, 1, 0, len(body))

        tx.clear()
        rx.extend(body)
        got = []

        def saw_fin():
            nonlocal got
            fs, rem = decode_stream(bytes(tx))
            if not rem and fs and fs[-1][0] == 0x80:
                got = fs
                return True
            return False

        step_until(saw_fin, limit=40000)
        assert not rx
        fin = got[-1]
        assert fin[0] == 0x80 and fin[2] == cur and fin[3][12] == op
        detail = struct.unpack_from("<i", fin[3], 16)[0]
        return True, fin[1], detail, pre_text[0], fin[3]

    # 1. HELLO & Advertise bitmap check
    rx.extend(request(0x01, 0, struct.pack("<BBHQ", 1, 1, 0, nonce)))
    tx.clear()
    step_until(lambda: len(tx) >= 16 and not decode_stream(bytes(tx))[1])
    h = decode_stream(bytes(tx))[0][0]
    assert h[:3] == (0x80, 0x00, 0)
    bitmap = h[3][20:52]

    if not is_dev:
        assert bitmap[6] == 0x00 and bitmap[7] == 0x00, f"prod bitmap polluted: {bitmap[6]:#x} {bitmap[7]:#x}"
        for op, args in (
            (0x36, b"\x00"),
            (0x37, struct.pack("<IIBI", 0, 4, 1, 0) + b"\xff" * 4),
            (0x38, struct.pack("<II", 0, 0)),
            (0x39, struct.pack("<III", 0, 4, 0) + b"\xff" * 4),
            (0x3A, struct.pack("<IIII", 0, unit_bytes, 0, 0)),
            (0x3B, struct.pack("<IIII", 0, 4, 0, 0)),
        ):
            code, _, _, _ = run_simple(op, args)
            assert code == 0x02, f"prod op {op:#x} expected UNSUPPORTED(2), got {code}"
        assert nor.erases == 0 and nor.prog_words == 0
        print(f"PASS prod {path.parent.parent.name}: bitmap[6..7]=00 00, ops 0x36..0x3b all SAP1_UNSUPPORTED")
        return

    assert bitmap[6] == 0xFF and bitmap[7] == 0x7F, f"dev bitmap mismatch: b6={bitmap[6]:#x} b7={bitmap[7]:#x}"
    assert "nor_upload_buffer" in elf.symbols
    assert elf.symbols["nor_upload_buffer"]["size"] == unit_bytes

    # 2. SAP1_OP_NOR_SFDP (0x36)
    code, detail, text, _ = run_simple(0x36, b"\x00")
    assert code == 0 and b"SFDP frame=ddr" in text and b"mode=octal-ddr" in text, (code, text)
    code, _, text, _ = run_simple(0x36, b"\x01")
    assert code == 0 and b"SFDP frame=sdr3" in text and b"mode=inconclusive" in text
    code, _, _, _ = run_simple(0x36, b"\x03")
    assert code == 1  # SAP1_BAD_ARGS

    # 3. SAP1_OP_NOR_PUSH (0x3a) — Protected Unit 0 (boot) + boot params + calibration/identity tail!
    stock_u0 = bytes((i * 19 + 0x5A) & 0xFF for i in range(unit_bytes))
    stock_u1 = bytes((i * 31 + 0xA5) & 0xFF for i in range(unit_bytes))
    stock_tail = bytes((i * 23 + 0x71) & 0xFF for i in range(unit_bytes))
    nor.set_unit(0, stock_u0)
    nor.set_unit(1, stock_u1)
    nor.set_unit(tail_unit, stock_tail)
    u0_crc = nor.unit_crc(0)
    tail_crc = nor.unit_crc(tail_unit)

    new_u0 = bytes((i * 53 + 0x3C) & 0xFF for i in range(unit_bytes))
    new_u0_crc = crc32(new_u0)
    new_tail = bytes((i * 47 + 0x29) & 0xFF for i in range(unit_bytes))
    new_tail_crc = crc32(new_tail)

    # 3a. Wrong unit_crc32 refused BEFORE READY_STREAM, zero mutations
    erases_before = nor.erases
    streamed, code, detail, text, _ = run_stream_h2d(
        0x3A, struct.pack("<IIII", 0, unit_bytes, u0_crc ^ 1, new_u0_crc), new_u0
    )
    assert not streamed and code == 4 and detail == 100 and b"hash mismatch" in text
    assert nor.erases == erases_before and nor.unit_bytes_view(0) == stock_u0

    # 3b. --no-confirm HARD-REJECTED on ALL protected sub-regions with exact table region label
    for prot_u, want_label in (
        (0, b"WARNING firststage/bootloader"),
        (param_unit, b"WARNING boot parameters"),
        (tail_unit, b"WARNING calibration/identity tail"),
        (last_unit, b"WARNING calibration/identity tail"),
    ):
        prot_off = prot_u * unit_bytes
        streamed, code, detail, text, _ = run_stream_h2d(
            0x3A, struct.pack("<IIIIB", prot_off, unit_bytes, 0, new_u0_crc, NOCONFIRM), new_u0
        )
        assert not streamed and code == 4 and detail == 100, (prot_u, code, detail, text)
        assert want_label in text and b"danger/poisoned" in text, (prot_u, text)
        assert nor.erases == erases_before

    # 3c. Oversize (128 KiB on Z8/Zf/Z5II/Z9) or unaligned offset -> SAP1_BAD_ARGS
    if model in ("z8", "zf", "z5ii", "z9"):
        code, _, _, _ = run_simple(0x3A, struct.pack("<IIII", 0, 0x20000, u0_crc, new_u0_crc))
        assert code == 1
    code, _, _, _ = run_simple(0x3A, struct.pack("<IIII", 4, unit_bytes, u0_crc, new_u0_crc))
    assert code == 1

    # 3d. Wrong BCRC rejected in XF_SYNC with ZERO flash erase/mutation; session stays alive
    streamed, code, detail, text, _ = run_stream_h2d(
        0x3A, struct.pack("<IIII", 0, unit_bytes, u0_crc, new_u0_crc ^ 0xFF), new_u0
    )
    assert streamed and code == 4 and detail == 107
    assert b"WARNING firststage/bootloader" in text
    assert nor.erases == erases_before and nor.unit_bytes_view(0) == stock_u0

    # 3e. Full Unit 0 recovery nor-push WITH live unit_crc32 (consent = live CRC, emits label, NO challenge)
    streamed, code, detail, text, fin_body = run_stream_h2d(
        0x3A, struct.pack("<IIII", 0, unit_bytes, u0_crc, new_u0_crc), new_u0
    )
    assert streamed and code == 0 and detail == 0
    assert b"WARNING firststage/bootloader" in text
    s_fmt, s_end, _, _, s_bytes, s_req, s_ext, s_err, s_holes, s_crc = struct.unpack_from("<BBHIQ5I", fin_body, 24)
    assert (s_fmt, s_end, s_bytes, s_req, s_ext, s_err, s_holes, s_crc) == (
        1, 1, unit_bytes, unit_bytes, unit_bytes, 0, 0, new_u0_crc
    )
    assert nor.unit_bytes_view(0) == new_u0
    assert nor.unit_bytes_view(1) == stock_u1
    assert nor.erases == erases_before + 1

    # 3f. Full calibration/identity tail recovery nor-push WITH live unit_crc32 succeeds + emits tail label
    tail_off = tail_unit * unit_bytes
    streamed, code, detail, text, fin_body = run_stream_h2d(
        0x3A, struct.pack("<IIII", tail_off, unit_bytes, tail_crc ^ 1, new_tail_crc), new_tail
    )
    assert not streamed and code == 4 and detail == 100 and b"hash mismatch" in text
    assert nor.unit_bytes_view(tail_unit) == stock_tail
    streamed, code, detail, text, fin_body = run_stream_h2d(
        0x3A, struct.pack("<IIII", tail_off, unit_bytes, tail_crc, new_tail_crc), new_tail
    )
    assert streamed and code == 0 and detail == 0
    assert b"WARNING calibration/identity tail" in text
    assert nor.unit_bytes_view(tail_unit) == new_tail

    # 3g. --no-confirm nor-push on BOTH ordinary EG boundary units (first & last writable EG) succeeds cleanly
    for eg_u in (free_unit, last_eg_unit):
        eg_off = eg_u * unit_bytes
        eg_img = bytes((i * 17 + (eg_u & 0xFF)) & 0xFF for i in range(unit_bytes))
        eg_crc = crc32(eg_img)
        streamed, code, detail, text, _ = run_stream_h2d(
            0x3A, struct.pack("<IIIIB", eg_off, unit_bytes, 0, eg_crc, NOCONFIRM), eg_img
        )
        assert streamed and code == 0 and detail == 0 and b"WARNING" not in text
        assert nor.unit_bytes_view(eg_u) == eg_img

    # 4. SAP1_OP_NOR_WRITE_STREAM (0x3b) — 4 KiB non-256-aligned span + tail --no-confirm refusal
    free_off = free_unit * unit_bytes
    ws_body = bytes((i * 29 + 0x13) & 0xFF for i in range(4096))
    ws_crc = crc32(ws_body)
    ws_off = free_off + 0x404
    cur_free_crc = nor.unit_crc(free_unit)
    streamed, code, detail, _, fin_body = run_stream_h2d(
        0x3B, struct.pack("<IIII", ws_off, 4096, cur_free_crc, ws_crc), ws_body
    )
    assert streamed and code == 0 and detail == 0
    _, s_end, _, _, s_bytes, _, s_ext, _, _, s_crc = struct.unpack_from("<BBHIQ5I", fin_body, 24)
    assert (s_end, s_bytes, s_ext, s_crc) == (1, 4096, 4096, ws_crc)
    fv = nor.unit_bytes_view(free_unit)
    assert fv[0x404 : 0x404 + 4096] == ws_body
    assert fv[:0x404] == b"\xff" * 0x404
    assert fv[0x404 + 4096 :] == b"\xff" * (unit_bytes - 0x404 - 4096)

    # --no-confirm refused on tail_unit for 0x3b
    streamed, code, detail, text, _ = run_stream_h2d(
        0x3B, struct.pack("<IIIIB", tail_off, 4096, 0, ws_crc, NOCONFIRM), ws_body
    )
    assert not streamed and code == 4 and detail == 100
    assert b"WARNING calibration/identity tail" in text and b"danger/poisoned" in text

    # Boundary-crossing nor-write-stream -> SAP1_BAD_ARGS
    code, _, _, _ = run_simple(0x3B, struct.pack("<IIII", free_off + unit_bytes - 4, 8, cur_free_crc, 0))
    assert code == 1

    # 5. SAP1_OP_NOR_ERASE (0x38) — boot + tail --no-confirm refusal, live-hash recovery erase, free --no-confirm
    for prot_u, want_label in ((0, b"WARNING firststage/bootloader"), (tail_unit, b"WARNING calibration/identity tail")):
        code, detail, text, _ = run_simple(0x38, struct.pack("<IIB", prot_u, 0, NOCONFIRM))
        assert code == 4 and detail == 100 and want_label in text and b"danger/poisoned" in text
    code, detail, text, _ = run_simple(0x38, struct.pack("<II", 0, nor.unit_crc(0)))
    assert code == 0 and b"WARNING firststage/bootloader" in text and b"OK NOR verified" in text
    assert nor.unit_bytes_view(0) == b"\xff" * unit_bytes and nor.unit_bytes_view(1) == stock_u1
    code, detail, text, _ = run_simple(0x38, struct.pack("<II", tail_unit, nor.unit_crc(tail_unit)))
    assert code == 0 and b"WARNING calibration/identity tail" in text and b"OK NOR verified" in text
    assert nor.unit_bytes_view(tail_unit) == b"\xff" * unit_bytes
    code, detail, text, _ = run_simple(0x38, struct.pack("<IIB", free_unit, 0, NOCONFIRM))
    assert code == 0 and nor.unit_bytes_view(free_unit) == b"\xff" * unit_bytes
    code, _, _, _ = run_simple(0x38, struct.pack("<II", NOR_BOUND // unit_bytes, 0))
    assert code == 1

    # 6. SAP1_OP_NOR_PROGRAM (0x37) — Unit 0 & tail --no-confirm refusal, live-hash program, 0->1 reject, free --no-confirm
    marker = b"Z8-NOR-TST-0000-20261203"
    ff_crc = nor.unit_crc(0)
    code, _, _, _ = run_simple(0x37, struct.pack("<IIB", 0, len(marker), 0) + marker)
    assert code == 1
    for prot_off, want_label in ((0, b"WARNING firststage/bootloader"), (tail_off, b"WARNING calibration/identity tail")):
        code, detail, text, _ = run_simple(0x37, struct.pack("<IIB", prot_off, len(marker), 0) + marker + bytes([NOCONFIRM]))
        assert code == 4 and detail == 100 and want_label in text and b"danger/poisoned" in text
    code, detail, text, _ = run_simple(0x37, struct.pack("<IIBI", 0, len(marker), 1, ff_crc) + marker)
    assert code == 0 and b"WARNING firststage/bootloader" in text and b"OK NOR verified" in text
    assert nor.unit_bytes_view(0)[: len(marker)] == marker
    code, detail, text, _ = run_simple(0x37, struct.pack("<IIBI", 0, 4, 1, nor.unit_crc(0)) + b"\xff\xff\xff\xff")
    assert code == 4 and detail == 6 and b"ERR NOR 6" in text
    code, detail, text, _ = run_simple(
        0x37, struct.pack("<IIB", free_off, 4, 0) + b"\x11\x22\x33\x44" + bytes([NOCONFIRM])
    )
    assert code == 0 and nor.unit_bytes_view(free_unit)[:4] == b"\x11\x22\x33\x44"

    # 7. SAP1_OP_NOR_WRITE_INLINE (0x39) — free unit write + boot/tail --no-confirm refusal
    inline_data = bytes(range(0x10, 0x20))
    code, detail, text, _ = run_simple(0x39, struct.pack("<III", free_off + 0x40, 16, nor.unit_crc(free_unit)) + inline_data)
    assert code == 0 and b"OK NOR verified" in text
    fv = nor.unit_bytes_view(free_unit)
    assert fv[:0x40] == b"\xff" * 0x40 and fv[0x40:0x50] == inline_data and fv[0x50:] == b"\xff" * (unit_bytes - 0x50)
    for prot_off, want_label in ((0, b"WARNING firststage/bootloader"), (tail_off, b"WARNING calibration/identity tail")):
        code, detail, text, _ = run_simple(0x39, struct.pack("<III", prot_off, 4, 0) + b"\xaa\xbb\xcc\xdd" + bytes([NOCONFIRM]))
        assert code == 4 and detail == 100 and want_label in text and b"danger/poisoned" in text

    # 8. Mid-stream USB disconnect before erase: Unit 0 untouched, clean reconnect & recovery push
    u0_before_disc = nor.unit_crc(0)
    u0_snapshot = nor.unit_bytes_view(0)
    disc_img = bytes((i * 53 + 0x99) & 0xFF for i in range(unit_bytes))
    disc_bcrc = crc32(disc_img)
    erases_before = nor.erases
    rid[0] += 1
    req_id = rid[0]
    rx.extend(request(0x3A, req_id, epoch + struct.pack("<IIII", 0, unit_bytes, u0_before_disc, disc_bcrc)))
    tx.clear()

    def saw_ready_frame():
        fs, rem = decode_stream(bytes(tx))
        return not rem and any(f[0] == 0x82 and f[1] == 0x04 for f in fs)

    step_until(saw_ready_frame, limit=20000)
    tx.clear()
    rx.extend(disc_img[: unit_bytes // 2])
    step_until(lambda: len(rx) == 0, limit=20000)
    assert nor.erases == erases_before, "NOR erased before full stream arrived!"
    cdc_conn[0] = 0
    cdc_gen[0] = 12
    for _ in range(20):
        call("shell_service")
    assert call("shell_dev_active") == 0, "worker did not detach cleanly on mid-stream disconnect"
    assert nor.erases == erases_before and nor.unit_bytes_view(0) == u0_snapshot

    cdc_conn[0] = 1
    cdc_gen[0] = 13
    tx.clear()
    if is_text:
        rx.extend(b"api 1\n")
        for _ in range(200):
            call("shell_service")
            if bytes(tx).endswith(b"OK API 1\r\n"):
                break
        assert bytes(tx).endswith(b"OK API 1\r\n")
        tx.clear()
    nonce2 = 0x1122334455667788
    epoch = struct.pack("<IQ", 13, nonce2)
    rx.extend(request(0x01, 0, struct.pack("<BBHQ", 1, 1, 0, nonce2)))
    step_until(lambda: len(tx) >= 16 and not decode_stream(bytes(tx))[1], limit=20000)
    h2 = decode_stream(bytes(tx))[0][0]
    assert h2[:3] == (0x80, 0x00, 0)
    opened, code, detail, text, _ = run_stream_h2d(
        0x3A, struct.pack("<IIII", 0, unit_bytes, u0_before_disc, disc_bcrc), disc_img
    )
    assert opened and code == 0 and detail == 0 and b"WARNING firststage/bootloader" in text
    assert nor.erases == erases_before + 1 and nor.unit_bytes_view(0) == disc_img

    print(
        f"PASS dev  {path.parent.parent.name:28s} (unit={unit_bytes:#x}, tail=u{tail_unit}): "
        f"bitmap[6..7]=ff 7f; 0x36..0x3b; boot+tail --no-confirm hard-reject w/ labels; "
        f"live-CRC boot+tail recovery; disconnect-safe"
    )


def main():
    out = HERE.parent / "out"
    targets = [
        (out / "z8-n-dev-framed/build/payload.elf", "z8"),
        (out / "z8-n-dev-histtrial-framed/build/payload.elf", "z8"),
        (out / "z8-c2-dev-framed/build/payload.elf", "z8"),
        (out / "z8-n-framed/build/payload.elf", "z8"),
        (out / "z8-n-histtrial-framed/build/payload.elf", "z8"),
        (out / "z8-c2-framed/build/payload.elf", "z8"),
        (out / "zr-n-dev-framed/build/payload.elf", "zr"),
        (out / "zr-c2-dev-framed/build/payload.elf", "zr"),
        (out / "zr-c2-dev/build/payload.elf", "zr"),
        (out / "zr-n-framed/build/payload.elf", "zr"),
        (out / "zr-n-histtrial-framed/build/payload.elf", "zr"),
        (out / "z6iii-shell-dev-framed/build/payload.elf", "z6iii"),
        (out / "z6iii-n-framed/build/payload.elf", "z6iii"),
        (out / "z6iii-n-dev-framed/build/payload.elf", "z6iii"),
        (out / "z6iii-n-histtrial-framed/build/payload.elf", "z6iii"),
        (out / "z6iii-n-dev-histtrial-framed/build/payload.elf", "z6iii"),
        (out / "zf-n-framed/build/payload.elf", "zf"),
        (out / "zf-n-dev-framed/build/payload.elf", "zf"),
        (out / "zf-n-histtrial-framed/build/payload.elf", "zf"),
        (out / "zf-n-dev-histtrial-framed/build/payload.elf", "zf"),
        (out / "z5ii-n-framed/build/payload.elf", "z5ii"),
        (out / "z5ii-n-dev-framed/build/payload.elf", "z5ii"),
        (out / "z5ii-n-histtrial-framed/build/payload.elf", "z5ii"),
        (out / "z5ii-n-dev-histtrial-framed/build/payload.elf", "z5ii"),
        (out / "z9-n-framed/build/payload.elf", "z9"),
        (out / "z9-n-dev-framed/build/payload.elf", "z9"),
        (out / "z9-n-histtrial-framed/build/payload.elf", "z9"),
        (out / "z9-n-dev-histtrial-framed/build/payload.elf", "z9"),
    ]
    for elf_path, model in targets:
        assert elf_path.exists(), f"missing built ELF: {elf_path}"
        verify_elf(elf_path, model)


if __name__ == "__main__":
    main()
