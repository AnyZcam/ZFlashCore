#!/usr/bin/env python3
"""Execute the linked ZR shell and secondary entry in two AArch64 contexts.

Usage: python3 payload/tests/test_cpu_zr.py BUILD_DIR [eg2210_011100.b]
The reset controller and the ROM's high-address handoff are modeled.
Supports both ZR Milestone C2 DEV and ZR Milestone N DEV builds.
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import arm64_const as arm

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify_build import ELF

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("build", type=Path)
parser.add_argument("eg", type=Path, nargs="?")
args = parser.parse_args()
elf = ELF(args.build / "build/payload.elf")
image = next(args.build.glob("*.BIN")).read_bytes()
base = elf.addr("__payload_base")
entry = elf.addr("cpu_secondary_entry")
wait_sym = elf.addr("cpu_secondary_wait") if "cpu_secondary_wait" in elf.symbols else None
slots = elf.addr("cpu_slots")
magic_addr, magic = 0x0821ffc0, 0x0400a151
vec, status, release = 0x0821ffd8, 0x0d154044, 0x0d154244
initial = 0xfffffff1
boot_id = 0x80000000
stop = 0x6000fff0
decoder = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)


def value(uc, addr, size=4):
    return int.from_bytes(uc.mem_read(addr, size), "little")


def put(uc, addr, number, size=4):
    uc.mem_write(addr, number.to_bytes(size, "little"))


def machine():
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(base, 0x100000)
    uc.mem_write(base, image)
    return uc


def native(name):
    start = elf.addr(name)
    size = elf.symbols[name]["size"]
    return list(decoder.disasm(elf.at(start, size), start))


def hook(uc, addr, action):
    uc.hook_add(UC_HOOK_CODE, lambda emu, pc, size, user: action(), begin=addr, end=addr)


def fake_mrs(uc, insn, get):
    reg = getattr(arm, "UC_ARM64_REG_" + insn.op_str.split(",")[0].upper())
    def read():
        uc.reg_write(reg, get())
        uc.reg_write(arm.UC_ARM64_REG_PC, insn.address + 4)
    hook(uc, insn.address, read)


def secondary(slot_bytes, mpidr, el, sctlr):
    # The secondary has no mapped stack, GIC, WorkSRAM or MMIO during arrival.
    uc = machine()
    uc.mem_write(slots, slot_bytes)
    writes, cleans = [], []
    entry_pen = None
    for insn in native("cpu_secondary_entry"):
        if insn.mnemonic == "mrs":
            reg = insn.op_str.split(", ")[1]
            if reg.startswith("sctlr"):
                def get_sctlr(reg=reg):
                    assert reg == f"sctlr_el{el}"
                    return sctlr
                fake_mrs(uc, insn, get_sctlr)
            else:
                fake_mrs(uc, insn, lambda reg=reg: {"mpidr_el1": mpidr, "currentel": el * 4}[reg])
        elif insn.mnemonic == "dc":
            def clean():
                cleans.append(uc.reg_read(arm.UC_ARM64_REG_X4))
                uc.reg_write(arm.UC_ARM64_REG_PC, uc.reg_read(arm.UC_ARM64_REG_PC) + 4)
            hook(uc, insn.address, clean)
        elif insn.mnemonic == "wfe":
            entry_pen = insn.address
        assert insn.mnemonic not in ("bl", "blr", "ret") and "sp" not in insn.op_str
    assert entry_pen is not None
    pens = {entry_pen}
    if wait_sym is not None:
        wait_pen = next(i.address for i in native("cpu_secondary_wait") if i.mnemonic == "wfe")
        pens.add(wait_pen)
    for p in pens:
        hook(uc, p, uc.emu_stop)
    uc.hook_add(UC_HOOK_MEM_WRITE, lambda u, access, addr, size, v, user: writes.append((addr, size, v)))
    uc.emu_start(entry, stop, count=100)
    assert uc.reg_read(arm.UC_ARM64_REG_PC) in pens and uc.reg_read(arm.UC_ARM64_REG_SP) == 0
    if writes:
        line = slots + (mpidr & 255) * 64
        assert writes == [(line + 8, 8, mpidr), (line + 16, 8, el), (line + 24, 8, sctlr), (line, 4, 2)]
        assert cleans == ([line] if sctlr & 4 else [])
    else:
        assert not cleans
    return bytes(uc.mem_read(slots, 256)), writes


def stock_trace(eg, core, base_va=0x4015fda0):
    """Stock's 0x4016071c(core, entry), with only status acknowledgement supplied."""
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    pc = 0x4016071c
    uc.mem_map(pc & ~4095, 4096)
    off = pc - base_va
    uc.mem_write(pc, eg[off:off + 0x5c])
    uc.mem_map(0x0821f000, 4096)
    uc.mem_map(0x0d154000, 4096)
    uc.reg_write(arm.UC_ARM64_REG_X0, core)
    uc.reg_write(arm.UC_ARM64_REG_X1, entry)
    uc.reg_write(arm.UC_ARM64_REG_LR, stop)
    trace = []
    def written(u, access, addr, size, operand, user):
        trace.append((addr, size, operand))
        if addr == release:
            put(u, status, initial | operand)
    uc.hook_add(UC_HOOK_MEM_WRITE, written)
    uc.emu_start(pc, stop, count=50)
    assert uc.reg_read(arm.UC_ARM64_REG_PC) == stop
    return trace


class Board:
    def __init__(self, reset=initial):
        self.uc = u = machine()
        u.mem_map(0x0821f000, 4096)
        u.mem_map(0x0d154000, 4096)
        u.mem_map(stop & ~0xffff, 65536)
        put(u, status, reset)
        put(u, elf.addr("probe_ready"), 1)
        self.writes, self.reads = [], []
        self.pending, self.tick, self.input, self.output = None, 0, bytearray(), bytearray()
        self.ack, self.launch, self.corrupt, self.context = True, True, False, 0
        self.el, self.sctlr, self.local, self.cluster_offset = 3, 0x1000, boot_id, 0
        self.store_fault = None
        self.saw_vector_fault = False
        self.entered = []
        def take_byte(addr):
            if not self.input:
                return 0
            put(u, addr, self.input.pop(0), 1)
            return 1
        def output(addr, count):
            self.output.extend(u.mem_read(addr, count))
            return count
        def ticks():
            self.tick += 24000
            if self.pending is not None and self.launch:
                self.land()
            return self.tick
        self.stub("cdc_generation", lambda: 1)
        self.stub("cdc_connected", lambda: 1)
        self.stub("cdc_read", take_byte)
        self.stub("cdc_write", output)
        self.stub("probe_context_ready", lambda: self.context)
        self.stub("platform_ticks", ticks)
        for fn in ("cpu_proof", "probe_reset", "cpu_store_vector", "probe_load32", "probe_store32"):
            if fn in elf.symbols:
                for insn in native(fn):
                    if "mpidr_el1" in insn.op_str:
                        fake_mrs(u, insn, lambda: self.local)
        def written(emu, access, addr, size, operand, user):
            self.writes.append((addr, size, operand))
            if addr == release:
                assert operand in (2, 4, 8)
                self.pending = operand.bit_length() - 1
                assert value(u, magic_addr) == magic
                assert value(u, vec + (self.pending - 1) * 8, 8) == entry
                assert value(u, slots + self.pending * 64) == 1
                if self.ack:
                    put(u, status, value(u, status) | operand)
        for addr, end in [(0x0821f000, 0x0821ffff), (0x0d154000, 0x0d154fff)]:
            u.hook_add(UC_HOOK_MEM_WRITE, written, begin=addr, end=end)
            u.hook_add(UC_HOOK_MEM_READ, lambda e, ac, a, s, v, d: self.reads.append(a), begin=addr, end=end)
        def vector_operand():
            if self.corrupt:
                u.reg_write(arm.UC_ARM64_REG_X1, entry ^ (1 << 32))
        hook(u, elf.addr("cpu_vector_insn"), vector_operand)
        def write_fault():
            addr = u.reg_read(arm.UC_ARM64_REG_X0)
            if self.store_fault is not None and addr == self.store_fault:
                pc = u.reg_read(arm.UC_ARM64_REG_PC)
                self.saw_vector_fault |= pc == elf.addr("cpu_vector_insn")
                put(u, elf.addr("probe_fault") + 4, 1)
                u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)
        for name in ("cpu_vector_insn", "probe_write_insn"):
            hook(u, elf.addr(name), write_fault)
        self.command("")  # bring up a connected shell; discard its banner

    def stub(self, name, fn):
        u = self.uc
        def replace():
            regs = [u.reg_read(arm.UC_ARM64_REG_X0 + i) for i in range(fn.__code__.co_argcount)]
            u.reg_write(arm.UC_ARM64_REG_X0, fn(*regs))
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
        hook(u, elf.addr(name), replace)

    def land(self):
        n = self.pending
        assert n is not None
        self.pending = None
        data, stores = secondary(bytes(self.uc.mem_read(slots, 256)),
                                 boot_id | self.cluster_offset | n, self.el, self.sctlr)
        self.entered.append(stores)
        self.uc.mem_write(slots, data)

    def command(self, text):
        self.input.extend(text.encode() + b"\r")
        self.output.clear()
        for _ in range(10):
            u = self.uc
            u.reg_write(arm.UC_ARM64_REG_SP, stop - 32)
            u.reg_write(arm.UC_ARM64_REG_LR, stop)
            u.emu_start(elf.addr("shell_service"), stop, count=200000)
            assert u.reg_read(arm.UC_ARM64_REG_PC) == stop
        assert not self.input
        return self.output.decode()


def test_trap(mark, wnr, fatal, core=0, active_code=6, insn_sym="cpu_vector_insn"):
    """Execute the EL3 handler including cpu_store_vector (#6) and per-core fault slots."""
    u = machine()
    trace = {}
    p0 = elf.addr("probe_fault")
    p = p0 + core * 64
    insn = elf.addr(insn_sym)
    regs = {"spsr_el3": 0xd, "esr_el3": (0x25 << 26) | (1 << 25) | (wnr << 6),
            "elr_el3": insn + mark, "far_el3": vec, "mpidr_el1": boot_id | core}
    put(u, p, active_code)
    u.reg_write(arm.UC_ARM64_REG_X18, 4)
    u.reg_write(arm.UC_ARM64_REG_SP, base + 0x13fc0)
    for i in native("probe_exception"):
        if i.mnemonic == "mrs":
            reg = i.op_str.split(", ")[1]
            fake_mrs(u, i, lambda reg=reg: regs[reg])
        elif i.mnemonic == "msr":
            assert i.op_str == "elr_el3, x30"
            def elr():
                trace["resume"] = u.reg_read(arm.UC_ARM64_REG_X30)
                u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_PC) + 4)
            hook(u, i.address, elr)
        elif i.mnemonic == "eret":
            hook(u, i.address, u.emu_stop)
    hook(u, elf.addr("probe_fatal"), u.emu_stop)
    u.emu_start(elf.addr("probe_exception"), stop, count=100)
    if fatal:
        assert u.reg_read(arm.UC_ARM64_REG_PC) == elf.addr("probe_fatal") and not trace
    else:
        assert trace["resume"] == insn + 4
        assert struct.unpack("<IIQQQ", u.mem_read(p, 32)) == (0, 1, regs["esr_el3"], vec, insn)
        if core != 0:
            # Core 0's fault slot must remain completely untouched.
            assert u.mem_read(p0, 32) == bytes(32)


assert base <= entry < elf.addr("__low_image_end") and elf.addr("__bss_start") <= slots
assert slots % 64 == 0 and slots + 256 <= elf.addr("__bss_end")
assert elf.addr("probe_fault") == elf.addr("probe_fault_slots")
assert elf.addr("probe_fault_slots") % 64 == 0
expected_writes = {n: [(magic_addr, 4, magic), (vec + (n - 1) * 8, 8, entry), (release, 4, 1 << n)]
                   for n in (1, 2, 3)}
if args.eg is not None:
    eg = args.eg.read_bytes()
    eg_sha = hashlib.sha256(eg).hexdigest()
    eg_bases = {
        "15a5387f5583a81cf09c2e410b5a6e5a805ed586b00dd7271765714afc170492": 0x4015fda0,  # ZR C1.11 EG (+0x260 hdr)
        "f85e0138e2f5e660ece8560de62e0d12cb795e0e14983e50f20b61dce906c46c": 0x40160000,  # Z8 C3.11 EG (raw)
        "736ceaacdd63dc233e51d68beb85378242788e2467773e762b038b2f41c47fda": 0x40160000,  # Z6III C2.00 EG (raw)
        "d78e4d0358f550d9f3a3a9da3a8beee314a3b90de8bcc13117e029f7821cf252": 0x40160000,  # Z6III C2.01 EG (raw)
        "0b53631396314e17e5b5a46a6758a35ae521c1e8bddc2fb59b61bcf72e4889f8": 0x40160000,  # Zf C3.01 EG (raw)
        "0d68a6cd0e74d5fa95a9696807e765d11383da7831292caed82b12df035a888f": 0x40160000,  # Z5II C1.10 EG (raw)
        "6358e1da49a5fc4b136e6ee437af62292daf6f0cec7029bc5dcbdb0c9df763dd": 0x40160000,  # Z9 C5.30 EG (raw)
    }
    assert eg_sha in eg_bases, f"unexpected stock EG sha256 {eg_sha}"
    eg_base = eg_bases[eg_sha]
    for n in (1, 2, 3):
        assert stock_trace(eg, n, eg_base) == expected_writes[n]
    assert not stock_trace(eg, 0, eg_base) and not stock_trace(eg, 4, eg_base)

board = Board()
for form in ("cpu", "cpu info 1", "cpu kick 0", "cpu kick 4", "cpu kick -1", "cpu kick 1 2"):
    assert "ERR use cpu" in board.command(form)
assert not board.reads and not board.writes
assert "reset_status=fffffff1" in board.command("cpu info") and not board.writes
for n, command in enumerate(("cpu kick", "cpu kick  2", "cpu kick 3"), 1):
    board.el = 4 - n
    board.sctlr = 0x1004 if n == 2 else 0x1000
    expected = f"cpu kick ok core={n} mpidr={boot_id + n:016x} el={4 - n}"
    start = len(board.writes)
    assert expected in board.command(command)
    assert board.writes[start:] == expected_writes[n]
    end = len(board.writes)
    assert expected in board.command(command) and len(board.writes) == end
assert board.command("cpu info").count("reset=released mailbox=arrived") == 3
print("PASS real shell, core1 default and 2/3, malformed input, info, idempotent receipts; three exact stock writes per release")

for ack in (False, True):
    board = Board()
    board.ack, board.launch = ack, False
    assert f"timeout core=1 reset_ack={int(ack)} mailbox=00000001" in board.command("cpu kick")
    assert board.tick == (1 + 250) * 24000
    assert "already attempted" in board.command("cpu kick") and board.writes == expected_writes[1]
    if ack:
        board.land()
        assert "cpu kick ok core=1" in board.command("cpu kick") and board.writes == expected_writes[1]
board = Board(initial | 2)
assert "unowned" in board.command("cpu kick") and not board.writes
assert "header in use" in board.command("cpu kick 2") and not board.writes
board = Board()
board.corrupt = True
assert "release withheld" in board.command("cpu kick") and all(a != release for a, _, _ in board.writes)
board = Board()
board.cluster_offset = 1 << 32
assert "ERR cpu affinity" in board.command("cpu kick")
board = Board()
board.context = -1
assert "boot context" in board.command("cpu kick") and not board.reads and not board.writes
board.context, board.local = 0, boot_id | 1
assert "requires boot core" in board.command("cpu kick") and not board.reads and not board.writes
for fault in (magic_addr, vec, release):
    board = Board()
    board.store_fault = fault
    assert f"ERR cpu access addr={fault:08x}" in board.command("cpu kick")
    assert not any(a == release for a, _, _ in board.writes)
    if fault == vec:
        assert board.saw_vector_fault
    if fault == release:
        assert "already attempted" in board.command("cpu kick")
print("PASS bounded no-ACK and ACK-only, late arrival, foreign/released core, affinity, context, bad vector, magic/vector/release write fault")

for target, recorded_el, ctrl in ((0, 3, 0), (4, 3, 0), (1, 3, 1), (1, 0, 0), (2, 3, 0)):
    mail = bytearray(256)
    struct.pack_into("<I", mail, 64, 1)
    assert secondary(bytes(mail), boot_id | target, recorded_el, ctrl) == (bytes(mail), [])
for mark, wnr, fatal in ((0, 1, False), (4, 1, True), (0, 0, True)):
    test_trap(mark, wnr, fatal, core=0, active_code=6, insn_sym="cpu_vector_insn")
# Verify core 1 recovers a NOR probe_load32 (#1) into probe_fault_slots[1] without touching core 0's slot.
test_trap(0, 0, False, core=1, active_code=1, insn_sym="probe_read_insn")
test_trap(0, 1, False, core=1, active_code=2, insn_sym="probe_write_insn")
print("PASS stackless secondary EL1/2/3, cached publication, unarmed/identity guards, WFE, precise abort WnR/PC gates, and per-core fault isolation")
