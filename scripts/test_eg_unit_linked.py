"""Exercise the packaged ZR EG page feeder and its real EL3 fault continuation on RAM."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import arm64_const as a

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "payload"))
from verify_build import ELF

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("build", type=Path, help="directory containing build.json")
args = parser.parse_args()
receipt = json.loads((args.build / "build.json").read_text())
elf = ELF(args.build / "build/payload.elf")
image = (args.build / receipt["image"]).read_bytes()
assert hashlib.sha256(image).hexdigest() == receipt["sha256"]
assert hashlib.sha256(elf.b).hexdigest() == receipt["elf_sha256"]
base = elf.addr("__payload_base")
target = 0x46ea0000
source = 0x900000000
store = elf.addr("probe_eg_store_insn")
fault = elf.addr("probe_fault")
page = bytes((i * 59 + 17) % 256 for i in range(256))


def call(cpu, name, *args):
    for reg, value in zip((a.UC_ARM64_REG_X0, a.UC_ARM64_REG_X1, a.UC_ARM64_REG_X2), args):
        cpu.reg_write(reg, value)
    cpu.reg_write(a.UC_ARM64_REG_LR, base)
    cpu.emu_start(elf.addr(name), base, count=30000)
    assert cpu.reg_read(a.UC_ARM64_REG_PC) == base
    return cpu.reg_read(a.UC_ARM64_REG_X0)


def machine():
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(base, 0x100000)
    cpu.mem_write(base, image)
    cpu.mem_map(target, 4096)
    cpu.mem_write(target, b"\xa5" * 4096)
    cpu.mem_map(source, 4096)
    cpu.reg_write(a.UC_ARM64_REG_PSTATE, 0x3cd)
    cpu.reg_write(a.UC_ARM64_REG_SP, elf.addr("__stack_top"))
    cpu.cpr_write(3, 6, 1, 0, 0, 0x1000)
    cpu.cpr_write(3, 6, 1, 1, 0, 0)
    assert call(cpu, "probe_vectors_install", elf.addr("probe_boot")) == 0
    cpu.mem_write(elf.addr("probe_ready"), struct.pack("<I", 1))
    return cpu


def exception(cpu, pc, esr, far):
    cpu.cpr_write(3, 6, 4, 0, 0, cpu.reg_read(a.UC_ARM64_REG_PSTATE))
    cpu.reg_write(a.UC_ARM64_REG_ELR_EL3, pc)
    cpu.reg_write(a.UC_ARM64_REG_ESR_EL3, esr)
    cpu.reg_write(a.UC_ARM64_REG_FAR_EL3, far)
    cpu.reg_write(a.UC_ARM64_REG_PC, elf.addr("__vectors") + 4 * 128)


def check_page(used, skew=0, fail=None):
    cpu = machine()
    cpu.mem_write(source+skew, page)
    stored = []

    def check_read(cpu, kind, addr, width, value, opaque):
        assert source+skew <= addr and addr+width <= source+skew+used

    def check_write(cpu, kind, addr, width, value, opaque):
        assert cpu.reg_read(a.UC_ARM64_REG_PC) == store and width == 4
        assert struct.unpack("<I", cpu.mem_read(fault, 4))[0] == 5
        stored.append((addr, value))

    cpu.hook_add(UC_HOOK_MEM_READ, check_read, begin=source, end=source+4095)
    cpu.hook_add(UC_HOOK_MEM_WRITE, check_write, begin=target, end=target+4095)
    if fail is not None:
        def inject(cpu, pc, size, opaque):
            addr = cpu.reg_read(a.UC_ARM64_REG_X0)
            if addr == target + 4*fail:
                exception(cpu, pc, 0x96000050, addr)
        cpu.hook_add(UC_HOOK_CODE, inject, begin=store, end=store)
    rc = call(cpu, "eg_feed_page", target, source+skew if used else 0, used)
    prefix = 64 if fail is None else fail
    expected = page[:used].ljust(256, b"\xff")
    assert rc == (0 if fail is None else 2)
    assert stored == [(target+4*i, struct.unpack_from("<I", expected, 4*i)[0]) for i in range(prefix)]
    assert bytes(cpu.mem_read(target, 260)) == expected[:4*prefix] + b"\xa5"*(260-4*prefix)
    status = struct.unpack("<IIQQQ", cpu.mem_read(fault, 32))
    assert status == ((0, 0, 0, 0, 0) if fail is None else (0, 1, 0x96000050, target+4*fail, store))


for length, skew in ((0, 0), (1, 0), (3, 1), (255, 0), (256, 0), (256, 1)):
    check_page(length, skew)
for word in (0, 31, 63):
    check_page(256, fail=word)
for pc, esr in ((store-4, 0x96000050), (store, 0x96000010), (store, 0xbe000010)):
    cpu = machine()
    cpu.mem_write(fault, struct.pack("<IIQQQ", 5, 0, 0, 0, 0))
    exception(cpu, pc, esr, target)
    cpu.emu_start(cpu.reg_read(a.UC_ARM64_REG_PC), elf.addr("exc_handler"), count=1000)
    assert cpu.reg_read(a.UC_ARM64_REG_PC) == elf.addr("exc_handler")
print("PASS linked EG feeder: 6 literal/padding/alignment cases, 3 precise store aborts,"
      " 3 unrelated-fault refusals; sha256", receipt["sha256"])
