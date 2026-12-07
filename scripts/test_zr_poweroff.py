"""Execute the shutdown build’s packaged stock GPIO sequence offline."""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

from build import ROOT


def linked(folder, loaders):
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
    from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_X0, UC_ARM64_REG_X1
    sys.path.insert(0, str(ROOT / "payload"))
    from verify_build import ELF

    receipt = json.loads((folder / "build.json").read_text())
    image = (folder / receipt["image"]).read_bytes()
    elf = ELF(folder / "build/payload.elf")
    assert hashlib.sha256(image).hexdigest() == receipt["sha256"]
    assert hashlib.sha256(elf.b).hexdigest() == receipt["elf_sha256"]
    base = elf.addr("__payload_base")
    tail = elf.symbols["zr_loader_power_exit"]
    entry, size = tail["value"], tail["size"]
    code = image[entry-base:entry-base+size]
    assert size == 36 and elf.at(entry, size) == code
    for loader in loaders:
        with loader.open("rb") as f:
            f.seek(0x9360c)
            assert f.read(size) == code, loader
        print(f"PASS {loader.name} F+0x9360c matches all 36 packaged terminal bytes")

    emu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emu.mem_map(base, 0x100000)
    emu.mem_write(base, image)
    scratch = base + 0xf0000
    emu.reg_write(UC_ARM64_REG_X0, scratch)
    emu.reg_write(UC_ARM64_REG_X1, scratch + 8)
    emu.reg_write(UC_ARM64_REG_LR, base)
    emu.emu_start(elf.addr("sap1_identity"), base, count=100)
    assert emu.reg_read(UC_ARM64_REG_PC) == base
    model, build = struct.unpack("<QQ", emu.mem_read(scratch, 16))
    tag = receipt.get("build_tag", "")
    suffix = f" [{tag}]".encode("ascii") if tag else b""
    label = b"ZR shutdown-v1 / rev43 usb-shell ZR-milestone-N 2026-11-13" + suffix + b"\0"
    assert bytes(emu.mem_read(model, 3)) == b"ZR\0"
    assert bytes(emu.mem_read(build, len(label))) == label

    lamp, pin, hold = 0x0d151024, 0x0d151058, 0x0d15100c
    emu.mem_map(0x0d151000, 0x1000)
    states = [0, 0, 0]
    trace = []

    def read(cpu, access, addr, width, value, unused):
        assert addr == pin and width == 4
        value = states[0]
        if len(states) > 1:
            states.pop(0)
        cpu.mem_write(addr, struct.pack("<I", value))
        trace.append(("r", addr, value))

    def write(cpu, access, addr, width, value, unused):
        assert width == 4
        trace.append(("w", addr, value))

    emu.hook_add(UC_HOOK_MEM_READ, read, begin=0x0d151000, end=0x0d151fff)
    emu.hook_add(UC_HOOK_MEM_WRITE, write, begin=0x0d151000, end=0x0d151fff)
    for samples in ([0xf244], [0xf245, 0xf245, 0xf244], [0xf245]):
        states[:] = samples
        trace.clear()
        emu.emu_start(entry, base, count=64)
        assert trace[0] == ("w", lamp, 0x40000000)
        pc = emu.reg_read(UC_ARM64_REG_PC)
        if samples[-1] & 1:
            assert pc in (entry+16, entry+20) and len(trace) > 8
            assert all(row == ("r", pin, samples[-1]) for row in trace[1:])
        else:
            assert trace[1:-1] == [("r", pin, value) for value in samples]
            assert trace[-1] == ("w", hold, 0x08000000) and pc == entry+32
            before = trace[:]
            emu.emu_start(pc, base, count=64)
            assert emu.reg_read(UC_ARM64_REG_PC) == pc and trace == before
    print(f"PASS {label[:-1].decode()} packaged HELLO and GPIO ordering "
          "(already low, delayed low, permanently high, terminal spin)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loader", type=Path, action="append", default=[],
                        help="also compare the terminal bytes at F+0x9360c in this ZR or Z8 stock loader")
    parser.add_argument("build", type=Path, help="ZR build directory with build.json")
    args = parser.parse_args()
    linked(args.build, args.loader)
