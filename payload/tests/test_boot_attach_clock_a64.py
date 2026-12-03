#!/usr/bin/env python3
"""Exercise the linked milestone-N boot owner and console delay with frozen CNTPCT."""
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify_build import ELF


def verify(path):
    elf = ELF(path)
    wb = elf.symbols["whiteboard"]
    first, end_wb = wb["value"], wb["value"] + wb["size"]
    assert wb["size"] in (464, 584)
    assert elf.addr("__bss_start") <= first < end_wb <= elf.addr("__bss_end")
    for arena in ("usb_dma", "nand_dma", "nor_upload"):
        assert end_wb <= elf.addr("__" + arena + "_start") or first >= elf.addr("__" + arena + "_end")
    assert not {"patch_marker_protected", "history_marker_check", "history_stage"} & elf.symbols.keys()
    assert b"SAPBAK1" not in elf.b
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    pages = set()
    def reserve(addr, size):
        for page in range(addr & ~4095, addr + size, 4096):
            if page not in pages:
                cpu.mem_map(page, 4096)
                pages.add(page)

    for section in elf.sections:
        if not section["flags"] & 2 or not section["size"]:
            continue
        addr, size = section["addr"], section["size"]
        reserve(addr, size)
        if section["type"] == 8:
            continue
        data = bytearray(elf.b[section["offset"]:section["offset"] + size])
        if section["flags"] & 4:
            for pos in range(0, len(data) - 3, 4):
                word, = struct.unpack_from("<I", data, pos)
                if word & ~31 == 0xd53be020:  # Model CNT[P]CT_EL0 reads as zero.
                    struct.pack_into("<I", data, pos, 0xaa1f03e0 | (word & 31))
        cpu.mem_write(addr, bytes(data))

    stack = elf.addr("__stack_top")
    reserve(stack - 32768, 32768)
    end = 0x70000000
    reserve(end, 4096)
    def call(name, arg=0):
        cpu.reg_write(UC_ARM64_REG_SP, stack - 16)
        cpu.reg_write(UC_ARM64_REG_LR, end)
        cpu.reg_write(UC_ARM64_REG_X0, arg)
        cpu.emu_start(elf.addr(name), end, count=8000000)
        assert cpu.reg_read(UC_ARM64_REG_PC) == end, name
        return cpu.reg_read(UC_ARM64_REG_X0)

    def enter(name, handler):
        addr = elf.addr(name)
        cpu.hook_add(UC_HOOK_CODE, handler, begin=addr, end=addr)

    def returned(value):
        def handler(machine, addr, size, userdata):
            machine.reg_write(UC_ARM64_REG_X0, value)
            machine.reg_write(UC_ARM64_REG_PC, machine.reg_read(UC_ARM64_REG_LR))
        return handler

    def forbidden(machine, addr, size, userdata):
        raise AssertionError(f"unexpected hardware/fatal call at {addr:#x}")

    # Supply NF configuration, CPU context and retired external owners.
    for name in ("nf_read_ready", "nand_context", "nvme_dma_retired"):
        enter(name, returned(1))
    for name in ("platform_failure", "shell_storage_poll", "nand_array_mutate"):
        enter(name, forbidden)
    attempts = []
    enter("mount_ftl", lambda *args: attempts.append(1))
    call("whiteboard_init")
    call("nand_cold_init")
    call("nand_ftl_boot_mount")
    board = call("whiteboard_get")
    info = bytes(cpu.mem_read(board + 432, 32))
    assert info[6:8] == bytes((4, 12)) and info[30:32] == info[6:8], info
    call("nand_ftl_boot_mount")
    assert len(attempts) == 1
    start = call("platform_console_ticks")
    call("platform_delay_us", 125)
    assert call("platform_console_ticks") >= start + 125 * 24
    assert call("platform_ticks") == 0
    print("PASS linked frozen counter: one read-only attach, FAILED/ND_CLOCK, bounded console delay, hardware clock still zero")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
