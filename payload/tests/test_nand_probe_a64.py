#!/usr/bin/env python3
"""Rev28 linked policy/access checks on synthetic NF words; no hardware model."""
import hashlib
import json
import struct

from test_probe_a64 import Machine, HERE, elf, REGS, OUT
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

APERTURES = [(0x17800014, 4), (0x17800118, 4), (0x17800120, 4),
             (0x17800424, 8), (0x17800808, 8), (0x17800814, 12),
             (0x17801008, 4)]
WORDS = [base + off for base, size in APERTURES for off in range(0, size, 4)]


def machine():
    m = Machine()
    assert m.install() == 0
    m.u.mem_map(0x17800000, 0x10000)
    m.u.mem_write(elf.addr('probe_ready'), struct.pack('<I', 1))
    for address in WORDS:
        m.u.mem_write(address, struct.pack('<I', address ^ 0x41424344))
    m.bus = []
    for hook, kind in [(UC_HOOK_MEM_READ, 'R'), (UC_HOOK_MEM_WRITE, 'W')]:
        m.u.hook_add(hook, lambda u, t, p, n, v, _, kind=kind:
                     m.bus.append((kind, p, n)), begin=0x17800000, end=0x1780ffff)
    return m


def call(m, name, *args):
    m.reset_regs()
    for reg, value in zip(REGS, args):
        m.u.reg_write(reg, value)
    m.run(name)
    return struct.unpack('<i', struct.pack('<I', m.u.reg_read(REGS[0]) & 0xffffffff))[0]


def main():
    m = machine()
    policy_cases = 0

    def check(address, length, write, expected):
        nonlocal policy_cases
        assert call(m, 'probe_check', address, length, write) == expected, (hex(address), length, write)
        assert not m.bus
        policy_cases += 1

    # No address policy: every aligned, well-formed access is admitted for
    # reads and writes alike; only alignment and length are constrained.
    for base, size in APERTURES:
        check(base, size, 0, 0)
        for length in range(4):
            check(base, length, 0, -2)
        check(base + 1, 4, 0, -1)
        for address, length in [(base - 4, 4), (base + size, 4),
                                (base, size + 4), (base + 4, size), (base, 256)]:
            check(address, length, 0, 0)
        for address in range(base, base + size, 4):
            check(address, 4, 0, 0)
            check(address, 4, 1, 0)
    # Command/IRQ/PHY/timing/unknown-hole words are admitted like any other.
    for address in [0x17800000, 0x17800004, 0x17800010, 0x17800100,
                    0x17800420, 0x1780042c, 0x17800800, 0x17800810,
                    0x17800820, 0x17801000, 0x17801004, 0x1780100c, 0x1780fffc]:
        check(address, 4, 0, 0)
        check(address, 4, 1, 0)
    check(0x17a00300, 4, 0, 0)
    check(0x17a00304, 4, 1, 0)

    reads = []
    for address in WORDS:
        m.bus.clear()
        m.u.mem_write(OUT, b'\xa5' * 12)
        assert call(m, 'probe_read32', address, OUT + 4) == 0
        assert m.bus == [('R', address, 4)], m.bus
        expected = b'\xa5' * 4 + struct.pack('<I', address ^ 0x41424344) + b'\xa5' * 4
        assert bytes(m.u.mem_read(OUT, 12)) == expected
        reads.append(dict(address=hex(address), reads=m.bus.copy()))
        m.bus.clear()
        assert call(m, 'probe_write32', address, 0x11223344) == 0
        assert m.bus == [('W', address, 4)]
    for base, size in APERTURES:
        for address in [base - 4, base + size]:
            m.bus.clear()
            assert call(m, 'probe_read32', address, OUT + 4) == 0
            assert m.bus == [('R', address, 4)]
            m.bus.clear()
            assert call(m, 'probe_write32', address, 0) == 0
            assert m.bus == [('W', address, 4)]
    m.u.mem_write(elf.addr('probe_ready'), bytes(4))
    assert call(m, 'probe_read32', WORDS[0], OUT + 4) == -4 and not m.bus

    faults = []
    for address in WORDS:
        m = machine()
        m.u.mem_write(OUT, b'\xa5' * 12)
        site = elf.addr('probe_read_insn')
        injected = []

        def abort(u, pc, n, _):
            if pc == site:
                injected.append(pc)
                m.exception(site, 0x96000010, far=address)

        m.u.hook_add(UC_HOOK_CODE, abort)
        assert call(m, 'probe_read32', address, OUT + 4) == -5
        assert injected == [site] and not m.bus
        assert bytes(m.u.mem_read(OUT, 12)) == b'\xa5' * 12
        state = struct.unpack('<IIQQQ', m.u.mem_read(elf.addr('probe_fault'), 32))
        assert state == (0, 1, 0x96000010, address, site)
        faults.append(dict(address=hex(address), syndrome=hex(state[2]), attempts=1,
                           output_unchanged=True))
    result = dict(status='PASS', scope=__doc__, elf_sha256=hashlib.sha256(elf.b).hexdigest(),
                  exercised_words=[dict(base=hex(b), bytes=n) for b, n in APERTURES],
                  policy_cases=policy_cases, address_policy='none', reads=reads, faults=faults,
                  read_width=4, unavailable_refusal=True)
    (HERE / 'build-shell/nand-probe-a64.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f'PASS linked A64 NAND: {policy_cases} policy checks; 11 exact 32-bit reads; '
          '11 injected precise aborts; no NF stores, overreads, or output on error')


if __name__ == '__main__':
    main()
