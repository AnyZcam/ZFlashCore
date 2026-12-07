#!/usr/bin/env python3
"""Execute linked A64 probe code in Unicorn with injected architectural aborts.

The vector installer, system-register instructions, guards, save/restore and
ERET are real ELF instructions. The fixture supplies ESR/FAR/ELR/SPSR and jumps
to a vector at a marked access; it does NOT model camera bus faults or routing.
MMU-on and EASE refusals inject MRS results: no page-table setup or DoubleFault
extension is required in the emulator.
"""
from pathlib import Path
import hashlib
import json
import struct
import sys
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE))
try:
    import unicorn
except ImportError:
    sys.path.insert(0,str(next((HERE.parents[3]/'.venv/lib').glob('python*/site-packages'))))
    import unicorn
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import arm64_const as a
from verify_build import ELF
import capstone

elf=ELF(HERE/'payload-shell.elf')
flat=(HERE/'payload-shell.bin').read_bytes()
md=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_LITTLE_ENDIAN)
REGS=[getattr(a,f'UC_ARM64_REG_X{i}') for i in range(31)]
LOAD=0x840200000; TOP=0x840214000; VEC=0x840216000
STOP=LOAD; TARGET=0x40000000; OUT=0x840220000
FAULT=elf.addr('probe_fault'); BOOT=elf.addr('probe_boot')
PSTATE=0xa00003cd
records=[]

class Machine:
    def __init__(self, pstate=PSTATE, sctlr=0x1000, scr=0, sp=TOP):
        self.u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        self.u.mem_map(LOAD,0x60000); self.u.mem_map(TARGET,0x1000)
        self.u.mem_write(LOAD+0x1600,flat)
        self.u.mem_write(TARGET,struct.pack('<I',0x1234abcd))
        self.u.reg_write(a.UC_ARM64_REG_PSTATE,pstate)
        self.u.reg_write(a.UC_ARM64_REG_SP,sp)
        self.u.cpr_write(3,6,1,0,0,sctlr&~1); self.u.cpr_write(3,6,1,1,0,scr)
        if sctlr&1:
            sym=elf.symbols['probe_vectors_install']
            read=next(i.address for i in md.disasm(elf.at(sym['value'],sym['size']),sym['value'])
                      if i.mnemonic=='mrs' and i.op_str=='x9, sctlr_el3')
            def report_mmu(u,pc,n,_):
                if pc==read:
                    u.reg_write(a.UC_ARM64_REG_X9,sctlr); u.reg_write(a.UC_ARM64_REG_PC,pc+4)
            self.u.hook_add(UC_HOOK_CODE,report_mmu)
        if scr&(1<<19):
            sym=elf.symbols['probe_vectors_install']
            read_scr=next(i.address for i in md.disasm(elf.at(sym['value'],sym['size']),sym['value'])
                         if i.mnemonic=='mrs' and i.op_str=='x9, scr_el3')
            def report_ease(u,pc,n,_):
                if pc==read_scr:
                    u.reg_write(a.UC_ARM64_REG_X9,scr); u.reg_write(a.UC_ARM64_REG_PC,pc+4)
            self.u.hook_add(UC_HOOK_CODE,report_ease)
        self.u.cpr_write(3,6,12,0,0,0x840218000)
        self.writes=[]
        self.u.hook_add(UC_HOOK_MEM_WRITE,lambda u,t,p,n,v,_: self.writes.append((p,n,v)))
    def run(self, name):
        self.u.emu_start(elf.addr(name),STOP,count=20000)
        assert self.u.reg_read(a.UC_ARM64_REG_PC)==STOP
    def install(self):
        self.u.reg_write(REGS[0],BOOT); self.u.reg_write(REGS[30],STOP)
        self.run('probe_vectors_install')
        return self.u.reg_read(REGS[0])
    def reset_regs(self):
        for i,r in enumerate(REGS): self.u.reg_write(r,0x1111000000000000+i*0x01010101)
        self.u.reg_write(a.UC_ARM64_REG_PSTATE,PSTATE)
        self.u.reg_write(a.UC_ARM64_REG_SP,TOP)
        self.u.reg_write(REGS[30],STOP)
        self.u.mem_write(FAULT,bytes(32))
    def snapshot(self):
        return ([self.u.reg_read(r) for r in REGS], self.u.reg_read(a.UC_ARM64_REG_SP),
                self.u.reg_read(a.UC_ARM64_REG_PSTATE))
    def exception(self, pc, esr, mode=0xd, slot=4, far=TARGET):
        saved=self.u.reg_read(a.UC_ARM64_REG_PSTATE)
        self.u.cpr_write(3,6,4,0,0,(saved&~0x1f)|mode)  # SPSR_EL3
        self.u.reg_write(a.UC_ARM64_REG_ELR_EL3,pc)
        self.u.reg_write(a.UC_ARM64_REG_ESR_EL3,esr)
        self.u.reg_write(a.UC_ARM64_REG_FAR_EL3,far)
        self.u.reg_write(a.UC_ARM64_REG_PSTATE,(saved&~0x1f)|0x3cd)
        self.u.reg_write(a.UC_ARM64_REG_PC,VEC+128*slot)

def installer_tests():
    m=Machine(); trace=[]
    m.u.hook_add(UC_HOOK_CODE,lambda u,p,n,_: trace.extend(
        (i.mnemonic+' '+i.op_str).strip() for i in md.disasm(bytes(u.mem_read(p,4)),p)))
    assert m.install()==0
    assert m.u.cpr_read(3,6,12,0,0)==VEC
    v=trace.index('ic iallu'); assert trace[v-1:v+3]==['dsb sy','ic iallu','dsb sy','isb']
    publish=trace.index('msr vbar_el3, x9'); assert publish>v and trace[publish+1]=='isb'
    rows=[]
    for slot in range(16):
        pc=VEC+128*slot; code=bytes(m.u.mem_read(pc,16)); d=list(md.disasm(code,pc))
        assert [(x.mnemonic,x.op_str) for x in d[:2]]==[
            ('stp','x16, x17, [sp, #-0x20]!'),('stp','x18, x30, [sp, #0x10]')]
        assert d[2].mnemonic=='mov' and int(d[2].op_str.split('#')[1],0)==slot
        assert d[3].mnemonic=='b' and int(d[3].op_str[1:],0)==elf.addr('probe_exception')
        rows.append(dict(slot=slot,address=hex(pc),bytes=code.hex()))
    writes=[(p,n) for p,n,_ in m.writes if VEC<=p<VEC+0x800]
    assert len(writes)==16*4 and all(n==4 for p,n in writes)
    (HERE/'build-shell/probe-vectors.bin').write_bytes(m.u.mem_read(VEC,0x800))
    cases=[('EL1',dict(pstate=0x3c5)),('MMU-on',dict(sctlr=0x1001)),
        ('Dcache-on',dict(sctlr=0x1004)),('EASE',dict(scr=1<<19)),
        ('SP0',dict(pstate=0x3cc)),('IRQ-unmasked',dict(pstate=0x34d)),
        ('unaligned-SP',dict(sp=TOP-8))]
    for name,kwargs in cases:
        x=Machine(**kwargs)
        try: returned=x.install()
        except Exception as exc: raise AssertionError((name,hex(x.u.reg_read(a.UC_ARM64_REG_PC)))) from exc
        assert returned==0xffffffff,name
        assert not any(VEC<=p<VEC+0x800 for p,n,v in x.writes),name
        assert x.u.cpr_read(3,6,12,0,0)==0x840218000
    records.append(dict(test='installer',vectors=rows,rejected_prerequisites=[n for n,_ in cases],
                        cache_publish_order=True,vbar=hex(VEC)))

def entry_bss_test():
    m=Machine(); start=elf.addr('__bss_start'); end=elf.addr('__bss_end')
    m.u.mem_write(start,b'\xa5'*(end-start))
    guards=[(TOP-0x4000,0x4000),(LOAD+0x15000,0x130),(VEC,0x800),(OUT,0x1000),(start-16,16),(end,16)]
    for address,size in guards: m.u.mem_write(address,b'\x5a'*size)
    m.u.hook_add(UC_HOOK_CODE,lambda u,pc,n,_: u.reg_write(a.UC_ARM64_REG_PC,STOP) if pc==elf.addr('main') else None)
    m.run('c_entry')
    assert bytes(m.u.mem_read(start,end-start))==bytes(end-start)
    for address,size in guards: assert bytes(m.u.mem_read(address,size))==b'\x5a'*size
    assert m.u.reg_read(a.UC_ARM64_REG_SP)==TOP
    assert m.u.reg_read(a.UC_ARM64_REG_PSTATE)&0x3c0==0x3c0
    assert all(start<=address and address+size<=end for address,size,value in m.writes)
    records.append(dict(test='entry-bss',start=hex(start),end=hex(end),bytes=end-start,
                        guards_preserved=True,stack=hex(TOP),interrupts_masked=True))

def access_tests():
    for kind in (1,2):
        for fault in (False,True):
            for fnv in ((False,True) if fault else (False,)):
                m=Machine(); assert m.install()==0; m.reset_regs()
                name='probe_load32' if kind==1 else 'probe_store32'
                site=elf.addr('probe_read_insn' if kind==1 else 'probe_write_insn')
                resume=elf.addr('probe_read_resume' if kind==1 else 'probe_write_resume')
                assert resume==site+4
                m.u.reg_write(REGS[0],TARGET); m.u.reg_write(REGS[1],OUT if kind==1 else 0x55667788)
                m.u.mem_write(OUT,struct.pack('<I',0xdeadbeef))
                expected=m.snapshot(); seen=[]; flags=[]
                syndrome=0x96000010 | (64 if kind==2 else 0) | (1024 if fnv else 0)
                def hook(u,pc,n,_):
                    if pc==site and fault:
                        seen.append(m.snapshot()); m.exception(site,syndrome)
                    elif pc==resume and fault:
                        assert m.snapshot()==seen[0],(name,'register/SP/PSTATE restore')
                        flags.append(struct.unpack('<IIQQQ',u.mem_read(FAULT,32)))
                m.u.hook_add(UC_HOOK_CODE,hook); m.run(name)
                assert m.u.reg_read(REGS[0])==int(fault)
                state=struct.unpack('<IIQQQ',m.u.mem_read(FAULT,32))
                assert state==(0,1,syndrome,TARGET,site) if fault else state==tuple([0]*5)
                assert len(seen)==len(flags)==int(fault)
                assert m.u.reg_read(a.UC_ARM64_REG_SP)==TOP
                for i in range(19,30): assert m.u.reg_read(REGS[i])==expected[0][i]
                out=struct.unpack('<I',m.u.mem_read(OUT,4))[0]
                target=struct.unpack('<I',m.u.mem_read(TARGET,4))[0]
                assert out==(0x1234abcd if kind==1 and not fault else 0xdeadbeef)
                assert target==(0x55667788 if kind==2 and not fault else 0x1234abcd)
                records.append(dict(test=name,fault=fault,fnv=fnv,eret_context_preserved=bool(fault),
                                    target_writes=sum(p==TARGET for p,n,v in m.writes)))

def rejection_tests():
    read=elf.addr('probe_read_insn'); write=elf.addr('probe_write_insn')
    cases=[(f'vector-{s}',dict(slot=s)) for s in range(16) if s!=4]
    cases += [('unarmed',dict(active=0)),('invalid-active',dict(active=5)),
        ('wrong-PC-before',dict(pc=read-4)),('wrong-PC-after',dict(pc=read+4)),
        ('wrong-operation-PC',dict(pc=write)),('wrong-WnR-read',dict(esr=0x96000050)),
        ('wrong-WnR-write',dict(active=2,pc=write)),('lower-EL-abort',dict(esr=0x92000010)),
        ('instruction-abort',dict(esr=0x86000010)),('SError',dict(esr=0xbe000010)),
        ('breakpoint',dict(esr=0xf2000000)),('IL-clear',dict(esr=0x94000010)),
        ('SET-1',dict(esr=0x96000810)),('SET-2',dict(esr=0x96001010)),
        ('SET-3',dict(esr=0x96001810)),('EL3t',dict(mode=0xc)),('EL1h',dict(mode=5))]
    for name,change in cases:
        m=Machine(); assert m.install()==0; m.reset_regs()
        opts=dict(slot=4,active=1,pc=read,esr=0x96000010,mode=0xd); opts.update(change)
        m.u.mem_write(FAULT,struct.pack('<IIQQQ',opts.pop('active'),0,0,0,0))
        m.exception(**opts); start=m.u.reg_read(a.UC_ARM64_REG_PC)
        m.u.emu_start(start,elf.addr('exc_handler'),count=1000)
        assert m.u.reg_read(a.UC_ARM64_REG_PC)==elf.addr('exc_handler'),name
        assert m.u.reg_read(REGS[18])==opts['slot'],name
        assert m.u.reg_read(a.UC_ARM64_REG_SP)==TOP,name
        assert struct.unpack('<IIQQQ',m.u.mem_read(FAULT,32))[1:]==(0,0,0,0),name
    records.append(dict(test='legacy-fallback',cases=[n for n,_ in cases]))

installer_tests(); entry_bss_test(); access_tests(); rejection_tests()
result=dict(status='PASS',scope=__doc__,unicorn=unicorn.__version__,
    elf_sha256=hashlib.sha256(elf.b).hexdigest(),records=records)
(HERE/'build-shell/probe-a64.json').write_text(json.dumps(result,indent=2)+'\n')
print('PASS linked A64: relocated BSS zeroing/guards; 16 installed vectors, cache/VBAR ordering, 7 prerequisite refusals, 6 access cases with real ERET, 32 unrelated-fault fallbacks')
