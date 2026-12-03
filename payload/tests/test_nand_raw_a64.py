#!/usr/bin/env python3
"""Linked rev33 RAW24: actual A64 guards/abort/ERET; synthetic MMIO/SOF/DMA only."""
import hashlib
import json
import struct
import zlib
from test_nand_a64 import Reader, HERE, elf, target_layout, REGS, STOP, BASE, DIAG, OFF, RAM, a

FIELDS=('raw_attempt raw_nonce raw_row raw_init_generation raw_config_generation raw_clock_start '
        'raw_c raw_r raw_c_attempted raw_c_issued raw_r_attempted raw_r_issued '
        'raw_check raw_measured raw_quiet raw_pre build_hash').split()
LAYOUT=target_layout('#include <stddef.h>\n#include "nand.h"\nconst uint32_t layout[] __attribute__((section(".layout")))={'+','.join('offsetof(struct nand_diagnostics,'+n+')' for n in FIELDS)+'};\n',HERE/'build-shell/nand-raw-layout.c')
RAW=dict(zip(FIELDS,LAYOUT))
RECORDS=[]


class RawReader(Reader):
    def __init__(self,fs=0):
        self.in_raw=False;self.fresh_c2=0;self.returned_profile=0
        super().__init__(fs)

    def code(self,u,pc,n,ctx):
        if self.in_raw and pc in (elf.addr('probe_read_insn'),elf.addr('probe_write_insn')):
            assert self.word(DIAG+RAW['raw_attempt'])==1 and self.word(DIAG+OFF['discovery_used'])==1
            assert self.word(DIAG+RAW['raw_nonce']) and self.word(DIAG+OFF['qualification'])==0
        super().code(u,pc,n,ctx)

    def read(self,u,t,address,n,value,ctx):
        if self.in_raw and address==0x1780042c and self.word(DIAG+OFF['stage'])==641:
            self.put(address,self.word(address)^self.fresh_c2)
        super().read(u,t,address,n,value,ctx)

    def write(self,u,t,address,n,value,ctx):
        if self.in_raw:
            stage=self.word(DIAG+OFF['stage'])
            if 640<=stage<=643:
                i=stage-640
                expected=[(0x1780042c,self.word(0x1780042c)&~1),
                          (0x1780042c,self.word(0x1780042c)&~0x700),
                          (0x1780100c,0xffff0000),(0x17801010,0x800)][i]
                assert (address,value)==expected and self.returned_profile==i
                assert any(r[3]==630 and r[2]&255!=1 for r in self.trace)
                assert any(r[3]==631 and r[2]&0x4000==0 for r in self.trace)
                self.returned_profile+=1
            else:
                assert 721<=stage<=726 and self.returned_profile==4
                assert self.word(DIAG+OFF['profile'])==2
                expected=list(zip([0x17800400,0x17800404,0x17800004,0x17800008,0x1780000c,0x17800000],
                                  [2,0x04180400,64,0x80250040,0,0x40202200]))[stage-721]
                assert (address,value)==expected
                assert any(r[3]==710 and r[2]&255!=1 for r in self.trace)
                assert any(r[3]==700 and r[2]&0x4000==0 for r in self.trace)
                assert bytes(self.u.mem_read(BASE,4096))==b'\xc3'*64+b'\xa5'*2072+b'\xc3'*1960
        super().write(u,t,address,n,value,ctx)

    def raw(self,nonce=0x12345678,idle=1):
        self.reset_regs();self.in_page=self.in_raw=True;self.failed=self.submitted=False
        self.u.reg_write(REGS[0],nonce);self.u.reg_write(REGS[1],idle)
        self.u.emu_start(elf.addr('nand_raw_once'),STOP,count=80000000)
        assert self.u.reg_read(a.UC_ARM64_REG_PC)==STOP
        self.in_page=self.in_raw=False
        return self.u.reg_read(REGS[0])&0xffffffff

    def invoke(self,name,*args):
        self.reset_regs()
        for i,v in enumerate(args):self.u.reg_write(REGS[i],v)
        self.u.emu_start(elf.addr(name),STOP,count=40000000)
        assert self.u.reg_read(a.UC_ARM64_REG_PC)==STOP
        return self.u.reg_read(REGS[0])&0xffffffff

    def nd(self):
        d=super().nd()
        for n,offset in RAW.items():
            if n=='build_hash':d[n]=bytes(self.u.mem_read(DIAG+offset,32)).hex()
            elif n in ('raw_c','raw_r','raw_quiet','raw_pre'):
                count={'raw_c':4,'raw_r':6,'raw_quiet':2,'raw_pre':2}[n]
                d[n]=list(struct.unpack('<'+'I'*count,self.u.mem_read(DIAG+offset,4*count)))
            else:d[n]=self.word(DIAG+offset)
        return d


def stopped(m):
    d=m.nd();before=m.attempts
    slot=bytes(m.u.mem_read(BASE,4096));obs=bytes(m.u.mem_read(BASE+0xc600,2072))
    expect=5 if d['poison'] else 4
    assert m.raw(0x87654321)==expect and m.page(2)==expect and m.pin()==expect
    assert m.call('nand_unpin')==expect and m.invoke('nand_admit_dump',0,1,1)==4
    assert m.invoke('nand_read_next',64)==5
    assert m.call('nf_init_run')==2 and m.call('nf_configure_run')==2
    assert m.attempts==before and m.nd()==d
    assert bytes(m.u.mem_read(BASE,4096))==slot and bytes(m.u.mem_read(BASE+0xc600,2072))==obs


def record(name,m,**extra):
    d=m.nd();assert d['raw_attempt']==1 and d['discovery_used']==1
    assert not d['qualification'] and not d['pinned'] and not d['candidate_valid']
    assert not d['page'][2]&0x33  # VALID,WEAK,ALL_FF,EQUAL_NEIGHBOR all forbidden.
    assert m.cmds<=1 and m.mmio_after_failure==m.slot_stores_after_submit==0
    assert (d['measured']&RAM) in (0,RAM)
    if d['measured']&RAM:
        slot=bytes(m.u.mem_read(BASE,4096));obs=bytes(m.u.mem_read(BASE+0xc600,2072))
        assert obs==slot[64:0x858] and d['page'][3]==zlib.crc32(obs)
        assert d['canary_before']==sum(b!=0xc3 for b in slot[:64])
        assert d['canary_after']==sum(b!=0xc3 for b in slot[0x858:])
        assert d['data_all_ff']==int(obs[:2048]==b'\xff'*2048)
        assert d['meta_all_ff']==int(obs[2048:]==b'\xff'*24)
        changed=[i for i,b in enumerate(obs) if b!=0xa5]
        assert d['page'][7]==len(changed)
        assert d['changed_first']==(changed[0] if changed else 0xffffffff)
        assert d['changed_last']==(changed[-1] if changed else 0xffffffff)
    if d['poison'] and m.cmds:assert not d['retired'] and d['quarantined']
    expected=json.loads((HERE/'build-shell/nand-build-inputs.json').read_text())['inputs_sha256']
    assert d['build_hash']==expected and d['raw_init_generation']==d['raw_config_generation']==9
    stores=[r for r in m.trace if r[0]=='W']
    c=[r for r in stores if 640<=r[3]<=643];r=[r for r in stores if 721<=r[3]<=726]
    assert d['raw_c_issued']==(1<<len(c))-1 and d['raw_r_issued']==(1<<len(r))-1
    assert d['raw_c'][:len(c)]==[x[2] for x in c] and d['raw_r'][:len(r)]==[x[2] for x in r]
    stopped(m)
    RECORDS.append(dict(test=name,diag=d,trace=m.trace,**extra))


def main():
    for fs in (0,1):
        m=RawReader(fs);assert m.raw(0)==23 and m.raw(idle=0)==1 and not m.attempts
        m.fresh_c2=0x12080000;assert m.raw()==0
        d=m.nd();assert d['raw_c']==[0x400,0x12080000,0xffff0000,0x800] or d['raw_c']==[0xa5000400,0xb7080000,0xffff0000,0x800]
        assert d['raw_check']==d['raw_c'][1] and d['raw_measured']==31 and d['profile']==2 and d['retired']
        assert d['raw_c_attempted']==15 and d['raw_r_attempted']==63 and d['page'][2]==12
        assert m.cmds==1 and d['raw_row']==d['page'][0]==d['raw_r'][2]==64
        total=m.attempts;assert total==34
        record('HS-FS-fresh-C2-fixed-raw24',m,fs=fs)
        m.call('shell_init',0);m.call('nand_session_lost');stopped(m)
        m=RawReader(fs);assert m.page()==0;before=m.attempts
        assert m.raw()==4 and m.attempts==before and not m.nd()['raw_attempt']
    # Exhaust every precise access, including C2 fresh load, C readback, both
    # quiescence gates, all descriptor stores, doorbell and status loads.
    for kind,code in [('fail_at',8),('session_at',7),('context_at',6)]:
        for index in range(1,total+1):
            m=RawReader();setattr(m,kind,index);assert m.raw()==code and m.attempts==index
            assert not m.nd()['measured']&RAM
            if kind=='fail_at':
                d=m.nd();assert d['far']==d['fault_address']
                assert d['elr']==elf.addr('probe_write_insn' if d['fault_operation']==2 else 'probe_read_insn')
            record(kind,m,index=index)
    for stage in [600,601,602,603,604,605,606,*range(620,628),630,631,640,641,644,710,700]:
        m=RawReader();m.override[stage]=0xffffffff;assert m.raw()==10 and not m.cmds
        record('all-ones',m,stage=stage)
    for stage,value in [(605,0x301),(631,0xc002),(644,1),(644,0x301),(700,0xc000)]:
        m=RawReader();m.override[stage]=value;assert m.raw()==9 and not m.cmds
        assert m.returned_profile==(0 if stage in (605,631) else 4)
        record('profile-or-quiescence-refusal',m,stage=stage)
    for stage in (630,710):
        m=RawReader();m.override[stage]=1;m.access_us=2000;assert m.raw()==11 and not m.cmds
        assert m.returned_profile==(0 if stage==630 else 4)
        record('five-second-admission-bound',m,stage=stage)
    m=RawReader();m.clock_stop=True;assert m.raw()==12 and not m.attempts;record('frozen-clock-token-spent',m)
    m=RawReader();m.never=True;m.access_us=2000;assert m.raw()==11;record('five-second-completion-bound',m)
    for ff in range(4):
        for status,expect in [(0x8000,0),(0x4000,13),(0x4002,14),(0xc000,13),(0xc002,14),(0xffffffff,10),(0x83fe,0)]:
            m=RawReader();m.ff=ff;m.terminal_status=status;assert m.raw()==expect
            if ff==3 and expect!=10:assert m.nd()['page'][3]==0xb4ff076d and m.nd()['page'][7]==2072
            record('separate-FF-status-priority-numeric-correction',m,ff=ff,status=status)
    for guard in range(1,5):
        for error in (False,True):
            m=RawReader();m.guard=guard;m.terminal_status=0xc002 if error else 0x8000
            assert m.raw()==(14 if error else 16);record('full-guards-first-failure',m,guard=guard,error=error)
    m=RawReader();m.zero_crc=True;m.terminal_status=0xc000;assert m.raw()==13 and m.nd()['page'][3]==0
    record('measured-zero-crc',m)
    for status,result in [(0x8000,15),(0xc002,14)]:
        m=RawReader();m.busy_count=0;m.terminal_status=status;assert m.raw()==result
        assert not m.nd()['measured']&RAM;record('no-fresh-activity-even-with-DMA',m,status=status)
    m=RawReader();m.dma_bytes=0;assert m.raw()==17;record('unchanged-prefill',m)
    m=RawReader();m.context_at=total;m.terminal_status=0xc002;assert m.raw()==14
    assert not m.nd()['measured']&RAM;record('terminal-error-context-lost-no-RAM-observation',m)
    result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),layout=RAW,
                scenarios=len(RECORDS),fault_cases=total,session_cases=total,context_cases=total,
                records=RECORDS,no_post_failure_MMIO=True,no_slot_stores_after_submit=True)
    (HERE/'build-shell/nand-raw-a64.json').write_text(json.dumps(result,indent=2)+'\n')
    print(f'PASS linked RAW24: {len(RECORDS)} scenarios; {total} precise access faults; fixed profile+READ; one-shot and diagnostic-only')


if __name__=='__main__':main()
