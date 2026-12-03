#!/usr/bin/env python3
"""Rev35 actual ELF: bounded error observation and adversarial timing countermodels.
All NF/USB/SOF/DMA inputs are synthetic; counts are instructions, never latency.
"""
import hashlib
import json
import struct
import zlib
from test_nand_scout_a64 import ScoutReader, run, CONTROL, PRIV, NFO, HELD
from test_nand_a64 import BASE, DIAG, OFF, elf, HERE, REGS, STOP, a, target_layout
from test_nand_raw_a64 import RAW
from test_nf_init_a64 import NF, CFG, SPEED

SPAN=2072
REQ=0x43f|0x800
CASES=[]
class FreshReader(ScoutReader):
    def __init__(self,variant='complete_before_poll',fs=0):
        self.variant=variant;self.gap_start=self.gap_end=None;self.gap_calls=[]
        self.gap_events=[];self.pending_at_poll=None;self.pause=False;self.paused=False;self.dma_during=False
        super().__init__(fs)
        self.busy_count=2
        self.named={elf.addr(n):n for n in ('nand_watch','scout_guard','nand_context','probe_context_ready',
            'perf_clock','probe_load32','probe_store32','shell_storage_poll','usb_tick','shell_tick')}
        if variant=='fresh_error':self.terminal_status=0xc002

    def code(self,u,pc,n,ctx):
        if self.in_scout:
            if pc==elf.addr('probe_write_insn') and u.reg_read(REGS[0])==0x17800000:self.gap_start=self.instructions
            if self.gap_start is not None and self.gap_end is None:
                for event in self.gap_events:
                    if event['return_pc']==pc and 'instructions' not in event:event['instructions']=self.instructions-self.gap_start-event['entry']
                if pc in self.named:
                    self.gap_calls.append(self.named[pc])
                    self.gap_events.append(dict(name=self.named[pc],entry=self.instructions-self.gap_start,return_pc=u.reg_read(REGS[30])))
                if pc==elf.addr('probe_read_insn') and u.reg_read(REGS[0])==0x17800014:self.gap_end=self.instructions
            if self.failed and pc in self.named:
                assert self.named[pc] not in ('perf_clock','probe_load32','probe_store32','shell_storage_poll','usb_tick','shell_tick')
            if pc==elf.addr('nand_fail') and u.reg_read(REGS[0])==15 and self.variant=='after_poll':
                u.mem_write(BASE+0x40,b'\xff'*SPAN)
            if pc==elf.addr('scout_freshness_observable') and self.pause:
                self.pause=False;self.paused=True;u.emu_stop();return
        super().code(u,pc,n,ctx)

    def write(self,u,t,address,n,value,ctx):
        super().write(u,t,address,n,value,ctx)
        if not self.in_scout or address!=0x17800000:return
        if self.variant in ('complete_before_poll','status_lag','guard858','partial32','completed_A5'):
            size=32 if self.variant=='partial32' else SPAN
            u.mem_write(BASE+0x40,(b'\xa5' if self.variant=='completed_A5' else b'\xff')*size)
        if self.variant=='guard858':u.mem_write(BASE+0x858,b'\x11')
        if self.variant in ('complete_before_poll','guard858','completed_A5','ignored_command'):self.pending=False

    def read(self,u,t,address,n,value,ctx):
        special=self.in_scout and address==0x17800014 and self.word(DIAG+OFF['stage'])==730
        if special and self.pending_at_poll is None:self.pending_at_poll=self.pending
        if special and self.variant in ('status_lag','after_poll','during_copy','after_stop','partial32'):
            self.put(address,0x8000);self.trace.append(('R',address,0x8000,730,self.us))
            self.advance(self.access_us);self.edge();return
        super().read(u,t,address,n,value,ctx)

    def source_read(self,u,t,address,n,value,ctx):
        if self.in_scout and self.submitted and self.variant=='during_copy' and address==BASE+0x40+32:
            assert not self.dma_during;self.dma_during=True
            u.mem_write(BASE+0x40,b'\xff'*SPAN)
        super().source_read(u,t,address,n,value,ctx)


def check_observation(m,name,result,fs):
    d=m.nd();h=m.record(0);raw=bytes(m.u.mem_read(BASE+0x4000,4096));obs=raw[0x700:0xf18]
    assert m.cmds==1 and m.control()['admitted']==1 and h['crc_valid']
    assert m.mmio_after_failure==m.slot_stores_after_submit==0
    assert sorted(m.snapshot_reads)==list(range(4096))
    assert d['measured']&REQ==REQ and h['observation_present']==1
    changed=[i for i,b in enumerate(obs) if b!=0xa5]
    assert d['changed_first']==(changed[0] if changed else 0xffffffff)
    assert d['changed_last']==(changed[-1] if changed else 0xffffffff)
    assert m.word(DIAG+OFF['page']+28)==len(changed)
    assert m.word(DIAG+OFF['page']+12)==zlib.crc32(obs)
    assert d['data_all_ff']==int(obs[:2048]==b'\xff'*2048) and d['meta_all_ff']==int(obs[2048:]==b'\xff'*24)
    if result:
        assert d['poison']==d['quarantined']==1 and d['retired']==0
        assert h['outcome']==3 and h['attempt_nd_result']==result and h['content']==h['hint_bits']==0
    if result==15:
        assert m.control()['state']==5 and d['fresh_seen']==0 and m.word(DIAG+OFF['page']+8) in (0,4)
    if name in ('complete_before_poll','status_lag','after_poll','guard858'):assert obs==b'\xff'*SPAN
    if name=='partial32':assert obs==b'\xff'*32+b'\xa5'*(SPAN-32)
    if name in ('ignored_command','completed_A5','after_stop'):assert obs==b'\xa5'*SPAN
    if name=='during_copy':assert obs==b'\xa5'*32+b'\xff'*(SPAN-32) and m.dma_during
    if name=='guard858':assert d['canary_after']==1 and d['reason']==15
    if name=='after_stop':m.u.mem_write(BASE+0x40,b'\xff'*SPAN)
    before=m.attempts
    assert run(m,'scout_record_valid',0)==1
    assert m.scout()==0 and m.records_bytes()[:4096]==raw and m.attempts==before
    if result:assert m.scout(index=1)==5 and m.attempts==before and m.cmds==1
    (HERE/f'build-shell/freshness-a64-{fs}-{name}.nsr4').write_bytes(raw)
    CASES.append(dict(test=name,fs=fs,result=result,pending_at_poll=m.pending_at_poll,changed=len(changed),
        first=d['changed_first'],last=d['changed_last'],record_crc=h['record_crc32'],source_loads=4096,
        R6_to_poll1_instructions=m.gap_end-m.gap_start,gap_calls=m.gap_calls,gap_events=m.gap_events))


def eligibility_checks(fs):
    # Stop actual execution at the eligible callsite; every counterexample starts
    # from that same state. Restore stack as well as CPU/arena/BSS between calls.
    m=FreshReader(fs=fs);m.pause=True;m.in_page=m.in_scout=True
    m.reset_regs()
    for i,v in enumerate((0x12345678,0,1)):m.u.reg_write(REGS[i],v)
    m.u.emu_start(elf.addr('scout_request'),STOP,count=80000000)
    assert m.paused and m.word(DIAG+OFF['reason'])==15
    cpu=m.u.context_save()
    ranges=[(BASE,65536),(elf.addr('__stack_bottom'),0x4000),
            (elf.addr('__bss_start'),elf.addr('__bss_end')-elf.addr('__bss_start'))]
    saved=[(start,bytes(m.u.mem_read(start,size))) for start,size in ranges]
    extra='fault_value far elr generation clock_hz'.split()
    private='last_stage last_address last_op last_value submit request_cursor generation'.split()
    expressions=['offsetof(struct nand_diagnostics,'+n+')' for n in extra]+[
        'offsetof(struct nand_private,'+n+')' for n in private]
    layout=target_layout('#include <stddef.h>\n#include "scout.h"\nconst uint32_t layout[] __attribute__((section(".layout")))={'+','.join(expressions)+'};\n',HERE/'build-shell/freshness-layout.c')
    do={**OFF,**RAW,**dict(zip(extra,layout))};pr={**PRIV,**dict(zip(private,layout[len(extra):]))}
    cases=[]
    def add(name,address,value):cases.append((name,[(address,value)],None))
    for n,v in dict(poison=0,reason=14,quarantined=0,retired=1,active=1,stage=729,fresh_seen=1,
        profile=1,raw_attempt=0,prefill=0,status_samples=0,pre_status=0,fault_address=1,fault_operation=1,
        fault_value=1,esr=1,far=1,elr=1,reads=0,raw_nonce=2,generation=2,clock_hz=1000 if not fs else 8000,
        raw_init_generation=2,raw_config_generation=2).items():add('nd.'+n,DIAG+do[n],v)
    for bit in (64,128,512,2048):add('missing-measured-'+str(bit),DIAG+OFF['measured'],m.word(DIAG+OFF['measured'])&~bit)
    add('already-observed',DIAG+OFF['measured'],m.word(DIAG+OFF['measured'])|1)
    for n,v in (('status',0xc002),('status',0xffffffff),('complete_polls',0),('flags',8),('row',0)):
        po={'status':4,'flags':8,'complete_polls':24,'row':0}[n];add('page.'+n+str(v),DIAG+OFF['page']+po,v)
    for n in ('raw_r_attempted','raw_r_issued'):
        for bit in range(6):add(n+str(bit),DIAG+RAW[n],63^(1<<bit))
    for i in range(6):add('operand'+str(i),DIAG+RAW['raw_r']+4*i,m.word(DIAG+RAW['raw_r']+4*i)^1)
    for n,v in dict(owner=0,scout_running=0,scout_slot=1,scout_nonce=2,scout_index=1,generation=2,
        last_stage=729,last_address=0x17800018,last_op=2,last_value=0,submit=0,request_cursor=5).items():add('ns.'+n,BASE+0x2800+pr[n],v)
    # NSC/NSR normative fixed offsets; all keys plus publication/admission state.
    for off,v in ((12,1),(16,2),(20,2),(24,2),(32,2),(36,2),(40,1),(48,0),(48,5),(56,0),(60,1),(64,1),(72,12),(104,9),(112,1)):
        add('control.'+hex(off),CONTROL+off,v)
    for off,v in ((0,0),(4,2),(8,4095),(12,0),(12,2),(16,2),(20,9),(20,1),(24,0),(28,2),(32,2)):
        add('header.'+hex(off)+str(v),BASE+0x4000+off,v)
    for address,name in ((elf.addr('probe_fault'),'probe-active'),(elf.addr('probe_fault')+4,'probe-faulted'),(elf.addr('probe_fault')+8,'probe-esr'),(elf.addr('probe_fault')+16,'probe-far'),(elf.addr('probe_fault')+24,'probe-elr'),(HELD,'cdc-lease')):add(name,address,1)
    add('probe-not-ready',elf.addr('probe_ready'),0)
    add('usb-config',elf.addr('usb')+CFG,0)
    add('usb-speed',elf.addr('usb')+SPEED,fs)
    for n in ('init_generation','generation'):add('nf.'+n,NF+NFO[n],2)
    cases += [('session-disconnected',[], 'session'),('cpu-context',[], 'context')]
    attempts=m.attempts;checks=[]
    def restore():
        for start,data in saved:m.u.mem_write(start,data)
        m.u.context_restore(cpu);m.link=1;m.context_override={};m.snapshot_reads=[]
    def gate(address=BASE+0x40,size=SPAN):
        fault=bytes(m.u.mem_read(elf.addr('probe_fault'),32))
        m.reset_regs();m.u.mem_write(elf.addr('probe_fault'),fault)
        m.u.reg_write(REGS[0],address);m.u.reg_write(REGS[1],size)
        m.u.emu_start(elf.addr('scout_freshness_observable'),STOP,count=80000000)
        assert m.u.reg_read(a.UC_ARM64_REG_PC)==STOP
        return m.u.reg_read(REGS[0])
    restore();assert gate()==1
    for name,changes,kind in cases:
        restore()
        for address,value in changes:m.put(address,value)
        if kind=='session':m.link=0
        if kind=='context':m.context_override['x9, sctlr_el3']=0x1001
        arena=bytes(m.u.mem_read(BASE,65536))
        assert gate()==0,(fs,name)
        assert m.attempts==attempts and not m.snapshot_reads and bytes(m.u.mem_read(BASE,65536))==arena,name
        checks.append(name)
    for address,size in ((BASE,SPAN),(BASE+0x44,SPAN),(BASE+0x40,SPAN-1),(BASE+0x40,SPAN+1)):
        restore();assert gate(address,size)==0;checks.append(f'source-{address:x}-{size}')
    restore()
    m.u.emu_start(m.u.reg_read(a.UC_ARM64_REG_PC),STOP,count=80000000)
    assert m.u.reg_read(a.UC_ARM64_REG_PC)==STOP and m.word(DIAG+OFF['reason'])==15
    assert len(m.snapshot_reads)==4096 and m.record(0)['observation_present']==1
    return dict(fs=fs,checks=checks,eligible_positive=True,ram_only=True)


def late_exclusions(fs):
    rows=[]
    for kind in ('session','context','owner','probe','init','config','speed'):
        m=FreshReader(fs=fs);m.pause=True;m.in_page=m.in_scout=True;m.reset_regs()
        for i,v in enumerate((0x12345678,0,1)):m.u.reg_write(REGS[i],v)
        m.u.emu_start(elf.addr('scout_request'),STOP,count=80000000)
        assert m.paused and m.nd()['reason']==15
        if kind=='session':m.link=0
        if kind=='context':m.context_override['x9, sctlr_el3']=0x1001
        if kind=='owner':m.put(HELD,1)
        if kind=='probe':m.put(elf.addr('probe_fault')+4,1)
        if kind=='init':m.put(NF+NFO['init_generation'],2)
        if kind=='config':m.put(NF+NFO['generation'],2)
        if kind=='speed':m.put(elf.addr('usb')+SPEED,fs)
        before=m.attempts
        m.u.emu_start(m.u.reg_read(a.UC_ARM64_REG_PC),STOP,count=80000000)
        assert m.u.reg_read(a.UC_ARM64_REG_PC)==STOP and m.u.reg_read(REGS[0])==15
        assert m.attempts==before and not m.snapshot_reads and not m.nd()['measured']&0x43f
        assert m.nd()['reason']==15 and m.nd()['retired']==0 and m.nd()['quarantined']==1
        h=m.record(0)
        if kind=='context':assert h['commit']==1 and m.control()['published']==0
        else:assert h['crc_valid'] and h['observation_present']==0 and h['outcome']==3
        raw=bytes(m.u.mem_read(BASE+0x4000,4096))
        (HERE/f'build-shell/freshness-a64-{fs}-late-{kind}.nsr4').write_bytes(raw)
        rows.append(dict(fs=fs,kind=kind,commit=h['commit'],first_reason=15,source_loads=0))
    return rows


def main():
    variants=('normal_busy','complete_before_poll','status_lag','after_poll','during_copy','after_stop',
              'ignored_command','partial32','guard858','completed_A5','fresh_error')
    gates=[];faults=[];late=[]
    for fs in (0,1):
        for name in variants:
            m=FreshReader(name,fs);result=m.scout()
            assert result==(0 if name=='normal_busy' else 14 if name=='fresh_error' else 15),(name,result,m.nd())
            check_observation(m,name,result,fs)
        gates.append(eligibility_checks(fs));late.extend(late_exclusions(fs))
        # Check both scalar boundaries and every other admitted first-attempt
        # access under immediate COMPLETE, with precise trap/ERET on faults.
        for field,result in (('fail_at',8),('session_at',7),('context_at',6),('ownership_at',22),('clock_at',12)):
            for index in range(1,34):
                m=FreshReader(fs=fs);setattr(m,field,index)
                assert m.scout()==result,(fs,field,index,m.nd())
                assert not m.snapshot_reads and not m.nd()['measured']&0x43f
                assert m.attempts==index and m.mmio_after_failure==m.slot_stores_after_submit==0
                assert m.control()['admitted']==1
                attempted=m.word(DIAG+RAW['raw_r_attempted']);issued=m.word(DIAG+RAW['raw_r_issued'])
                if index==32:assert (attempted,issued)==(63,31 if field=='fail_at' else 63)
                if index==33:assert (attempted,issued)==(63,63)
                faults.append(dict(fs=fs,field=field,index=index,result=result,stage=m.nd()['stage'],r_attempted=attempted,r_issued=issued))
        print(f'PASS freshness speed={fs}: interval countermodels, pure eligibility and 165 fault/session/context/ownership/clock stops',flush=True)
    result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),cases=CASES,
        eligibility=gates,exclusions=faults,late_exclusions=late,source_each_byte_once=True,no_poststop_mmio=True,no_source_stores=True,
        immutable_replay=True,no_next_read=True)
    (HERE/'build-shell/nand-freshness-a64.json').write_text(json.dumps(result,indent=2)+'\n')
    print(f'PASS linked freshness: {len(CASES)} timing cases; {sum(len(g["checks"]) for g in gates)} eligibility negatives; {len(faults)} fault boundaries')

if __name__=='__main__':main()
