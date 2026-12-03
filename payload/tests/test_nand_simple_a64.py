#!/usr/bin/env python3
"""Rev36 actual ELF: MAIN-style bit14/15 scout wait and measured endpoint witness.
MMIO/USB/SOF/DMA are synthetic; instruction distance is not hardware latency.
"""
import hashlib,json,struct,zlib
from test_nand_scout_a64 import ScoutReader,run,CONTROL,HELD,NFO
from test_nand_a64 import BASE,DIAG,OFF,HERE,elf,REGS,a,STOP
from test_nand_raw_a64 import RAW
from test_nf_init_a64 import NF,CFG,SPEED

class SimpleReader(ScoutReader):
    def __init__(self,variant='immediate',fs=0):
        self.variant=variant;self.gap_start=self.gap_end=None;self.gap_calls=[];self.saw_poll=False
        self.pending_at_poll=None;self.copied_during=False;self.scout_context_calls=[]
        super().__init__(fs)
        self.names={elf.addr(n):n for n in ('nand_watch','scout_guard','nand_context','probe_context_ready',
            'shell_storage_poll','usb_tick','shell_tick','perf_clock','probe_load32')}
        self.busy_count=0 if variant!='busy' else 3
        if variant in ('time_cap','count_cap'):self.never=True
        if variant=='time_cap':self.access_us=2000
        if variant=='ecc':self.terminal_status=0xc002
        if variant=='command':self.terminal_status=0xc000
        if variant=='ones':self.terminal_status=0xffffffff
        if variant=='bit1_busy':self.busy_count=1

    def code(self,u,pc,n,ctx):
        if self.in_scout:
            if pc in (elf.addr('scout_guard'),elf.addr('nand_context'),elf.addr('probe_context_ready')):
                assert self.control()['state']!=1,'context/ownership guard after admission'
                self.scout_context_calls.append(self.names[pc])
            if pc==elf.addr('probe_write_insn') and u.reg_read(REGS[0])==0x17800000:self.gap_start=self.instructions
            if self.gap_start is not None and self.gap_end is None:
                if pc in self.names:self.gap_calls.append(self.names[pc])
                if pc==elf.addr('probe_read_insn') and u.reg_read(REGS[0])==0x17800014:
                    self.gap_end=self.instructions
                    assert self.word(DIAG+RAW['raw_r_attempted'])==63 and self.word(DIAG+RAW['raw_r_issued'])==31
            if self.submitted and pc in self.names:
                assert self.names[pc] in ('probe_load32','perf_clock'),self.names[pc]
            if pc==elf.addr('snapshot') and self.variant=='after_poll':u.mem_write(BASE+0x40,b'\xff'*2072)
        super().code(u,pc,n,ctx)

    def write(self,u,t,address,n,value,ctx):
        super().write(u,t,address,n,value,ctx)
        if not self.in_scout or address!=0x17800000:return
        if self.variant in ('status_lag','partial32','interior_a5','first_a5','last_a5','guard858','all_a5','ignored'):
            data=bytearray(b'\xff'*2072)
            if self.variant in ('all_a5','ignored'):data[:]=b'\xa5'*2072
            if self.variant=='partial32':data[32:]=b'\xa5'*(2072-32)
            if self.variant in ('interior_a5','first_a5','last_a5'):data[{'interior_a5':100,'first_a5':0,'last_a5':2071}[self.variant]]=0xa5
            u.mem_write(BASE+0x40,bytes(data))
            if self.variant=='guard858':u.mem_write(BASE+0x858,b'\x11')
        if self.variant in ('all_a5','ignored'):self.pending=False
        if self.variant=='count_cap':self.clock_stop=True

    def read(self,u,t,address,n,value,ctx):
        poll=self.in_scout and self.submitted and address==0x17800014
        if poll and self.pending_at_poll is None:self.pending_at_poll=self.pending
        if poll and self.variant in ('status_lag','partial32','interior_a5','first_a5','last_a5','guard858','after_poll','during_copy','after_stop'):
            self.put(address,0x8000);self.trace.append(('R',address,0x8000,730,self.us));self.advance(self.access_us);self.edge();return
        if poll and self.variant=='bit1_busy' and not self.saw_poll:
            self.saw_poll=True;self.polls_left=0
            self.put(address,2);self.trace.append(('R',address,2,730,self.us));self.advance(self.access_us);self.edge();return
        if poll and self.variant=='late_complete':self.advance(6000000)
        super().read(u,t,address,n,value,ctx)
        if poll:self.trace[-1]=self.trace[-1][:3]+(730,)+self.trace[-1][4:]

    def source_read(self,u,t,address,n,value,ctx):
        if self.in_scout and self.submitted and self.variant=='during_copy' and address==BASE+0x40+32:
            assert not self.copied_during;self.copied_during=True;u.mem_write(BASE+0x40,b'\xff'*2072)
        super().source_read(u,t,address,n,value,ctx)


def check(m,variant,expected,fs):
    result=m.scout();assert result==expected and result!=15,(variant,result,m.nd())
    h=m.record(0);d=m.nd();raw=bytes(m.u.mem_read(BASE+0x4000,4096));before=m.attempts
    assert h['crc_valid'] and run(m,'scout_record_valid',0)==1
    assert all(d[n]==0 for n in ('pre_status','first_status','prior_status','transitions','status_samples','fresh_seen'))
    assert d['measured']&0x240==0 and m.word(DIAG+OFF['page']+8)&8==0
    assert h['raw_r_attempted']==h['raw_r_issued']==63 and m.cmds==1
    r6=next(i for i,t in enumerate(m.trace) if t[:2]==('W',0x17800000))
    assert all(i>r6 for i,t in enumerate(m.trace) if t[:2]==('R',0x17800014))
    assert m.gap_calls==['probe_load32'] and m.gap_end-m.gap_start<32,(m.gap_end-m.gap_start,m.gap_calls)
    if h['observation_present']:
        assert sorted(m.snapshot_reads)==list(range(4096))
        obs=raw[0x700:0xf18];changed=[i for i,b in enumerate(obs) if b!=0xa5]
        assert m.word(DIAG+OFF['page']+28)==len(changed) and m.word(DIAG+OFF['page']+12)==zlib.crc32(obs)
        assert d['changed_first']==(changed[0] if changed else 0xffffffff) and d['changed_last']==(changed[-1] if changed else 0xffffffff)
    else:assert not m.snapshot_reads
    if expected:
        assert h['outcome']==3 and h['content']==h['hint_bits']==0 and d['retired']==0 and d['quarantined']==1
        if variant=='time_cap':assert 2490<=m.word(DIAG+OFF['page']+24)<=2501
        if variant=='count_cap':assert m.word(DIAG+OFF['page']+24)==100000
    else:
        assert h['outcome']==(2 if variant=='interior_a5' else 1) and d['retired']==1
        assert d['changed_first']==0 and d['changed_last']==2071
        if variant=='interior_a5':assert m.word(DIAG+OFF['page']+28)==2071 and h['content']==2
    if variant=='after_stop':m.u.mem_write(BASE+0x40,b'\xff'*2072)
    assert m.scout()==0 and m.attempts==before and bytes(m.u.mem_read(BASE+0x4000,4096))==raw
    if expected:assert m.scout(index=1)==5 and m.attempts==before and m.cmds==1
    (HERE/f'build-shell/simple-a64-{fs}-{variant}.nsr4').write_bytes(raw)
    return dict(variant=variant,fs=fs,result=result,outcome=h['outcome'],polls=d['page'][6],pending_at_poll=m.pending_at_poll,
        source_loads=4096 if h['observation_present'] else 0,instructions_R6_to_poll1=m.gap_end-m.gap_start,gap_calls=m.gap_calls)


def main():
    cases=[];admissions=[];boundary=[]
    variants={'immediate':0,'busy':0,'status_lag':0,'after_poll':0,'during_copy':17,'after_stop':17,
        'partial32':17,'interior_a5':0,'first_a5':17,'last_a5':17,'all_a5':17,'ignored':17,'guard858':16,
        'ecc':14,'command':13,'ones':14,'time_cap':11,'count_cap':11,'bit1_busy':0,'late_complete':0}
    for fs in (0,1):
        for variant,expected in variants.items():cases.append(check(SimpleReader(variant,fs),variant,expected,fs))
        for kind,code in (('session',1),('context',6),('owner',1),('config-generation',2),('usb-config',1),('configured',2),('probe-ready',6)):
            m=SimpleReader(fs=fs)
            if kind=='session':m.link=0
            if kind=='context':m.context_override['x9, sctlr_el3']=0x1001
            if kind=='owner':m.put(HELD,1)
            if kind=='config-generation':m.put(NF+NFO['generation'],0)
            if kind=='usb-config':m.put(elf.addr('usb')+CFG,0)
            if kind=='configured':m.put(NF+8,3)
            if kind=='probe-ready':m.put(elf.addr('probe_ready'),0)
            assert m.scout()==code and m.attempts==0 and m.control()['admitted']==0
            admissions.append(dict(fs=fs,kind='initial-'+kind,result=code))
        for kind,code in (('session',7),('context',6),('owner',22),('init',7),('config',7),('speed',7),('configured',2)):
            m=SimpleReader(fs=fs);assert m.scout()==0;raw=m.records_bytes();before=m.attempts
            if kind=='session':m.link=0
            if kind=='context':m.context_override['x9, sctlr_el3']=0x1001
            if kind=='owner':m.put(HELD,1)
            if kind=='init':m.put(NF+NFO['init_generation'],2)
            if kind=='config':m.put(NF+NFO['generation'],2)
            if kind=='speed':m.put(elf.addr('usb')+SPEED,fs)
            if kind=='configured':m.put(NF+8,3)
            assert m.scout(index=1)==code and m.attempts==before and m.records_bytes()==raw
            assert m.control()['state']==5 and m.control()['admitted']==1
            admissions.append(dict(fs=fs,kind=kind,result=code))
        for field,code in (('session_at',7),('context_at',6),('ownership_at',22)):
            m=SimpleReader(fs=fs);setattr(m,field,1);assert m.scout()==0
            old=m.records_bytes();before=m.attempts
            assert m.scout(index=1)==code and m.attempts==before and m.records_bytes()==old
            admissions.append(dict(fs=fs,kind='inflight-'+field,result=code))
        for index in (30,31,32):
            m=SimpleReader('busy',fs);m.fail_at=index;assert m.scout()==8
            h=m.record(0);d=m.nd()
            assert h['raw_r_attempted']==63 and h['raw_r_issued']==(31 if index==30 else 63)
            assert d['fault_address']==(0x17800000 if index==30 else 0x17800014)
            assert d['page'][6]==index-30 and not m.snapshot_reads
            assert m.mmio_after_failure==m.slot_stores_after_submit==0
            boundary.append(dict(fs=fs,index=index,diag=d,record=h))
        print(f'PASS simple scout speed={fs}: {len(variants)} wait/measurement cases, admission-only losses, both scalar boundaries',flush=True)
    old=json.loads((HERE/'evidence/shell-rev35/nand-path-audit.json').read_text())
    gap=sorted({c['instructions_R6_to_poll1'] for c in cases})
    result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),cases=cases,admission_losses=admissions,
        scalar_boundaries=boundary,old_rev35_gap=old['rev35_instruction_gap'],new_gap=gap,
        no_gap_guards=True,no_prestat_capture=True,no_freshness=True,source_each_byte_once=True,
        observation_extent='first=0,last=2071; interior A5 allowed',deferred_R6_issued_evidence=True)
    (HERE/'build-shell/nand-simple-a64.json').write_text(json.dumps(result,indent=2)+'\n')
    print(f'PASS linked simple scout: {len(cases)} cases; {len(admissions)} admission losses; R6->poll1 {gap} instructions vs rev35 3676')

if __name__=='__main__':main()
