#!/usr/bin/env python3
"""Linked NF B/D/E/F execution with synthetic registers/status/SOF, not hardware.
The independent pE stock write model supplies the expected transcript, minus
its explicitly omitted clock cycle. Guards/probes/abort ERET are ELF code.
"""
import hashlib
import importlib.util
import json
from test_nf_init_a64 import NFMachine, HERE, elf, NF, SIZE, VALUES, LATCHES

spec=importlib.util.spec_from_file_location('pe_port',HERE/'evidence/shell-rev30/pe-port_model.py')
pe=importlib.util.module_from_spec(spec); spec.loader.exec_module(pe)
INITIAL={0x17800410:0xa0000000,0x1780043c:0x5a000003,0x1780042c:0xa5000700}
WAIT=[300,305,421,500,505]
RECORDS=[]


class ConfigMachine(NFMachine):
    def __init__(self,fs=0,init=True):
        self.config=False
        super().__init__(fs=fs)
        if init:
            assert self.call()==0 and self.diag()['state']==2
        self.config=True; self.trace=[]; self.attempts=0; self.spins=[]
        self.cls=1; self.features=[0x003f0018]*2
        self.busy=[0]*5; self.seen=[0]*5
        self.terminal=[0xabc00002,0x8000,0x01030300,0xabc00002,0x8000]
        self.context_at=0
        for address,value in INITIAL.items(): self.put(address,value)

    def read(self,u,t,address,n,value,_):
        if not self.config: return super().read(u,t,address,n,value,_)
        assert n==4
        stage=self.word(NF+16)
        if stage in (101,102,103): result={101:7,102:0,103:0x200}[stage]
        elif 110<=stage<=117: result=self.cls<<30 if stage==111 else VALUES[stage-110]
        elif stage in (224,225): result=self.features[stage-224]
        elif stage in WAIT:
            i=WAIT.index(stage); busy=0x02030300 if i==2 else 0xabc00001 if i in (0,3) else 0
            result=busy if self.seen[i]<self.busy[i] else self.terminal[i]
            self.seen[i]+=1
        else: result=self.word(address)
        result=self.override.get(stage,result)
        self.put(address,result); self.trace.append(('R',address,result,stage,self.us))
        self.edge()

    def write(self,u,t,address,n,value,_):
        if not self.config: return super().write(u,t,address,n,value,_)
        assert n==4 and 0x17800000<=address<0x17802100 and address not in [0x17800400,0x17800404]
        self.trace.append(('W',address,value,self.word(NF+16),self.us)); self.edge()

    def edge(self):
        if self.attempts==self.session_at: self.link=0
        if self.attempts==self.context_at: self.context_override['x9, sctlr_el3']=0x1001

    def configure(self,idle=1): return self.call('nf_configure_run',idle)

    def expected(self):
        # pE models the stock clock cycle and nine-store prefix. This rev keeps
        # clocks on, skips C01..C04, and implements late PHY clear as success.
        feature=(self.features[0]&(1<<17))|(self.features[1]&(1<<16))
        return [(a,v) for a,v in pe.expected(dict(irq_registered=False,initial=INITIAL,
            class_bits=self.cls,features=feature))[9:] if a!=pe.GATE]

    def verify_success(self):
        d=self.diag(); writes=[(r[1],r[2]) for r in self.trace if r[0]=='W']
        assert writes==self.expected(),(writes,self.expected())
        assert d['state']==4 and d['completed']==31 and d['stage']==580
        assert d['init_state']==2 and d['operation']==2 and d['init_generation']==9
        assert d['issued']==len(writes) and d['store_attempts']==len(writes)
        assert d['transfer0']==d['transfer1']==0 and d['count']==len(self.trace)<=176
        assert [r[1] for r in self.trace if 110<=r[3]<=117]==LATCHES
        # Eight fresh latches precede B; latch-era +1008 is recorded before E02.
        assert next(r for r in self.trace if r[3]==117)[2]==2
        assert next(r for r in self.trace if r[3]==402)[2]==0
        first=next(i for i,r in enumerate(self.trace) if r[3]==401)
        assert self.trace[first+1][0:4]==('R',0x17801034,0x30707,420)
        for stage in WAIT:
            times=[r[4] for r in self.trace if r[3]==stage]
            assert all(b-a>=100000 for a,b in zip(times,times[1:]))
        return d


def record(test,m,**kw):
    d=m.diag()
    if d['operation']==2:
        for stage,field in zip(WAIT,['D_admit','D_complete','phy_last','F_admit','F_complete']):
            observed=[r[2] for r in m.trace if r[0]=='R' and r[3]==stage]
            if observed: assert d[field]==observed[-1],(test,stage,d[field],observed[-1])
    RECORDS.append(dict(test=test,**kw,diag=d,trace=m.trace))


def main():
    for fs in (0,1):
        m=ConfigMachine(fs); assert m.configure()==0; d=m.verify_success()
        assert d['count']==68 and d['issued']==41
        old=bytes(m.u.mem_read(NF,SIZE)); assert m.configure()==2 and m.attempts==68
        assert bytes(m.u.mem_read(NF,SIZE))==old
        record('success-and-repeat',m,fs=fs)
    for cls in range(4):
        for feature in range(4):
            m=ConfigMachine(); m.cls=cls
            m.features=[((feature&1)<<17)|((feature&2)<<15)]*2
            assert m.configure()==0; m.verify_success(); record('fresh-class-features',m,cls=cls,feature=feature)
    for features in [(1<<17,0),(0,1<<16)]:
        m=ConfigMachine(); m.features=list(features)
        assert m.configure()==0; m.verify_success(); record('independent-feature-reads',m,features=features)
    m=ConfigMachine(); m.override[203]=0x123400ff; m.override[212]=0x135707ff
    assert m.configure()==0
    assert next(r[2] for r in m.trace if r[0]=='W' and r[3]==203)==0x123400fd
    assert next(r[2] for r in m.trace if r[0]=='W' and r[3]==212)==0x135704ff
    record('fresh-rmw-high-bits',m)
    # All accesses, including EVERY store index, fault at the actual marked
    # scalar instruction and traverse the installed vector/real ERET.
    for index in range(1,69):
        m=ConfigMachine(); m.fail_at=index
        assert m.configure()==5 and m.attempts==index and len(m.trace)==index-1
        d=m.diag(); write=d['fault_operation']==2
        assert d['state']==3 and d['fault_stage']==d['stage'] and d['far']==d['fault_address']
        assert d['esr']==0x96000010|(64 if write else 0)
        assert d['elr']==elf.addr('probe_write_insn' if write else 'probe_read_insn')
        assert d['store_attempts']==d['issued']+int(write)
        old=bytes(m.u.mem_read(NF,SIZE)); assert m.configure()==2 and m.attempts==index
        assert bytes(m.u.mem_read(NF,SIZE))==old
        record('precise-abort',m,index=index,store=write)
    for index in [1,3,11,18,35,41,42,43,61,62,67,68]:
        m=ConfigMachine(); m.session_at=index
        assert m.configure()==4 and m.attempts==index and m.diag()['state']==3
        m.link=1; assert m.configure()==2 and m.attempts==index
        record('session-loss-and-reconnect',m,index=index)
    for index in [1,3,11,18,35,41,42,43,61,62,67]:
        m=ConfigMachine(); m.context_at=index
        assert m.configure()==3 and m.attempts==index and m.diag()['state']==3
        record('fresh-context-loss',m,index=index)
    for fs in (0,1):
        for which in range(5):
            m=ConfigMachine(fs); m.busy[which]=3
            assert m.configure()==0; m.verify_success(); assert m.seen[which]==4
            record('busy-then-success',m,fs=fs,wait=which)
            m=ConfigMachine(fs); m.busy[which]=0xffffffff; m.spin_us=130
            assert m.configure()==9 and m.diag()['stage']==WAIT[which] and m.seen[which]<=50
            assert m.diag()['state']==3 and m.diag()['count']<=176
            times=[r[4] for r in m.trace if r[3]==WAIT[which]]
            assert all(b-a>=100000 for a,b in zip(times,times[1:]))
            record('bounded-wait-timeout',m,fs=fs,wait=which)
    for which in (1,4):
        for value in [0x4000,0xc000,0xffffffff]:
            m=ConfigMachine(); m.terminal[which]=value
            assert m.configure()==15 and m.diag()['stage']==WAIT[which]
            assert m.diag()['completed']==(3 if which==1 else 15)
            record('completion-error-priority',m,wait=which,value=value)
    for which in (0,2,3):
        m=ConfigMachine(); m.terminal[which]=0xffffffff
        assert m.configure()==8 and m.diag()['stage']==WAIT[which]
        record('all-ones-poll',m,wait=which)
    m=ConfigMachine(); m.busy=[40,40,40,0,0]; m.spin_us=130
    assert m.configure()==9 and m.diag()['stage']==421
    assert 80000<=m.diag()['elapsed']<=80002 and m.diag()['count']<=176
    record('whole-command-deadline',m)
    for stage in [101,102,103,110,111,112,113,114,115,116,117,201,202,203,204,205,207,211,212,224,225]:
        m=ConfigMachine(); m.override[stage]=0xffffffff
        assert m.configure() in (8,12) and m.diag()['state']==3
        record('all-ones-preflight-latch-rmw-feature',m,stage=stage)
    for stage,value in [(101,3),(102,1),(103,0),(110,0),(112,0x80),(113,0),(114,0x01000600)]:
        m=ConfigMachine(); m.override[stage]=value
        assert m.configure() in (6,12) and not any(r[0]=='W' for r in m.trace)
        record('invalid-fresh-precondition',m,stage=stage,value=value)
    m=ConfigMachine(init=False); assert m.configure()==14 and not m.trace
    m.put(NF+8,2); m.put(NF+96,1)  # public record alone cannot establish this boot's init
    assert m.configure()==14 and not m.trace; record('no-init-refusal',m)
    m=ConfigMachine(); assert m.configure(idle=0)==1 and not m.trace
    assert m.configure()==0; m.verify_success(); record('busy-refusal-does-not-consume',m)
    for operand,value in [('x9, currentel',4),('x9, sctlr_el3',0x1001),('x9, sctlr_el3',0x1004),
                          ('x9, scr_el3',1<<19),('x9, spsel',0),('x9, daif',0),('x10, vbar_el3',0)]:
        m=ConfigMachine(); m.context_override[operand]=value
        assert m.configure()==3 and not m.trace and m.diag()['operation']==1
        record('context-refusal',m,operand=operand)
    m=ConfigMachine(); m.frozen=True
    assert m.configure()==10 and not any(r[0]=='W' for r in m.trace)
    record('frozen-clock-before-stores',m)
    result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),
                pe_model_sha256=hashlib.sha256((HERE/'evidence/shell-rev30/pe-port_model.py').read_bytes()).hexdigest(),
                records=RECORDS,stores_max=41,sample_capacity=176,scalar_width=4,
                omitted_clock_cycle=True,transfer_stores=0,irq_stores=0)
    (HERE/'build-shell/nf-configure-a64.json').write_text(json.dumps(result,indent=2)+'\n')
    print(f'PASS linked NF configure: {len(RECORDS)} scenarios; pE-model exact B/D/E/F; '
          '68 real scalar aborts including every41 store; fresh branch/RMW; bounded waits; no C/IRQ/transfer stores')


if __name__=='__main__': main()
