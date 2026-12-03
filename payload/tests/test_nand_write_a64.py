#!/usr/bin/env python3
"""Linked rev42 physical PROGRAM/ERASE on synthetic NF/SOF/cache maintenance.
Real scalar probes and abort/ERET execute. No live device or physical timing claim.
"""
import hashlib,json,struct
from test_nand_a64 import Reader,HERE,elf,BASE,DIAG,OFF,REGS,STOP,a
from test_nf_init_a64 import md
from test_nand_scout_a64 import run

IMAGE=bytes((i*37+19)&255 for i in range(2072))
SRC=BASE+0x37e0
RESULT=BASE+0xe000

class Writer(Reader):
    def __init__(self,fs=0):
        self.mutating=False
        super().__init__(fs)
        assert self.page(0,0)==0
        self.in_page=False;self.failed=False;self.submitted=False
        self.trace=[];self.attempts=0;self.cleans=[];self.clean_data=None
        self.admit_busy=0;self.complete_busy=0;self.terminal=0x8000;self.never_write=False
        self.pending_write=False;self.write_gate=0x24680000;self.operation=None
        self.cache_ops={}
        for name in ('nand_array_mutate','clean_input'):
            if name not in elf.symbols:continue
            s=elf.symbols[name]
            for ins in md.disasm(elf.at(s['value'],s['size']),s['value']):
                if ins.mnemonic=='mrs' and 'ctr_el0' in ins.op_str or ins.mnemonic=='dc':
                    self.cache_ops[ins.address]=(ins.mnemonic,ins.op_str)
        self.u.mem_write(SRC,IMAGE)
    def code(self,u,pc,n,ctx):
        if self.mutating and pc in self.cache_ops:
            op,args=self.cache_ops[pc]
            if op=='mrs':u.reg_write(getattr(a,'UC_ARM64_REG_'+args.split(',')[0].upper()),4<<16)
            else:
                assert args.startswith('cvac, '),args
                ptr=u.reg_read(getattr(a,'UC_ARM64_REG_'+args.split(', ')[1].upper()))
                self.cleans.append(ptr)
                self.clean_data=bytes(u.mem_read(BASE+0x40,2072))
                assert self.clean_data==IMAGE and not self.trace
            u.reg_write(a.UC_ARM64_REG_PC,pc+4);return
        super().code(u,pc,n,ctx)
    def read(self,u,t,address,n,value,ctx):
        if not self.mutating:return super().read(u,t,address,n,value,ctx)
        assert n==4
        if address==0x17801000:result=self.write_gate
        elif address==0x17800120:
            result=0xabc00001 if self.admit_busy else 0xabc00002
            self.admit_busy=max(0,self.admit_busy-1)
        else:
            assert address==0x17800014 and self.pending_write
            result=0 if self.complete_busy or self.never_write else self.terminal
            self.complete_busy=max(0,self.complete_busy-1)
        self.put(address,result);self.trace.append(('R',address,result));self.advance(self.access_us)
    def write(self,u,t,address,n,value,ctx):
        if not self.mutating:return super().write(u,t,address,n,value,ctx)
        assert n==4 and address in (0x17801000,0x17800400,0x17800404,0x17800004,0x17800008,0x1780000c,0x17800000)
        if address==0x17801000:self.write_gate=value
        if address==0x17800000:
            assert value in (0x40001000,0x40202100) and not self.pending_write
            self.pending_write=True;self.operation=value
            if value==0x40202100:self.write_gate^=0xa5000000
        self.trace.append(('W',address,value));self.advance(self.access_us)
    def mutate(self,erase=0,row=0):
        self.mutating=True;run(self,'nand_array_mutate',erase,row,SRC,RESULT);self.mutating=False
        r=struct.unpack('<iii6I',self.u.mem_read(RESULT,36))
        return dict(zip(('submit','completion','gate_clear','status','sampled','admission','ap','cp','launched'),r))

def expected(erase,row):
    if erase:return [(0x17800004,row),(0x17800008,0),(0x1780000c,0),(0x17800000,0x40001000)]
    return [(0x17801000,0x24680001),(0x17800400,2),(0x17800404,0x04180400),
        (0x17800004,row),(0x17800008,0x80250040),(0x1780000c,0),(0x17800000,0x40202100),(0x17801000,0x81680000)]

def main():
    cases=[]
    def record(name,m,r,**kw):
        # Busy traces are bounded in the evidence file, with total count retained.
        cases.append(dict(test=name,result=r,**kw,trace=m.trace if len(m.trace)<64 else m.trace[:32]+m.trace[-12:],
                          trace_count=len(m.trace),cache_lines=m.cleans,elapsed_us=m.us))
    for fs in (0,1):
        for erase in (0,1):
            for row in ((0,65472) if erase else (0,63,65472,65535)):
                m=Writer(fs);r=m.mutate(erase,row)
                assert r==dict(submit=0,completion=0,gate_clear=0,status=0x8000,sampled=1,admission=0xabc00002,ap=1,cp=1,launched=1),r
                assert [(v[1],v[2]) for v in m.trace if v[0]=='W']==expected(erase,row)
                assert m.trace[-1]==('R',0x17800014,0x8000)
                assert m.cleans==([] if erase else list(range(BASE+0x40,BASE+0x880,64)))
                if not erase:assert bytes(m.u.mem_read(BASE+0x40,2072))==IMAGE
                assert bytes(m.u.mem_read(BASE,64))==b'\xc3'*64 and bytes(m.u.mem_read(BASE+0x858,4096-0x858))==b'\xc3'*(4096-0x858)
                record('ordered-boundary',m,r,fs=fs,erase=erase,row=row)
            for kind in ('busy','bit14','both','admission-timeout','completion-timeout','frozen-admission','frozen-completion'):
                m=Writer(fs)
                if kind=='busy':m.admit_busy=3;m.complete_busy=4
                if kind=='bit14':m.terminal=0x4000
                if kind=='both':m.terminal=0xc002
                if 'admission' in kind:m.admit_busy=100000
                if 'completion' in kind:m.never_write=True
                if 'timeout' in kind:m.access_us=2000
                if 'frozen' in kind:m.clock_stop=True
                r=m.mutate(erase)
                if 'admission' in kind:
                    assert r['submit']==-7 and not r['launched'] and r['completion']==1 and not r['sampled']
                    assert [(v[1],v[2]) for v in m.trace if v[0]=='W']==([] if erase else [(0x17801000,0x24680001),(0x17801000,0x24680000)])
                    if 'frozen' in kind:assert r['ap']==100000
                else:
                    assert r['submit']==0 and r['launched'] and r['sampled']
                    assert r['completion']==(-7 if 'completion' in kind else -6 if kind in ('bit14','both') else 0)
                    assert r['status']==(0 if 'completion' in kind else m.terminal)
                    assert [(v[1],v[2]) for v in m.trace if v[0]=='W']==expected(erase,0)
                    if 'frozen' in kind:assert r['cp']==100000
                assert not r['gate_clear'];record(kind,m,r,fs=fs,erase=erase)
    for erase in (0,1):
        # Every scalar access in the immediate-success transcript faults through
        # the installed trap; P7 cleanup is separately reported after submit faults.
        for index in range(1,7 if erase else 13):
            m=Writer();m.fail_at=index;r=m.mutate(erase)
            assert -8 in (r['submit'],r['completion'],r['gate_clear']),r
            assert not any(v[0]=='W' and v[1]==0x17800014 for v in m.trace)
            assert sum(v[0]=='W' and v[1]==0x17800000 for v in m.trace)<=1
            record('scalar-fault',m,r,erase=erase,index=index)
    for erase,row in [(0,65536),(1,65536),(1,1),(2,0)]:
        m=Writer();r=m.mutate(erase,row);assert r['submit']==-4 and not m.trace and not m.cleans
        record('bad-argument',m,r,erase=erase,row=row)
    result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),cases=cases)
    (HERE/'build-shell/nand-write-a64.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS linked NAND physical writes:',len(cases),'cases; P0-P7/E1-E4, cache span, guards, scalar aborts, status originals, time/count bounds')

if __name__=='__main__':main()
