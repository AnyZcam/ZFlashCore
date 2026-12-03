#!/usr/bin/env python3
"""Rev38 linked ELF sweep: synthetic NF/SOF/DMA; real scalar traps and RAW24 loop.
Physical retirement after a timeout is not modeled or claimed by these fixtures.
"""
import hashlib,json,zlib
from test_nand_a64 import Reader,HERE,elf,REGS,BASE,DIAG,OFF,a
from test_nand_scout_a64 import run,CRC_FEATURE,CONTROL,PRIV,NS
from unicorn import UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE

class SweepReader(Reader):
    def __init__(self,fs=0):
        self.scanning=False;self.source=[];self.gaps=[];self.gap=None;self.poll_seen=False;self.variant=''
        super().__init__(fs);self.ff=3
        self.pcs={n:elf.addr(n) for n in ('probe_read_insn','probe_write_insn','snapshot','cdc_tx_idle','nand_watch','nand_context','shell_storage_poll')}
        self.u.hook_add(UC_HOOK_MEM_READ,self.source_read,begin=BASE,end=BASE+4095)
        self.u.hook_add(UC_HOOK_MEM_WRITE,self.sealed,begin=BASE+0x4000,end=BASE+0x7fff)
        self.u.hook_add(UC_HOOK_MEM_WRITE,self.sealed,begin=CONTROL,end=CONTROL+127)
    def sealed(self,u,t,address,n,value,_):
        assert not self.scanning,('scan wrote scout state',hex(address))
    def source_read(self,u,t,address,n,value,_):
        if self.scanning and self.submitted:self.source.extend(range(address-BASE,address-BASE+n))
    def code(self,u,pc,n,ctx):
        if pc==CRC_FEATURE:
            u.reg_write(REGS[0],1<<16);u.reg_write(a.UC_ARM64_REG_PC,pc+4);return
        if self.scanning:
            if pc==self.pcs['cdc_tx_idle']:
                u.reg_write(REGS[0],1);u.reg_write(a.UC_ARM64_REG_PC,u.reg_read(REGS[30]));return
            if pc==self.pcs['probe_write_insn'] and u.reg_read(REGS[0])==0x17800000:self.gap=self.instructions
            if self.gap is not None and not self.poll_seen:
                assert pc not in [self.pcs[n] for n in ('nand_watch','nand_context','shell_storage_poll')]
                if pc==self.pcs['probe_read_insn'] and u.reg_read(REGS[0])==0x17800014:
                    self.gaps.append(self.instructions-self.gap);self.poll_seen=True
            if pc==self.pcs['snapshot'] and self.variant=='a5':u.mem_write(BASE+0x40,b'\xa5'*2072)
        super().code(u,pc,n,ctx)
    def write(self,u,t,address,n,value,ctx):
        if self.scanning and address==0x17800000:
            # The unconditional scan issues a new descriptor after a timed-out
            # invocation. Model that next command, without a recovery store.
            self.pending=False
        super().write(u,t,address,n,value,ctx)
    def schedule(self,b,mixed):
        self.ff=3;self.never=False;self.guard=0;self.dma_bytes=2072;self.fail_at=0;self.clock_stop=False
        self.override={};self.terminal_status=0x8000;self.access_us=1;self.variant=''
        if not mixed:return
        if b in (0,10,11,511,1023):self.ff=0
        if 20<=b<32:self.terminal_status=0xc002 if b&1 else 0xc000
        if b==32:self.never=True;self.access_us=2000
        if b==33:self.guard=2
        if b==34:self.dma_bytes=1000
        if b==35:self.fail_at=self.attempts+1
        if b==36:self.clock_stop=True
        if b==37:self.override={600:0xffffffff}
        if b==38:self.variant='a5'
        if b==39:
            for k,v in (('quarantined',1),('poison',1),('reason',22)):self.put(DIAG+OFF[k],v)
    def step(self):
        self.in_page=True;self.failed=self.submitted=False;self.source=[];self.gap=None;self.poll_seen=False
        n=run(self,'nand_step',BASE+0xe000,1024)
        self.in_page=False
        line=bytes(self.u.mem_read(BASE+0xe000,n)).decode()
        if line.startswith('SCAN_REC '):
            if self.nd()['measured']&4:assert sorted(self.source)==list(range(4096))
            else:assert not self.source
        return line

def domain(fs,mixed):
    m=SweepReader(fs);m.scanning=True
    before=bytes(m.u.mem_read(CONTROL,128));sealed=bytes(m.u.mem_read(BASE+0x4000,0x4000))
    assert run(m,'nand_scan_start',0x12345678,1)==0
    assert run(m,'nand_scan_start',0x87654321,1)==1
    lines=[];rec=0
    while m.word(NS+PRIV['job_state']):
        phase=m.word(BASE+0x1008);b=m.word(BASE+0x100c)
        if not phase:
            assert b==rec;m.schedule(b,mixed)
            run(m,'nand_cancel_job');assert m.word(NS+PRIV['job_state'])==17
        line=m.step()
        if line:
            lines.append(line)
            if line.startswith('SCAN_REC '):
                assert f'b={rec} ' in line;rec+=1
                if rec%128==0:print('linked sweep',fs,mixed,rec,flush=True)
        assert len(lines)<2000
    assert rec==1024 and m.row==0xffc0 and set(m.gaps)=={20}
    assert before==bytes(m.u.mem_read(CONTROL,128)) and sealed==bytes(m.u.mem_read(BASE+0x4000,0x4000))
    writes=[(t[1],t[2]) for t in m.trace if t[0]=='W']
    assert sum(a==0x1780042c for a,v in writes)==2 and sum(a==0x1780100c for a,v in writes)==1
    rows=[v for a,v in writes if a==0x17800004]
    assert rows==[b<<6 for b in range(1024) if not (mixed and b in (35,36,37))]
    text=''.join(lines);assert 'SCAN_ABORT' not in text and 'diagnostic_only' not in text
    (HERE/f'build-shell/sweep-a64-{fs}-{mixed}.txt').write_text(text)
    from scan_decode import decode
    result=decode(text);assert result['complete']
    assert result['done']['err']==(19 if mixed else 0)
    assert result['done']['content']==(5 if mixed else 0)
    return dict(fs=fs,mixed=mixed,records=rec,commands=m.cmds,gap=sorted(set(m.gaps)),done=result['done'],source_once=True,scout_untouched=True)

def main():
    cases=[domain(0,1),domain(1,0)]
    # Both scalar fault boundaries return an error record and proceed.
    faults=[]
    for index in (30,31,32):
        m=SweepReader();m.scanning=True;assert run(m,'nand_scan_start',1,1)==0;m.fail_at=index
        line=m.step();assert 'cls=ERR' in line and 'reason=8' in line
        m.fail_at=0;line=m.step();assert 'b=1 ' in line and 'cls=FF' in line
        assert m.word(BASE+0x100c)==2
        faults.append(dict(index=index,next_block=2))
    result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),domains=cases,scalar_fault_continuation=faults)
    (HERE/'build-shell/nand-sweep-a64.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS linked sweep: two full domains, errors continue, actual scalar faults, unchanged 20-instruction poll gap',flush=True)
if __name__=='__main__':main()
