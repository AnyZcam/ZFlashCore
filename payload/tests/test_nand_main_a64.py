#!/usr/bin/env python3
"""Linked rev39 MAIN counter mode over RAW24; synthetic controller/data only."""
import hashlib,json
from test_nand_sweep_a64 import SweepReader,run,HERE,elf,BASE,CONTROL,NS,PRIV
from scan_decode import decode,SIGNATURE

class MainReader(SweepReader):
    def __init__(self,kind):
        super().__init__();self.kind=kind;self.block=0
    def read(self,u,t,address,n,value,ctx):
        if not self.read_mode:return super().read(u,t,address,n,value,ctx)
        pending=self.pending
        super().read(u,t,address,n,value,ctx)
        if self.scanning and address==0x17800014 and pending and not self.pending:
            page=bytearray(b'\xff'*2072);b=self.block;k=self.kind
            sig=(k=='sig' and b in (2,7,9)) or (k=='tie' and b in (8,9))
            if sig:page[:33]=SIGNATURE
            elif (k=='ten' and b<10) or (k=='tie' and b<8):page[100]=0
            if k=='live':page=bytearray((HERE/f'evidence/shell-rev39/inputs/live-prefix/block-{b:04d}.bin').read_bytes())
            u.mem_write(BASE+0x40,bytes(page))

def main():
    cases=[]
    for kind,count,nz,sig,stop in [('sig',8,2,2,'2SIG'),('ten',10,10,0,'10NZ'),('tie',10,10,2,'10NZ'),('live',27,10,1,'10NZ'),('ff',1024,0,0,'END')]:
        m=MainReader(kind);m.scanning=True;control=bytes(m.u.mem_read(CONTROL,128));slots=bytes(m.u.mem_read(BASE+0x4000,0x4000))
        m.u.mem_write(BASE+0xe800,b'scan 12345678 main\0');assert run(m,'nand_command',BASE+0xe800,1,1)==0
        lines=[]
        while m.word(NS+PRIV['job_state']):
            m.block=m.word(BASE+0x100c)
            line=m.step()
            if line:lines.append(line)
            assert len(lines)<2000
        text=''.join(lines);d=decode(text,'12345678');assert d['complete']
        assert [d['done'][k] for k in ('n','nonzero','sig','stop')]==[count,nz,sig,stop]
        assert m.cmds==count and m.row==(count-1)*64 and set(m.gaps)=={20}
        assert control==bytes(m.u.mem_read(CONTROL,128)) and slots==bytes(m.u.mem_read(BASE+0x4000,0x4000))
        (HERE/f'build-shell/main-a64-{kind}.txt').write_text(text)
        cases.append(dict(kind=kind,done=d['done'],gap=sorted(set(m.gaps)),scout_untouched=True))
        print('PASS linked main',kind,count,stop,flush=True)
    (HERE/'build-shell/nand-main-a64.json').write_text(json.dumps(dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),cases=cases),indent=2)+'\n')
if __name__=='__main__':main()
