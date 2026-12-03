#!/usr/bin/env python3
"""Rev40 linked configured-domain reads and real dump capture/staging loop.
NF/SOF/DMA/USB are synthetic; native+host fixtures cover complete sink jobs.
"""
import hashlib,json,struct,zlib
from test_nand_ordinary_a64 import OrdinaryReader
from test_nand_a64 import HERE,elf,BASE,DIAG,OFF,REGS,a
from test_nand_scout_a64 import run,NS,CONTROL
from test_nf_init_a64 import target_layout

fields='job_state group_count batch_count next pages page_errors progress_tick wait_steps'.split()
layout=target_layout('#include <stddef.h>\n#include "nand_private.h"\nconst uint32_t layout[] __attribute__((section(".layout")))={'+','.join('offsetof(struct nand_private,'+k+')' for k in fields)+',offsetof(struct nand_diagnostics,error)};\n',HERE/'build-shell/nand-open-layout.c')
P=dict(zip(fields,layout))
ERROR=layout[-1]
class OpenReader(OrdinaryReader):
    def __init__(self,fs=0):
        self.staging=False;self.return_pc=None
        super().__init__('immediate',fs)
    def code(self,u,pc,n,ctx):
        if self.staging:
            if pc==elf.addr('nand_read_next'):
                self.in_page=True;self.return_pc=u.reg_read(REGS[30])
            elif pc==self.return_pc:self.in_page=False
        super().code(u,pc,n,ctx)
    def write(self,u,t,address,n,value,ctx):
        if self.in_page and address==0x17800000:self.pending=False
        super().write(u,t,address,n,value,ctx)
    def reset_page(self):
        self.source=[];self.gap=self.gap_end=None;self.gap_calls=[];self.shared_entries=0
        self.failed=self.submitted=False;self.return_pc=None
        self.terminal_status=0x8000;self.never=False;self.guard=0;self.dma_bytes=2072;self.fail_at=0;self.access_us=1

def main():
    cases=[];sink_timeouts=[]
    for fs in (0,1):
        m=OpenReader(fs)
        for row in (0,63,65472,65535,0,64):
            m.reset_page();assert m.page(row//64,row%64)==0 and m.nd()['page'][2]&1
        before=m.attempts
        for b,p in ((1024,0),(0,64),(1023,64)):assert m.page(b,p)==3
        assert m.attempts==before
        for kind in ('mixed','all-error','all-timeout'):
            m=OpenReader(fs);m.u.mem_write(BASE+0xe800,b'pull 12345678 0 0 0 15\0')
            assert run(m,'nand_command',BASE+0xe800,1,1)==0
            control=bytes(m.u.mem_read(CONTROL,128));m.put(NS+P['job_state'],5);m.staging=True
            results=[]
            for row in range(16):
                m.reset_page();k=1 if kind=='all-error' else 6 if kind=='all-timeout' else row%8
                expected=[0,14,0,13,17,16,11,8][k]
                if k in (1,3):m.terminal_status=0xc002 if k==1 else 0xc000
                if k==4:m.dma_bytes=0
                if k==5:m.guard=2
                if k==6:m.never=True;m.access_us=2000
                if k==7:m.fail_at=m.attempts+2
                assert run(m,'nand_step',BASE+0xe000,1024)==0
                page=struct.unpack('<8I',m.u.mem_read(NS+P['pages']+row*32,32))
                reason=page[2]>>8;assert page[0]==row and reason==expected and bool(page[2]&1)==(expected==0),(row,page,m.nd())
                span=bytes(m.u.mem_read(BASE+0x4000+row*2048,2048))+bytes(m.u.mem_read(BASE+0xc000+row*24,24))
                if page[2]&8:assert zlib.crc32(span)==page[3] and 2072-span.count(0xa5)==page[7]
                else:assert span==b'\xa5'*2072 and page[3]==page[7]==0
                if m.gap_end is not None:assert m.gap_end-m.gap==20
                assert m.word(NS+P['next'])==row+1 and m.word(NS+P['group_count'])==row+1
                results.append(dict(row=row,reason=reason,flags=page[2],polls=page[6]))
            assert m.word(NS+P['job_state'])==6 and m.word(NS+P['batch_count'])==16
            assert m.word(NS+P['page_errors'])==(12 if kind=='mixed' else 16)
            assert bytes(m.u.mem_read(CONTROL,128))==control
            cases.append(dict(fs=fs,kind=kind,staged=16,records=results,scout_untouched=True))
            print('PASS linked open staging',fs,kind,flush=True)
            if kind in ('mixed','all-timeout'):
                # Source completion must not disable either existing sink-wait cap.
                ticks=run(m,'perf_clock');m.put(NS+P['job_state'],8)
                m.put(NS+P['progress_tick'],(ticks-(31*(1000 if fs else 8000) if kind=='all-timeout' else 0))&0xffffffff)
                m.put(NS+P['wait_steps'],29999999 if kind=='mixed' else 0)
                assert run(m,'nand_step',BASE+0xe000,1024)==0
                assert m.word(NS+P['job_state'])==0 and m.word(DIAG+ERROR)==11
                sink_timeouts.append(dict(fs=fs,cap='time' if kind=='all-timeout' else 'count'))
    (HERE/'build-shell/nand-open-a64.json').write_text(json.dumps(dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),cases=cases,layout=P,sink_timeouts=sink_timeouts),indent=2)+'\n')
if __name__=='__main__':main()
