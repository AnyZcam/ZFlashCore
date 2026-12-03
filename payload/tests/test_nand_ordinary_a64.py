#!/usr/bin/env python3
"""Rev39 ordinary read uses the proven shared scalar submit/poll primitive.
Synthetic NF/SOF/DMA; instruction distance is not hardware latency.
"""
import hashlib,json
from test_nand_a64 import Reader,HERE,elf,BASE,DIAG,OFF,REGS,a,RAM
from test_nand_scout_a64 import CRC_FEATURE
from unicorn import UC_HOOK_MEM_READ

class OrdinaryReader(Reader):
    def __init__(self,variant,fs=0):
        self.variant=variant;self.gap=None;self.gap_end=None;self.gap_calls=[];self.source=[];self.shared_entries=0
        super().__init__(fs)
        self.pcs={elf.addr(n):n for n in ('probe_write_insn','probe_read_insn','probe_load32','nand_watch',
            'nand_context','probe_context_ready','perf_clock','shell_storage_poll','usb_tick','shell_tick')}
        self.busy_count=3 if variant=='busy' else 0
        self.ff=3 if variant=='ff' else 0
        if variant in ('time_cap','count_cap'):self.never=True
        if variant=='time_cap':self.access_us=2000
        if variant in ('ecc','command','ones'):self.terminal_status={'ecc':0xc002,'command':0xc000,'ones':0xffffffff}[variant]
        if variant=='guard':self.guard=2
        if variant=='no_dma':self.dma_bytes=0
        self.u.hook_add(UC_HOOK_MEM_READ,self.source_read,begin=BASE,end=BASE+4095)
    def source_read(self,u,t,address,n,value,ctx):
        if self.in_page and self.submitted:self.source.extend(range(address-BASE,address-BASE+n))
    def code(self,u,pc,n,ctx):
        if pc==CRC_FEATURE:
            u.reg_write(REGS[0],1<<16);u.reg_write(a.UC_ARM64_REG_PC,pc+4);return
        if self.in_page:
            if pc==elf.addr('scout_submit_poll'):self.shared_entries+=1
            name=self.pcs.get(pc)
            if name=='probe_write_insn' and u.reg_read(REGS[0])==0x17800000:self.gap=self.instructions
            if self.gap is not None and self.gap_end is None:
                if name:self.gap_calls.append(name)
                if name=='probe_read_insn' and u.reg_read(REGS[0])==0x17800014:self.gap_end=self.instructions
        super().code(u,pc,n,ctx)
    def write(self,u,t,address,n,value,ctx):
        super().write(u,t,address,n,value,ctx)
        if self.in_page and address==0x17800000 and self.variant=='count_cap':self.clock_stop=True
    def read(self,u,t,address,n,value,ctx):
        if not self.read_mode:return super().read(u,t,address,n,value,ctx)
        pending=self.pending
        super().read(u,t,address,n,value,ctx)
        if self.in_page and address==0x17800014 and pending and not self.pending:
            if self.variant in ('first_a5','last_a5'):
                u.mem_write(BASE+0x40+(2071 if self.variant=='last_a5' else 0),b'\xa5')

def main():
    cases=[]
    for fs in (0,1):
        for kind,expected in {'immediate':0,'ff':0,'busy':0,'first_a5':0,'last_a5':0,
                              'ecc':14,'command':13,'ones':14,'guard':16,'no_dma':17,'time_cap':11,'count_cap':11}.items():
            m=OrdinaryReader(kind,fs);result=m.page();assert result==expected,(kind,result,m.nd())
            d=m.nd();gap=m.gap_end-m.gap
            assert m.shared_entries==m.cmds==1
            assert gap==20 and m.gap_calls==['probe_write_insn','probe_load32','probe_read_insn'],(gap,m.gap_calls)
            assert all(d[k]==0 for k in ('pre_status','transitions','first_status','prior_status','status_samples','fresh_seen'))
            assert not d['measured']&0x240 and result!=15
            measured=(d['measured']&RAM)==RAM
            assert bool(d['page'][2]&8)==measured
            assert sorted(m.source)==(list(range(4096)) if measured else [])
            assert m.mmio_after_failure==m.slot_stores_after_submit==0
            assert bool(d['page'][2]&1)==(result==0)  # no qualification prerequisite
            if kind=='count_cap':assert d['page'][6]==100000
            if kind=='time_cap':assert 2490<=d['page'][6]<=2501
            if kind not in ('busy','count_cap','time_cap'):assert d['page'][6]==1
            if kind=='ff':assert d['page'][7]==2072 and d['page'][2]&16
            if kind=='first_a5':assert d['changed_first']==1
            if kind=='last_a5':assert d['changed_last']==2070
            cases.append(dict(kind=kind,fs=fs,result=result,gap=gap,gap_calls=m.gap_calls,tuple_measured=measured,
                polls=d['page'][6],flags=d['page'][2],source_bytes=len(m.source),shared_entries=m.shared_entries))
        print('PASS ordinary minimal poll speed=',fs,flush=True)
    result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),cases=cases,
                common_primitive='scout_submit_poll',gap=[20],flag8='observed-v1',source_each_byte_once=True)
    (HERE/'build-shell/nand-ordinary-a64.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS linked ordinary minimal poll: immediate FF/content/A5 endpoints, busy, bit14, both timeout caps, measured tuple')
if __name__=='__main__':main()
