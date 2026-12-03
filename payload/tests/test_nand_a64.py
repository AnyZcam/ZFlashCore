#!/usr/bin/env python3
"""Linked rev32 reader, fixed operands and real scalar abort/ERET; synthetic NF/SOF/DMA.
No emulator observation establishes physical NF reachability, timing or NAND contents.
"""
import hashlib
import json
import struct
import zlib
from test_nf_configure_a64 import ConfigMachine
from test_nf_init_a64 import HERE, elf, LATCHES, target_layout, REGS, STOP
from unicorn import arm64_const as a
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

BASE=0x840250000
DIAG=BASE+0x2000
LIVE=[0x00aa002c,0x40000101,0x00100040,0x800,0x00800800,0x003f0018,2,0]
FIELDS=('poison reason stage qualification profile active quarantined reads attempts issued pre_status admission '
        'canary_before canary_after retired fault_address fault_operation esr page source_ticks '
        'changed_first changed_last prefill trace_count measured data_all_ff meta_all_ff first_status prior_status '
        'transitions status_samples fresh_seen discovery_used candidate_valid candidate_row pinned target qualification_reads').split()
LAYOUT=target_layout('#include <stddef.h>\n#include "nand.h"\nconst uint32_t layout[] __attribute__((section(".layout")))={'+','.join('offsetof(struct nand_diagnostics,'+n+')' for n in FIELDS)+'};\n',HERE/'build-shell/nand-layout.c')
OFF=dict(zip(FIELDS,LAYOUT))
RECORDS=[]
RAM=0x43f


def data(row):
    return bytes(0 if i==2048 and row%64==0 and row//64%17==0 else 255 if i==2048 else ((i*17)^(row*29)^(row>>8)^0x5a)&255 for i in range(2072))


class Reader(ConfigMachine):
    def __init__(self,fs=0):
        self.read_mode=False;self.in_page=False
        super().__init__(fs)
        assert self.configure()==0
        assert self.call('nf_read_ready')==1
        self.call('nand_cold_init')
        self.instructions=0;self.read_mode=True;self.trace=[];self.attempts=0;self.spins=[];self.override={}
        self.busy_count=1;self.pending=False;self.polls_left=0;self.status=0x8000
        self.terminal_status=0x8000;self.dma_bytes=2072;self.guard=0;self.row=0
        self.cmds=0;self.never=False;self.access_us=1;self.clock_stop=False;self.partial_same=False
        self.ff=0;self.zero_crc=False;self.in_page=False;self.failed=False;self.submitted=False
        self.mmio_after_failure=0;self.slot_stores_after_submit=0
        self.u.hook_add(UC_HOOK_MEM_READ,self.after_failure_mmio,begin=0x17800000,end=0x1788ffff)
        self.u.hook_add(UC_HOOK_MEM_WRITE,self.slot_store,begin=BASE,end=BASE+0xfff)

    def after_failure_mmio(self,u,t,address,n,value,_):
        if self.in_page and self.failed:
            self.mmio_after_failure+=1
            raise AssertionError(('MMIO after failure',hex(address)))

    def slot_store(self,u,t,address,n,value,_):
        if self.in_page and self.submitted:
            self.slot_stores_after_submit+=1
            raise AssertionError(('CPU wrote DMA-owned slot',hex(address)))

    def advance(self,us):
        self.us+=us
        if not self.clock_stop:
            self.put(0x1788c70c,(((self.us//(1000 if self.fs else 125))&0x3fff)<<3)|self.fs)

    def code(self,u,pc,n,_):
        if self.read_mode:self.instructions+=1
        if self.in_page and pc==elf.addr('nand_fail'):self.failed=True
        if self.read_mode and pc==elf.addr('platform_delay_us'):
            assert u.reg_read(REGS[0])==1
            self.advance(125)
            u.reg_write(REGS[0],0);u.reg_write(a.UC_ARM64_REG_PC,u.reg_read(REGS[30]));return
        super().code(u,pc,n,_)

    def read(self,u,t,address,n,value,_):
        if not self.read_mode:
            for base in (50,60,110):
                self.override.update({base+i:v for i,v in enumerate(LIVE)})
            return super().read(u,t,address,n,value,_)
        assert n==4
        stage=self.word(DIAG+OFF['stage'])
        if address in LATCHES: result=LIVE[LATCHES.index(address)]
        elif address in (0x17a00300,0x17a00304,0x17800118,0x17800120):
            result={0x17a00300:7,0x17a00304:0,0x17800118:0x200,0x17800120:2}[address]
        elif address==0x17800014:
            result=self.status
            if self.pending:
                if self.polls_left or self.never:
                    self.polls_left=max(0,self.polls_left-1);result=0
                else:
                    result=self.terminal_status;self.status=result;self.pending=False;self.advance(80)
                    buf=bytearray(data(self.row))
                    if self.ff&1:buf[:2048]=b'\xff'*2048
                    if self.ff&2:buf[2048:]=b'\xff'*24
                    if self.zero_crc:buf[-4:]=bytes.fromhex('f3922f5c')
                    self.u.mem_write(BASE+0x40,bytes(buf[:self.dma_bytes]))
                    if self.guard:self.u.mem_write(BASE+{1:0x3f,2:0x858,3:0,4:4095}[self.guard],b'\x11')
        else:result=self.word(address)
        result=self.override.get(stage,result)
        self.put(address,result);self.trace.append(('R',address,result,stage,self.us));self.advance(self.access_us);self.edge()

    def write(self,u,t,address,n,value,_):
        if not self.read_mode:return super().write(u,t,address,n,value,_)
        stage=self.word(DIAG+OFF['stage']);assert n==4
        assert address in (0x1780042c,0x1780100c,0x17801010,0x17800400,0x17800404,0x17800004,0x17800008,0x1780000c,0x17800000)
        if address==0x17800004:self.row=value
        if address==0x17800000:
            assert value==0x40202200 and not self.pending
            assert [self.word(x) for x in (0x17800400,0x17800404,0x17800008,0x1780000c)]==[2,0x04180400,0x80250040,0]
            self.pending=True;self.polls_left=self.busy_count;self.cmds+=1
            self.submitted=True
        self.trace.append(('W',address,value,stage,self.us));self.advance(self.access_us);self.edge()

    def page(self,block=1,page=0,idle=1):
        self.reset_regs()
        self.in_page=True;self.failed=False;self.submitted=False
        for i,v in enumerate((block,page,idle)):self.u.reg_write(REGS[i],v)
        self.u.emu_start(elf.addr('nand_read_once'),STOP,count=40000000)
        assert self.u.reg_read(a.UC_ARM64_REG_PC)==STOP
        self.in_page=False
        return self.u.reg_read(REGS[0])&0xffffffff

    def pin(self,block=1,idle=1):
        self.reset_regs();self.u.reg_write(REGS[0],block);self.u.reg_write(REGS[1],idle)
        self.u.emu_start(elf.addr('nand_pin'),STOP,count=40000000)
        assert self.u.reg_read(a.UC_ARM64_REG_PC)==STOP
        return self.u.reg_read(REGS[0])&0xffffffff

    def nd(self):
        out={n:self.word(DIAG+offset) for n,offset in OFF.items() if n not in ('esr','page')}
        out['esr'],out['far'],out['elr']=struct.unpack('<3Q',self.u.mem_read(DIAG+OFF['esr'],24))
        out['page']=list(struct.unpack('<8I',self.u.mem_read(DIAG+OFF['page'],32)))
        return out


def record(name,m,**extra):
    d=m.nd()
    assert (d['measured']&RAM) in (0,RAM)
    if d['measured']&RAM:
        slot=bytes(m.u.mem_read(BASE,4096));obs=bytes(m.u.mem_read(BASE+0xc600,2072))
        assert obs==slot[0x40:0x858]
        assert d['canary_before']==sum(b!=0xc3 for b in slot[:64])
        assert d['canary_after']==sum(b!=0xc3 for b in slot[0x858:])
        assert d['page'][3]==zlib.crc32(obs)
        assert d['data_all_ff']==int(obs[:2048]==b'\xff'*2048)
        assert d['meta_all_ff']==int(obs[2048:]==b'\xff'*24)
        changed=[i for i,b in enumerate(obs) if b!=0xa5]
        assert d['page'][7]==len(changed)
        assert d['changed_first']==(changed[0] if changed else 0xffffffff)
        assert d['changed_last']==(changed[-1] if changed else 0xffffffff)
    if d['poison']:
        assert not d['page'][2]&1
        assert m.mmio_after_failure==m.slot_stores_after_submit==0
    RECORDS.append(dict(test=name,**extra,diag=m.nd(),trace=m.trace))


def discovery():
    for fs in (0,1):
        m=Reader(fs)
        for b,p in [(1024,0),(2047,63),(0,64),(1023,64)]:assert m.page(b,p)==3
        assert not m.trace
        for b,p in [(0,0),(0,63),(1023,0),(1023,63),(1,0),(1,0),(1,1),(31,0),(9,0)]:
            assert m.page(b,p)==0 and m.nd()['page'][2]&1
        assert not m.nd()['qualification'] and m.cmds==9
        assert m.pin(9)==0 and m.page(1023,63)==0 and m.nd()['qualification']==1
        assert m.page(9)==0 and m.nd()['qualification']==2 and m.page(9,1)==0 and m.nd()['qualification']==3
        assert m.page(0)==0
        record('open-managed-domain-optional-pin',m,fs=fs)
    for which in range(4):
        m=Reader();m.ff=which;m.terminal_status=0xc002
        if which==3:m.busy_count=2
        assert m.page()==14;d=m.nd()
        assert d['measured']==0xdbf and d['fresh_seen']==0 and d['transitions']==0
        assert d['first_status']==0 and d['prior_status']==0 and d['status_samples']==0 and d['page'][6]==(3 if which==3 else 2)
        assert (d['data_all_ff'],d['meta_all_ff'])==(which&1,which>>1)
        assert d['retired'] and not d['quarantined'] and d['poison'] and not d['page'][2]&1
        before=len(m.trace)
        assert m.pin()==5 and m.call('nand_unpin')==5 and len(m.trace)==before
        if which==3:assert d['page'][3]==0xb4ff076d and d['page'][7]==2072
        record('error-separate-FF-and-retained-observation',m,FF=which)
    m=Reader();m.zero_crc=True;m.terminal_status=0xc000;assert m.page()==13
    assert m.nd()['page'][3]==0 and m.nd()['measured']&4;record('measured-zero-CRC',m)
    m=Reader();m.busy_count=0;m.terminal_status=0xc002;assert m.page()==14
    assert m.nd()['measured']&RAM==RAM and not m.nd()['fresh_seen'];record('immediate-error-snapshot',m)
    m=Reader();m.context_at=32;m.terminal_status=0xc002;assert m.page()==14
    assert not m.nd()['fresh_seen'] and m.nd()['reason']==14 and m.nd()['measured']&RAM==RAM
    record('returned-error-RAM-observation-without-extra-context-read',m)
    for guard in (1,2,3,4):
        m=Reader();m.guard=guard;m.terminal_status=0xc002;assert m.page()==14
        d=m.nd()
        assert d['reason']==14 and not d['page'][2]&4 and d['quarantined'] and not d['retired']
        record('error-full-guard-observation-first-reason',m,guard=guard)


def main():
    discovery()
    for fs in (0,1):
        m=Reader(fs);assert m.page()==0;first=m.attempts
        stores=[(r[1],r[2]) for r in m.trace if r[0]=='W']
        assert stores==[(0x1780042c,0xa5000401),(0x1780042c,0xa5000301),(0x1780100c,0xffff0002),(0x17801010,0x800),
                        (0x17800400,2),(0x17800404,0x04180400),(0x17800004,64),(0x17800008,0x80250040),(0x1780000c,0),(0x17800000,0x40202200)]
        assert m.pin()==0 and m.page()==0 and m.page(1,1)==0 and m.nd()['qualification']==3
        counts=[]
        for row in (0,1,63,65472,65535):
            start_instructions=m.instructions
            assert m.page(row//64,row%64)==0 and m.row==row and m.nd()['page'][2]&1
            counts.append(m.instructions-start_instructions)
            assert bytes(m.u.mem_read(BASE+0x40,2072))==data(row)
        before=m.attempts
        assert m.page(1024)==3 and m.page(0,64)==3 and m.page(1<<40)==3 and m.attempts==before
        record('profile-ladder-boundaries',m,fs=fs,qualified_page_instructions=counts)
    for i in range(1,first+1):
        m=Reader();m.fail_at=i;assert m.page()==8
        d=m.nd();assert d['poison'] and m.attempts==i and not d['measured']&RAM
        assert d['far']==d['fault_address']
        assert d['elr']==elf.addr('probe_write_insn' if d['fault_operation']==2 else 'probe_read_insn')
        record('precise-abort',m,index=i)
    for i in range(1,first+1):
        m=Reader();m.session_at=i;assert m.page()==7 and m.attempts>=i;record('session',m,index=i)
        m=Reader();m.context_at=i;assert m.page()==6 and m.attempts>=i;record('context',m,index=i)
    for status,expect in [(0x4000,13),(0x4002,14),(0xc000,13),(0xc002,14),(0xffffffff,14),(0x8002,0),(0x83fc,0)]:
        m=Reader();m.terminal_status=status;assert m.page()==expect;record('status',m,status=status)
    for guard in (1,2):
        m=Reader();m.guard=guard;assert m.page()==16 and m.nd()['quarantined'];record('canary',m,guard=guard)
    m=Reader();m.dma_bytes=0;assert m.page()==17;record('no-dma',m)
    m=Reader();m.dma_bytes=1000;assert m.page()==0 and m.pin()==0;m.dma_bytes=999;assert m.page()==0 and m.nd()['qualification']==1;record('optional-repeat-mismatch-does-not-block-read',m)
    m=Reader();m.busy_count=0;assert m.page()==0 and m.nd()['page'][2]&8 and not m.nd()['fresh_seen'];record('immediate-terminal-observed',m)
    m=Reader();m.clock_stop=True;assert m.page()==12 and not m.cmds;record('frozen-clock',m)
    m=Reader();assert m.page()==0 and m.pin()==0;m.clock_stop=True;before=m.attempts
    assert m.page()==12 and m.attempts==before;record('frozen-clock-on-second-admission',m)
    m=Reader();m.never=True;m.access_us=2000;assert m.page()==11;record('five-second-completion-deadline',m)
    for stage in (600,601,602,603,604,605,606,*range(620,628)):
        m=Reader();m.override[stage]=0xffffffff;assert m.page()==10 and not m.cmds;record('preflight-ones',m,stage=stage)
    m=Reader();m.override[622]=0x00100080;assert m.page()==9 and not m.cmds;record('geometry-refusal',m)
    result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),layout=OFF,
                scenarios=len(RECORDS),fault_cases=first,records=RECORDS,program_erase_recovery_stores=0)
    (HERE/'build-shell/nand-a64.json').write_text(json.dumps(result,indent=2)+'\n')
    print(f'PASS linked NAND: {len(RECORDS)} scenarios; all {first} precise access faults; real scalar abort/ERET; fixed DMA/READ/ROW')

if __name__=='__main__':main()
