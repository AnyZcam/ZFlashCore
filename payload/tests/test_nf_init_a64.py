#!/usr/bin/env python3
"""Execute the linked NF prefix and real scalar abort handler on synthetic MMIO.

USB servicing/ownership and spin time are supplied fixtures; the NF code,
context guard, policy, scalar loads/stores, trap, SOF clock and reports execute
their ELF instructions. This is not a physical clock/controller/bus model.
"""
import hashlib
import json
import struct
import sys
from test_probe_a64 import Machine, HERE, elf, REGS, STOP, TOP, md
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import arm64_const as a
sys.path.insert(0, str(HERE / 'usb'))
from verify_xfer_bugs import target_layout

EXPRESSIONS = ['offsetof(struct usb_controller,configuration)', 'offsetof(struct usb_controller,speed)',
               'sizeof(struct nf_diagnostics)', 'offsetof(struct nf_diagnostics,sample)',
               'offsetof(struct nf_diagnostics,esr)', 'sizeof(struct nf_sample)']
LAYOUT = target_layout('#include <stddef.h>\n#include "usb/internal.h"\n#include "nf_init.h"\n'
                      'const uint32_t layout[] __attribute__((section(".layout")))={\n' +
                      ',\n'.join(EXPRESSIONS) + '};\n', HERE / 'build-shell/nf-layout.c')
CFG, SPEED, SIZE, SAMPLES, ESR, SAMPLE_SIZE = LAYOUT
assert (SIZE, SAMPLES, ESR, SAMPLE_SIZE) == (2280, 168, 72, 12)
NF = elf.addr('nf_diag')
STORES = [(0x0d1520ac,0x800000),(0x0d1520ac,0x20000),(0x17a0032c,1)] + [(0x17a00300,x) for x in [0,0,0,1,3,7]]
LATCHES = [0x17800808,0x1780080c,0x17800424,0x17800818,0x17800428,0x17800814,0x1780081c,0x17801008]
VALUES = [0xab34cd98,0x40000000,0x00800080,0x100,0x01001000,0x30001,0x40,2]
RECORDS = []


class NFMachine(Machine):
    def __init__(self, fs=0, fail_at=0, ready_after=1, frozen=False, session_at=0):
        super().__init__()
        assert self.install() == 0
        for start, size in [(0xd152000,0x1000),(0x17800000,0x10000),
                            (0x17a00000,0x1000),(0x1788c000,0x1000)]:
            self.u.mem_map(start,size)
        self.put(elf.addr('probe_ready'),1)
        self.put(elf.addr('usb')+CFG,1)
        self.put(elf.addr('usb')+SPEED,0 if fs else 1)
        self.put(0x1788c70c,fs)
        self.fs=fs; self.fail_at=fail_at; self.ready_after=ready_after
        self.frozen=frozen; self.session_at=session_at
        self.attempts=0; self.wrapper=0; self.link=1; self.polls=0; self.us=0
        self.trace=[]; self.spins=[]; self.override={}
        self.context_override={}
        self.hooks={elf.addr(name):name for name in ['nvme_dma_retired','cdc_connected','cdc_generation',
            'cdc_rx_blocked','shell_storage_poll','platform_delay_us','usb_tick','shell_tick']}
        sym=elf.symbols['probe_context_ready']
        self.mrs={i.address:i.op_str for i in md.disasm(elf.at(sym['value'],sym['size']),sym['value']) if i.mnemonic=='mrs'}
        self.u.hook_add(UC_HOOK_CODE,self.code)
        for start,end in [(0xd152000,0xd152fff),(0x17800000,0x1780ffff),(0x17a00000,0x17a00fff)]:
            self.u.hook_add(UC_HOOK_MEM_READ,self.read,begin=start,end=end)
            self.u.hook_add(UC_HOOK_MEM_WRITE,self.write,begin=start,end=end)

    def put(self,address,value):
        self.u.mem_write(address,struct.pack('<I',value))

    def word(self,address):
        return struct.unpack('<I',self.u.mem_read(address,4))[0]

    def code(self,u,pc,n,_):
        if pc in self.mrs and self.mrs[pc] in self.context_override:
            reg, _ = self.mrs[pc].split(', ')
            u.reg_write(getattr(a,'UC_ARM64_REG_'+reg.upper()),self.context_override[self.mrs[pc]])
            u.reg_write(a.UC_ARM64_REG_PC,pc+4)
        if pc in (elf.addr('probe_read_insn'),elf.addr('probe_write_insn')):
            self.attempts+=1
            if self.attempts==self.fail_at:
                write=pc==elf.addr('probe_write_insn')
                self.exception(pc,0x96000010|(64 if write else 0),far=u.reg_read(REGS[0]))
        if pc not in self.hooks:
            return
        name=self.hooks[pc]
        result={'nvme_dma_retired':1,'cdc_connected':self.link,'cdc_generation':9,
                'cdc_rx_blocked':0}.get(name,0)
        if name=='platform_delay_us':
            assert u.reg_read(REGS[0])==100
            self.us+=getattr(self,'spin_us',200); self.spins.append(self.word(NF+16))
            if not self.frozen:
                ticks=self.us//(1000 if self.fs else 125)
                self.put(0x1788c70c,((ticks&0x3fff)<<3)|self.fs)
        u.reg_write(REGS[0],result)
        u.reg_write(a.UC_ARM64_REG_PC,u.reg_read(REGS[30]))

    def read(self,u,t,address,n,value,_):
        assert n==4
        stage=self.word(NF+16)
        if address==0x17a00300:
            result=self.wrapper
        elif address==0x17a00304:
            result=0
        elif address==0x17800118:
            assert self.wrapper==7
            self.polls+=1; result=0x200 if self.polls>=self.ready_after else 0
        else:
            assert address in LATCHES and self.wrapper==7 and self.polls>=self.ready_after
            result=VALUES[LATCHES.index(address)]
        result=self.override.get(stage,result)
        self.put(address,result)
        self.trace.append(('R',address,result,stage,self.us))
        if self.attempts==self.session_at:
            self.link=0

    def write(self,u,t,address,n,value,_):
        assert n==4
        index=sum(row[0]=='W' for row in self.trace)
        assert index<9 and (address,value)==STORES[index]
        if address==0x17a00300:
            self.wrapper=value
        self.trace.append(('W',address,value,self.word(NF+16),self.us))
        if self.attempts==self.session_at:
            self.link=0

    def call(self,name='nf_init_run',idle=1,sp=None):
        self.reset_regs(); self.u.reg_write(REGS[0],idle)
        if sp is not None:
            self.u.reg_write(a.UC_ARM64_REG_SP,sp)
        self.u.emu_start(elf.addr(name),STOP,count=40000000)
        assert self.u.reg_read(a.UC_ARM64_REG_PC)==STOP,(name,self.attempts,hex(self.u.reg_read(a.UC_ARM64_REG_PC)))
        return self.u.reg_read(REGS[0])&0xffffffff

    def diag(self):
        data=bytes(self.u.mem_read(NF,SIZE))
        fields='magic bytes state reason stage generation count polls store_attempts issued tick_hz elapsed hold_slices wait_slices fault_stage fault_address fault_value fault_operation'.split()
        row=dict(zip(fields,struct.unpack_from('<18I',data)))
        row.update(zip(['esr','far','elr'],struct.unpack_from('<3Q',data,ESR)))
        row.update(zip('operation init_state init_generation completed class_boolean b_taken D_admit_polls D_complete_polls phy_polls F_admit_polls F_complete_polls D_admit F_admit D_complete F_complete transfer0 transfer1 phy_last'.split(),struct.unpack_from('<18I',data,96)))
        row['samples']=[list(struct.unpack_from('<HBBII',data,SAMPLES+SAMPLE_SIZE*i)) for i in range(row['count'])]
        return row


def main():
    for fs in (0,1):
        m=NFMachine(fs=fs)
        assert m.call()==0
        d=m.diag()
        assert d['state']==2 and d['issued']==9 and d['count']==41 and d['polls']==1
        assert [(x[1],x[2]) for x in m.trace if x[0]=='W']==STORES
        assert len(m.trace)==40 and m.us>=100000
        assert [x[1] for x in m.trace if 50<=x[3]<=57]==LATCHES
        assert [x[1] for x in m.trace if 60<=x[3]<=67]==LATCHES
        old=bytes(m.u.mem_read(NF,SIZE)); assert m.call()==2
        assert bytes(m.u.mem_read(NF,SIZE))==old and len(m.trace)==40
        RECORDS.append(dict(test='success-and-repeat',fs=fs,diag=d,trace=m.trace))
    for index in range(1,41):
        m=NFMachine(fail_at=index)
        assert m.call()==5
        d=m.diag()
        assert d['state']==3 and m.attempts==index and len(m.trace)==index-1
        assert d['fault_stage']==d['stage'] and d['far']==d['fault_address']
        write=d['fault_operation']==2
        assert d['esr']==0x96000010|(64 if write else 0)
        assert d['elr']==elf.addr('probe_write_insn' if write else 'probe_read_insn')
        assert d['store_attempts']==d['issued']+int(write)
        assert m.call()==2 and m.attempts==index
        RECORDS.append(dict(test='precise-abort',index=index,diag=d))
    for stage in [1,2,14,25,26,27,29,30,31,40,41,42,68,69,70]:
        m=NFMachine(); m.override[stage]=0xffffffff
        assert m.call()==8 and m.diag()['state']==3
        assert m.diag()['stage']==stage
        RECORDS.append(dict(test='all-ones-gate',stage=stage,issued=m.diag()['issued']))
    for index in [3,6,12,18,21,40]:
        m=NFMachine(session_at=index)
        assert m.call()==4 and m.diag()['state']==3 and m.attempts==index
        RECORDS.append(dict(test='session-loss',index=index))
    for fs in (0,1):
        m=NFMachine(fs=fs,ready_after=0xffffffff)
        assert m.call()==9 and m.diag()['polls']<=50 and m.diag()['issued']==9
        polls=[r[4] for r in m.trace if r[3]==41]
        assert all(b-a>=100000 for a,b in zip(polls,polls[1:]))
        assert not any(r[1] in LATCHES for r in m.trace)
        RECORDS.append(dict(test='readiness-timeout',fs=fs,diag=m.diag()))
    m=NFMachine(frozen=True)
    assert m.call()==10 and m.diag()['issued']==0 and m.attempts==2
    RECORDS.append(dict(test='frozen-clock-before-stores',diag=m.diag()))
    m=NFMachine()
    assert m.call(idle=0)==1 and m.diag()['state']==0 and not m.trace
    # Fresh architectural checks are actual MRS/test instructions; inject only
    # the reported register values, without activating an emulator MMU.
    for operand,value in [('x9, currentel',4),('x9, sctlr_el3',0x1001),
                          ('x9, sctlr_el3',0x1004),('x9, scr_el3',1<<19),
                          ('x9, spsel',0),('x9, daif',0),('x10, vbar_el3',0)]:
        m=NFMachine(); m.context_override[operand]=value
        assert operand in m.mrs.values(),operand
        assert m.call()==3 and m.diag()['state']==0 and not m.trace
        RECORDS.append(dict(test='live-context-refusal',operand=operand,value=value))
    m=NFMachine(); m.writes.clear()
    assert m.call('probe_context_ready',sp=TOP-8)==0xffffffff and not m.trace and not m.writes
    RECORDS.append(dict(test='live-context-stack-refusal',no_stores=True))
    result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),
                layout=dict(zip(EXPRESSIONS,LAYOUT)),records=RECORDS,
                scalar_width=4,stores_max=9,nf_region_stores=0,gate_word_reads=0)
    (HERE/'build-shell/nf-init-a64.json').write_text(json.dumps(result,indent=2)+'\n')
    print(f'PASS linked NF init: {len(RECORDS)} scenarios; exact nine stores; real guarded access/ERET; '
          'faults at all40 accesses, status/ownership/clock refusals and bounded capture')


if __name__=='__main__':
    main()
