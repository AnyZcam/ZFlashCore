#!/usr/bin/env python3
"""Linked rev37 scout: real A64 guards, scalar abort/ERET and publication stores.
MMIO, time, USB binding and DMA contents are synthetic. No live qualification.
"""
import hashlib
import json
import struct
import sys
from test_nand_raw_a64 import RawReader, RAW
from test_nand_a64 import Reader, HERE, elf, target_layout, REGS, STOP, BASE, DIAG, OFF, RAM, a
from test_nf_init_a64 import NF, SPEED, md
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_CODE
sys.path.insert(0,str(HERE/'usb'))
from scout_decode import decode_control, decode_record, crc_record

CONTROL=DIAG+0x550
NS=BASE+0x2800
SF='owner scout_running scout_reply scout_slot scout_nonce scout_index request_cursor profile_cursor job_state'.split()
NFIELDS='init_generation generation'.split()
expr=['offsetof(struct nand_private,'+n+')' for n in SF]+['offsetof(struct nf_diagnostics,'+n+')' for n in NFIELDS]+['offsetof(struct cdc_lease_diagnostics,held_mask)']
# The lease struct tag is obtained from its declaration below by typeof, so
# this fixture follows the compiled ABI rather than assuming its live address.
expr[-1]='__builtin_offsetof(__typeof__(cdc_lease_diag),held_mask)'
layout=target_layout('#include <stddef.h>\n#include "scout.h"\n#include "nf_init.h"\n#include "usb/internal.h"\nconst uint32_t layout[] __attribute__((section(".layout")))={'+','.join(expr)+'};\n',HERE/'build-shell/nand-scout-layout.c')
PRIV=dict(zip(SF,layout));NFO=dict(zip(NFIELDS,layout[len(SF):]));HELD=elf.addr('cdc_lease_diag')+layout[-1]
RECORDS=[];PUBLICATIONS=[];GATES=[];PUBLICATION_SNAPSHOT=[]
_crc=elf.symbols['crc32_hardware']
CRC_FEATURE=next(i.address for i in md.disasm(elf.at(_crc['value'],_crc['size']),_crc['value']) if i.mnemonic=='mrs')

def run(m,name,*args):
    m.reset_regs()
    for i,v in enumerate(args):m.u.reg_write(REGS[i],v)
    m.u.emu_start(elf.addr(name),STOP,count=80000000)
    assert m.u.reg_read(a.UC_ARM64_REG_PC)==STOP,(name,hex(m.u.reg_read(a.UC_ARM64_REG_PC)))
    return m.u.reg_read(REGS[0])&0xffffffff

class ScoutReader(Reader):
    def __init__(self,fs=0):
        self.in_scout=False;self.pause_stage=None;self.fresh_c2=0;self.snapshot_reads=[]
        self.ownership_at=0;self.clock_at=0;self.publications=[];self.interruptions=[];self.sequences=[]
        super().__init__(fs);self.ff=3
        self.u.hook_add(UC_HOOK_MEM_READ,self.source_read,begin=BASE,end=BASE+4095)
        self.u.hook_add(UC_HOOK_MEM_WRITE,self.record_write,begin=BASE+0x4000,end=BASE+0x7fff)
        self.u.hook_add(UC_HOOK_MEM_WRITE,self.control_write,begin=CONTROL,end=CONTROL+127)

    def code(self,u,pc,n,ctx):
        if pc==CRC_FEATURE:
            # Model the CRC extension reported by the live rev26 baseline;
            # execute the actual accelerated instructions, not a CRC stub.
            u.reg_write(REGS[0],1<<16);u.reg_write(a.UC_ARM64_REG_PC,pc+4);return
        if self.in_scout and pc==elf.addr('write_allowed') and u.reg_read(REGS[0])==self.pause_stage:
            self.pause_stage=None;u.emu_stop();return
        if self.in_scout and pc in (elf.addr('probe_read_insn'),elf.addr('probe_write_insn')):
            c=self.control();assert c['owner']==3 and c['state']==1 and c['admitted']>=1 and not c['seq']&1
            h=self.record(c['admitted']-1);assert h['commit']==1
            assert self.word(DIAG+RAW['raw_attempt'])==1 and not self.word(DIAG+OFF['discovery_used'])
        super().code(u,pc,n,ctx)

    def edge(self):
        super().edge()
        if self.attempts==self.ownership_at:self.put(HELD,1)
        if self.attempts==self.clock_at:self.advance(0x2000*(1000 if self.fs else 125))

    def read(self,u,t,address,n,value,ctx):
        if self.in_scout and address==0x1780042c and self.word(DIAG+OFF['stage'])==641:
            self.put(address,self.word(address)^self.fresh_c2)
        super().read(u,t,address,n,value,ctx)

    def write(self,u,t,address,n,value,ctx):
        if self.in_scout:
            c=self.control();stage=self.word(DIAG+OFF['stage'])
            if 640<=stage<=643:
                expected=[(0x1780042c,self.word(0x1780042c)&~1),(0x1780042c,self.word(0x1780042c)&~0x700),
                          (0x1780100c,0xffff0000),(0x17801010,0x800)][stage-640]
                assert c['admitted']==1 and c['profile_install_slot']==0 and (address,value)==expected
            else:
                assert 721<=stage<=726 and self.word(DIAG+OFF['profile'])==2
                row=(c['first_index']+c['admitted']-1)<<6
                expected=list(zip([0x17800400,0x17800404,0x17800004,0x17800008,0x1780000c,0x17800000],
                                  [2,0x04180400,row,0x80250040,0,0x40202200]))[stage-721]
                assert (address,value)==expected and self.word(DIAG+OFF['reads'])==c['admitted']
                assert bytes(u.mem_read(BASE,4096))==b'\xc3'*64+b'\xa5'*2072+b'\xc3'*1960
        super().write(u,t,address,n,value,ctx)

    def source_read(self,u,t,address,n,value,ctx):
        if self.in_scout and self.submitted:self.snapshot_reads.extend(range(address-BASE,address-BASE+n))

    def record_write(self,u,t,address,n,value,ctx):
        if not self.in_scout:return
        start=BASE+0x4000+(address-BASE-0x4000)//4096*4096;offset=address-start
        data=bytes(u.mem_read(start,4096));commit=struct.unpack_from('<I',data,12)[0]
        assert commit!=2,('write to FINAL',hex(address),n)
        if commit==1 and offset in (0x100,0x700,0x60):
            d=decode_record(data);assert d['result']=='UNKNOWN' and not d['crc_valid']
            self.interruptions.append(dict(offset=offset,commit=commit))
        if offset==12 and value==2:
            assert n==4 and address%4==0
            final=data[:12]+struct.pack('<I',2)+data[16:]
            h=decode_record(final);assert h['crc_valid']
            if not PUBLICATION_SNAPSHOT:
                (HERE/'build-shell/scout-a64-before-final.nsr4').write_bytes(data)
                PUBLICATION_SNAPSHOT.append(True)
            pc=u.reg_read(a.UC_ARM64_REG_PC)
            ins=list(md.disasm(elf.at(pc,4),pc))[0]
            assert ins.mnemonic=='str' and ins.op_str.startswith('w'),str(ins)
            self.publications.append(dict(pc=hex(pc),instruction=ins.mnemonic+' '+ins.op_str,slot=(start-BASE-0x4000)//4096,crc=h['record_crc32']))

    def control_write(self,u,t,address,n,value,ctx):
        if self.in_scout and address==CONTROL+0x70:
            assert n==4 and address%4==0
            self.sequences.append(value)
        if self.in_scout and address==CONTROL+0x10 and value!=1:
            # At publication/control-update separation, the saved record is
            # already FINAL with valid CRC; NSC may still be ACTIVE/odd.
            c=self.control();slot=c['admitted']-1
            if slot>=0 and self.word(BASE+0x4000+slot*4096+12)==2:
                assert self.record(slot)['crc_valid']

    def scout(self,nonce=0x12345678,index=0,idle=1):
        self.in_page=self.in_scout=True;self.failed=self.submitted=False;self.snapshot_reads=[]
        result=run(self,'scout_request',nonce,index,idle)
        self.in_page=self.in_scout=False
        return result

    def control(self):return decode_control(bytes(self.u.mem_read(CONTROL,128)))
    def record(self,slot):return decode_record(bytes(self.u.mem_read(BASE+0x4000+slot*4096,4096)))
    def records_bytes(self):return bytes(self.u.mem_read(BASE+0x4000,0x4000))
    def incomplete_query(self,slot):
        before=self.attempts
        self.u.mem_write(BASE+0xe000,b'record\0'+str(slot).encode()+b'\0')
        self.u.mem_write(BASE+0xe080,struct.pack('<2Q',BASE+0xe000,BASE+0xe007))
        assert run(self,'scout_command',BASE+0xe080,2,1)==1
        length=run(self,'scout_report',BASE+0xe400,1024,0)
        line=bytes(self.u.mem_read(BASE+0xe400,length)).decode()
        index=self.control()['first_index']+slot
        assert f'nonce=0x12345678 index={index} slot={slot} ordinal={slot+1}' in line
        assert 'record=IN_PROGRESS result=UNKNOWN' in line and self.attempts==before

def check(name,m,**extra):
    c=m.control();assert c['owner']==3 and c['admitted']<=4 and not c['seq']&1
    assert m.mmio_after_failure==m.slot_stores_after_submit==0
    for slot in range(c['published']):
        h=m.record(slot);assert h['crc_valid'] and run(m,'scout_record_valid',slot)==1
    assert not m.word(DIAG+OFF['qualification']) and not m.word(DIAG+OFF['discovery_used'])
    assert not m.word(DIAG+OFF['page']+8)&~4
    if m.snapshot_reads:assert sorted(m.snapshot_reads)==list(range(4096)),(name,len(m.snapshot_reads))
    before=m.attempts;saved=m.records_bytes()
    assert m.scout(index=c['first_index']) in (0,1) and m.attempts==before and saved==m.records_bytes()
    RECORDS.append(dict(test=name,control=c,diag=m.nd(),attempts=m.attempts,commands=m.cmds,publications=m.publications,**extra))

def gate_checks(m,first=True):
    for stage in ([640,641,642,643] if first else [])+list(range(721,727)):
        m.pause_stage=stage;m.in_page=m.in_scout=True;m.failed=m.submitted=False
        if stage==(640 if first else 721):
            m.reset_regs()
            for i,v in enumerate((0x12345678,0 if first else 1,1)):m.u.reg_write(REGS[i],v)
            pc=elf.addr('scout_request')
        else:pc=m.u.reg_read(a.UC_ARM64_REG_PC)
        m.u.emu_start(pc,STOP,count=80000000)
        assert m.u.reg_read(a.UC_ARM64_REG_PC)==elf.addr('write_allowed')
        context=m.u.context_save();arena=bytes(m.u.mem_read(BASE,65536));stack=bytes(m.u.mem_read(elf.addr('__stack_bottom'),0x4000))
        args=[m.u.reg_read(REGS[i])&0xffffffff for i in range(3)]
        def trial(arguments,changes=()):
            m.u.mem_write(BASE,arena)
            for address,value in changes:m.put(address,value)
            return run(m,'write_allowed',*arguments)
        assert trial(args)==1
        assert trial([args[0],args[1]+4,args[2]])==0
        assert trial([args[0],args[1],args[2]^1])==0
        assert trial([0,args[1],args[2]])==0
        for address,value in [(DIAG+RAW['raw_attempt'],0),(DIAG+OFF['profile'],99),
                              (NS+PRIV['request_cursor' if stage>=721 else 'profile_cursor'],99)]:
            assert trial(args,[(address,value)])==0,(stage,hex(address))
        m.u.mem_write(BASE,arena);m.u.mem_write(elf.addr('__stack_bottom'),stack);m.u.context_restore(context)
        GATES.append(dict(profile='scout-first' if first else 'scout-later',stage=stage,rejected_mutations=7))
        # Execute the paused gate now, stopping only on the next requested gate.
        next_stage=stage+1 if stage<643 or 721<=stage<726 else 721 if stage==643 else None
        m.pause_stage=next_stage
        m.u.emu_start(elf.addr('write_allowed'),STOP,count=80000000)
        # Next iteration re-enters this exact boundary without executing it.
    assert m.u.reg_read(a.UC_ARM64_REG_PC)==STOP
    m.in_page=m.in_scout=False

def legacy_gate():
    m=RawReader();paused=[False]
    def hook(u,pc,n,ctx):
        if pc==elf.addr('write_allowed') and u.reg_read(REGS[0])==723 and not paused[0]:paused[0]=True;u.emu_stop()
    m.u.hook_add(UC_HOOK_CODE,hook);m.in_page=m.in_raw=True;m.reset_regs();m.u.reg_write(REGS[0],1);m.u.reg_write(REGS[1],1)
    m.u.emu_start(elf.addr('nand_raw_once'),STOP,count=80000000);assert paused[0]
    arena=bytes(m.u.mem_read(BASE,65536));context=m.u.context_save();stack=bytes(m.u.mem_read(elf.addr('__stack_bottom'),0x4000))
    for row,reads in [(0,1),(256,1),(131071,1),(64,2),(64,0)]:
        m.u.mem_write(BASE,arena);m.put(DIAG+OFF['page'],row);m.put(DIAG+OFF['reads'],reads)
        assert run(m,'write_allowed',723,0x17800004,row)==0
    m.u.mem_write(BASE,arena);assert run(m,'write_allowed',723,0x17800004,64)==1
    m.u.mem_write(BASE,arena);m.u.mem_write(elf.addr('__stack_bottom'),stack);m.u.context_restore(context)
    m.u.emu_start(elf.addr('write_allowed'),STOP,count=80000000)
    assert m.u.reg_read(a.UC_ARM64_REG_PC)==STOP and m.u.reg_read(REGS[0])==0
    GATES.append(dict(profile='legacy-raw',stage=723,rejected_mutations=5))

def main():
    for fs in (0,1):
        for start in (0,1,9,10,31,32,255,256,511,512,1020,1021,1022,1023):
            m=ScoutReader(fs);m.fresh_c2=0x12080000
            for slot in range(min(4,1024-start)):
                old=m.records_bytes();before=m.attempts
                assert m.scout(index=start+slot)==0
                assert m.attempts-before==(32 if slot==0 else 24)
                assert m.records_bytes()[:4096*slot]==old[:4096*slot]
                assert m.record(slot)['row']==(start+slot)<<6
                assert m.record(slot)['outcome']==1 and len(m.snapshot_reads)==4096
            assert m.cmds==min(4,1024-start) and sum(x[0]=='W' for x in m.trace)==4+6*m.cmds
            assert m.scout(index=1023 if start<1020 else 0)==4
            check('all-starts-four-budget',m,fs=fs,start=start)
            PUBLICATIONS.extend(m.publications)
            assert {x['offset'] for x in m.interruptions}=={0x100,0x700,0x60}
            if not fs and start==0:
                for slot in range(4):(HERE/f'build-shell/scout-a64-four-{slot}.nsr4').write_bytes(bytes(m.u.mem_read(BASE+0x4000+slot*4096,4096)))
                (HERE/'build-shell/scout-a64-four.nsc4').write_bytes(bytes(m.u.mem_read(CONTROL,128)))
        print(f'scout A64 speed={fs}: 14 range starts and immutable publications PASS',flush=True)
        # Native fixtures exhaust both speeds; linked faults additionally prove
        # the actual trap path and publication instruction for every boundary.
        for later,total in ((False,32),(True,24)):
            for kind,code in [('fail_at',8)]:
                for index in range(1,total+1):
                    m=ScoutReader(fs)
                    if later:assert m.scout()==0
                    before=m.attempts;old=m.records_bytes();setattr(m,kind,before+index)
                    assert m.scout(index=int(later))==code,(fs,later,kind,index,m.nd())
                    assert m.attempts==before+index and m.control()['state']==5
                    assert m.control()['admitted']==1+later and m.control()['stop_reason']==4
                    assert m.word(DIAG+OFF['quarantined'])==1
                    assert m.records_bytes()[:4096*int(later)]==old[:4096*int(later)]
                    if kind=='context_at':
                        assert m.control()['published']==int(later) and m.record(int(later))['commit']==1
                        if index==1:m.incomplete_query(int(later))
                        if not fs and not later and index==total:
                            (HERE/'build-shell/scout-a64-incomplete-0.nsr4').write_bytes(bytes(m.u.mem_read(BASE+0x4000,4096)))
                            (HERE/'build-shell/scout-a64-incomplete.nsc4').write_bytes(bytes(m.u.mem_read(CONTROL,128)))
                    else:assert m.control()['published']==1+later and m.record(int(later))['attempt_nd_result']==code
                    if kind=='fail_at':assert m.nd()['far']==m.nd()['fault_address']
                    check(kind,m,fs=fs,later=later,index=index)
                print(f'scout A64 speed={fs} later={later} {kind}: {total} boundaries PASS',flush=True)
        for status,result in [(0x8000,0),(0xc002,14),(0xc000,13),(2,11),(0xffffffff,14),(0x83fe,0)]:
            m=ScoutReader(fs);m.terminal_status=status
            if status==2:m.access_us=2000
            assert m.scout()==result;check('status',m,fs=fs,status=status)
        m=ScoutReader(fs);m.busy_count=0;assert m.scout()==0 and len(m.snapshot_reads)==4096;check('immediate-complete',m,fs=fs)
        for block in range(10,14):
            m=ScoutReader(fs);assert m.page(block)==0 and m.pin(block)==0 and m.page(block)==0 and m.page(block,1)==0
            assert m.nd()['qualification']==3 and m.cmds==3
        m=ScoutReader(fs)
        for block in range(5,14):assert m.page(block)==0
        assert m.page(1)==0 and m.cmds==10 and m.nd()['discovery_used']==0x1ff1
    m=ScoutReader();paused=[False]
    def pause(u,pc,n,ctx):
        if m.in_scout and m.submitted and pc==elf.addr('probe_read_insn') and u.reg_read(REGS[0])==0x17800014 and not paused[0]:
            paused[0]=True;u.emu_stop()
    m.u.hook_add(UC_HOOK_CODE,pause);m.in_page=m.in_scout=True;m.reset_regs()
    for i,v in enumerate((0x12345678,0,1)):m.u.reg_write(REGS[i],v)
    m.u.emu_start(elf.addr('scout_request'),STOP,count=80000000);assert paused[0]
    assert m.record(0)['commit']==1 and m.control()['published']==0
    (HERE/'build-shell/scout-a64-incomplete-0.nsr4').write_bytes(bytes(m.u.mem_read(BASE+0x4000,4096)))
    (HERE/'build-shell/scout-a64-incomplete.nsc4').write_bytes(bytes(m.u.mem_read(CONTROL,128)))
    m.u.emu_start(m.u.reg_read(a.UC_ARM64_REG_PC),STOP,count=80000000)
    assert m.record(0)['commit']==2 and m.record(0)['crc_valid']
    m=ScoutReader();gate_checks(m);gate_checks(m,False);legacy_gate()
    result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),scenarios=len(RECORDS),
        access_boundaries_first=32,access_boundaries_later=24,fault_cases=112,session_cases=0,context_cases=0,ownership_cases=0,clock_cases=0,
        records=RECORDS,atomic_final_publications=PUBLICATIONS,gate_checks=GATES,layout=dict(private=PRIV,nf=NFO),
        snapshot_each_source_byte_once=True,immutable_final=True,ordinary_open=True,modeled_crc_feature=1)
    (HERE/'build-shell/nand-scout-a64.json').write_text(json.dumps(result,indent=2)+'\n')
    print(f'PASS linked scout: {len(RECORDS)} scenarios; {len(PUBLICATIONS)} atomic FINAL publications; {len(GATES)} store gates; exact fixed DMA/R/C and one snapshot')

if __name__=='__main__':
    if sys.argv[1:]==['--gates-only']:
        m=ScoutReader();gate_checks(m);gate_checks(m,False);legacy_gate();print('PASS linked scout gates')
    else:main()
