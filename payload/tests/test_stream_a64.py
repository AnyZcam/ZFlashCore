#!/usr/bin/env python3
"""Linked CRC/copy/NOR guard execution. Synthetic memory/abort only."""
from collections import Counter
import hashlib
import json
import random
import struct
import zlib
import test_probe_a64 as p  # Also runs the original vector/access regressions.

u = p.unicorn
a = p.a
SRC = 0x900000000
DST = 0x910000000
data = random.Random(26).randbytes(32768)
records = []


def machine(hw=0):
    m = p.Machine()
    for address in (SRC, DST): m.u.mem_map(address, 0x10000)
    m.u.mem_write(SRC, data)
    m.u.mem_write(DST, b'\xa5'*32768)
    m.reset_regs()
    symbol = p.elf.symbols['crc32_hardware']
    feature = next(i for i in p.md.disasm(p.elf.at(symbol['value'],symbol['size']),symbol['value']) if i.mnemonic=='mrs')
    assert feature.op_str == 'x0, id_aa64isar0_el1'
    def features(cpu, pc, size, _):
        cpu.reg_write(a.UC_ARM64_REG_X0, hw << 16)
        cpu.reg_write(a.UC_ARM64_REG_PC, pc+4)
    m.u.hook_add(u.UC_HOOK_CODE, features, begin=feature.address, end=feature.address)
    return m


def call(m, name, args):
    for reg, value in zip(p.REGS,args): m.u.reg_write(reg,value)
    m.u.reg_write(p.REGS[30],p.STOP)
    m.u.emu_start(p.elf.addr(name),p.STOP,count=1000000)
    assert m.u.reg_read(a.UC_ARM64_REG_PC)==p.STOP
    return m.u.reg_read(p.REGS[0])


def crc_tests():
    cases = 0
    for hw in (0,1,15):  # Unsupported/reserved features must use the fallback.
        for offset in range(8):
            for size in (0,1,7,8,9,15,31,32,33,63,64,65,511,512,513,4096,16384):
                m=machine(hw)
                def read(cpu,access,address,n,value,_):
                    if SRC<=address<SRC+0x10000:
                        assert SRC+offset<=address and address+n<=SRC+offset+size
                        assert n in (1,8) and address%n==0
                m.u.hook_add(u.UC_HOOK_MEM_READ,read)
                value=call(m,'crc32_update',[0xffffffff,SRC+offset,size])
                assert value^0xffffffff==zlib.crc32(data[offset:offset+size])
                cases+=1
    m=machine(1);value=0xffffffff;pos=0
    for length in (1,7,63,511,4096,16384):
        value=call(m,'crc32_update',[value,SRC+pos,length]);pos+=length
    assert value^0xffffffff==zlib.crc32(data[:pos])
    records.append(dict(test='CRC',cases=cases,features=[0,1,15],streaming=True,strict_load_bounds=True))


def copy_tests():
    cases=0
    for so in range(8):
        for do in range(8):
            for n in (0,1,7,8,9,31,64,511,512,513):
                m=machine()
                def access(cpu,kind,address,size,value,_):
                    base,offset= (SRC,so) if SRC<=address<SRC+0x10000 else (DST,do)
                    if base<=address<base+0x10000:
                        assert base+offset<=address and address+size<=base+offset+n
                        assert size in (1,8) and address%size==0
                m.u.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
                assert call(m,'memcpy',[DST+do,SRC+so,n])==DST+do
                assert bytes(m.u.mem_read(DST,do+n+8))==b'\xa5'*do+data[so:so+n]+b'\xa5'*8
                cases+=1
    records.append(dict(test='memcpy',cases=cases,all_alignment_pairs=True,bounds=True))


def memset_tests():
    cases=0
    for offset in range(8):
        for size in (0,1,7,8,9,31,64,511,512,513,1064,16384):
            for value in (0,0xa5,0x1ff,-1):
                m=machine()
                def access(cpu,kind,address,n,v,_):
                    if DST<=address<DST+0x10000:
                        assert DST+offset<=address and address+n<=DST+offset+size
                        assert n in (1,8) and address%n==0
                m.u.hook_add(u.UC_HOOK_MEM_WRITE,access)
                assert call(m,'memset',[DST+offset,value&0xffffffff,size])==DST+offset
                assert bytes(m.u.mem_read(DST,offset+size+8))==b'\xa5'*offset+bytes([value&255])*size+b'\xa5'*8
                cases+=1
    records.append(dict(test='memset',cases=cases,all_alignments=True,strict_store_bounds=True))


def nor_tests():
    for fail_word in (None,1,64,128):
        m=machine();assert m.install()==0;m.reset_regs()
        m.u.mem_write(p.elf.addr('probe_ready'),struct.pack('<I',1))
        m.u.mem_write(p.TARGET,data[:4096]);seen=[]
        def load(cpu,pc,size,_):
            address=cpu.reg_read(p.REGS[0]);seen.append(address)
            if len(seen)==fail_word: m.exception(pc,0x96000010,far=address)
        m.u.hook_add(u.UC_HOOK_CODE,load,begin=p.elf.addr('probe_copy_insn'),end=p.elf.addr('probe_copy_insn'))
        result=call(m,'nor_stream_read',[0,DST,512])
        done=512 if fail_word is None else 4*(fail_word-1)
        assert result==(0 if fail_word is None else 2)
        assert bytes(m.u.mem_read(DST,520))==data[:done]+b'\xa5'*(520-done)
        assert len(seen)==(128 if fail_word is None else fail_word)
        assert seen==list(range(p.TARGET,p.TARGET+4*len(seen),4))
        fault=struct.unpack('<IIQQQ',m.u.mem_read(p.FAULT,32))
        assert fault[0]==0 and fault[1]==(fail_word is not None)
        if fail_word is not None:
            assert fault[2:]==(0x96000010,seen[-1],p.elf.addr('probe_copy_insn'))
        assert not any(p.TARGET<=address<p.TARGET+4096 for address,size,v in m.writes)
        records.append(dict(test='NOR stream guard',fault_word=fail_word,completed_prefix=done,loads=len(seen)))
    # The new active kind still rejects any other PC or a store syndrome.
    for pc,syndrome in [(p.elf.addr('probe_copy_insn')+4,0x96000010),
                        (p.elf.addr('probe_copy_insn'),0x96000050)]:
        m=machine();assert m.install()==0;m.reset_regs()
        m.u.mem_write(p.FAULT,struct.pack('<IIQQQ',3,0,0,0,0))
        m.exception(pc,syndrome)
        m.u.emu_start(m.u.reg_read(a.UC_ARM64_REG_PC),p.elf.addr('exc_handler'),count=1000)
        assert m.u.reg_read(a.UC_ARM64_REG_PC)==p.elf.addr('exc_handler')
    # Misaligned source or destination retains the old word extraction path.
    for so,do,n in [(1,0,511),(0,1,512),(3,2,509),(0,0,1)]:
        m=machine();m.u.mem_write(p.elf.addr('probe_ready'),struct.pack('<I',1))
        m.u.mem_write(p.TARGET,data[:4096])
        assert call(m,'nor_stream_read',[so,DST+do,n])==0
        assert bytes(m.u.mem_read(DST+do,n))==data[so:so+n]
    records.append(dict(test='NOR guard refusals and scalar edges',refusals=2,edge_cases=4))


def fused_nor_tests():
    crc_address=DST+0x8000
    cases=0
    for hw in (0,1,15):
        for so in range(8):
            for do in range(8):
                for size in (1,4,7,8,9,16,511,512):
                    m=machine(hw);m.u.mem_write(p.elf.addr('probe_ready'),struct.pack('<I',1))
                    m.u.mem_write(p.TARGET,data[:4096]);m.u.mem_write(crc_address,struct.pack('<I',0xffffffff))
                    def access(cpu,kind,address,n,value,_):
                        if p.TARGET<=address<p.TARGET+4096:
                            assert kind==u.UC_MEM_READ and n==4 and address%4==0
                            assert p.TARGET+(so&~3)<=address and address+n<=p.TARGET+((so+size+3)&~3)
                        if DST<=address<DST+4096 and kind==u.UC_MEM_WRITE:
                            assert DST+do<=address and address+n<=DST+do+size
                    m.u.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
                    assert call(m,'nor_stream_crc_read',[so,DST+do,size,crc_address])==0
                    assert bytes(m.u.mem_read(DST,do+size+8))==b'\xa5'*do+data[so:so+size]+b'\xa5'*8
                    crc=struct.unpack('<I',m.u.mem_read(crc_address,4))[0]
                    assert crc^0xffffffff==zlib.crc32(data[so:so+size])
                    cases+=1
    for failed in (1,2,63,64,65,127,128):
        m=machine(1);assert m.install()==0;m.reset_regs()
        m.u.mem_write(p.elf.addr('probe_ready'),struct.pack('<I',1))
        m.u.mem_write(p.TARGET,data[:4096]);m.u.mem_write(crc_address,struct.pack('<I',0xffffffff));seen=[]
        first=p.elf.addr('probe_fused_read0');second=p.elf.addr('probe_fused_read1')
        def load(cpu,pc,size,_):
            if pc not in (first,second):return
            address=cpu.reg_read(p.REGS[0])+(4 if pc==second else 0)
            seen.append((pc,address))
            if len(seen)==failed:m.exception(pc,0x96000010,far=address)
        m.u.hook_add(u.UC_HOOK_CODE,load)
        assert call(m,'nor_stream_crc_read',[0,DST,512,crc_address])==2
        prefix=8*((failed-1)//2)
        assert len(seen)==failed and [x[1] for x in seen]==list(range(p.TARGET,p.TARGET+4*failed,4))
        assert bytes(m.u.mem_read(DST,520))==data[:prefix]+b'\xa5'*(520-prefix)
        assert struct.unpack('<I',m.u.mem_read(crc_address,4))[0]==0xffffffff
        fault=struct.unpack('<IIQQQ',m.u.mem_read(p.FAULT,32))
        assert fault==(0,1,0x96000010,seen[-1][1],seen[-1][0])
        assert not any(p.TARGET<=address<p.TARGET+4096 for address,n,v in m.writes)
    for pc,syndrome in [(p.elf.addr('probe_fused_read1')+4,0x96000010),
                        (p.elf.addr('probe_fused_read0'),0x96000050),
                        (p.elf.addr('probe_fused_read1'),0x96000050)]:
        m=machine(1);assert m.install()==0;m.reset_regs()
        m.u.mem_write(p.FAULT,struct.pack('<IIQQQ',4,0,0,0,0));m.exception(pc,syndrome)
        m.u.emu_start(m.u.reg_read(a.UC_ARM64_REG_PC),p.elf.addr('exc_handler'),count=1000)
        assert m.u.reg_read(a.UC_ARM64_REG_PC)==p.elf.addr('exc_handler')
    m=machine(1);m.u.mem_write(p.elf.addr('probe_ready'),struct.pack('<I',1))
    m.u.mem_write(p.TARGET,data[:4096]);m.u.mem_write(crc_address,struct.pack('<I',0xffffffff))
    for off in range(0,4096,512):assert call(m,'nor_stream_crc_read',[off,DST,512,crc_address])==0
    assert struct.unpack('<I',m.u.mem_read(crc_address,4))[0]^0xffffffff==zlib.crc32(data[:4096])
    records.append(dict(test='NOR fused copy CRC',cases=cases,source_width=4,paired_RAM_store_width=8,
        failed_words=[1,2,63,64,65,127,128],failed_CRC_unpublished=True,complete_pair_prefix=True,
        no_later_load=True,no_NOR_stores=True,refusals=3,streaming_bytes=4096))


def costs():
    rows=[]
    for name,n,args in [('crc32_update',16384,[0xffffffff,SRC,16384]),
                        ('crc32_update',512,[0xffffffff,SRC,512]),
                        ('memcpy',16384,[DST,SRC,16384]),('memset',1064,[DST,0,1064]),
                        ('nor_stream_read',512,[0,DST,512]),
                        ('nor_stream_crc_read',512,[0,DST,512,DST+0x8000])]:
        m=machine(1);m.u.mem_write(p.elf.addr('probe_ready'),struct.pack('<I',1))
        count=Counter()
        def code(cpu,pc,size,_):
            count['instructions']+=1
            if bytes(cpu.mem_read(pc,4))==bytes.fromhex('9f3f03d5'):count['dsb']+=1
        def memory(cpu,kind,address,size,value,_):
            count['reads' if kind==u.UC_MEM_READ else 'writes']+=1
        m.u.hook_add(u.UC_HOOK_CODE,code)
        m.u.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
        call(m,name,args)
        rows.append(dict(function=name,bytes=n,counts=dict(count),data_accesses_per_byte=(count['reads']+count['writes'])/n))
    return rows


crc_tests();copy_tests();memset_tests();nor_tests();fused_nor_tests()
result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(p.elf.b).hexdigest(),
            records=records,hotpath_counts=costs(),hardware_timing=False)
(p.HERE/'build-shell/stream-a64.json').write_text(json.dumps(result,indent=2)+'\n')
print('PASS linked A64 stream: CRC feature gate/fallback, byte edges and streaming; 640 memcpy and 384 memset alignment/bound cases; NOR first/middle/last fault, PC/WnR guards and scalar edges')
print(json.dumps(result['hotpath_counts'],indent=2))
