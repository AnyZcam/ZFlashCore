#!/usr/bin/env python3
"""Offline ELF/island/disassembly checks. Never executes the payload."""
from pathlib import Path
import hashlib
import json
import re
import struct
import subprocess
import sys
import capstone
from capstone.arm64 import ARM64_OP_MEM, ARM64_OP_REG
HERE=Path(__file__).resolve().parent
LOAD=0x840200000
EXPECTED_ASM='7ca2f09b62a0e75c091d0baae553447c67f2eb4c1f2b4cbf392be423a7e9203e'

def sha(b): return hashlib.sha256(b).hexdigest()

class ELF:
    def __init__(self,path):
        self.b=Path(path).read_bytes()
        h=struct.unpack_from('<16sHHIQQQIHHHHHH',self.b)
        assert h[0][:6]==b'\x7fELF\x02\x01' and h[2]==183
        self.entry=h[4]
        sr=[struct.unpack_from('<IIQQQQIIQQ',self.b,h[6]+i*h[11]) for i in range(h[12])]
        names=self.b[sr[h[13]][4]:sr[h[13]][4]+sr[h[13]][5]]
        def string(b,p): return b[p:b.index(0,p)].decode()
        self.sections=[]
        for r in sr:
            self.sections.append(dict(name=string(names,r[0]),type=r[1],flags=r[2],addr=r[3],
                                      offset=r[4],size=r[5],link=r[6],align=r[8],entsize=r[9]))
        self.symbols={}
        for s in self.sections:
            if s['type']!=2: continue
            st=self.sections[s['link']]; strings=self.b[st['offset']:st['offset']+st['size']]
            for p in range(s['offset'],s['offset']+s['size'],s['entsize']):
                name,info,other,shndx,value,size=struct.unpack_from('<IBBHQQ',self.b,p)
                if not name: continue
                self.symbols[string(strings,name)]=dict(value=value,size=size,type=info&15,shndx=shndx)
    def addr(self,name): return self.symbols[name]['value']
    def at(self,a,n):
        for s in self.sections:
            if s['type']!=8 and s['addr']<=a and a+n<=s['addr']+s['size']:
                return self.b[s['offset']+a-s['addr']:s['offset']+a-s['addr']+n]
        raise AssertionError((hex(a),n))

def main():
    args = sys.argv[1:]
    shell_mode = bool(args and args[0] == '--shell')
    usb_mode = bool(args and args[0] == '--usb')
    if usb_mode or shell_mode: args.pop(0)
    build = HERE / ('build-shell' if shell_mode else 'build-usb' if usb_mode else 'build')
    payload = 'payload-shell' if shell_mode else 'payload-usb' if usb_mode else 'payload'
    image=Path(args[0]) if args else HERE/('SAPPLED-C-SHELL.BIN' if shell_mode else 'SAPPLED-C-USB.BIN' if usb_mode else 'SAPPLED-C.BIN')
    if not image.is_absolute(): image=HERE/image
    elf=ELF(HERE/(payload+'.elf')); flat=(HERE/(payload+'.bin')).read_bytes(); blob=image.read_bytes()
    original=(HERE.parent/'z6iii_nvme_b.S').read_bytes()
    assert sha(original)==EXPECTED_ASM
    needle=b'    bl  rt_qual_ns\n'
    derived=original.replace(needle,needle+b'    b   c_entry                     /* C payload handoff: no raw write commands */\n')
    derived+=b'\n#ifdef USB_SHELL\n.globl exc_handler\n#endif\n'
    assert (build/'bringup.S').read_bytes()==derived and original.count(needle)==1
    assert elf.entry==elf.addr('_start')==LOAD+0x1600
    assert struct.unpack_from('<I',blob)[0]==0x14000580
    assert blob[4:0x1500]==bytes(0x1500-4)
    witness=(HERE.parent.parent/'SAPPLED-Z6III.BIN').read_bytes()
    assert blob[0x1500:0x1600]==witness[0x1500:0x1600]
    assert struct.unpack_from('<Q',blob,0x1500)[0]==LOAD
    assert blob[0x1510:0x1514]==b'SAPP' and blob[0x1524]==4 and blob[0x1525] in (0,4)
    assert blob[0x1600:]==flat
    assert len(blob)==elf.addr('__image_end')-LOAD
    assert len(blob)<=elf.addr('__sapp_image_limit')==0x50000
    for s in elf.sections:
        if s['flags']&2 and s['type']!=8 and s['size']:
            p=s['addr']-(LOAD+0x1600)
            assert flat[p:p+s['size']]==elf.at(s['addr'],s['size'])
    low=elf.addr('__low_image_end') if '__low_image_end' in elf.symbols else elf.addr('__image_end')
    assert low<=elf.addr('__bss_start')
    assert elf.addr('__stack_bottom')==LOAD+0x10000
    assert low<=elf.addr('__stack_bottom')
    if elf.addr('__image_end')>low:
        assert shell_mode
        fast=next(s for s in elf.sections if s['name']=='.usb_fast')
        assert fast['addr']==elf.addr('__probe_scratch_end') and fast['addr']+fast['size']<=LOAD+elf.addr('__sapp_image_limit')
    if shell_mode and '__shell_profile' in elf.symbols:
        assert elf.addr('__bss_start')==LOAD+0x18000
        assert elf.addr('__vectors_end')<=elf.addr('__bss_start')<elf.addr('__bss_end')<=elf.addr('__probe_scratch_start')
    else: assert elf.addr('__bss_end')<=elf.addr('__stack_bottom')
    assert elf.addr('__stack_top')==LOAD+0x14000
    assert elf.addr('__qstate')==LOAD+0x15100 and elf.addr('__vectors')==LOAD+0x16000
    assert elf.addr('__bss_start')%8==0 and elf.addr('__bss_end')%8==0
    if not usb_mode: assert elf.addr('bounce')%4096==0 and elf.symbols['bounce']['size']==4096
    if usb_mode or shell_mode:
        assert elf.addr('__usb_dma_start') == LOAD+elf.addr('__sapp_usb_offset')
        assert elf.addr('__usb_dma_end') == elf.addr('__usb_dma_start')+0x20000
        arena = next(s for s in elf.sections if s['name'] == '.usb_dma')
        assert arena['type'] == 8 and arena['size'] == 0x20000
        assert elf.addr('__usb_dma_start') >= elf.addr('__vectors') + 0x800
    md=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_LITTLE_ENDIAN);md.detail=True
    def dis(a,z):
        v=list(md.disasm(elf.at(a,z-a),a));assert len(v)*4==z-a;return v
    run=dis(elf.addr('rt_run_cmds'),elf.addr('rt_qual_ns'))
    qual=[n for n,i in enumerate(run) if i.mnemonic=='bl' and i.operands[0].imm==elf.addr('rt_qual_ns')]
    assert len(qual)==1
    hand=run[qual[0]+1]
    assert hand.mnemonic=='b' and hand.operands[0].imm==elf.addr('c_entry')
    assert run[qual[0]-2].mnemonic=='cmp' and run[qual[0]-2].op_str=='x26, #3'
    assert run[qual[0]-1].mnemonic=='b.ne'
    cent=elf.symbols['c_entry']; entry=dis(cent['value'],cent['value']+cent['size'])
    calls=[i for i in entry if i.mnemonic=='bl']
    assert len(calls)==1 and calls[0].operands[0].imm==elf.addr('main')
    assert entry[0].mnemonic=='msr' and 'daifset' in entry[0].op_str
    assert entry[-1].mnemonic=='b' and entry[-1].operands[0].imm==entry[-1].address
    records=[struct.unpack('<6I2Q',elf.at(elf.addr('cmdtab')+40*i,40)) for i in range(4)]
    assert [r[:3] for r in records]==[(0,6,0),(0,5,0),(0,1,0),(0,6,1)]
    transcript=elf.at(elf.addr('transcript'),elf.addr('rt_zero_queues')-elf.addr('transcript'))
    assert len(transcript)%24==0
    steps=[struct.unpack_from('<4IQ',transcript,p) for p in range(0,len(transcript),24)]
    assert steps[-1][0]==0 and steps[-2][:2]==(11,5)
    assert steps[-4][:2]==(11,3) and steps[-3][:2]==(11,4)
    funcs={n:s for n,s in elf.symbols.items() if s['type']==2 and s['size'] and s['shndx']}
    rows=[];bad=[];byte_helpers={}
    for name,s in funcs.items():
        instructions=dis(s['value'],s['value']+s['size'])
        for i in instructions:
            rows.append(dict(function=name,va=hex(i.address),bytes=i.bytes.hex(),instruction=(i.mnemonic+' '+i.op_str).strip()))
            if i.mnemonic=='bl': assert i.operands[0].imm!=elf.addr('submit'),('C called asm submit',name)
            assert not any(i.reg_name(o.reg).startswith(('v','q','d','s')) for o in i.operands
                           if o.type==ARM64_OP_REG and i.reg_name(o.reg)!='sp'),(name,i.mnemonic,i.op_str)
            mem=[o.mem for o in i.operands if o.type==ARM64_OP_MEM]
            if not mem: continue
            m=i.mnemonic
            if m.startswith(('ldrb','strb','ldrsb','ldurb','sturb','ldursb')): width=1
            elif m.startswith(('ldrh','strh','ldrsh','ldurh','sturh','ldursh')): width=2
            elif m.startswith(('ldrsw','ldursw')): width=4
            else:
                regs=[i.reg_name(o.reg) for o in i.operands if o.type==ARM64_OP_REG]
                assert regs,(name,m,i.op_str)
                width=8 if regs[0].startswith('x') else 4
            for o in mem:
                if o.disp%width: bad.append((name,hex(i.address),m,i.op_str,width))
        if name in ('ld_16','ld_32','ld_64','st_16','st_32','st_64'):
            byte_helpers[name]=[(i.mnemonic+' '+i.op_str).strip() for i in instructions]
        if name in ('memcpy','memset','memcmp','strchr'):
            assert not any(i.mnemonic in ('bl','blr') for i in instructions),(name,'libc helper call')
    assert not bad,bad
    if not usb_mode: assert 'ld_32' in byte_helpers
    for name,lines in byte_helpers.items():
        memory=[x for x in lines if '[' in x and not '[sp' in x]
        assert all(x.startswith(('ldrb ','strb ')) for x in memory),(name,memory)
    required = ['usb_init','usb_pump','usb_tick','usb_ep0_event','usb_board_init','platform_delay_us'] if usb_mode else ['f_mount','f_open','f_read','f_write','f_sync','f_close','nvme_post','nvme_complete']
    if shell_mode: required = ['usb_init','usb_pump','usb_tick','usb_data_event','cdc_service','shell_service','f_mount','f_open','f_read','f_readdir','f_close','f_write','f_sync','blk_write','blk_sync','crc32_update','nvme_post','nvme_complete']
    if shell_mode and '__shell_profile' in elf.symbols:
        assert 'client_ops' in elf.symbols
        required += ['client_execute','nor_read']
        dev,text_shell=elf.at(elf.addr('sapp_wire_policy')+8,2)
        assert ('client_parse' in funcs)==bool(text_shell), 'linked text grammar differs from the wire policy'
        if dev: required += ['nor_id','nor_stat','nor_program','nor_erase','shell_nor_poll','f_rename']
    for name in required:
        assert name in funcs,name
    forbidden = ['malloc','calloc','free','f_mount','f_write','nvme_post','nvme_submit','platform_success'] if usb_mode else ['f_rename','f_unlink','f_getfree','f_mkfs']
    if shell_mode: forbidden = ['malloc','calloc','free','f_mkfs','platform_success']
    for name in forbidden:
        assert name not in elf.symbols,('unused path retained',name)
    assert not subprocess.check_output(['aarch64-linux-gnu-nm','-u',str(HERE/(payload+'.elf'))],text=True).strip()
    flags=(build/'toolchain.txt').read_text()
    for flag in ['-mstrict-align','-mgeneral-regs-only','-ffreestanding','-fno-builtin','-fno-pic',
                 '-fno-pie','-mbranch-protection=none','-fno-stack-protector','-ffunction-sections']:
        assert flag in flags,flag
    log=(build/'link.log').read_text()
    if not usb_mode and not shell_mode: assert '.text.f_rename' in log and '.text.f_unlink' in log
    assert not re.search(r'warning:|error:',log,re.I),log
    result=dict(status='PASS',scope='Static ELF/island/disassembly checks, no target execution',
        image=str(image),image_bytes=len(blob),image_sha256=sha(blob),flat_bytes=len(flat),elf_sha256=sha(elf.b),
        source_asm_sha256=EXPECTED_ASM,header_sha256=sha(blob[0x1500:0x1600]),
        handoff_pc=hex(hand.address),c_entry=hex(elf.addr('c_entry')),main=hex(elf.addr('main')),
        bss=[hex(elf.addr('__bss_start')),hex(elf.addr('__bss_end'))],
        stack=[hex(elf.addr('__stack_bottom')),hex(elf.addr('__stack_top'))],
        stack_gap_bytes=elf.addr('__stack_bottom')-(low if shell_mode and '__shell_profile' in elf.symbols else elf.addr('__bss_end')),
        bss_layout='above_vectors' if shell_mode and '__shell_profile' in elf.symbols else 'below_stack',
        bounce=None if usb_mode else hex(elf.addr('bounce')),
        transcript_records=len(steps),admin_records=[list(r) for r in records],
        c_function_count=len(funcs),c_instruction_rows=len(rows),misaligned_constant_offsets=bad,
        byte_helpers=byte_helpers,
        alignment_limit='Compiler strict-align plus constant-offset and byte-helper audit; not a proof of all runtime pointers',
        unresolved_symbols=0,unused_fatfs_paths_removed=True,profile='shell' if shell_mode else 'usb' if usb_mode else 'fatfs',
        usb_arena=[hex(elf.addr('__usb_dma_start')),hex(elf.addr('__usb_dma_end'))] if usb_mode or shell_mode else None)
    (build/'c-instructions.json').write_text(json.dumps(rows,indent=2)+'\n')
    (build/'verify-build.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:result[k] for k in ['status','image_bytes','image_sha256','bss','stack_gap_bytes','c_instruction_rows']},indent=2))
if __name__=='__main__': main()
