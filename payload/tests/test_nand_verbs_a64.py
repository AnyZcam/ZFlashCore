#!/usr/bin/env python3
"""Rev41 grammar-only checks on the linked parser; synthetic MMIO, no live IO."""
import hashlib,json
from test_nand_open_a64 import OpenReader,HERE,elf,BASE,run,NS
from test_nf_init_a64 import target_layout

fields='mode first total nonce job_state'.split()
layout=target_layout('#include <stddef.h>\n#include "nand_private.h"\nconst uint32_t layout[] __attribute__((section(".layout")))={'+','.join('offsetof(struct nand_private,'+n+')' for n in fields)+'};\n',HERE/'build-shell/nand-verbs-layout.c')
OFF=dict(zip(fields,layout))

def main():
    rows=[]
    accepted=[
        ('dump',1,0,65536,0,1),
        ('dump 0 0 0 0',1,0,1,0,1),
        ('dump 1023 63 1023 63',1,65535,1,0,1),
        ('dump 0 63 1 0',1,63,2,0,1),
        ('dump 0x3ff 0x3f 0x3ff 0x3f',1,65535,1,0,1),
        ('pull 12345678',2,0,65536,0x12345678,0),
        ('pull ffffffff 0 0 0 0',2,0,1,0xffffffff,0),
        ('pull 12345678 1023 63 1023 63',2,65535,1,0x12345678,0),
        ('pull 12345678 0 63 1 0',2,63,2,0x12345678,1),
    ]
    rejected=[('',23),('unknown',23),('dump card',23),
        ('dump pull 12345678',23),('dump card 0 0 0 0',23),
        ('dump pull 12345678 0 0 0 0',23),('dump unknown',23),
        ('dump card 0 0 0',23),('pull',23),('pull 00000000',23),
        ('pull 1234567',23),('pull 123456789',23),('pull 1234567g',23),
        ('pull ABCDEF12',23),('pull 0x123456',23),('pull card',23),
        ('dump 0',23),('dump 0 0',23),('dump 0 0 0',23),
        ('dump 0 0 0 0 0',23),('pull 12345678 0',23),
        ('pull 12345678 0 0 0',23),('pull 12345678 0 0 0 0 0',23),
        ('dump 1024 0 1024 0',3),('dump 0 64 1 0',3),
        ('dump 1 0 0 63',3),('pull 12345678 0 0 1024 0',3),
        ('pull 12345678 0 0 1023 64',3)]
    for fs in (0,1):
        for command,mode,first,count,nonce,filesystem in accepted:
            m=OpenReader(fs);m.u.mem_write(BASE+0xe800,command.encode()+b'\0')
            assert run(m,'nand_command',BASE+0xe800,1,filesystem)==0,command
            actual={n:m.word(NS+o) for n,o in OFF.items()}
            assert actual==dict(mode=mode,first=first,total=count,nonce=nonce,job_state=2),actual
            assert m.cmds==0 # Admission/profile only; no array read before stepping.
            rows.append(dict(fs=fs,command=command,code=0,**actual))
        for command,expected in rejected:
            m=OpenReader(fs);before=m.attempts
            m.u.mem_write(BASE+0xe800,command.encode()+b'\0')
            code=run(m,'nand_command',BASE+0xe800,1,1)
            assert code==expected and m.attempts==before and not m.cmds,(command,code)
            rows.append(dict(fs=fs,command=command,code=code))
        for command,idle,filesystem,expected in [('dump',1,0,19),('pull 12345678',0,1,1)]:
            m=OpenReader(fs);before=m.attempts;m.u.mem_write(BASE+0xe800,command.encode()+b'\0')
            assert run(m,'nand_command',BASE+0xe800,idle,filesystem)==expected
            assert m.attempts==before and not m.cmds
            rows.append(dict(fs=fs,command=command,code=expected,idle=idle,filesystem=filesystem))
        print('PASS linked NAND verbs speed=',fs,flush=True)
    result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),
                accepted=2*len(accepted),rejected=2*len(rejected),admission_checks=4,cases=rows)
    (HERE/'build-shell/nand-verbs-a64.json').write_text(json.dumps(result,indent=2)+'\n')

if __name__=='__main__':main()
