#!/usr/bin/env python3
"""Rev37 linked decimal parser/range; synthetic NF, SOF and DMA only."""
import hashlib,json,struct
from test_nand_scout_a64 import ScoutReader,run,HERE,elf,BASE,CONTROL

def command(m,args):
    data=b'';pointers=[]
    for s in args:
        pointers.append(BASE+0xe000+len(data));data+=s.encode()+b'\0'
    m.u.mem_write(BASE+0xe000,data)
    m.u.mem_write(BASE+0xe100,struct.pack('<'+'Q'*len(pointers),*pointers))
    m.in_page=m.in_scout=True;m.failed=m.submitted=False;m.snapshot_reads=[]
    result=run(m,'scout_command',BASE+0xe100,len(args),1)
    m.in_page=m.in_scout=False
    return result

def main():
    accepted=[];refused=[];sequences=[]
    for fs in (0,1):
        for token in ('0','0000','0001','9','10','31','32','255','256','0512','1023'):
            m=ScoutReader(fs);assert command(m,['12345678',token])==0
            h=m.record(0);c=m.control();block=int(token)
            assert h['candidate_index']==block and h['row']==block*64 and m.row==block*64
            assert h['candidate_mapping']=='block-page0' and c['candidate_count']==1024 and c['candidate_table_crc32']==0
            assert c['used_mask']==1 and c['state']==(4 if block==1023 else 2) and h['outcome']==1
            assert run(m,'scout_record_valid',0)==1
            accepted.append(dict(fs=fs,token=token,row=m.row,state=c['state']))
        for tokens in (['1024'],['9999'],['10000'],['00000'],['-1'],['+1'],['0x10'],['1.0'],['1e2'],['12x'],['1','2'],['']):
            m=ScoutReader(fs);assert command(m,['12345678',*tokens])==23
            assert not m.attempts and not m.control()['admitted']
            refused.append(dict(fs=fs,tokens=tokens))
        for first in (511,1022):
            m=ScoutReader(fs);count=min(4,1024-first)
            for slot in range(count):
                assert command(m,['12345678',str(first+slot)])==0
                c=m.control();assert c['used_mask']==(1<<(slot+1))-1 and c['admitted']==slot+1
                before=m.attempts;frozen=m.records_bytes()
                assert command(m,['12345678',str(first)])==0 and m.attempts==before and m.records_bytes()==frozen
                if slot<count-1:
                    skipped=first+slot+2
                    assert command(m,['12345678',str(skipped)])==(4 if skipped<1024 else 23) and m.attempts==before
                    assert command(m,['12345678',str(first-1)])==4 and m.attempts==before
            c=m.control();assert c['state']==4 and c['stop_reason']==(2 if first==1022 else 1)
            assert m.cmds==count and sum(t[0]=='W' for t in m.trace)==4+6*count
            before=m.attempts
            assert command(m,['12345678','0'])==4 and m.attempts==before
            assert command(m,['12345678','1024'])==23 and m.attempts==before
            for slot in range(count):assert run(m,'scout_record_valid',slot)==1
            if first==1022:
                for slot in range(count):
                    (HERE/f'build-shell/scan-a64-tail-{fs}-{slot}.nsr4').write_bytes(bytes(m.u.mem_read(BASE+0x4000+slot*4096,4096)))
                (HERE/f'build-shell/scan-a64-tail-{fs}.nsc4').write_bytes(bytes(m.u.mem_read(CONTROL,128)))
            sequences.append(dict(fs=fs,first=first,control=c,commands=m.cmds))
        m=ScoutReader(fs);m.ff=0
        assert command(m,['12345678','1023'])==0 and m.control()['state']==3 and m.control()['stop_reason']==3
    result=dict(status='PASS',scope=__doc__,elf_sha256=hashlib.sha256(elf.b).hexdigest(),accepted=accepted,refused=refused,sequences=sequences,
                max_row=65472,budget=4,content_before_range_end=True)
    (HERE/'build-shell/nand-scan-a64.json').write_text(json.dumps(result,indent=2)+'\n')
    print(f'PASS linked scan: {len(accepted)} accepted / {len(refused)} refused grammar cases; {len(sequences)} resume/tail sequences')

if __name__=='__main__':main()
