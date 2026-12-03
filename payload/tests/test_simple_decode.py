#!/usr/bin/env python3
"""Independently decode actual rev36 records and the retained overwrite tuple."""
from pathlib import Path
import json,struct,sys,zlib
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/'usb'))
from scout_decode import decode_record,crc_record

def main():
    b=HERE/'build-shell';rows=[]
    for p in sorted(b.glob('simple-*.nsr4')):
        data=p.read_bytes();h=decode_record(data);d=data[0x100:0x650]
        w=lambda n:struct.unpack_from('<I',d,n)[0]
        assert h['crc_valid'] and h['attempt_nd_result']!=15
        assert all(w(n)==0 for n in (0x3c,0x49c,0x4a0,0x4a4,0x4a8,0x4ac))
        assert w(0x490)&0x240==0 and w(0x120)&~4==0
        assert not any(n in h for n in ('completion_fresh','slot_reusable','activity'))
        if h['observation_present']:
            obs=data[0x700:0xf18];changed=[i for i,v in enumerate(obs) if v!=0xa5]
            assert w(0x134)==len(changed) and w(0x124)==zlib.crc32(obs)
            assert w(0x4c)==(changed[0] if changed else 0xffffffff) and w(0x50)==(changed[-1] if changed else 0xffffffff)
            assert h['observed_full_span_overwrite']==(obs==b'\xff'*2072 and w(0x44)==w(0x48)==0)
        else:assert h['observed_full_span_overwrite'] is None
        if h['outcome']!=3:
            assert w(0x120)==4 and w(0x134)>0 and w(0x4c)==0 and w(0x50)==2071 and w(0x58)==1
        else:assert h['content']==h['hint_bits']==0 and w(0x58)==0
        rows.append(dict(file=p.name,**h))
    assert len(rows)==64,len(rows)
    source=bytearray((b/'simple-a64-0-immediate.nsr4').read_bytes());negatives=[]
    for offset,value in [(0x490,0xc3f^(1<<bit)) for bit in (0,1,2,3,4,5,10,11)]+[(0x54,0),(0x134,32),(0x4c,1),(0x50,2070),(0x44,1),(0x48,1),(0x494,0),(0x498,0),(0x124,0)]:
        d=bytearray(source);struct.pack_into('<I',d,0x100+offset,value);struct.pack_into('<I',d,0x60,crc_record(d))
        assert decode_record(d)['observed_full_span_overwrite'] is not True
        negatives.append(dict(offset=hex(offset),value=value))
    old=HERE/'evidence/shell-rev35/freshness-a64-0-complete_before_poll.nsr4'
    h=decode_record(old.read_bytes());assert h['attempt_nd_result']==15 and h['outcome']==3 and h['observed_full_span_overwrite']
    console=[]
    for fs in ('hs','fs'):
        text=(b/f'simple-console-{fs}.txt').read_text()
        assert 'observed_full_span_overwrite=1' in text
        assert not any(n in text for n in ('completion_fresh','slot_reusable','fresh_seen','activity='))
        assert max(map(len,text.splitlines()))<1024
        console.append(dict(speed=fs,max_line=max(map(len,text.splitlines()))))
    result=dict(status='PASS',scope=__doc__,records=rows,tuple_negatives=negatives,console=console,rev35_error_unchanged_on_decode=True)
    (b/'simple-decoder.json').write_text(json.dumps(result,indent=2)+'\n')
    print(f'PASS simple decoder: {len(rows)} actual records, {len(negatives)} inconsistent tuples; legacy error classification retained')

if __name__=='__main__':main()
