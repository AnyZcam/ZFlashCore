#!/usr/bin/env python3
"""Independent rev35 error-observation labels from retained actual-code records."""
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/'usb'))
from scout_decode import decode_record, crc_record

def main():
    b=HERE/'build-shell';records=[]
    for path in sorted(b.glob('freshness-*.nsr4')):
        raw=path.read_bytes();h=decode_record(raw)
        if not h['crc_valid'] or h['attempt_nd_result']!=15:continue
        assert h['outcome']==3 and h['content']==h['hint_bits']==0
        assert h['completion_fresh']==h['slot_reusable']==False
        obs=raw[0x700:0xf18];prefix=raw[0x100:0x650]
        word=lambda offset:struct.unpack_from('<I',prefix,offset)[0]
        if h['observation_present']:
            count=sum(v!=0xa5 for v in obs)
            assert count==word(0x134) and zlib.crc32(obs)==word(0x124)
            assert h['activity']==('RAM_CHANGED' if count==2072 else 'PARTIAL_OBSERVATION' if count else 'UNKNOWN')
            assert h['observed_full_span_overwrite']==bool(obs==b'\xff'*2072 and not word(0x44) and not word(0x48))
        else:assert h['activity']=='UNKNOWN' and h['observed_full_span_overwrite'] is None
        assert word(0x08)==word(0x24)==1 and word(0x0c)==15 and word(0x58)==word(0x4ac)==0
        records.append(dict(file=path.name,**h))
    assert len(records)>=28,len(records)
    source=bytearray((b/'freshness-a64-0-complete_before_poll.nsr4').read_bytes())
    # A CRC-consistent but incomplete/inconsistent tuple must not claim full
    # overwrite. CRC protects storage consistency, not the provenance of fields.
    negatives=[]
    mutations=[(0x490,0xc3f^(1<<bit)) for bit in (0,1,2,3,4,5,10,11)]
    mutations += [(0x54,0),(0x134,32),(0x4c,1),(0x50,2070),(0x44,1),(0x48,1),(0x494,0),(0x498,0),(0x124,0)]
    for offset,value in mutations:
        data=bytearray(source);struct.pack_into('<I',data,0x100+offset,value)
        struct.pack_into('<I',data,0x60,crc_record(data));d=decode_record(data)
        assert d['observed_full_span_overwrite'] is not True,(offset,value)
        assert d['outcome']==3 and not d['slot_reusable'] and not d['completion_fresh']
        negatives.append(dict(offset=hex(offset),value=value))
    old=HERE/'evidence/shell-rev35/inputs/6-linked-rev34.json'
    # The archived no-observation format remains UNKNOWN, not zero NAND data.
    old_record=HERE/'build-shell/path-audit/rev34-HS-complete_before_poll.nsr4'
    d=decode_record(old_record.read_bytes());assert d['activity']=='UNKNOWN' and d['observed_full_span_overwrite'] is None
    console=[]
    for p in sorted(b.glob('freshness-native-*.txt')):
        text=p.read_text();lines=text.splitlines();maximum=max(map(len,lines));assert maximum<1024
        assert 'attempt_code=15' in text and 'content=UNKNOWN' in text and 'continuation_allowed=0' in text
        assert 'completion_fresh=0 slot_reusable=0' in text
        console.append(dict(file=p.name,max_line=maximum,sha256=hashlib.sha256(p.read_bytes()).hexdigest()))
    assert len(console)==10
    result=dict(status='PASS',scope=__doc__,records=records,tuple_negatives=negatives,console=console,rev34_unmeasured_compatible=True)
    (b/'freshness-decoder.json').write_text(json.dumps(result,indent=2)+'\n')
    print(f'PASS freshness decoder: {len(records)} actual error records; {len(negatives)} incomplete/contradictory tuples; immutable error classification')

if __name__=='__main__':main()
