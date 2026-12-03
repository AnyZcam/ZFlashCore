#!/usr/bin/env python3
"""Independently decode actual native/linked scout outputs, never model envelopes."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/'usb'))
from scout_decode import decode_control, decode_record, crc_record, LEGACY_ROWS

def main():
    b=HERE/'build-shell';records=[]
    assert zlib.crc32(struct.pack('<9I',*LEGACY_ROWS))==0xba73411e
    for p in sorted(b.glob('scout-*.nsr4')):
        raw=p.read_bytes();d=decode_record(raw)
        records.append(dict(file=p.name,**d))
        if not d['crc_valid']:
            assert d['commit']==1 and d['result']=='UNKNOWN'
            if p.name=='scout-a64-before-final.nsr4':assert struct.unpack_from('<I',raw,0x60)[0]==crc_record(raw)
            continue
        prefix=raw[0x100:0x650]
        # Stable inherited NDR1 offsets, independently checked by rev37 verifier.
        assert struct.unpack_from('<I',prefix,0x08)[0]==int(d['outcome']==3)
        assert struct.unpack_from('<I',prefix,0x18)[0]==0
        assert struct.unpack_from('<I',prefix,0x20)[0]==0
        assert struct.unpack_from('<I',prefix,0x24)[0]==int(d['outcome']==3)
        assert struct.unpack_from('<I',prefix,0x4c8)[0]==1
        assert struct.unpack_from('<2I',prefix,0x4cc)==(d['nonce'],d['row'])
        measured=struct.unpack_from('<I',prefix,0x490)[0]
        assert d['observation_present']==int(measured&0xc3f==0xc3f)
    assert len(records)==12 and sum(r['crc_valid'] for r in records)==10
    controls=[]
    for p in sorted(b.glob('scout-*.nsc4')):
        d=decode_control(p.read_bytes());assert d['stable'];controls.append(dict(file=p.name,**d))
    assert len(controls)==5
    source=(b/'scout-native-four-0.nsr4').read_bytes();bad=0;incomplete=0
    for offset in range(4096):
        buf=bytearray(source);buf[offset]^=1
        try:
            d=decode_record(bytes(buf));assert offset==12 and not d['crc_valid']
            incomplete+=1
        except ValueError:bad+=1
    assert bad==4096 and incomplete==0  # FINAL2 xor1 is invalid commit3.
    for offset in (0x100,0x650,0x700,0xfff):
        buf=bytearray(source);struct.pack_into('<I',buf,12,1);buf[offset]^=0x80
        d=decode_record(bytes(buf));assert d['result']=='UNKNOWN' and not d['crc_valid']
    buf=bytearray(source);struct.pack_into('<I',buf,12,1);assert crc_record(buf)==crc_record(source)
    console=[]
    for speed in ('hs','fs'):
        text=(b/f'scout-console-{speed}.txt').read_text();lines=[s for s in text.splitlines() if s.startswith('RAW24_SCOUT ')]
        assert lines and max(map(len,lines))<1024
        for marker in ('REQUEST NEW','REQUEST RECORD','REQUEST REPLAY','REQUEST REFUSED request_code=3',
                       'content=UNKNOWN','main64_hex=UNKNOWN','block=0 page=0 row=0x00000000','C1=UNKNOWN',
                       'page_flags=0x00000004','input_sha256=','ESR=0x00000000','RECORD CPU=0x0000000840254000'):
            assert marker in text,marker
        console.append(dict(speed=speed,lines=len(lines),max_line=max(map(len,lines)),sha256=hashlib.sha256(text.encode()).hexdigest()))
    result=dict(status='PASS',scope=__doc__,records=records,controls=controls,corrupt_final_bytes_rejected=bad,
                incomplete_observation_unknown=True,console=console)
    (b/'scout-decoder.json').write_text(json.dumps(result,indent=2)+'\n')
    print(f'PASS scout decoder: {len(records)} actual records, {len(controls)} controls, every4096 corrupt-byte position, bounded HS/FS console')

if __name__=='__main__':main()
