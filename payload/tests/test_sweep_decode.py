#!/usr/bin/env python3
"""Strict offline SCAN grammar against native and linked production transcripts."""
from pathlib import Path
import hashlib,json,sys
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/'usb'))
from scan_decode import decode

def main():
    fixtures=[]
    for p in sorted((HERE/'build-shell').glob('sweep-*.txt')):
        if not (p.name.startswith('sweep-native-') or p.name.startswith('sweep-a64-') or p.name=='sweep-console.txt'):continue
        d=decode(p.read_text());assert d['complete'] and len(d['records'])==1024,p
        assert d['pending_block'] is None
        fixtures.append(dict(path=p.name,sha256=hashlib.sha256(p.read_bytes()).hexdigest(),done=d['done']))
    text=(HERE/'build-shell/sweep-native-0-1.txt').read_text();d=decode(text,'12345678')
    assert d['done']['content']==5 and d['done']['err']==19
    assert d['records'][39]['cls']=='FF' and d['records'][1023]['data'][-1]==0
    changes={
        'nonce':text.replace('nonce=12345678','nonce=87654321',1),
        'zero_nonce':text.replace('nonce=12345678','nonce=00000000'),
        'crc':text.replace('crc=0x','crc=0xf',1),
        'crc_value':text.replace('crc='+text.split('crc=',1)[1].split()[0],'crc=0x00000000',1),
        'data_value':text.replace('data=ff','data=fe',1),
        'duplicate':text.splitlines()[0]+'\n'+text,
        'missing_hex':text.replace(next(l+'\n' for l in text.splitlines() if l.startswith('SCAN_HEX ')),''),
        'hex_offset':text.replace('off=32','off=31',1),
        'hex_block':text.replace('SCAN_HEX b=0','SCAN_HEX b=1',1),
        'preview':text.replace('hdr=ffffffff','hdr=0fffffff',1),
        'counts':text.replace('content=5','content=6'),
        'done_nonce':text.replace('SCAN_DONE nonce=12345678','SCAN_DONE nonce=87654321'),
        'done_early':text.splitlines()[0]+'\n'+text.splitlines()[-1],
        'after_done':text+text.splitlines()[0]+'\n',
        'unknown_record':text+'SCAN_BOGUS reason=1\n',
        'extent':text.replace(' ch=2072',' ch=2071',1),
        'class':text.replace('cls=CONTENT','cls=FF',1),
    }
    for name,value in changes.items():
        try:decode(value)
        except ValueError:pass
        else:raise AssertionError(name)
    for count in (0,1,2,65,66,1024):
        partial=decode('\n'.join(text.splitlines()[:count]));assert not partial['complete']
    bad_nonce=False
    try:decode(text,'aabbccdd')
    except ValueError:bad_nonce=True
    assert bad_nonce
    (HERE/'build-shell/sweep-decoder.json').write_text(json.dumps(dict(status='PASS',fixtures=fixtures,negatives=list(changes)+['expected_nonce'],partial_cases=6),indent=2)+'\n')
    print('PASS sweep decoder: full production transcripts, CRC/extent/nonce/grammar and honest partials')
if __name__=='__main__':main()
