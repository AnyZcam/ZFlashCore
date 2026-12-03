#!/usr/bin/env python3
"""NAND44 card/pull parity and complete ranges containing failed page records.
Local synthetic captures only; no serial-device access.
"""
import io,json,tempfile,zlib
from pathlib import Path
from test_nand_host import HERE,Recorded,n
import nand_fastdump as fast

def records(data):
    body=data[2048:-512];assert len(body)%16==0
    return [n.FAST_PAGE.unpack_from(body,i) for i in range(0,len(body),16)]

def bad(function,*args):
    try:function(*args)
    except n.ProtocolError:return
    raise AssertionError('accepted invalid record')

def main():
    cases=[]
    with tempfile.TemporaryDirectory(prefix='nand-open-') as temp:
        for fs in (0,1):
            for kind in (0,1,2):
                out=Path(temp)/f'{fs}-{kind}'
                raw=(HERE/f'build-shell/open-pull-{fs}-{kind}.bin').read_bytes()
                r=n.receive(Recorded(io.BytesIO(raw)),out,count=64,nonce=0x12345678,send=False)
                assert r['complete'] and r['received']==64 and r['page_errors']==(64 if kind else 48)
                assert r['valid_pages']==64-r['page_errors'] and r['valid_extent'] is None
                assert r['attempted_extent']==[0,64] and r['format']=='NAND44' and r['revision']==44
                names=('main.bin','meta24.bin','status.bin')
                card=[(HERE/f'build-shell/open-card-{fs}-{kind}-{name}').read_bytes() for name in names]
                pull=[(out/('nand-'+name)).read_bytes() for name in names]
                assert card[:2]==pull[:2]
                # Records carry no clock: card and pull captures are identical per page.
                a,b=records(card[2]),records(pull[2]);assert a==b and len(a)==64
                for row,(physical,status,crc,flags,polls) in enumerate(a):
                    reason=flags>>8
                    expect=14 if kind==1 else 11 if kind==2 else [0,14,0,13,17,16,11,8][row%8]
                    assert physical==row and reason==expect and bool(flags&1)==(expect==0)
                    span=card[0][row*2048:(row+1)*2048]+card[1][row*24:(row+1)*24]
                    if flags&8:assert zlib.crc32(span)==crc and expect in (0,13,14,16)
                    else:assert span==b'\xa5'*2072 and crc==0 and expect in (8,11,17)
                assert int(n.fields(card[2][-512:],b'END')[b'page_errors'])==r['page_errors']
                # The standalone verifier accepts both the card files and the pulled files.
                for label,files in (('card',card),('pull',pull)):
                    folder=Path(temp)/f'{label}-{fs}-{kind}';folder.mkdir()
                    for name,data in zip(names,files):(folder/('nand-'+name)).write_bytes(data)
                    v=fast.verify(folder,legacy=folder/'legacy.txt')
                    assert v['complete'] and v['emitted']==64 and v['page_errors']==r['page_errors']
                    lines=[l for l in (folder/'legacy.txt').read_bytes().splitlines() if l.startswith(b'P ')]
                    assert len(lines)==64 and all(len(l)==127 for l in lines)
                damaged=bytearray(card[0]);damaged[2048*2+5]^=1
                folder=Path(temp)/f'damaged-{fs}-{kind}';folder.mkdir()
                for name,data in zip(names,(bytes(damaged),card[1],card[2])):(folder/('nand-'+name)).write_bytes(data)
                try:fast.verify(folder)
                except fast.FormatError:pass
                else:raise AssertionError('damaged main accepted')
                cases.append(dict(fs=fs,kind=kind,received=r['received'],valid_pages=r['valid_pages'],errors=r['page_errors'],parity=True))
        span=b'\xa5'*2072;page=[0,0,0,11<<8,0]
        assert n.fast_page_valid(page,span[:2048],span[2048:],0)==11
        for index,value in [(3,(11<<8)|1),(3,24<<8),(3,0),(2,1),(3,(11<<8)|16),(0,1)]:
            x=list(page);x[index]=value;bad(n.fast_page_valid,x,span[:2048],span[2048:],0)
        bad(n.fast_page_valid,page,b'\0'+span[1:2048],span[2048:],0)
        good=[5,0x8000,zlib.crc32(span),13,14]
        assert n.fast_page_valid(good,span[:2048],span[2048:],5)==0
        for index,value in [(1,0xc002),(1,0),(1,0xffffffff),(3,9),(3,5),(4,0),(2,1)]:
            x=list(good);x[index]=value;bad(n.fast_page_valid,x,span[:2048],span[2048:],5)
        # Old stop-on-source-error captures retain their historical partial semantics.
        legacy=HERE/'evidence/shell-rev39'
        if legacy.is_dir():
            for name,first,count,got in [('nand-partial.bin',0,71,20),('nand-empty-partial.bin',66,8,0)]:
                raw=(legacy/name).read_bytes()
                r=n.receive(Recorded(io.BytesIO(raw)),Path(temp)/name,first=first,count=count,nonce=0x12345678,send=False)
                assert not r['complete'] and r['received']==got and r['revision']==39
        else:print('NOTE evidence/shell-rev39 not present: legacy NDP1 partial-capture cases not run')
        p=Recorded(io.BytesIO(b''));p.version=b'rev41 usb-shell nand-verbs'
        try:n.receive(p,Path(temp)/'bounds',first=65535,count=2)
        except ValueError:pass
        else:raise AssertionError('out-of-domain sent')
        assert not p.commands
    result=dict(status='PASS',scope=__doc__,cases=cases,legacy_partial_captures=2 if legacy.is_dir() else 0,invalid_records=14,bounds_before_send=True)
    (HERE/'build-shell/nand-open-host.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS NAND44 open host: card/pull parity, interleaved/all-error completion, physical offsets, offline verifier and legacy text conversion')
if __name__=='__main__':main()
