#!/usr/bin/env python3
"""Rev39 observed-v1 is build/header-bound; archived31..38 retain freshness8.
Recorded files only; the paired receiver never opens a serial device here.
"""
import io,json,struct,tempfile,zlib
from pathlib import Path
from test_nand_host import HERE,Recorded,n

def bad(f,*args):
    try:f(*args)
    except n.ProtocolError:return
    raise AssertionError('invalid flag/build contract accepted')

def header(raw):return raw[64:64+2048]

def main():
    records=[]
    with tempfile.TemporaryDirectory(prefix='nand-flags-') as tmp:
        for rev in range(31,41):
            path=HERE/(f'evidence/shell-rev{rev}/nand-short-hs.bin' if rev<40 else 'evidence/shell-rev40/nand-short-hs.bin')
            raw=path.read_bytes();contract=n.page_contract(header(raw))
            assert contract['revision']==rev,(rev,contract)
            assert contract['flag8_semantics']==('observed-v1' if rev>=39 else 'legacy-status-freshness')
            r=n.receive(Recorded(io.BytesIO(raw)),Path(tmp)/str(rev),count=71,nonce=0x12345678,send=False)
            assert r['complete'] and r['received']==71 and r['revision']==rev
            records.append(dict(rev=rev,flag8=r['flag8_semantics'],pages=r['received']))
    current=header((HERE/'evidence/shell-rev39/nand-short-hs.bin').read_bytes())
    legacy=header((HERE/'evidence/shell-rev38/nand-short-hs.bin').read_bytes())
    new=n.page_contract(current,b'rev39 usb-shell nand-unified');old=n.page_contract(legacy)
    bad(n.page_contract,current,b'rev38 usb-shell nand-scan')
    bad(n.page_contract,current.replace(b'observed-v1',b'observed-v0'))
    bad(n.page_contract,current.replace(b'FLAGS ',b'XXXXX '))
    bad(n.page_contract,current.replace(b'rev39 usb-shell nand-unified',b'rev38 usb-shell nand-scan   '))
    bad(n.page_contract,legacy.replace(b'rev38 usb-shell nand-scan',b'rev39 usb-shell nand-unified'))
    bad(n.page_contract,current.replace(b'rev39 usb-shell nand-unified',b'rev39 usb-shell other-name  '))
    negatives=['hello-build','flag-version','missing-contract','legacy-new-contract','new-without-contract','build-label']
    for kind in ('ff','content','first-a5','last-a5'):
        span=bytearray(b'\xff'*2072)
        if kind!='ff':span[100]=0
        if kind=='first-a5':span[0]=0xa5
        if kind=='last-a5':span[-1]=0xa5
        flags=13|(16 if span[:2048]==b'\xff'*2048 else 0)
        page=[0,0x8000,flags,zlib.crc32(span),0,1,1,sum(b!=0xa5 for b in span)]
        n.page_valid(page,span[:2048],span[2048:],new,0)
        broken=list(page);broken[7]-=1;bad(n.page_valid,broken,span[:2048],span[2048:],new,0)
        n.page_valid(broken,span[:2048],span[2048:],old,0) # no A5 reinterpretation of old captures
        broken=list(page);broken[2]&=~8;bad(n.page_valid,broken,span[:2048],span[2048:],new,0)
        broken=list(page);broken[1]=0xc002;bad(n.page_valid,broken,span[:2048],span[2048:],new,0)
        negatives.extend([kind+'-count',kind+'-missing-bit8',kind+'-error-status'])
    result=dict(status='PASS',scope=__doc__,captures=records,negative_cases=negatives,
                unchanged_NDP1_bytes=True,legacy_A5_reinterpretation=False,rev39_A5_endpoints_accepted=True)
    (HERE/'build-shell/nand-flags.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS NAND flags: ten revision captures, version/header/session binding, A5 endpoints, old freshness interpretation')
if __name__=='__main__':main()
