#!/usr/bin/env python3
"""Offline MAIN-mode grammar/counter/data checks; retain rev38 bare captures."""
from pathlib import Path
import json,re,sys
HERE=Path(__file__).resolve().parents[1];sys.path.insert(0,str(HERE/'usb'))
from scan_decode import decode

def main():
    cases=[]
    for p in sorted((HERE/'build-shell').glob('main-*.txt')):
        d=decode(p.read_text());assert d['complete'] and d['done']['basis']=='raw24'
        cases.append(dict(path=p.name,done=d['done']))
    bare_matches=[]
    for p in sorted((HERE/'evidence/shell-rev38').glob('sweep-*.txt')):
        a=p.read_text();b=(HERE/'build-shell'/p.name).read_text()
        # Time is observational; record/HEX fields and grammar must match.
        normalize=lambda t: re.sub(r'elapsed_ticks=[0-9]+','elapsed_ticks=<observed>',t)
        assert normalize(a)==normalize(b),p.name
        bare_matches.append(p.name)
    bare=decode((HERE/'evidence/shell-rev38/sweep-console.txt').read_text());assert bare['complete'] and 'stop' not in bare['done'] and len(bare['records'])==1024
    t=(HERE/'build-shell/main-native-0-0.txt').read_text()
    negatives={
        'class':t.replace('cls_raw=3','cls_raw=2',1),
        'basis':t.replace('basis=raw24','basis=decoded',1),
        'mode':t.replace('mode=main','mode=MAIN',1),
        'stop':t.replace('stop=2SIG','stop=10NZ'),
        'sig_count':t.replace('sig=2','sig=1'),
        'nz_count':t.replace('nonzero=2','nonzero=3'),
        'n_count':t.replace(' n=8',' n=9'),
        'premature':'\n'.join(t.splitlines()[:2]+[t.splitlines()[-1]])+'\n',
    }
    tie=(HERE/'build-shell/main-native-0-3.txt').read_text();negatives['tie_priority']=tie.replace('stop=10NZ','stop=2SIG')
    end=(HERE/'build-shell/main-native-0-4.txt').read_text();negatives['end_priority']=end.replace('stop=END','stop=2SIG')
    err=(HERE/'build-shell/main-native-0-6.txt').read_text();l=next(l for l in err.splitlines() if 'cls=ERR' in l)
    negatives['error_counts']=err.replace(l,l.replace('cls_raw=0','cls_raw=2'),1)
    for name,text in negatives.items():
        try:decode(text)
        except ValueError:pass
        else:raise AssertionError(name)
    assert not decode('\n'.join(t.splitlines()[:-1]))['complete']
    (HERE/'build-shell/main-decoder.json').write_text(json.dumps(dict(status='PASS',cases=cases,negatives=list(negatives),rev38_bare_preserved=True,bare_transcripts_match=bare_matches),indent=2)+'\n')
    print('PASS MAIN decoder: raw classes, full data, inclusive counters/tie order, truncation and rev38 bare compatibility')
if __name__=='__main__':main()
