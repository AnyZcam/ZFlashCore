#!/usr/bin/env python3
"""Reproduce pE's archived instruction-gap experiment; no live/latency claims."""
from pathlib import Path
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
HERE=Path(__file__).resolve().parents[1]
ROOT=HERE.parents[3]
E=HERE/'evidence/shell-rev35'
B=HERE/'build-shell'

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    source=json.loads((E/'inputs/7-source.json').read_text());out=B/'path-audit';out.mkdir(exist_ok=True)
    archived={}
    for rev in (33,34):
        saved=HERE/f'evidence/shell-rev{rev}'
        with tempfile.TemporaryDirectory(prefix=f'rev35-path-audit-{rev}-') as tmp:
            w=Path(tmp)/'c'
            for row in source['source_trees'][str(rev)]:
                p=saved/'source'/row['path'];assert sha(p)==row['sha256']
                dest=w/row['path'];dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,dest)
            (w/'build-shell').mkdir(exist_ok=True)
            pe=w/'evidence/shell-rev30/pe-port_model.py';pe.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(HERE/'evidence/shell-rev30/pe-port_model.py',pe)
            for n in ('payload-shell.elf','payload-shell.bin'):
                p=saved/'artifacts'/n
                row=next(x for x in source['originals'] if x['name']==f'rev{rev}-{n}')
                assert sha(p)==row['sha256'];shutil.copyfile(p,w/n)
            subprocess.run([sys.executable,str(E/'inputs/3-race_worker.py'),str(w),str(out),str(rev),str(ROOT)],check=True)
        for row in source['source_trees'][str(rev)]:assert sha(saved/'source'/row['path'])==row['sha256']
        result=json.loads((out/f'linked-rev{rev}.json').read_text())
        pinned=json.loads((E/f'inputs/{5 if rev==33 else 6}-linked-rev{rev}.json').read_text())
        assert result==pinned,'archived reproduction changed'
        archived[str(rev)]=dict(elf_sha256=result['elf_sha256'],gaps=sorted({c['R6_to_status_instruction_distance'] for c in result['cases']}),
            gap_calls=result['cases'][0]['gap_calls'],cases=len(result['cases']))
    current=json.loads((B/'nand-freshness-a64.json').read_text())
    cases=current['cases']
    assert {c['R6_to_poll1_instructions'] for c in cases}=={3676}
    assert archived['33']['gaps']==[672] and archived['34']['gaps']==[3676]
    assert all(c['gap_calls']==archived['34']['gap_calls'] for c in cases)
    # Deliberately leave every critical source body unchanged. This is Part1,
    # not an unreviewed combined store/load implementation.
    def body(path,name):
        s=path.read_text();start=s.index(name+'(');start=s.index('{',start);depth=1;i=start+1
        while depth:
            depth+=(s[i]=='{')-(s[i]=='}');i+=1
        return s[start:i]
    funcs={'nand.c':['nand_context','nand_watch','access','poll','nand_status'],
           'scout.c':['scout_guard','scout_write_ok','control_valid']}
    unchanged=[]
    for file,names in funcs.items():
        for name in names:
            assert body(HERE/file,name)==body(E/'baseline'/file,name),(file,name)
            unchanged.append(file+':'+name)
    result=dict(status='PASS',scope=__doc__,archived=archived,elf_sha256=current['elf_sha256'],
        rev35_instruction_gap=3676,delta_vs_rev34=0,critical_bodies_unchanged=unchanged,
        gap_calls=cases[0]['gap_calls'],gap_call_events=cases[0].get('gap_events',[]),
        no_combined_path_shipped=True,archived_sources_rehashed=True)
    (B/'nand-path-audit.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS linked R6->poll1 audit: rev33 672; rev34 3676; rev35 3676. No timing or hardware retirement inference.')

if __name__=='__main__':main()
