#!/usr/bin/env python3
"""Reproduce FatFs R0.16 with official patches 1/2 and the sappOS exFAT fixes."""
from pathlib import Path
import hashlib
import json
import re
import subprocess
import sys
HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'fatResearch'
ROOT = BASE.parent
LOCAL_PATCH = HERE/'fatfs'/'sappos-exfat.patch'
OFFICIAL_FF = '3c30280ffe2d0fb19a5241d9ed9f20a2c3911c2861652ebf6ad57f74fb369250'
EXPECTED_FF = 'b240ff1fb1571c80d2acc736c7888d30442653c7cbcb82fa45263138500a96e9'
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def check():
    origin=json.loads((HERE/'fatfs/ORIGIN.json').read_text())
    for name,h in origin['vendored_sha256'].items():
        assert sha(HERE/'fatfs'/name)==h,name
    assert sha(HERE/'fatfs/ff.c')==EXPECTED_FF
    assert sha(LOCAL_PATCH)==origin['local_patch']['sha256']
    assert sha(HERE/'ffconf.h')==origin['config_sha256']
    print('FatFs R0.16 patch-2 + sappOS exFAT source/config hashes verified')
if '--check' in sys.argv:
    check()
    raise SystemExit
(HERE/'fatfs').mkdir(exist_ok=True)
inputs=[]
for name in ['ff.c','ff.h','diskio.h','ffunicode.c']:
    p=BASE/'upstream/fatfs-r016/source'/name
    inputs.append({'path':str(p.relative_to(ROOT)),'sha256':sha(p)})
    data=p.read_bytes()
    if name=='ff.c': data=data.replace(b'\r\n',b'\n')
    (HERE/'fatfs'/name).write_bytes(data)
logs=[]
for name in ['ff16p1.diff','ff16p2.diff']:
    p=BASE/'upstream/fatfs-patches'/name
    inputs.append({'path':str(p.relative_to(ROOT)),'sha256':sha(p)})
    logs.append(subprocess.check_output(['patch','--batch','--fuzz=0','ff.c',str(p)],cwd=HERE/'fatfs',text=True))
assert sha(HERE/'fatfs/ff.c')==OFFICIAL_FF
logs.append(subprocess.check_output(['patch','--batch','--binary','--fuzz=0','-p1','-i',str(LOCAL_PATCH)],
                                    cwd=HERE/'fatfs',text=True))
assert sha(HERE/'fatfs/ff.c')==EXPECTED_FF
config=BASE/'recommended/ffconf.h'
inputs.append({'path':str(config.relative_to(ROOT)),'sha256':sha(config)})
text=config.read_text()
changes={'FF_FS_NORTC':1,'FF_NORTC_MON':11,'FF_NORTC_MDAY':6,'FF_NORTC_YEAR':2026}
for name,value in changes.items():
    text,n=re.subn(r'(#define\s+'+name+r'\s+)\d+',lambda m:m[1]+str(value),text)
    assert n==1,name
(HERE/'ffconf.h').write_text(text)
origin={'release':'FatFs R0.16, official patch 1 then patch 2',
    'inputs':inputs,'patch_output':logs,
    'vendored_sha256':{n:sha(HERE/'fatfs'/n) for n in ['ff.c','ff.h','diskio.h','ffunicode.c']},
    'config_changes_from_recommended':changes,'config_sha256':sha(HERE/'ffconf.h'),
    'local_patch':{'path':'fatfs/sappos-exfat.patch','sha256':sha(LOCAL_PATCH),
        'base_ff_sha256':OFFICIAL_FF,
        'changes':'exFAT access timestamps on create/sync/mkdir and ValidDataLength on read-only file handles'},
    'license':'Original ChaN copyright/redistribution notices retained in sources'}
(HERE/'fatfs/ORIGIN.json').write_text(json.dumps(origin,indent=2)+'\n')
check()
