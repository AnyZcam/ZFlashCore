#!/usr/bin/env python3
"""Generate the single-instruction handoff without modifying the proven source."""
from pathlib import Path
import hashlib
import json
import sys
HERE = Path(__file__).resolve().parent
SOURCE = HERE / 'nvme_bringup.S'
EXPECTED = '7c8774f81763aedc07348671f68e40027e49c35246a72adfaa97e5b05c67603a'
build = HERE / (sys.argv[1] if len(sys.argv) > 1 else 'build')
build.mkdir(exist_ok=True)
if '--zf' in sys.argv[2:] or '--z5ii' in sys.argv[2:] or '--z50ii' in sys.argv[2:]:
    sd_model = 'z50ii' if '--z50ii' in sys.argv[2:] else 'z5ii' if '--z5ii' in sys.argv[2:] else 'zf'
    zf_src = HERE / 'zf_bringup.S'
    out = zf_src.read_bytes()
    (build / 'bringup.S').write_bytes(out)
    (build / 'bringup-provenance.json').write_text(json.dumps({
        'source': 'payload/zf_bringup.S',
        'source_sha256': hashlib.sha256(out).hexdigest(),
        'generated_sha256': hashlib.sha256(out).hexdigest(),
        'change': f'NVMe-free {sd_model.upper()} bring-up: 24MHz checked counter, entry LED dot, direct B c_entry',
        'pre_C_commands': [],
        'original_file_modified': False,
        'model': sd_model,
        'model_constants': {'CNTFRQ_VAL': '24000000', 'STACK_TOP': '0x840214000',
                            'SCRATCH': '0x840215000', 'VEC_VA': '0x840216000'},
        'zr_constants': {},
        'milestone_delta': 'NVMe-free bring-up; SDH30 cold-init runs in C (sd_c.c)',
    }, indent=2)+'\n')
    sys.exit(0)
raw = SOURCE.read_bytes()
assert hashlib.sha256(raw).hexdigest() == EXPECTED, 'Bring-up source changed; review before rebuilding'
old = b'    bl  rt_qual_ns\n'
new = old + b'    b   c_entry                     /* C payload handoff: no raw write commands */\n'
assert raw.count(old) == 1
out = raw.replace(old, new)
profile = {}
model = 'z9' if '--z9' in sys.argv[2:] else 'z8' if '--z8' in sys.argv[2:] else 'z6iii' if '--z6iii' in sys.argv[2:] else 'zr' if '--zr' in sys.argv[2:] else None
if model:
    from zr_bringup import generate
    out, profile = generate(out, model)
out += b'\n#ifdef USB_SHELL\n.globl exc_handler\n#endif\n'
(build / 'bringup.S').write_bytes(out)
(build / 'bringup-provenance.json').write_text(json.dumps({
    'source': 'payload/nvme_bringup.S',
    'source_sha256': EXPECTED,
    'generated_sha256': hashlib.sha256(out).hexdigest(),
    'change': 'One B c_entry after BL rt_qual_ns; shell-only exc_handler export appended; original source retained',
    'pre_C_commands': ['Identify Controller','Create IO CQ1','Create IO SQ1','Identify Namespace 1'],
    'original_file_modified': False,
    'model': model,
    'model_constants': profile,
    'zr_constants': profile if model == 'zr' else {},
    'milestone_delta': 'private addresses, stock counter enable+progress check, 24MHz deadlines, I-cache left off, finite failure timing, progress LED, raw command tail omitted' if profile else None
}, indent=2)+'\n')
