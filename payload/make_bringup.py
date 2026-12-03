#!/usr/bin/env python3
"""Copy pinned model bring-up assembly into the build directory."""
from pathlib import Path
import hashlib, json, sys
HERE = Path(__file__).resolve().parent
MODELS = {
    'zr': ('nvme_bringup.S', 'd33ac89cd9ef21cc0bbeb478409250d322e47cacdc6114a30660abdc842c9c1e'),
}
build = HERE / (sys.argv[1] if len(sys.argv) > 1 else "build")
model = next((a[2:] for a in sys.argv[2:] if a.startswith('--') and a[2:] in MODELS), 'zr')
src_name, expected = MODELS[model]
raw = (HERE / src_name).read_bytes()
assert hashlib.sha256(raw).hexdigest() == expected, 'Bring-up source changed; review before rebuilding'
build.mkdir(exist_ok=True)
(build / 'bringup.S').write_bytes(raw)
(build / 'bringup-provenance.json').write_text(json.dumps({'model': model, 'source': src_name, 'sha256': expected}, indent=2) + '\n')
