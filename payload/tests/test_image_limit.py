"""Relink a built Milestone N image at the SAPP file-size boundary, offline."""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PAYLOAD = Path(__file__).resolve().parents[1]
CAP = 0x50000
sys.path.insert(0, str(PAYLOAD))
from verify_build import ELF


def check(folder):
    build = json.loads((folder / 'build.json').read_text())
    model = build['model']
    assert build['variant'] == 'N' and model in ('zr', 'z8', 'z6iii', 'zf', 'z5ii', 'z9')
    original = (folder / build['image']).read_bytes()
    base = struct.unpack_from('<Q', original, 0x1500)[0]
    linked_len = ELF(folder / 'build/payload.elf').addr('__image_end') - base
    if model == 'z9':
        assert len(original) % 4096 == 0 and len(original) == ((linked_len + 0xfff) & ~0xfff)
    else:
        assert len(original) == linked_len
    objects = re.findall(r'^LOAD (\S+\.o)$', (folder / 'build/payload.map').read_text(), re.M)
    assert objects
    objects = [folder / 'build' / Path(obj).name for obj in objects]
    cross = os.environ.get('CROSS_COMPILE', 'aarch64-linux-gnu-')
    with tempfile.TemporaryDirectory() as name:
        tmp = Path(name)
        elf, body, image = (tmp / ('test.' + ext) for ext in ('elf', 'bin', 'BIN'))
        for target in (CAP, CAP + 4):
            padding = target - linked_len
            assert padding >= 0 and padding % 4 == 0
            source = '.section .info_ro,"a"\n.balign 4\n.global cap_test_tail\ncap_test_tail:\n'
            if padding:
                source += f'.space {padding - 4}\n.word 0xabcd3100\n'
            subprocess.run([cross + 'as', '-o', tmp / 'tail.o', '-'], input=source, text=True, check=True)
            link = subprocess.run([
                cross + 'ld', '--gc-sections', '-z', 'noexecstack', '-u', 'cap_test_tail',
                '--defsym=__shell_profile=1', '--defsym=__milestone_n=1',
                f'--defsym=__{model}_profile=1', f'--defsym=__payload_base={base:#x}',
                '-T', 'link.ld', '-o', elf, *objects, tmp / 'tail.o'
            ], cwd=PAYLOAD, capture_output=True, text=True)
            if target > CAP:
                assert link.returncode and 'SAPP image exceeds file limit' in link.stderr, link.stderr
                print(f'{model} 0x{target:x} rejected by the image-limit assertion')
                continue
            link.check_returncode()
            subprocess.run([cross + 'objcopy', '-O', 'binary', elf, body], check=True)
            subprocess.run([sys.executable, PAYLOAD / 'pack_milestone_a.py', elf, body, image], check=True)
            packed = image.read_bytes()
            last_word = struct.pack('<I', 0xabcd3100) if padding else original[-4:]
            assert len(packed) == target and packed[-4:] == last_word
            print(f'{model} 0x{target:x} linked and packed, final word verified')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build_outputs', nargs='+', type=Path, help='e.g. out/zr-n-framed out/z8-n-framed')
    for output in parser.parse_args().build_outputs:
        check(output.resolve())
