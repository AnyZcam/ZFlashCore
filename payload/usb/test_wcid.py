#!/usr/bin/env python3
"""Walk bytes returned by the native EP0 fixture. Optional image checks use packaged BIN bytes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import tempfile
import uuid

PAYLOAD = Path(__file__).resolve().parents[1]
OS2_HASH = 'a30c73a6ada7d71d76b3206f251da2ef08f30d90ce556c670e521473600ebf44'
BOS_HASH = '4d7bea3e7ad071482aa21d3319474f9007383ca79f4c345fd708813db4e47d58'
GUID = '{C2AEA90F-360B-4643-ACFA-0597F439EC54}'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def walk_config(data, kind, high_speed, wcid):
    fields = []
    offset = 0
    while offset < len(data):
        size = data[offset]
        assert 2 <= size <= len(data)-offset
        fields.append(data[offset:offset+size])
        offset += size
    mps = struct.pack('<H', 512 if high_speed else 64)
    total = 84 if wcid else 75
    assert len(data) == total
    assert fields == [
        bytes((9, kind, total, 0, 2+wcid, 1, 0, 0xc0, 0)),
        bytes.fromhex('08 0b 00 02 02 02 01 00'), bytes.fromhex('09 04 00 00 01 02 02 01 00'),
        bytes.fromhex('05 24 00 10 01'), bytes.fromhex('05 24 01 00 01'), bytes.fromhex('04 24 02 02'),
        bytes.fromhex('05 24 06 00 01'), bytes.fromhex('07 05 83 03 10 00 09'),
        bytes.fromhex('09 04 01 00 02 0a 00 00 00'),
        b'\x07\x05\x81\x02'+mps+b'\0', b'\x07\x05\x02\x02'+mps+b'\0',
    ] + ([bytes.fromhex('09 04 02 00 00 ff 00 00 00')] if wcid else [])


def walk_os(wire):
    bos, os2 = wire['bos'], wire['os2']
    assert sha(bos) == BOS_HASH and sha(os2) == OS2_HASH
    assert struct.unpack_from('<BBHB', bos) == (5, 15, len(bos), 1)
    assert bos[5:9] == bytes((28, 16, 5, 0))
    assert uuid.UUID(bytes_le=bos[9:25]) == uuid.UUID('D8DD60DF-4589-4CC7-9CD2-659D9E648A9F')
    assert struct.unpack_from('<IHBB', bos, 25) == (0x06030000, len(os2), 0x54, 0)
    assert struct.unpack_from('<HHIH', os2) == (10, 0, 0x06030000, len(os2))
    assert struct.unpack_from('<HHBBH', os2, 10) == (8, 2, 2, 0, len(os2)-10)
    ids = b'WINUSB'.ljust(16, b'\0')
    assert struct.unpack_from('<HH16s', os2, 18) == (20, 3, ids)
    name = 'DeviceInterfaceGUIDs\0'.encode('utf-16-le')
    data = (GUID+'\0\0').encode('utf-16-le')
    assert struct.unpack_from('<HHHH', os2, 38) == (132, 4, 7, len(name))
    assert os2[46:] == name + struct.pack('<H', len(data)) + data
    assert wire['string'] == bytes((18, 3))+'MSFT100'.encode('utf-16-le')+b'\x54\0'
    compat = wire['compat1']
    assert struct.unpack_from('<IHHB7s', compat) == (64, 0x100, 4, 2, bytes(7))
    assert compat[16:40] == b'\0\1'+bytes(22)
    assert compat[40:] == b'\2\1'+ids+bytes(6) and wire['compat_page'] == compat
    props = wire['props_if']
    assert struct.unpack_from('<IHHHIIH', props) == (len(props), 0x100, 5, 1, len(props)-10, 7, len(name))
    assert props[20:] == name + struct.pack('<I', len(data)) + data
    assert wire['props_dev'] == props


def simulate(tmp, wcid):
    exe = tmp / f'sim-{int(wcid)}'
    subprocess.run([*shlex.split(os.environ.get('HOST_CC', 'cc')), '-std=gnu11', '-O1', '-g',
                    '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                    '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections',
                    '-DUSB_HOST_TEST', '-DUSB_SHELL', '-DPAYLOAD_SAP1=1', '-DPAYLOAD_DEV_EXTRACT=1',
                    '-DPAYLOAD_MODEL_ZR', f'-DPAYLOAD_USB_WCID={int(wcid)}', '-I.', 'usb/test_wcid.c',
                    'usb/board.c', 'usb/dwc3.c', 'usb/ep0.c', 'usb/bulk.c', 'usb/cdc.c', 'client_whiteboard.c',
                    'client_framed.c', 'probe.c', 'perf.c', 'crc32.c', '-o', str(exe)], cwd=PAYLOAD, check=True)
    output = subprocess.check_output([str(exe)], text=True)
    wires, traces, counts = {}, {0: [], 1: []}, None
    for line in output.splitlines():
        kind, *fields = line.split()
        if kind == 'WIRE':
            fs, config, name, value = fields
            wires.setdefault((int(fs), int(config)), {})[name] = bytes.fromhex(value)
        elif kind == 'CDC':
            fs, addr, word = fields
            traces[int(fs)].append((int(addr, 16), int(word, 16)))
        elif kind == 'COUNTS':
            counts = dict(zip(('descriptor_reads', 'recoverable_stalls', 'oversized_compat_chains'),
                              map(int, fields), strict=True))
        else:
            raise AssertionError(line)
    assert counts and counts['oversized_compat_chains'] == (32 if wcid else 0)
    for fs in (0, 1):
        wire = wires[fs, 0]
        assert wire == wires[fs, 1] and len(wire) == (12 if wcid else 5)
        assert wire['device'] == bytes((18, 1, wcid, 2))+bytes.fromhex('ef02014009120100000200000001')
        assert wire['qualifier'] == bytes((10, 6, wcid, 2))+bytes.fromhex('ef0201400100')
        assert wire['language'] == bytes.fromhex('04030904')
        walk_config(wire['config'], 2, not fs, wcid)
        walk_config(wire['other'], 7, fs, wcid)
        if wcid:
            walk_os(wire)
        assert any(a == 0x1788c82c and w & 15 == 6 for a, w in traces[fs])  # bulk IN START
        assert any(a == 0x1788c83c and w & 15 == 8 for a, w in traces[fs])  # bulk OUT END
    return wires, traces, counts


def check_image(directory, wire, wcid):
    sys.path.insert(0, str(PAYLOAD))
    from verify_build import ELF
    receipt = json.loads((directory/'build.json').read_text())
    blob = (directory/receipt['image']).read_bytes()
    elf = ELF(directory/'build/payload.elf')
    base = elf.addr('__image_start') - 0x1600
    assert sha(blob) == receipt['sha256'] and bool(receipt['build_flags'].get('PAYLOAD_USB_WCID', 0)) == wcid
    symbols = dict(device='device_descriptor', qualifier='qualifier_descriptor',
                   language='language_descriptor', config='config_descriptor')
    os_symbols = dict(bos='wcid_bos', string='wcid_string', os2='wcid_os2',
                      compat1='wcid_compat1', props_if='wcid_props1')
    if wcid:
        symbols.update(os_symbols)
    else:
        assert not set(os_symbols.values()).intersection(elf.symbols)
    for key, sym in symbols.items():
        off = elf.addr(sym)-base
        expected = wire[key]  # the full-speed configuration is the immutable template
        assert elf.symbols[sym]['size'] == len(expected) and blob[off:off+len(expected)] == expected
    return dict(image=receipt['image'], sha256=sha(blob), bytes=len(blob), descriptors_checked=len(symbols),
                flags=receipt['build_flags'], low_stack_clearance=elf.addr('__stack_bottom')-elf.addr('__low_image_end'),
                perf_line=b'PERF FL0 hz=' in blob, perf_record='perf_verify' in elf.symbols)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path)
    parser.add_argument('--legacy-image', type=Path)
    parser.add_argument('--previous-image', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        old, cdc0, old_counts = simulate(Path(tmp), False)
        new, cdc1, new_counts = simulate(Path(tmp), True)
    assert cdc0 == cdc1
    for key, wire in old.items():
        for desc in ('config','other'):
            assert wire[desc][9:] == new[key][desc][9:75]
            assert [i for i,(a,b) in enumerate(zip(wire[desc],new[key][desc])) if a!=b] == [2,4]
        for desc in ('device','qualifier'):
            assert [i for i,(a,b) in enumerate(zip(wire[desc],new[key][desc])) if a!=b] == [2]
    result = dict(status='PASS', legacy=old_counts, wcid=new_counts, speeds=['HS','FS'],
                  cdc_register_writes={('FS' if fs else 'HS'):dict(count=len(trace),
                      sha256=sha(b''.join(struct.pack('<II',addr,word) for addr,word in trace)))
                      for fs,trace in cdc0.items()},
                  os2_sha256=sha(new[0,0]['os2']), bos_sha256=sha(new[0,0]['bos']),
                  served_hex={k:new[0,0][k].hex() for k in ('bos','string','os2','compat1','props_if')},
                  interface_guid=GUID, verified=['default and configured descriptor reads',
                      'both speed configurations and their other-speed replies','IF2 scoped WINUSB',
                      'malformed requests and recoverable stalls','CDC configuration, START and END traces',
                      'IF2 alt 0 and whiteboard with live RX lease and backpressured bulk IN; byte-exact data',
                      '64+0 data chain, early status, reset, preemption and pre-ack snapshots',
                      'ownership, residual and status fault on each TRB'], live_operations=0)
    for name, directory, enabled in [('image', args.image, True), ('control', args.legacy_image, False),
                                     ('previous', args.previous_image, False)]:
        if directory:
            result[name] = check_image(directory, (new if enabled else old)[1,0], enabled)
    if args.image and args.previous_image:
        old_flags = result['previous']['flags']
        assert result['image']['flags'] == {**old_flags, 'PAYLOAD_USB_WCID':1}
        assert result['image']['perf_line'] and result['image']['perf_record']
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
