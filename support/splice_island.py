#!/usr/bin/env python3
"""Splice a pre-linked flat binary (VA 0x840201600) into the island
SAPPLED container: b-stub @0, header island @0x1500, image @0x1600."""
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
WITNESS = HERE.parent / 'SAPPLED-Z6III.BIN'
WITNESS_MD5 = 'dd12a6aa358c806ffd5272840522c29e'
LOAD = 0x840200000
STUB = 0x14000580            # b +0x1600 from PC=LOAD

binfile = Path(sys.argv[1])
out = Path(sys.argv[2]) if len(sys.argv) > 2 else binfile.with_suffix('.BIN')
code = binfile.read_bytes()

witness = WITNESS.read_bytes()
assert hashlib.md5(witness).hexdigest() == WITNESS_MD5
assert struct.unpack_from('<Q', witness, 0x1500)[0] == LOAD
assert witness[0x1510:0x1514] == b'SAPP'

blob = bytearray(0x1600 + len(code))
struct.pack_into('<I', blob, 0, STUB)
blob[0x1500:0x1600] = witness[0x1500:0x1600]
blob[0x1600:] = code

assert struct.unpack_from('<Q', blob, 0x1500)[0] == LOAD
assert blob[0x1510:0x1514] == b'SAPP'
assert blob[0x1524] == 4 and blob[0x1525] in (0, 4)

out.write_bytes(bytes(blob))
print(f'code {len(code)} B @ {hex(LOAD + 0x1600)} -> {out.name} '
      f'(file {len(blob)} B)')
print(f'BIN md5 {hashlib.md5(blob).hexdigest()}')
