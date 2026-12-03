#!/usr/bin/env python3
"""Minimal AArch64 ELF symbol/section reader used by scripts/build.py."""
from pathlib import Path
import hashlib
import struct

def sha(b): return hashlib.sha256(b).hexdigest()

class ELF:
    def __init__(self, path):
        self.b = Path(path).read_bytes()
        h = struct.unpack_from("<16sHHIQQQIHHHHHH", self.b)
        assert h[0][:6] == b"\x7fELF\x02\x01" and h[2] == 183
        self.entry = h[4]
        sr = [struct.unpack_from("<IIQQQQIIQQ", self.b, h[6] + i * h[11]) for i in range(h[12])]
        names = self.b[sr[h[13]][4]:sr[h[13]][4] + sr[h[13]][5]]
        def string(b, p): return b[p:b.index(0, p)].decode()
        self.sections = []
        for r in sr:
            self.sections.append(dict(name=string(names, r[0]), type=r[1], flags=r[2], addr=r[3],
                                      offset=r[4], size=r[5], link=r[6], align=r[8], entsize=r[9]))
        self.symbols = {}
        for s in self.sections:
            if s["type"] != 2: continue
            st = self.sections[s["link"]]; strings = self.b[st["offset"]:st["offset"] + st["size"]]
            for p in range(s["offset"], s["offset"] + s["size"], s["entsize"]):
                name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", self.b, p)
                if not name: continue
                self.symbols[string(strings, name)] = dict(value=value, size=size, type=info & 15, shndx=shndx)
    def addr(self, name): return self.symbols[name]["value"]
    def at(self, a, n):
        for s in self.sections:
            if s["type"] != 8 and s["addr"] <= a and a + n <= s["addr"] + s["size"]:
                return self.b[s["offset"] + a - s["addr"]:s["offset"] + a - s["addr"] + n]
        raise AssertionError((hex(a), n))
