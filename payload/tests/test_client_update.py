"""Decoded update packages. The optional release checks open local inputs read-only."""
import binascii
import ctypes as C
import io
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ROLES = ("VR", "TOUCH", "LI", "EX", "EG")
NAMES = (
    ("vr2210_010000.b", "_tps00_1500.bin", "li2210_011100.b", "ex2210_010100.b", "eg2210_011100.b"),
    ("vr2070_010100.bi", "_tpj01_0210.bin", "li2070_0311b0.bi", "ex2070_030000.bi", "eg2070_0311b0.bi"),
)

def crc(data):
    return struct.pack(">H", binascii.crc_hqx(data, 0))

def package(model=0, large=0, wrapped=False, shuffled=False, roles=(3, 1, 4, 0, 2)):
    directory = 48 + 32 * len(roles)
    header = b" " * 32 + struct.pack(">II8x", len(roles), directory)
    body = bytearray(directory)
    rows = []
    for role in roles:
        if model == 0:
            body.extend(bytes(-len(body) % 16))
        payload = bytes([role + 1]) * (large if large and role == 4 else 19 + role)
        member = payload + crc(payload)
        rows.append(struct.pack(">16sII8x", NAMES[model][role].encode(), len(body), len(member)))
        body.extend(member)
    body[:directory] = header + b"".join(reversed(rows) if shuffled else rows)
    if model == 0:
        body.extend(bytes(-len(body) % 16))
    body.extend(crc(body) + bytes(14))
    return (bytes((0x260, 0x20)[model]) if wrapped else b"") + body

Read = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint)
class Reader(C.Structure):
    _fields_ = [("context", C.c_void_p), ("read", Read), ("size", C.c_uint64)]
class Member(C.Structure):
    _fields_ = [("offset", C.c_uint32), ("bytes", C.c_uint32), ("crc", C.c_uint16), ("name", C.c_char * 17)]
class Plan(C.Structure):
    _fields_ = [("member", Member * 5), ("origin", C.c_uint32), ("body_bytes", C.c_uint32),
                ("position", C.c_uint32), ("aggregate", C.c_uint16), ("member_crc", C.c_uint16),
                ("order", C.c_uint8 * 5), ("count", C.c_uint8), ("index", C.c_uint8)]

class Update(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        lib = Path(cls.tmp.name) / "update.so"
        subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
                        "-DPAYLOAD_MODEL_ZR", "client_update.c", "-o", str(lib)], cwd=ROOT, check=True)
        cls.lib = C.CDLL(str(lib))
        cls.lib.update_plan_open.argtypes = [C.POINTER(Plan), C.POINTER(Reader), C.c_int]
        cls.lib.update_plan_step.argtypes = [C.POINTER(Plan), C.POINTER(Reader), C.c_void_p, C.c_uint]

    def verify(self, model, source, cap=4096, fail_at=None):
        size = source.seek(0, 2)
        bad_reads = []
        @Read
        def fetch(_, off, dst, n):
            if n > max(cap, 160) or off + n > size:
                bad_reads.append((off, n))
                return 1
            if off == fail_at:
                return 1
            source.seek(off)
            data = source.read(n)
            if len(data) != n:
                return 1
            C.memmove(dst, data, n)
            return 0
        file = Reader(None, fetch, size)
        plan = Plan()
        buf = C.create_string_buffer(cap)
        code = self.lib.update_plan_open(C.byref(plan), C.byref(file), model)
        while code == 0:
            before = plan.position
            code = self.lib.update_plan_step(C.byref(plan), C.byref(file), buf, cap)
            if code == 0:
                self.assertLess(before, plan.position)
        self.assertFalse(bad_reads)
        return code, plan

    def test_layouts_and_chunk_boundaries(self):
        # Single-model publish tree accepts UPDATE_ZR (0) and rejects unconfigured model IDs.
        self.assertEqual(self.verify(1, io.BytesIO(package(0)))[0], 3)
        for model in (0,):
            for wrapped in (False, True):
                for cap in (16, 17, 256, 4096):
                    data = package(model, 4099, wrapped, shuffled=True)
                    result, p = self.verify(model, io.BytesIO(data), cap)
                    self.assertEqual(result, 1)
                    self.assertEqual(p.position + p.origin, len(data))
                    self.assertEqual([m.name.decode() for m in p.member], list(NAMES[model]))
                    self.assertEqual([m.crc for m in p.member], [
                        binascii.crc_hqx(data[p.origin+m.offset:p.origin+m.offset+m.bytes], 0)
                        for m in p.member])
            for roles in ((4,), (2, 0)):
                result, p = self.verify(model, io.BytesIO(package(model, roles=roles)))
                self.assertEqual((result, p.count), (1, len(roles)))
                self.assertEqual([i for i, m in enumerate(p.member) if m.name], sorted(roles))

    def test_malformed(self):
        good = package()
        def changed(at, value):
            data = bytearray(good)
            data[at:at+len(value)] = value
            return data
        corrupt = changed(209, b"\xff")
        corrupt[-16:-14] = crc(corrupt[:-16])  # Isolate the component check.
        cases = [(corrupt, 6), (changed(len(good)-16, bytes([good[-16] ^ 1])), 7),
                 (changed(len(good)-1, b"\x01"), 5), (changed(233, b"\x01"), 5),
                 (changed(32, struct.pack(">I", 6)), 3), (changed(39, b"\xd1"), 3),
                 (changed(40, b"\x01"), 3), (changed(72, b"\x01"), 3),
                 (changed(48, b"xx"), 4), (changed(48+32, good[48:64]), 4),
                 (changed(48+16, struct.pack(">I", 209)), 3),
                 (changed(48+20, b"\xff"*4), 3), (good[:-1], 3),
                 (package(1), 4), (b"encrypted"*256, 3)]
        for data, expected in cases:
            with self.subTest(expected=expected, length=len(data)):
                self.assertEqual(self.verify(0, io.BytesIO(data))[0], expected)
        self.assertEqual(self.verify(0, io.BytesIO(good), fail_at=208)[0], 2)

    def test_member_step_preserves_both_crcs_on_unaligned_input(self):
        # The aggregate and member can enter a slice with different seeds.
        for n in (1,7,8,9,15,16,17,31,64,4095,4096,4097,8192,16383,16384,16385):
            data=bytes((i*47+(i>>4))&255 for i in range(n))
            requests=[]
            @Read
            def fetch(_,offset,dst,count):
                requests.append((offset,count))
                if (offset,count)!=(0,n):
                    return 1
                C.memmove(dst,data,n)
                return 0
            reader=Reader(None,fetch,n)
            buf=C.create_string_buffer(n+8)
            for offset in range(8):
                plan=Plan()
                plan.count=1
                plan.member[0].bytes=n
                plan.body_bytes=n+18
                plan.member_crc,plan.aggregate=0x1903,0xaef1
                result=self.lib.update_plan_step(C.byref(plan),C.byref(reader),
                                                 C.addressof(buf)+offset,max(n,16))
                self.assertEqual((result,plan.position,plan.member_crc,plan.aggregate),
                                 (0,n,binascii.crc_hqx(data,0x1903),binascii.crc_hqx(data,0xaef1)))
            self.assertEqual(requests,[(0,n)]*8)

    def test_local_releases(self):
        paths = [os.environ.get("FL0_ZR_DEC"), os.environ.get("FL0_alt_DEC")]
        if not all(paths):
            self.skipTest("set FL0_ZR_DEC and FL0_alt_DEC to check the reference releases")
        expected = [(0x66c0, (0x47f1,0x39c3,0xfcc7,0xc76a,0x2185)),
                    (0xc811, (0x5bd4,0x8f0d,0xc731,0x9b99,0x201b))]
        for model, path in enumerate(paths):
            with open(path, "rb") as source:
                code, p = self.verify(model, source)
            self.assertEqual(code, 1)
            self.assertEqual((p.aggregate, tuple(m.crc for m in p.member)), expected[model])
            self.assertEqual([m.name.decode() for m in p.member], list(NAMES[model]))
            self.assertEqual(p.position + p.origin, Path(path).stat().st_size)

if __name__ == "__main__":
    unittest.main(verbosity=2)
