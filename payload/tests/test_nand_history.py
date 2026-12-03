"""Offline checkpoint and SAPHIST2 acceptance. Capture inputs are opened read-only.
All simulated flash, inverses and erase-unit scratch remain in process memory.
Run with SAPP_LAB_ANALYSIS pointing at the companion lab's analysis directory.
"""
import ctypes as C
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from test_sappatch import H, R, package

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "host"))
from ftl_fixture import mount_domain
from mksappatch import build_bundle
LAB = Path(os.environ.get("SAPP_LAB_ANALYSIS", REPO / "analysis"))
CAPTURES = {
    "zr": (LAB / "zr-port-20261111/nand-fastdump-20261113", "live", 13369),
    "alt": (LAB / "alt-port-20261112/nand-first-read", "full", 7726),
}
FIRST, END = 0xa740, 0xd740
PREPARED, ACTIVE, REVERTING, CLEANUP = 2, 3, 4, 5
U8 = C.c_ubyte
V = C.c_void_p
SHA = lambda a: hashlib.sha256(a).digest()


class History(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        so = Path(cls.tmp.name) / "history.so"
        exe = Path(cls.tmp.name) / "ftl"
        cflags = ["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-DUSB_HOST_TEST",
                  "-DUSB_SHELL", "-DPAYLOAD_TEXT_SHELL=1", "-DPAYLOAD_MILESTONE_N", "-DPAYLOAD_MODEL_ZR", "-Ipayload",
                  "-Ipayload/fatfs", "-include", "payload/shell_ffconf.h"]
        harness = "host/ftl_host_test.c"
        subprocess.run(cflags + [harness, "payload/client_whiteboard.c", "-o", exe], cwd=REPO, check=True)
        subprocess.run(cflags + ["-DFTL_HISTORY_FIXTURE", "-shared", "-fPIC", harness,
                       "payload/tests/nand_history_fixture.c", "payload/nand_history.c", "payload/tests/legacy_history_fixture.c", "payload/client_whiteboard.c",
                       "payload/sappatch.c", "payload/sha256.c", "payload/history_mixed.c",
                       "payload/client_protocol.c", "payload/patch_bundle.c",
                       "payload/tests/mixed_capture_fixture.c", "-o", so], cwd=REPO, check=True)
        cls.exe = exe
        cls.d = C.CDLL(str(so))
        cls.d.hist_media_reset.argtypes = [C.c_char_p, C.c_char_p]
        cls.d.hist_media_write.argtypes = [V, C.c_uint, V]
        cls.d.hist_bind.argtypes = [V, C.c_uint, V, C.c_uint, C.c_uint, C.c_uint]
        cls.d.hist_media_page.argtypes = [C.c_uint]
        cls.d.hist_media_page.restype = C.POINTER(U8)
        cls.d.hist_restore.argtypes = cls.d.hist_arm.argtypes = [C.c_uint, V]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_mixed_transaction_through_capture_rollover(self):
        for model,block in (("zr",131072),("alt",65536)):
            with self.subTest(model=model):
                self.reset(model)
                try:
                    self.assertEqual(self.d.mixed_capture_seed(),0)
                    baseline=self.baseline_hash()
                    before=self.counts()
                    self.d.hist_fixture_header_sequence.restype=C.c_uint64
                    generation=self.d.hist_fixture_header_sequence()
                    base=b"x"*(18*block)
                    with tempfile.TemporaryDirectory() as tmp:
                        root=Path(tmp)
                        paths=[root/"eg.SPT",root/"nisi.SPT"]
                        model_str = "ZR" if model == "zr" else "OTHER"
                        paths[0].write_bytes(package(base,[(0,b"Y"*len(base))],1,model=model_str))
                        paths[1].write_bytes(package(bytes(4096),[(0,b"A"),(2048,b"B")],2,model=model_str))
                        dest=root/"test.zplugin"; build_bundle(paths,dest)
                        blob=dest.read_bytes()
                    flash=C.create_string_buffer(base,len(base))
                    self.assertEqual(self.d.mixed_capture_run(blob,len(blob),flash,len(base),block),0)
                    self.assertEqual(flash.raw,base)
                    self.assertEqual(self.baseline_hash(),baseline)
                    self.assertEqual(self.counts()[:2],before[:2])
                    for copy in range(2):
                        cost=(C.c_uint32*5)()
                        self.d.mixed_intent_cost(copy,cost)
                        reads,vectors,mounts,writes,erases=cost
                        self.assertEqual(mounts,0)
                        self.assertGreater(reads,vectors)
                        self.assertGreater(writes,0)
                        print(f"{model} INTENT copy {copy+1}: {reads} physical reads "
                              f"({vectors} vectors), {mounts} remount, {writes} programs, {erases} erases",flush=True)
                    self.assertGreater(self.d.hist_fixture_header_sequence(),generation)
                    self.compare_stock_map()
                finally:
                    self.d.hist_fixture_consent(0)

    def test_schema_four_real_ftl_power_cuts(self):
        block=131072; base=b"x"*block
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            paths=[root/"eg.SPT",root/"nisi.SPT"]
            paths[0].write_bytes(package(base,[(6,b"ABC")],1))
            paths[1].write_bytes(package(bytes(4096),[(1,b"N")],2))
            dest=root/"cut.zplugin"; build_bundle(paths,dest)
            blob=dest.read_bytes()
        for event,copies,phase,inflight in ((1,1,1,0xffffffff),(2,2,1,0xffffffff),
                    (3,2,PREPARED,0),(4,1,CLEANUP,0xffffffff),(5,0,0,0)):
            with self.subTest(cut=event):
                self.reset()
                try:
                    self.assertEqual(self.d.mixed_capture_seed(),0)
                    baseline=self.baseline_hash(); flash=C.create_string_buffer(base,len(base))
                    self.d.mixed_capture_cut(event)
                    self.assertNotEqual(self.d.mixed_capture_run(blob,len(blob),flash,len(base),block),0)
                    if event<=3: self.assertEqual(flash.raw,base)
                    seen=(C.c_uint*3)()
                    self.assertEqual(self.d.mixed_capture_recover(seen),0)
                    self.assertEqual(tuple(seen),(copies,phase,inflight))
                    self.assertEqual(flash.raw,base); self.assertEqual(self.baseline_hash(),baseline)
                    self.assertEqual(self.counts()[1],0)
                finally:
                    self.d.hist_fixture_consent(0)

    def paths(self, model):
        d, suffix, _ = CAPTURES[model]
        return [d / f"nand-{kind}-{suffix}.bin" for kind in ("main", "meta24")]

    def reset(self, model="zr"):
        self.assertEqual(self.d.hist_media_reset(*[bytes(p) for p in self.paths(model)]), 0)
        self.assertEqual(self.counts()[:2], (CAPTURES[model][2], 0))

    def counts(self):
        counts = (C.c_uint32 * 4)()
        self.d.hist_media_counts(counts)
        return tuple(counts)

    def baseline_hash(self):
        h = (U8 * 32)()
        self.d.hist_media_baseline(h)
        return bytes(h)

    def compare_stock_map(self):
        dll = self.d

        class Snapshot:
            def read_page(self, row):
                main, meta = (U8 * 2048)(), (U8 * 24)()
                dll.hist_fixture_raw(row, main, meta)
                data, oob = bytes(main), bytes(meta)
                blank = oob == b"\xff" * 24 and data == b"\xff" * 2048
                return data, oob, blank, 0xc002 if blank else 0x8000

        rows = (C.c_uint32 * 55104)()
        dll.hist_fixture_l2p(rows, len(rows))
        expected = list(rows)
        for persistent_ecc in (False, True):
            ref = mount_domain(Snapshot(), persistent_c002_error=persistent_ecc)
            self.assertEqual(ref.l2p, expected)

    def bind(self, file, base, unit=131072, address=0):
        self.nor = bytearray(base)
        self.live = (U8 * len(base)).from_buffer(self.nor)
        self.file = C.create_string_buffer(file, len(file))
        self.unit = unit
        self.assertEqual(self.d.hist_bind(self.file, len(file), self.live, len(base), unit, address), 0)

    def small(self):
        self.reset()
        u = 131072
        self.stock = bytes(range(256)) * (u * 2 // 256)
        self.changes = [(18, b"test"), (u - 2, b"CROSS"), (2 * u - 74, b"X")]
        self.bind(package(self.stock[:-73], self.changes, region=1), self.stock)
        self.after = bytearray(self.stock)
        for at, data in self.changes:
            self.after[at:at+len(data)] = data

    def arm(self, i, buf):
        self.assertEqual(self.d.hist_arm(i, (U8 * self.unit).from_buffer_copy(buf)), 0)

    def test_public_ftl_and_every_checkpoint_cut(self):
        output=subprocess.check_output([self.exe],text=True)
        attach=next(line for line in output.splitlines() if line.startswith("boot attach:"))
        self.assertIn("8 map ordinals, 0 type-4",attach)
        print(attach,flush=True)
        for model in CAPTURES:
            subprocess.run([self.exe, "--rollover", *self.paths(model)], check=True)

    def test_cross_unit_torn_apply_and_torn_revert(self):
        self.small()
        self.assertEqual(self.d.hist_stage(), 0)
        self.assertEqual(self.d.hist_stage(), 10)  # occupied, no stacking
        u = self.unit
        self.arm(0, self.stock[:u])
        self.nor[:u] = self.after[:u]
        self.assertEqual(self.d.hist_finish(), 0)
        self.arm(1, self.stock[u:])
        self.nor[u:] = b"\xff" * u  # erase completed, only prefix programmed
        self.nor[u:u+17] = self.after[u:u+17]
        self.assertEqual(self.d.hist_reopen(), 0)
        self.assertEqual(self.d.hist_transition(REVERTING), 0)
        for i in (1, 0):
            held = (U8 * u).from_buffer_copy(self.nor[i*u:(i+1)*u])
            self.assertEqual(self.d.hist_restore(i, held), 0)
            if i == 0:
                self.arm(i, held)
                self.nor[:u] = b"\xff" * u
                self.assertEqual(self.d.hist_reopen(), 0)
                held = (U8 * u).from_buffer_copy(self.nor[:u])
                self.assertEqual(self.d.hist_restore(i, held), 0)
            self.nor[i*u:(i+1)*u] = held
            self.assertEqual(self.d.hist_finish(), 0)
        self.assertEqual(bytes(self.nor), self.stock)
        self.assertEqual(self.d.hist_transition(CLEANUP), 0)
        self.assertEqual(self.d.hist_remove(), 0)
        self.assertEqual(self.d.hist_empty(), 0)

    def test_one_scratch_and_compact_active(self):
        self.small()
        self.assertEqual(self.d.hist_stage(), 0)
        steady = self.counts()[1]
        u = self.unit
        for i in range(2):
            self.arm(i, self.stock[i*u:(i+1)*u])
            self.assertEqual(self.counts()[1], steady + u // 2048)
            self.nor[i*u:(i+1)*u] = self.after[i*u:(i+1)*u]
            self.assertEqual(self.d.hist_finish(), 0)
        self.d.hist_media_cut(9, 1)  # cut midway through release of the single scratch
        self.assertNotEqual(self.d.hist_transition(ACTIVE), 0)
        self.assertEqual(self.d.hist_reopen(), 0)
        self.assertEqual(self.d.hist_phase(), PREPARED)
        self.assertEqual(self.d.hist_transition(ACTIVE), 0)
        self.assertEqual(self.counts()[1], steady)
        self.assertEqual(self.d.hist_reopen(), 0)
        self.assertEqual(self.d.hist_phase(), ACTIVE)

    def test_interrupted_scratch_publication(self):
        for cut in (0, 31, 63, 64, 65):
            self.small()
            self.assertEqual(self.d.hist_stage(), 0)
            self.d.hist_media_cut(cut, 1)
            unit = (U8 * self.unit).from_buffer_copy(self.stock[:self.unit])
            self.assertNotEqual(self.d.hist_arm(0, unit), 0)
            self.assertEqual(self.d.hist_reopen(), 0)
            self.assertEqual(self.d.hist_repair(), 0)
            if cut < 64:  # neither root authorized an erase
                self.assertNotEqual(self.d.hist_finish(), 0)
                self.arm(0, self.stock[:self.unit])
            self.nor[:self.unit] = self.after[:self.unit]
            self.assertEqual(self.d.hist_finish(), 0)

    def test_cleanup_cuts_and_documented_loss(self):
        self.small()
        self.assertEqual(self.d.hist_stage(), 0)
        used = self.counts()[1]
        for cut in range(used):
            self.small()
            self.assertEqual(self.d.hist_stage(), 0)
            self.assertEqual(self.d.hist_transition(REVERTING), 0)
            self.assertEqual(self.d.hist_transition(CLEANUP), 0)
            self.d.hist_media_cut(cut, 1)
            self.assertNotEqual(self.d.hist_remove(), 0)
            if cut == used - 1:  # last root was already durably discarded
                self.assertNotEqual(self.d.hist_reopen(), 0)
            else:
                self.assertEqual(self.d.hist_reopen(), 0)
                self.assertEqual(self.d.hist_repair(), 0)
                self.assertEqual(self.d.hist_remove(), 0)
            self.assertEqual(self.d.hist_empty(), 0)
        self.small()
        self.assertEqual(self.d.hist_stage(), 0)
        self.nor[:] = self.after
        self.assertEqual(self.d.hist_transition(ACTIVE), 0)
        self.reset()  # replace the NAND image while the patched NOR and witness persist
        self.assertNotEqual(self.d.hist_reopen(), 0)
        self.assertNotEqual(self.d.hist_transition(REVERTING), 0)
        self.assertNotEqual(self.d.hist_empty(), 0)
        self.assertEqual(self.counts()[2:], (0, 0))

    def test_root_cuts_and_repair(self):
        # Cut after each root or body write of the small stage.
        self.small()
        self.assertEqual(self.d.hist_stage(), 0)
        writes = self.counts()[1] + 2  # 2 intent, dir+inverse, 2 prepared
        for cut in range(writes):
            self.small()
            self.d.hist_media_cut(cut, 1)
            self.assertNotEqual(self.d.hist_stage(), 0)
            self.assertEqual(self.d.hist_reopen(), 0)
            self.assertEqual(self.d.hist_repair(), 0)
            if self.d.hist_phase() == PREPARED:
                self.assertEqual(self.d.hist_verify(), 0)
                self.assertEqual(self.d.hist_transition(REVERTING), 0)
            self.assertEqual(self.d.hist_transition(CLEANUP), 0)
            self.assertEqual(self.d.hist_remove(), 0)
        # For each later phase interrupt between root replicas.
        self.small()
        self.assertEqual(self.d.hist_stage(), 0)
        self.nor[:] = self.after
        for phase in (ACTIVE, REVERTING, CLEANUP):
            if phase == CLEANUP:
                self.nor[:] = self.stock
            self.d.hist_media_cut(0, 1)
            self.assertNotEqual(self.d.hist_transition(phase), 0)
            self.assertEqual(self.d.hist_reopen(), 0)
            self.assertEqual(self.d.hist_phase(), phase)
            self.assertNotEqual(self.d.hist_copies(), 3)
            self.assertEqual(self.d.hist_repair(), 0)
        self.assertEqual(self.d.hist_remove(), 0)

    def test_one_unreadable_root_on_already_stock_target(self):
        self.small()
        self.assertEqual(self.d.hist_stage(), 0)
        self.nor[:] = self.after
        self.assertEqual(self.d.hist_transition(ACTIVE), 0)
        self.nor[:] = self.stock
        self.d.hist_media_bad(FIRST)
        self.assertEqual(self.d.hist_reopen(), 0)
        self.assertEqual(self.d.hist_copies(), 2)
        self.assertEqual(self.d.hist_repair(), 0)
        self.assertEqual(self.d.hist_copies(), 3)
        self.assertEqual(self.d.hist_transition(REVERTING), 0)
        self.assertEqual(self.d.hist_transition(CLEANUP), 0)
        self.assertEqual(self.d.hist_remove(), 0)
        self.assertEqual(self.counts()[:2], (13369, 0))

    def test_refusal_corruption_and_cleanup(self):
        self.small()
        before = self.counts()
        self.d.hist_qualified(0)
        self.assertNotEqual(self.d.hist_stage(), 0)
        self.assertEqual(self.counts(), before)
        self.d.hist_qualified(1)
        self.assertEqual(self.d.hist_media_write(None, FIRST+10, (U8 * 2048)()), 0)
        occupied = self.counts()
        self.assertNotEqual(self.d.hist_stage(), 0)
        self.assertEqual(self.counts(), occupied)
        self.assertEqual(self.d.hist_media_write(None, FIRST+10, None), 0)
        self.assertEqual(self.d.hist_stage(), 0)
        self.assertNotEqual(self.d.hist_transition(ACTIVE), 0)  # still stock
        self.assertNotEqual(self.d.hist_transition(CLEANUP), 0)
        self.d.hist_media_bad(FIRST + 1)
        self.assertNotEqual(self.d.hist_verify(), 0)
        self.d.hist_media_bad(0xffffffff)
        for lpn in (FIRST + 1, FIRST + 2):
            page = self.d.hist_media_page(lpn)
            page[21] ^= 1
            self.assertEqual(self.d.hist_reopen(), 0)
            self.assertNotEqual(self.d.hist_transition(REVERTING), 0)
            page[21] ^= 1
        page = self.d.hist_media_page(FIRST)
        page[0] ^= 1
        self.assertEqual(self.d.hist_reopen(), 0)
        self.assertEqual(self.d.hist_repair(), 0)
        self.assertEqual(self.d.hist_transition(REVERTING), 0)
        self.nor[-1] ^= 1
        self.assertNotEqual(self.d.hist_transition(CLEANUP), 0)
        self.nor[-1] ^= 1
        self.assertEqual(self.d.hist_transition(CLEANUP), 0)
        self.d.hist_media_cut(1, 1)
        self.assertNotEqual(self.d.hist_remove(), 0)
        self.assertEqual(self.d.hist_reopen(), 0)
        self.assertEqual(self.d.hist_remove(), 0)
        self.assertEqual(self.d.hist_empty(), 0)
        for mode in (1, 2, 3):
            self.small()
            self.assertEqual(self.d.hist_stage(), 0)
            self.d.hist_forge(FIRST, mode)
            self.assertNotEqual(self.d.hist_reopen(), 0)
        self.small()
        self.assertEqual(self.d.hist_stage(), 0)
        for lpn in (FIRST, END-1):
            self.d.hist_media_page(lpn)[0] ^= 1
        damaged = self.counts()
        self.assertNotEqual(self.d.hist_reopen(), 0)
        self.assertNotEqual(self.d.hist_repair(), 0)
        self.assertEqual(self.counts(), damaged)

    def archive_cycle(self, file, stock, model, expected_inverse=None, unit=None, address=0):
        self.reset(model)
        before = self.baseline_hash()
        self.bind(file, stock, unit or (131072 if model == "zr" else 65536), address)
        self.assertEqual(self.d.hist_stage(), 0)
        self.assertEqual(self.d.hist_reopen(), 0)
        self.assertEqual(self.d.hist_verify(), 0)
        h = (U8 * 32)()
        self.d.hist_inverse_hash(h)
        if expected_inverse:
            self.assertEqual(bytes(h), expected_inverse)
        retained = self.counts()[1]
        self.compare_stock_map()
        self.assertEqual(self.d.hist_transition(REVERTING), 0)
        self.assertEqual(self.d.hist_transition(CLEANUP), 0)  # NOR already stock
        self.assertEqual(self.d.hist_remove(), 0)
        self.assertEqual(self.d.hist_empty(), 0)
        self.assertEqual(self.counts()[:2], (CAPTURES[model][2], 0))
        self.assertEqual(before, self.baseline_hash())
        self.compare_stock_map()
        print(f"{model} {len(file)} inverse bytes, {retained} mapped history pages, "
              f"SHA256 {bytes(h).hex()}, baseline restored", flush=True)

    def test_capacity_captures(self):
        for mb in (10, 15):
            n = mb * 1024 * 1024
            stock = bytes(range(256)) * (n // 256)
            replacement = b"\x5a" * (n - H.size - R.size)
            for model in CAPTURES:
                model_id = 1 if model == "zr" else 2
                file = package(stock, [(7, replacement)], region=1, model=model_id)
                expected = package(stock[:7] + replacement + stock[7+len(replacement):],
                                   [(7, stock[7:7+len(replacement)])], region=1, model=model_id)
                self.assertEqual(len(file), n)
                self.archive_cycle(file, stock, model, SHA(expected))

    def test_real_alt_forward(self):
        # Convert the pinned v1 alt NFP fixture in memory to v5 (32-byte CRC32 records,
        # vendor="Nikon", model="OTHER") and verify the full 204k-record archive cycle against ALTP0-baseline.bin.
        import zlib
        from test_sappatch import id_bytes
        patches = REPO / "host/patches"
        raw_v1 = (patches / "alt-nfp-all.zplugin").read_bytes()
        H1 = struct.Struct("<8s4H4I4Q32s32s32s32s")
        R1 = struct.Struct("<IIQQ32s32s")
        (magic, ver, hs1, rs1, model_id, count, region, fw, flags, size,
         table1, data1, file_len1, pkg, orig_sha, res_sha, _body_sha) = H1.unpack_from(raw_v1)
        self.assertEqual((magic, ver, hs1, rs1, model_id), (b"SAPATCH\0", 1, 192, 88, 2))
        base = 0x160000
        p0 = LAB / "alt-port-20261112/nor-mutation-20261114/ALTP0-baseline.bin"
        with p0.open("rb") as f:
            f.seek(base)
            stock = f.read((size + 65535) // 65536 * 65536)
        self.assertEqual(SHA(stock[:size]), orig_sha)
        data5 = H.size + count * R.size
        fwd_table = bytearray(count * R.size)
        inv_table = bytearray(count * R.size)
        inv_lits = bytearray()
        stock_mv = memoryview(stock)
        fwd_lits = memoryview(raw_v1)[data1:]
        for i in range(count):
            reg, length, off, pos, _orig_r, _res_r = R1.unpack_from(raw_v1, hs1 + i * R1.size)
            rel_pos = pos - data1
            orig_crc = zlib.crc32(stock_mv[off:off + length]) & 0xFFFFFFFF
            res_crc = zlib.crc32(fwd_lits[rel_pos:rel_pos + length]) & 0xFFFFFFFF
            R.pack_into(fwd_table, i * R.size, reg, length, off, data5 + rel_pos, orig_crc, res_crc)
            R.pack_into(inv_table, i * R.size, reg, length, off, data5 + rel_pos, res_crc, orig_crc)
            inv_lits.extend(stock_mv[off:off + length])
        fwd_body = bytes(fwd_table) + bytes(fwd_lits)
        inv_body = bytes(inv_table) + bytes(inv_lits)
        v6_fwd = H.pack(b"ZPLUGIN\0", 6, H.size, R.size, 0, count, region, fw, flags,
                        id_bytes("Nikon"), id_bytes("OTHER"), size, H.size, data5, H.size + len(fwd_body),
                        pkg, orig_sha, res_sha, SHA(fwd_body)) + fwd_body
        v6_inv = H.pack(b"ZPLUGIN\0", 6, H.size, R.size, 0, count, region, fw, flags,
                        id_bytes("Nikon"), id_bytes("OTHER"), size, H.size, data5, H.size + len(inv_body),
                        pkg, res_sha, orig_sha, SHA(inv_body)) + inv_body
        self.archive_cycle(v6_fwd, stock, "alt", SHA(v6_inv), 65536, base)

    def test_high_extent_revert_fastlane_and_batched_cleanup(self):
        # Mirror dense unit 2 (dense small extents in one 128 KiB NOR unit):
        # compare 10 extents vs 1,000 extents on the real ZR NAND capture to prove
        # cached inverse reads scale with archive pages (~12 pages), NOT extent count (+4,000 reads),
        # and batched op2 cleanup restores stock NOR byte-for-byte with exact stock FTL replay.
        block = 131072
        stock = bytes((i * 31 + 7) & 0xff for i in range(block))
        totals = {}
        for nrec in (10, 1000):
            self.reset("zr")
            try:
                self.assertEqual(self.d.mixed_capture_seed(), 0)
                baseline = self.baseline_hash()
                before = self.counts()
                recs = [(i * 128 + 4, bytes([(i ^ 0x5a) & 0xff, (i >> 3) & 0xff, 0xa5, 0x3c])) for i in range(nrec)]
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    paths = [root / "eg.SPT", root / "nisi.SPT"]
                    paths[0].write_bytes(package(stock, recs, 1, model="ZR"))
                    paths[1].write_bytes(package(bytes(4096), [(0, b"A"), (2048, b"B")], 2, model="ZR"))
                    dest = root / "dense.zplugin"
                    build_bundle(paths, dest)
                    blob = dest.read_bytes()
                t0, t1 = (C.c_uint32 * 5)(), (C.c_uint32 * 5)()
                self.d.hist_traffic(t0)
                flash = C.create_string_buffer(stock, len(stock))
                self.assertEqual(self.d.mixed_capture_run(blob, len(blob), flash, len(stock), block), 0)
                self.d.hist_traffic(t1)
                self.assertEqual(flash.raw, stock)
                self.assertEqual(self.baseline_hash(), baseline)
                self.assertEqual(self.counts()[:2], before[:2])
                self.compare_stock_map()
                # Only the single explicit reboot mount in mixed_capture_run (zero remounts inside publish/stage/cleanup).
                self.assertEqual(t1[2] - t0[2], 1, f"expected zero publish/cleanup remounts, got {t1[2]-t0[2]}")
                totals[nrec] = (t1[0] - t0[0], t1[3] - t0[3])
            finally:
                self.d.hist_fixture_consent(0)
        # Adding 990 extents (~12 KB = 6 inverse pages) must add O(pages) reads, NEVER O(extents) (~4,000 reads)!
        delta_reads = totals[1000][0] - totals[10][0]
        delta_progs = totals[1000][1] - totals[10][1]
        self.assertLess(delta_reads, 200, f"expected O(pages) read growth for +990 extents, got +{delta_reads}")
        self.assertLess(delta_progs, 40, f"expected batched write+cleanup growth for +6 pages, got +{delta_progs}")


if __name__ == "__main__":
    unittest.main()
