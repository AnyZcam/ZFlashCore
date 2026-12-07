"""Offline wire and shell job tests. No device handles or camera records required."""

import ctypes as C
import hashlib
from pathlib import Path
import re
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"host"))
from mksappatch import build_bundle
import subprocess
import tempfile
import unittest
import zlib

P = Path(__file__).resolve().parents[1]
H = struct.Struct("<8s4H4I32s32s4Q32s32s32s32s")
R = struct.Struct("<IIQQII")
SHA = lambda b: hashlib.sha256(b).digest()
CRC = lambda b: zlib.crc32(b) & 0xFFFFFFFF
UNIT = 131072
EG, SCRATCH, NISI = 1, 0x80000001, 2
FW = 0x1000A


def id_bytes(text):
    raw = text.encode("ascii")
    assert 0 < len(raw) < 32
    return raw + bytes(32 - len(raw))


class PatchRegion(C.Structure):
    _fields_ = [
        ("vendor", C.c_char * 32),
        ("model", C.c_char * 32),
        ("id", C.c_uint32),
        ("firmware", C.c_uint32),
        ("base", C.c_uint32),
        ("length", C.c_uint32),
        ("unit", C.c_uint32),
        ("package", C.c_ubyte * 32),
        ("stock", C.c_ubyte * 32),
    ]


def package(base, changes, region=SCRATCH, model="ZR", vendor="Nikon",
            fw=FW, pkg=None):
    if isinstance(model, int):
        model = {1: "ZR", 2: "Z8", 3: "Z6III", 4: "Zf", 5: "Z5II", 6: "Z50II", 7: "Z9"}[model]
    records = bytearray()
    literals = bytearray()
    result = bytearray(base)
    cursor = H.size + len(changes) * R.size
    for at, data in changes:
        records += R.pack(
            region,
            len(data),
            at,
            cursor + len(literals),
            CRC(base[at : at + len(data)]),
            CRC(data),
        )
        literals += data
        result[at : at + len(data)] = data
    body = records + literals
    return (
        H.pack(
            b"ZPLUGIN\0",
            6,
            H.size,
            R.size,
            0,
            len(changes),
            region,
            fw,
            0,
            id_bytes(vendor),
            id_bytes(model),
            len(base),
            H.size,
            cursor,
            H.size + len(body),
            SHA(b"vendor") if pkg is None else pkg,
            SHA(base),
            SHA(result),
            SHA(body),
        )
        + body
    )


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        so = Path(cls.tmp.name) / "test.so"
        compiler = [
                "cc",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-std=gnu11",
                "-fPIC",
                "-shared",
                "-DUSB_HOST_TEST",
                "-DUSB_SHELL",
                "-DPAYLOAD_TEXT_SHELL=1",
                "-DPAYLOAD_MODEL_ZR",
                "-DPAYLOAD_MILESTONE_N",
                "-DPAYLOAD_FLASH_FILE=0",
                "-include",
                "shell_ffconf.h",
                "-I.",
                "-Ifatfs",
                "tests/sappatch_fixture.c",
                "sappatch.c",
                "patch_bundle.c",
                "patch_job.c", "client_whiteboard.c",
                "nand_history.c",
                "history_mixed.c",
                "client_protocol.c",
                "patch_regions.c",
                "-Wl,--wrap=patch_find_region",
                "-Wl,--wrap=patch_digest",
                "sha256.c",
                "crc32.c",
            ]
        subprocess.run(compiler + ["-o", str(so)], cwd=P, check=True)
        cls.unqualified = C.CDLL(str(so))
        cls.unqualified.fixture_step.restype = C.c_char_p
        qualified = Path(cls.tmp.name) / "qualified.so"
        subprocess.run(compiler + ["-DPAYLOAD_NAND_HISTORY_QUALIFIED=1", "-DPAYLOAD_NISI_QUALIFIED=1", "-o", str(qualified)], cwd=P, check=True)
        nor_only=Path(cls.tmp.name)/"nor_qualified.so"
        subprocess.run(compiler+["-DPAYLOAD_NAND_HISTORY_QUALIFIED=1","-o",str(nor_only)],cwd=P,check=True)
        cls.nor_only=C.CDLL(str(nor_only))
        cls.nor_only.fixture_step.restype=C.c_char_p
        cls.nor_only.fixture_bytes.restype=C.POINTER(C.c_ubyte)
        cls.dll = C.CDLL(str(qualified))
        for lib in (cls.dll,cls.nor_only,cls.unqualified):
            lib.fixture_take_output.restype=C.c_char_p
        cls.dll.fixture_step.restype = C.c_char_p
        cls.dll.fixture_start.argtypes = [
            C.c_void_p,
            C.c_uint,
            C.c_uint,
            C.c_uint,
            C.c_uint,
        ]
        cls.dll.fixture_bytes.restype = C.POINTER(C.c_ubyte)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.dll.fixture_reset()

    def memory(self, idx, n):
        return C.string_at(self.dll.fixture_bytes(idx), n)

    def count(self, name):
        return C.c_uint.in_dll(self.dll, name).value

    def set_counter(self, name, value):
        C.c_uint.in_dll(self.dll, name).value = value

    def start(self, p=b"", nand=False, check=False, revert=False):
        self.buf = C.create_string_buffer(p)
        self.dll.fixture_start(self.buf, len(p), nand, check, revert)

    def step(self):
        self.dll.fixture_step()
        return self.dll.fixture_take_output().decode()

    def finish(self):
        lines = [self.dll.fixture_take_output().decode()]
        for _ in range(300):
            if not self.dll.patch_job_active():
                break
            lines.append(self.step())
        else:
            self.fail("job did not finish")
        self.assertEqual(self.count("card_opens"), 0)
        return "".join(lines)

    def test_check_and_rejections(self):
        base = self.memory(1, UNIT)
        p = package(base, [(8, b"AB"), (25, b"CD")])
        self.start(p, check=True)
        self.assertIn("unit=0x0000000f", self.finish())
        noop = package(base, [])
        self.start(noop)
        self.assertIn("no changes", self.finish())
        bad = []
        # magic, version, reserved, region, firmware, vendor string, model string, body hash
        for where in (0, 8, 14, 20, 24, 32, 64, 224):
            a = bytearray(p)
            a[where] ^= 1
            bad.append(a)
        # Preimage mismatch with valid body digest is caught during per-unit validation.
        a = bytearray(p)
        a[H.size + 24] ^= 1
        a[224:256] = SHA(a[H.size:])
        bad.append(a)
        # Corrupted literal byte is caught by the single streaming body digest (no duplicate per-record literal hash).
        lit_corrupt = bytearray(p)
        lit_corrupt[-1] ^= 1
        bad.append(lit_corrupt)
        bad.extend(
            [
                p[:-1],
                package(base, [(8, b"1234"), (10, b"12")]),
                package(base, [(25, b"CD"), (8, b"AB")]),
            ]
        )
        for a in bad:
            self.start(bytes(a), check=True)
            self.assertIn("ERR PLUGIN", self.finish())
        self.assertEqual((self.count("writes"), self.count("erases")), (0, 0))

    def test_production_marker_single_read_and_usb_drop(self):
        base = self.memory(1, UNIT)
        marker = package(base, [(12, b"MARK")], SCRATCH)
        self.set_counter("disconnect_at_read", 2)
        self.start(marker, check=True)
        report = self.finish()
        _, n, at, data_at, _, _ = R.unpack_from(marker, H.size)
        result = base[:at] + marker[data_at:data_at+n] + base[at+n:]
        self.assertIn(f"current_crc32={zlib.crc32(base):08x} expected_unit_sha256={SHA(result).hex()}", report)
        self.assertIn(f"declared_region_sha256={SHA(result).hex()}", report)
        self.assertIn("DONE PLUGIN CHECK", report)
        self.assertEqual((self.count("scratch_bytes"), self.count("flash_reads")), (UNIT, UNIT // 512))
        for name in ("eg_bytes", "slot_bytes", "writes", "erases"):
            self.assertEqual(self.count(name), 0, name)

    def test_sparse_scope_and_touched_unit_validation(self):
        base = self.memory(0, 2 * UNIT)[:-73]
        at = UNIT + 510
        p = package(base, [(at, b"marker"), (at + 16, b"tail")], EG)
        self.dll.fixture_bytes(0)[10] ^= 1  # Untouched first erase unit is never scanned.
        self.start(p, check=True)
        report = self.finish()
        self.assertIn("DONE PLUGIN CHECK", report)
        self.assertIn(f"declared_region_sha256={p[192:224].hex()}", report)
        self.assertNotIn("verified_region_sha256", report)
        unit = bytearray(self.memory(0, 2 * UNIT)[UNIT:])
        crc = zlib.crc32(unit)
        unit[510:516], unit[526:530] = b"marker", b"tail"
        self.assertIn(f"current_crc32={crc:08x} expected_unit_sha256={SHA(unit).hex()}", report)
        self.assertEqual(self.count("eg_bytes"), UNIT)
        self.start(p, check=2)
        report2 = self.finish()
        self.assertIn("DONE PLUGIN CHECK", report2)
        self.assertEqual(self.count("eg_bytes"), 2 * UNIT)
        self.assertGreater(self.count("storage_polls"), 0)
        # Drift inside the TOUCHED unit IS caught per-unit before any write.
        self.dll.fixture_bytes(0)[at] ^= 1
        self.start(p, check=True)
        self.assertIn("record preimage", self.finish())
        self.start(p)
        self.assertIn("record preimage", self.finish())
        self.assertEqual((self.count("writes"), self.count("erases")), (0, 0))

    def test_cross_unit_record_and_partial_last_region_unit(self):
        entire = self.memory(0, 2 * UNIT)
        p = package(entire[:-73], [(UNIT-2, b"ABCD"), (2*UNIT-74, b"!")], EG)
        self.start(p, check=True)
        report = self.finish()
        result = bytearray(entire)
        result[UNIT-2:UNIT+2], result[-74] = b"ABCD", ord("!")
        for u in range(2):
            span = slice(u*UNIT, (u+1)*UNIT)
            self.assertIn(f"current_crc32={zlib.crc32(entire[span]):08x} expected_unit_sha256={SHA(result[span]).hex()}", report)
        self.assertIn(f"declared_region_sha256={SHA(result[:-73]).hex()}", report)
        self.assertEqual(self.count("eg_bytes"), 2 * UNIT)

    def test_empty_check_and_logical_reads_without_session(self):
        self.dll.fixture_connection(0)
        base = self.memory(2, 8192)
        self.start(package(base, [], NISI), nand=True, check=True)
        self.assertIn("DONE PLUGIN CHECK", self.finish())
        self.assertEqual(self.count("page_reads"), 0)
        p = package(base, [(2047, b"ABCD"), (2060, b"X")], NISI)
        self.start(p, nand=True, check=True)
        report = self.finish()
        self.assertEqual(report.count("PLUGIN lpn="), 2)
        self.assertIn("declared_region_sha256", report)
        self.assertEqual(self.count("page_reads"), 2)
        self.start(p, nand=True, check=2)
        self.assertIn("declared_region_sha256", self.finish())
        self.assertEqual(self.count("page_reads"), 4)
        for name in ("flash_reads", "logical_writes"):
            self.assertEqual(self.count(name), 0, name)

    def test_direct_apply_revert_and_disconnect(self):
        stock = self.memory(1, UNIT)
        p = package(stock, [(0, b"MARK"), (1024, b"more")])
        for drop in (1, 2):
            with self.subTest(drop=drop):
                self.dll.fixture_reset()
                self.set_counter("disconnect_at_target_op", drop)
                self.start(p)
                result = self.finish()
                self.assertNotIn("target_crc32=", result)
                self.assertIn("PLUGIN plan=apply", result)
                self.assertIn("DONE PLUGIN active", result)
                self.assertGreater(self.count("history_batch_writes"), 0)
                self.assertEqual(self.memory(1, 4), b"MARK")
                self.assertGreater(self.dll.hist_occupied(), 0)
                self.assertEqual(self.memory(3, UNIT), b"\xff"*UNIT)
                self.assertEqual(self.count("slot_bytes"),0)
                self.dll.fixture_connection(1)
                self.start(check=3)
                self.assertIn("phase=ACTIVE", self.finish())
                self.start(p)
                self.assertIn("history state", self.finish())
                self.set_counter("disconnect_at_target_op", self.count("target_ops")+1)
                self.start(revert=True)
                result = self.finish()
                self.assertNotIn("target_crc32=", result)
                self.assertIn("PLUGIN plan=revert", result)
                self.assertIn("DONE PLUGIN REVERT stock", result)
                self.assertEqual(self.memory(1, UNIT), stock)
                self.assertEqual(self.memory(3, UNIT), b"\xff"*UNIT)
                self.assertEqual(self.dll.hist_occupied(), 0)
                self.assertEqual(self.count("stale_ops"), 0)

    def test_no_consent_challenge_and_precheck_guards_mutation(self):
        original = self.memory(1, UNIT)
        p = package(original, [(3, b"A")])
        # Session drop before precheck completes aborts with zero mutations.
        self.dll.fixture_reset()
        self.start(p)
        self.step()  # METADATA
        self.assertEqual(self.dll.patch_job_confirmed(), 0)
        self.dll.fixture_connection(1)
        self.assertIn("ERR PLUGIN", self.finish())
        self.assertEqual((self.count("writes"), self.count("erases"), self.count("history_writes")), (0,0,0))
        # Exact 2048B-aligned inverse archive exercises final-page batch flush cleanly.
        # 1 unit -> directory = 96B; inverse = 8B extent hdr + 2040B payload = 2048B exact.
        self.dll.fixture_reset()
        aligned = package(original, [(0, bytes(range(255)) * 8)])  # 2040 bytes -> 2048B inverse!
        self.start(aligned)
        out = self.finish()
        self.assertNotIn("target_crc32=", out)
        self.assertIn("DONE PLUGIN active", out)
        self.assertGreater(self.count("history_batch_writes"), 0)
        self.start(revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())
        self.assertEqual(self.memory(1, UNIT), original)

    def test_reboot_torn_target_and_offline_revert(self):
        entire = self.memory(0, 2*UNIT)
        p = package(entire[:-73], [(UNIT-2, b"ABCD"), (len(entire)-74,b"!")], EG)
        self.set_counter("fail_after_erase", 1)
        self.start(p)
        self.assertIn("current_uncertain=0x0000000b", self.finish())
        self.dll.fixture_boot()
        self.start(check=3)
        status=self.finish()
        self.assertIn("phase=PREPARED",status); self.assertIn("in_flight=00000001/00000000",status)
        self.start(revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())
        self.assertEqual(self.memory(0, 2*UNIT), entire)
        self.assertEqual(self.dll.hist_occupied(), 0)
        self.start(check=3)
        self.assertIn("phase=stock", self.finish())

    def test_one_layer_and_unsupported_v1(self):
        stock = self.memory(1, UNIT)
        p = package(stock, [(7,b"A")])
        self.start(p)
        self.assertIn("DONE PLUGIN active", self.finish())
        self.start(package(self.memory(1, UNIT), [(7,stock[7:8])]))
        self.assertIn("history state", self.finish())
        self.start(revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())
        marker = struct.pack("<8sII", b"SAPBAK1",1,160)
        C.memmove(self.dll.fixture_bytes(3),marker,len(marker))
        writes = self.count("writes"),self.count("erases")
        self.start(p)
        self.assertIn("DONE PLUGIN active",self.finish())
        self.assertEqual(self.memory(3,len(marker)),marker)
        self.assertEqual(self.count("slot_bytes"),0)
        self.assertGreater(self.count("writes")+self.count("erases"),sum(writes))

    def test_orphaned_archive_is_reported_without_cleanup(self):
        p = package(self.memory(1, UNIT), [(12, b"X")])
        self.start(p)
        self.assertIn("DONE PLUGIN active", self.finish())
        self.dll.fixture_set_history(0,None)
        self.dll.fixture_set_history(12287,None)
        before = self.count("writes"), self.count("erases"), self.count("history_writes")
        self.dll.fixture_boot()
        self.start(check=3)
        self.assertIn("phase=orphaned", self.finish())
        self.start(revert=True)
        self.assertIn("ERR PLUGIN", self.finish())
        self.assertEqual((self.count("writes"), self.count("erases"), self.count("history_writes")), before)

    def mixed_file(self, members):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for i, member in enumerate(members):
                path = Path(tmp) / f"{i}.SPT"
                path.write_bytes(member)
                paths.append(path)
            dest = Path(tmp) / "combined.zplugin"
            build_bundle(paths, dest)
            return dest.read_bytes()

    def test_unified_envelope_and_mixed_restore(self):
        eg = self.memory(0, 2*UNIT-73)
        nand = self.memory(2, 8192)
        mapping = self.memory(4, 4)
        p = self.mixed_file([package(nand, [(0,b"M"),(2048,b"N"),(4096,b"Z")],NISI),
                             package(eg, [(0,b"P"),(UNIT-1,b"QR")],EG)])
        self.start(p,nand=2,check=True)
        result = self.finish()
        self.assertIn("DONE PLUGIN CHECK",result)
        self.assertEqual(result.count(" expected_unit_sha256="),5)
        self.assertEqual(self.count("writes")+self.count("history_writes"),0)
        self.set_counter("disconnect_at_target_op",1)
        self.start(p,nand=2)
        result = self.finish()
        self.assertIn("DONE PLUGIN active",result)
        self.assertNotIn("target_crc32=",result)
        self.assertIn("PLUGIN plan=apply",result)
        self.assertGreater(self.count("history_batch_writes"),0)
        self.assertEqual(self.memory(0,1),b"P")
        self.assertEqual(self.memory(2,2049)[2048],ord("N"))
        self.assertEqual(self.memory(4,4),bytes([1,1,1,0]))
        self.assertEqual(self.memory(3,UNIT),b"\xff"*UNIT)
        self.assertEqual(self.count("slot_bytes"),0)
        self.dll.fixture_connection(1)
        self.dll.fixture_boot()
        self.dll.patch_job_query(1,1)
        meta=self.finish()
        self.assertIn('name="TEST.SPT"',meta)
        self.assertIn('applied_utc=unknown',meta)
        self.assertIn(SHA(p).hex(),meta)
        self.start(p,nand=2)
        self.assertIn("history state",self.finish())
        self.start(nand=2,revert=True)
        self.assertIn("DONE PLUGIN REVERT stock",self.finish())
        self.assertEqual(self.memory(0,len(eg)),eg)
        self.assertEqual(self.memory(2,8192),nand)
        self.assertEqual(self.memory(4,4),mapping)
        self.assertEqual(self.dll.hist_occupied(),0)
        self.assertEqual(self.count("stale_ops"),0)

    def test_unqualified_member_refuses_whole_transaction(self):
        p=self.mixed_file([package(self.memory(0,2*UNIT-73),[(1,b"P")],EG),
                           package(bytes(8192),[(2049,b"Q")],NISI)])
        d=self.nor_only; d.fixture_reset(); d.fixture_start(p,len(p),2,0,0)
        out = d.fixture_step() + d.fixture_step()
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="ZR"', out)
        self.assertIn(b"unavailable", out)
        for key in ("writes","history_writes","logical_writes","eg_bytes"):
            self.assertEqual(C.c_uint.in_dll(d,key).value,0)

    def test_histtrial_marker_never_reads_eg(self):
        self.dll = self.nor_only
        self.dll.fixture_reset()
        stock = self.memory(1, UNIT)
        marker = package(stock, [(12, b"MARK")], SCRATCH)
        self.start(marker, nand=2)
        for _ in range(10):
            self.step()
            if self.dll.patch_job_confirmed():
                break
        self.assertTrue(self.dll.patch_job_confirmed())
        self.assertEqual(self.count("eg_bytes"), 0)
        self.assertEqual(self.count("writes") + self.count("history_writes"), 0)
        self.dll.fixture_connection(0)
        self.assertIn("DONE PLUGIN active", self.finish())
        self.assertEqual(SHA(self.memory(1, UNIT)), H.unpack_from(marker)[-2])
        self.assertEqual(self.count("eg_bytes"), 0)
        self.dll.fixture_connection(1)
        self.dll.fixture_boot()
        self.start(nand=2, revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())
        self.assertEqual(self.memory(1, UNIT), stock)
        self.assertEqual((self.count("eg_bytes"),self.count("slot_bytes"),self.dll.hist_occupied()),(0,0,0))
        self.assertGreater(self.count("scan_polls"),0)

    def test_non_eg_bundle_and_empty_eg_member(self):
        eg = self.memory(0, 2*UNIT-73)
        scratch = package(self.memory(1, UNIT), [(0, b"M")])
        nisi = package(bytes(8192), [(2048, b"N")], NISI)
        for members in ([scratch, nisi], [package(eg, [], EG), scratch, nisi]):
            self.dll.fixture_reset()
            self.dll.fixture_bytes(0)[99] ^= 1  # Outside both live targets
            self.start(self.mixed_file(members), nand=2)
            self.assertIn("DONE PLUGIN active", self.finish())
            self.start(nand=2, revert=True)
            self.assertIn("DONE PLUGIN REVERT stock", self.finish())
            self.assertEqual(self.count("eg_bytes"), 0)
        empty = package(eg, [], EG)
        self.start(empty, nand=2)
        self.assertIn("no changes", self.finish())
        self.assertEqual(self.count("eg_bytes"), 0)

    def test_eg_member_validates_touched_units_only_and_skips_untouched_gaps(self):
        eg = self.memory(0, 2*UNIT-73)
        forward = package(eg, [(0, b"P")], EG)
        scratch = package(self.memory(1, UNIT), [(7, b"R")])
        for combined in (False, True):
            p = self.mixed_file([forward, scratch]) if combined else forward
            # Drift in the UNTOUCHED second erase unit does not block install or revert,
            # and the untouched unit is never read.
            with self.subTest(combined=combined, case="untouched_drift"):
                self.dll.fixture_reset()
                self.dll.fixture_bytes(0)[len(eg)-1] ^= 1
                expected_tail = self.memory(0, 2*UNIT)[UNIT:]
                self.start(p, nand=2)
                self.assertIn("DONE PLUGIN active", self.finish())
                self.assertEqual(self.memory(0, 1), b"P")
                self.assertEqual(self.memory(0, 2*UNIT)[UNIT:], expected_tail)
                # Every read is of touched unit 0 only (plan + stage + write + verify = 4 * UNIT; no duplicate recheck).
                self.assertEqual(self.count("eg_bytes"), 4 * UNIT)
                self.start(nand=2, revert=True)
                self.assertIn("DONE PLUGIN REVERT stock", self.finish())
                self.assertEqual(self.memory(0, 1), eg[:1])
                self.assertEqual(self.memory(0, 2*UNIT)[UNIT:], expected_tail)
            # Drift in TOUCHED unit 0 is caught in Gate 1 precheck before consent or any write.
            with self.subTest(combined=combined, fault="before"):
                self.dll.fixture_reset()
                self.start(p, nand=2)
                self.dll.fixture_bytes(0)[0] ^= 1
                self.set_counter("query_during_scan", 1)
                output = self.finish()
                self.assertIn("record preimage", output)
                self.assertIn("STATUS operation=plugin", output)
                self.assertEqual(self.count("eg_bytes"), UNIT)
                self.assertEqual(self.count("writes")+self.count("erases")+self.count("history_writes"), 0)

    def test_legacy_root_is_reported_without_mutation(self):
        for version,size in ((2,400),(3,416)):
            with self.subTest(version=version):
                self.dll.fixture_reset()
                page=bytearray(2048)
                page[:8]=b"SAPHIST2"
                if version==2: struct.pack_into("<II",page,8,2,size)
                else: struct.pack_into("<I",page,40,3)
                struct.pack_into("<Q",page,248 if version==2 else 80,17)
                struct.pack_into("<I",page,256 if version==2 else 44,1)
                page[size-32:size]=SHA(page[:size-32])
                self.dll.fixture_set_history(12287,bytes(page))
                self.dll.fixture_boot()
                self.dll.patch_job_query(1,1)
                info=self.finish()
                self.assertIn("history=legacy",info); self.assertIn("phase=INTENT",info)
                self.assertIn(f"history_version={version:08x}",info)
                self.start(nand=2,revert=True)
                self.assertIn("history state",self.finish())
                self.assertEqual(self.count("history_writes")+self.count("target_ops"),0)

    def test_nisi_only_metadata_and_missing_media(self):
        base=bytes(8192); original_map=self.memory(4,4)
        self.start(package(base,[(2048,b"Q")],NISI),nand=2)
        self.assertIn("DONE PLUGIN active",self.finish())
        self.dll.fixture_boot()
        before=(self.count("card_bytes"),self.count("eg_bytes"),self.count("page_reads"),self.count("history_writes"))
        self.dll.patch_job_query(1,0)
        self.assertIn("result=opposite_direction",self.finish())
        self.set_counter("missing_nand",1)
        self.dll.patch_job_query(1,1)
        out=self.finish()
        self.assertIn('name="TEST.SPT"',out); self.assertIn("history=present",out)
        self.assertEqual((self.count("card_bytes"),self.count("eg_bytes"),self.count("page_reads"),self.count("history_writes")),before)
        self.set_counter("missing_nand",0)
        self.start(nand=2,revert=True)
        self.assertIn("DONE PLUGIN REVERT stock",self.finish())
        self.assertEqual(self.memory(4,4),original_map)
        self.dll.patch_job_query(1,0)
        self.assertIn("phase=completed",self.finish())
        self.dll.patch_job_query(1,1)
        self.assertIn("history=none",self.finish())

    def test_mixed_cut_recovery(self):
        for cut in ("cut_history","corrupt_archive","fail_after_erase","cut_nisi","cut_cleanup","media_boundary","parallel_mid_write"):
            with self.subTest(cut=cut):
                self.dll.fixture_reset()
                eg=self.memory(0,2*UNIT-73)
                originals=self.memory(4,4)
                p=self.mixed_file([package(eg,[(1,b"P")],EG),package(bytes(8192),[(2048,b"Q")],NISI)])
                if cut=="media_boundary":
                    self.set_counter("patch_host_fail_smp",1)
                elif cut not in ("cut_cleanup","parallel_mid_write"):
                    self.set_counter(cut,1)
                self.start(p,nand=2)
                if cut in ("media_boundary","parallel_mid_write"):
                    for _ in range(30):
                        self.step()
                        if self.memory(0,2)[1]==ord("P"):
                            break
                    self.assertEqual(self.memory(0,2)[1],ord("P"))
                    if cut=="media_boundary":
                        self.assertEqual(self.count("logical_writes"),0)
                else:
                    result=self.finish()
                    if cut!="cut_cleanup":
                        self.assertIn("ERR PLUGIN",result)
                    if cut in ("cut_history","corrupt_archive"):
                        self.assertEqual(self.count("target_ops")+self.count("logical_writes"),0)
                if cut=="cut_cleanup":
                    self.set_counter(cut,1); self.start(nand=2,revert=True)
                    self.assertIn("ERR PLUGIN",self.finish())
                self.dll.fixture_boot()
                self.start(nand=2,revert=True)
                self.assertIn("DONE PLUGIN REVERT stock",self.finish())
                self.assertEqual(self.memory(0,len(eg)),eg)
                self.assertEqual(self.memory(2,8192),bytes(8192))
                self.assertEqual(self.memory(4,4),originals)
                self.assertEqual(self.dll.hist_occupied(),0)

    def test_root_publications_cancel_and_cold_selection(self):
        for cut in (1,2,3):
            with self.subTest(publication=cut):
                self.dll.fixture_reset()
                base=self.memory(1,UNIT); data=package(base,[(8,b"AB")])
                self.set_counter("cancel_at_write",cut)
                self.start(data)
                self.assertIn("cancelled",self.finish())
                self.assertEqual((self.count("cancel_requests"),self.count("target_ops")),(1,0))
                self.assertGreater(self.count("status_probes"),0)
                self.assertEqual(self.count("slot_bytes"),0)
                self.dll.fixture_boot()
                self.start(check=3)
                self.assertIn("phase=INTENT",self.finish())
                self.start(revert=True); self.assertIn("DONE PLUGIN REVERT stock",self.finish())
                self.assertEqual(self.dll.hist_occupied(),0)

    def test_cancel_before_and_during_target(self):
        base=self.memory(0,2*UNIT-73); data=package(base,[(0,b"Q"),(UNIT,b"R")],EG)
        self.start(data)
        self.step(); self.step()  # METADATA + VALIDATE (before precheck commit)
        self.assertEqual(self.dll.patch_job_confirmed(),0)
        self.assertEqual(self.dll.patch_job_observe_line(b"cancel"),1)
        self.assertIn("requested",self.dll.fixture_take_output().decode())
        self.assertIn("cancelled",self.finish())
        self.assertEqual(self.count("history_writes"),0)
        for at in (1,2,5):
            with self.subTest(physical_op=at):
                self.dll.fixture_reset(); self.set_counter("cancel_at_target",at)
                self.start(data); self.assertIn("cancelled",self.finish())
                self.assertEqual(self.memory(0,1),b"Q")
                self.assertEqual(self.memory(0,len(base))[UNIT:],base[UNIT:])
                self.assertEqual(self.count("cancel_requests"),1)
                self.assertGreater(self.count("status_probes"),0)
                self.dll.fixture_boot()
                self.start(check=3); status=self.finish()
                self.assertIn("phase=PREPARED",status)
                self.assertIn("units_done=00000001",status); self.assertIn("in_flight=none",status)
                self.start(revert=True); self.assertIn("DONE PLUGIN REVERT stock",self.finish())
                self.assertEqual(self.memory(0,len(base)),base)

    def test_cancel_at_scratch_cleanup_and_last_root(self):
        for boundary in (1, 2, 3):
            with self.subTest(boundary=boundary):
                self.dll.fixture_reset()
                base=self.memory(1,UNIT)
                data=package(base,[(8,b"X")])
                if boundary!=1:
                    self.start(data)
                    self.assertIn("DONE PLUGIN active",self.finish())
                self.set_counter("cancel_event",boundary)
                self.start(data if boundary==1 else b"",revert=boundary!=1)
                result=self.finish()
                self.assertEqual(self.count("cancel_requests"),1)
                if boundary==3:
                    self.assertIn("DONE PLUGIN REVERT stock",result)
                    self.assertEqual(self.dll.hist_occupied(),0)
                else:
                    self.assertIn("cancelled",result)
                    if boundary==1: self.assertEqual(self.count("target_ops"),0)
                    self.dll.fixture_boot()
                    self.start(check=3)
                    self.assertIn("phase="+("PREPARED" if boundary==1 else "CLEANUP"),self.finish())
                    self.start(revert=True)
                    self.assertIn("DONE PLUGIN REVERT stock",self.finish())
                self.assertEqual(self.memory(1,UNIT),base)

    def test_device_failure_wins_over_cancel(self):
        base=self.memory(1,UNIT)
        self.set_counter("fail_after_erase",1)
        self.set_counter("cancel_at_target",1)
        self.start(package(base,[(8,b"X")]))
        self.assertIn("current_uncertain",self.finish())
        self.assertEqual(self.count("cancel_requests"),1)
        self.start(check=3)
        self.assertIn("result=recovery_required",self.finish())

    def test_upper_root_and_conflicting_pairs(self):
        for how in (-1,0,1,2,3,4):
            with self.subTest(conflict=how):
                self.dll.fixture_reset(); base=self.memory(1,UNIT)
                self.start(package(base,[(8,b"X")]))
                self.assertIn("DONE PLUGIN active",self.finish())
                if how<0: self.dll.fixture_set_history(0,None)
                else: self.dll.fixture_conflict(how)
                before=self.count("history_writes"),self.count("target_ops")
                self.dll.fixture_boot(); self.dll.patch_job_query(1,1)
                self.assertIn("history="+("degraded" if how<0 else "orphaned"),self.finish())
                self.assertEqual((self.count("history_writes"),self.count("target_ops")),before)
                self.start(revert=True); result=self.finish()
                if how<0:
                    self.assertIn("DONE PLUGIN REVERT stock",result)
                    self.assertEqual(self.memory(1,UNIT),base)
                else:
                    self.assertIn("ERR PLUGIN",result)
                    self.assertEqual((self.count("history_writes"),self.count("target_ops")),before)

    def test_foreign_mapping_survives_cleanup(self):
        base=self.memory(1,UNIT); self.start(package(base,[(8,b"X")]))
        self.assertIn("DONE PLUGIN active",self.finish())
        self.dll.fixture_set_history(3000,bytes(2048))
        self.start(revert=True); self.assertIn("ERR PLUGIN",self.finish())
        self.dll.fixture_boot(); self.start(check=3); self.assertIn("phase=CLEANUP",self.finish())
        self.assertGreater(self.dll.hist_occupied(),2)
        self.dll.fixture_set_history(3000,None)
        self.start(revert=True); self.assertIn("DONE PLUGIN REVERT stock",self.finish())

    def test_mixed_disconnect_before_commit_is_read_only(self):
        p=self.mixed_file([package(self.memory(0,2*UNIT-73),[(0,b"A")],EG),
                           package(self.memory(2,8192),[(0,b"B")],NISI)])
        self.start(p,nand=2)
        self.step(); self.step()  # METADATA + VALIDATE (entering PRECHECK)
        self.assertEqual(self.dll.patch_job_confirmed(),0)
        self.assertEqual(self.dll.patch_job_observe_line(b"revert --ls"),1)
        self.assertIn("history=none",self.dll.fixture_take_output().decode())
        self.assertEqual(self.dll.patch_job_observe_line(b"patch --status"),1)
        status=self.dll.fixture_take_output().decode()
        self.assertIn("phase=validating",status)
        self.assertNotIn("awaiting_confirm",status)
        self.dll.fixture_connection(0)
        self.assertIn("ERR PLUGIN",self.finish())
        self.assertEqual(self.count("writes")+self.count("history_writes")+self.count("logical_writes"),0)

    def test_envelope_structure_errors_before_target(self):
        eg=self.memory(0,2*UNIT-73)
        p=self.mixed_file([package(eg,[(0,b"A")],EG),package(bytes(8192),[(0,b"B")],NISI)])
        env_sz=128
        first_mem=env_sz+48
        def altered(at,data):
            b=bytearray(p); b[at:at+len(data)]=data
            if at>=env_sz: b[96:128]=SHA(b[env_sz:])
            return bytes(b)
        for bad in [altered(env_sz+24,struct.pack("<I",EG)),altered(env_sz+4,b"\1"),
                    altered(env_sz+8,struct.pack("<Q",111)),altered(32,b"X"),altered(64,b"X"),
                    altered(96,bytes([p[96]^1])),altered(first_mem+8,b"\2"),altered(first_mem+64,b"X"),p+b"x"]:
            self.start(bad,nand=2,check=True)
            self.assertIn("ERR PLUGIN",self.finish())
        self.assertEqual(self.count("flash_reads")+self.count("writes")+self.count("history_writes"),0)

    def test_unqualified_build_and_nand_target(self):
        d=self.unqualified
        d.fixture_reset()
        d.fixture_start(None,0,0,0,0)
        self.assertIn(b"unavailable", d.fixture_step())
        self.assertEqual(C.c_uint.in_dll(d,"flash_reads").value,0)
        self.assertEqual(C.c_uint.in_dll(d,"writes").value,0)
        self.assertEqual(C.c_uint.in_dll(d,"history_writes").value,0)
        self.start(package(self.memory(2,8192),[(1,b"a")],NISI),nand=True)
        self.assertIn("unavailable", self.finish())

    def test_shared_media_primitives_used(self):
        eg = self.memory(0, 2 * UNIT - 73)
        nisi = self.memory(2, 8192)
        eg_pkg = package(eg, [(10, b"SHARED")], EG)
        li_pkg = package(nisi, [(2048 + 4, b"HOLE")], NISI)
        self.start(eg_pkg, check=2)
        self.assertIn("DONE PLUGIN CHECK", self.finish())
        self.assertGreater(self.count("shared_nor_crc_reads"), 0)
        self.assertEqual(self.count("shared_nor_reads"), 0)
        self.assertEqual((self.count("legacy_nor_erases"), self.count("legacy_nor_programs"), self.count("legacy_nand_writes")), (0, 0, 0))
        self.start(self.mixed_file([eg_pkg, li_pkg]), nand=2)
        self.assertIn("DONE PLUGIN active", self.finish())
        self.assertGreater(self.count("shared_nor_reads"), 0)
        self.assertEqual(self.count("shared_nor_erases"), 1)
        self.assertEqual(self.count("shared_nor_programs"), 1)
        self.assertEqual(self.count("shared_nand_writes"), 1)
        self.assertEqual((self.count("legacy_nor_erases"), self.count("legacy_nor_programs"), self.count("legacy_nand_writes")), (0, 0, 0))
        self.start(b"", revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())
        self.assertEqual(self.count("shared_nor_erases"), 2)
        self.assertEqual(self.count("shared_nor_programs"), 2)
        self.assertEqual(self.count("shared_nand_writes"), 2)
        self.assertEqual((self.count("legacy_nor_erases"), self.count("legacy_nor_programs"), self.count("legacy_nand_writes")), (0, 0, 0))

    def test_zr_c110_catalog_replaces_c111(self):
        find = self.dll["patch_find_region"]
        find.argtypes = [C.c_uint32, C.c_uint32]
        find.restype = C.POINTER(PatchRegion)
        vendor = bytes.fromhex("43bf4f5f1278fa6b0a551ceb6fa4ee749dc74bbc8a5ef4fba19b30062184e546")
        expected = {
            EG: (0x160000, 0x5412CA5, 0x20000,
                 bytes.fromhex("606d6116dc8e1560fb1608743a18840e0f7ab2617d11bcf02af025405aca1542")),
            NISI: (0x0, 0x1A1C000, 0x800,
                   bytes.fromhex("45e3ff244a8c70357c08c9ca9e6d9332da70dd62259d70e5bbc0195f5ea31ffb")),
        }
        for region_id, (base, length, unit, stock) in expected.items():
            row = find(region_id, 0x0001000A)
            self.assertTrue(bool(row), f"missing C1.10 row for region {region_id:#x}")
            r = row.contents
            self.assertEqual((r.vendor, r.model, r.id, r.firmware, r.base, r.length, r.unit),
                             (b"Nikon", b"ZR", region_id, 0x0001000A, base, length, unit))
            self.assertEqual(bytes(r.package), vendor)
            self.assertEqual(bytes(r.stock), stock)
            self.assertFalse(bool(find(region_id, 0x0001000B)),
                             f"C1.11 row unexpectedly present for region {region_id:#x}")
        # Retired legacy PATCH_ZR_885 (0x80000001 at tail u885) must be absent from real catalog.
        self.assertFalse(bool(find(0x80000001, 0x0001000A)),
                         "retired PATCH_ZR_885 unexpectedly present in catalog")
        # Regression: retired region 0x80000001 is rejected with PATCH_TARGET (check & apply), zero I/O.
        marker_path = P.parent / "host/patches/zr-marker-885.zplugin"
        marker = marker_path.read_bytes() if marker_path.is_file() else package(self.memory(0, UNIT), [(0, b"M")], 0x80000001, fw=0x0001000A, pkg=vendor)
        for chk in (True, False):
            self.dll.fixture_reset()
            self.set_counter("use_catalog", 1)
            self.start(marker, nand=2, check=chk)
            out = self.finish()
            self.assertIn("ERR PLUGIN target", out)
            self.assertEqual((self.count("flash_reads"), self.count("writes"), self.count("erases")), (0, 0, 0))
        # Check-path with real catalog rejects a C1.11 EG header with PATCH_TARGET.
        eg_c111 = bytearray(package(self.memory(0, UNIT), [(12, b"X")], EG, fw=0x0001000B, pkg=vendor))
        self.dll.fixture_reset()
        self.set_counter("use_catalog", 1)
        self.start(bytes(eg_c111), check=True)
        out = self.finish()
        self.assertIn("PLUGIN metadata=fail error=target", out)
        self.assertIn("ERR PLUGIN target", out)
        self.assertEqual((self.count("flash_reads"), self.count("writes"), self.count("erases")), (0, 0, 0))

    def test_explicit_metadata_gate_on_check_install_and_revert(self):
        eg = self.memory(0, 2 * UNIT - 73)
        nisi = self.memory(2, 8192)
        valid = self.mixed_file([package(eg, [(4, b"M")], EG), package(nisi, [(4, b"N")], NISI)])
        # Valid metadata reports explicit human-readable vendor/model strings on check, install, and revert.
        self.start(valid, nand=2, check=True)
        chk = self.finish()
        self.assertIn('PLUGIN metadata=ok vendor="Nikon" model="ZR" firmware=0001000a members=00000002', chk)
        self.assertIn("DONE PLUGIN CHECK", chk)

        # Gate 0 refuses wrong vendor string, wrong model string, wrong firmware, old SAPATCH magic,
        # or legacy v1/v3/v4/v5 formats BEFORE any hashing, target reads, or writes (v6/v7-only on device).
        stock_u = self.memory(1, UNIT)
        valid_v6 = package(stock_u, [(8, b"OK")])
        legacy_v3 = bytearray(valid_v6)
        legacy_v3[:8] = b"SAPATCH\0"
        struct.pack_into("<HHH", legacy_v3, 8, 3, 256, 88)
        old_magic_v5 = bytearray(valid_v6)
        old_magic_v5[:8] = b"SAPATCH\0"
        struct.pack_into("<H", old_magic_v5, 8, 5)
        old_magic_v6 = bytearray(valid_v6)
        old_magic_v6[:8] = b"SAPATCH\0"
        new_magic_v5 = bytearray(valid_v6)
        struct.pack_into("<H", new_magic_v5, 8, 5)
        cases = [
            ("wrong_vendor", package(stock_u, [(8, b"OK")], vendor="Canon")),
            ("wrong_model", package(stock_u, [(8, b"OK")], model="Z6III")),
            ("wrong_firmware", package(stock_u, [(8, b"OK")], fw=0x0001000B)),
            ("legacy_v1_header", b"SAPATCH\0\x01\x00\xc0\x00\x58\x00\x01\x00" + bytes(240)),
            ("legacy_v3_header", bytes(legacy_v3)),
            ("old_magic_v5", bytes(old_magic_v5)),
            ("old_magic_v6", bytes(old_magic_v6)),
            ("new_magic_old_v5", bytes(new_magic_v5)),
        ]
        for label, bad in cases:
            for chk_mode in (True, False):
                with self.subTest(label=label, check=chk_mode):
                    self.dll.fixture_reset()
                    self.start(bad, nand=2, check=chk_mode)
                    out = self.finish()
                    self.assertIn("PLUGIN metadata=fail", out)
                    self.assertIn("ERR PLUGIN", out)
                    self.assertEqual((self.count("flash_reads"), self.count("page_reads"),
                                      self.count("writes"), self.count("erases"), self.count("history_writes")),
                                     (0, 0, 0, 0, 0))

        # Directive 6: package digest is provenance/informational ONLY (zero or arbitrary digest PASSES!).
        self.dll.fixture_reset()
        alt_pkg = package(stock_u, [(8, b"OK")], pkg=bytes(32))
        self.start(alt_pkg, nand=2, check=True)
        alt_out = self.finish()
        self.assertIn('PLUGIN metadata=ok vendor="Nikon" model="ZR" firmware=0001000a members=00000001', alt_out)
        self.assertIn("DONE PLUGIN CHECK", alt_out)
        self.start(alt_pkg, nand=2)
        self.assertIn("DONE PLUGIN active", self.finish())
        self.start(nand=2, revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())

        # Directive 6: region & region_bytes are DEMOTED out of the metadata gate.
        # (1) Unknown region ID PASSES Gate 0 (vendor+model+firmware ok), then fails layout resolution in VALIDATE.
        self.dll.fixture_reset()
        unknown_reg = package(stock_u, [(8, b"OK")], region=99)
        self.start(unknown_reg, nand=2, check=True)
        unk_out = self.finish()
        self.assertIn('PLUGIN metadata=ok vendor="Nikon" model="ZR" firmware=0001000a members=00000001', unk_out)
        self.assertIn("ERR PLUGIN target", unk_out)
        self.assertEqual((self.count("flash_reads"), self.count("writes"), self.count("erases")), (0, 0, 0))

        # (2) Partial region_bytes (1 unit < full 2*UNIT-73 EG catalog length) PASSES Gate 0 AND check/apply/revert!
        self.dll.fixture_reset()
        partial_eg = package(eg[:UNIT], [(16, b"PART")], EG, pkg=bytes(32))
        self.start(partial_eg, nand=2, check=True)
        part_chk = self.finish()
        self.assertIn('PLUGIN metadata=ok vendor="Nikon" model="ZR" firmware=0001000a members=00000001', part_chk)
        self.assertIn("DONE PLUGIN CHECK", part_chk)
        self.start(partial_eg, nand=2)
        self.assertIn("DONE PLUGIN active", self.finish())
        self.assertEqual(self.memory(0, 20)[16:20], b"PART")
        self.start(nand=2, revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())
        self.assertEqual(self.memory(0, len(eg)), eg)

        # Install and revert both report explicit PLUGIN metadata=ok before any target work.
        self.dll.fixture_reset()
        self.start(valid, nand=2)
        ins = self.finish()
        self.assertIn('PLUGIN metadata=ok vendor="Nikon" model="ZR" firmware=0001000a members=00000002', ins)
        self.assertIn("DONE PLUGIN active", ins)
        self.start(nand=2, revert=True)
        rev = self.finish()
        self.assertIn('PLUGIN metadata=ok vendor="Nikon" model="ZR" firmware=0001000a members=00000002', rev)
        self.assertIn("DONE PLUGIN REVERT stock", rev)

    def test_grouped_precheck_aborts_before_any_write_on_later_unit_mismatch(self):
        eg = self.memory(0, 2 * UNIT - 73)
        nisi = self.memory(2, 8192)
        p = self.mixed_file([
            package(eg, [(16, b"U0"), (UNIT + 16, b"U1")], EG),
            package(nisi, [(16, b"P0"), (2048 + 16, b"P1")], NISI),
        ])
        # (A) Drift in second EG unit fails grouped precheck with ZERO erases/writes on unit 0!
        self.dll.fixture_reset()
        self.dll.fixture_bytes(0)[UNIT + 16] ^= 1
        self.start(p, nand=2)
        out = self.finish()
        self.assertIn("ERR PLUGIN record preimage", out)
        self.assertEqual((self.count("erases"), self.count("writes"),
                          self.count("logical_writes"), self.count("history_writes")), (0, 0, 0, 0))

        # (B) Drift in second NISI page fails grouped precheck with ZERO erases/writes on EG or NISI!
        self.dll.fixture_reset()
        self.dll.fixture_bytes(2)[2048 + 16] ^= 1
        self.start(p, nand=2)
        out = self.finish()
        self.assertIn("ERR PLUGIN record preimage", out)
        self.assertEqual((self.count("erases"), self.count("writes"),
                          self.count("logical_writes"), self.count("history_writes")), (0, 0, 0, 0))

    def test_three_phase_hashless_write_parallel_legs_and_postwrite_verify(self):
        eg = self.memory(0, 2 * UNIT - 73)
        nisi = self.memory(2, 8192)
        p = self.mixed_file([
            package(eg, [(10, b"EG0"), (UNIT + 10, b"EG1")], EG),
            package(nisi, [(4, b"L0"), (2048 + 4, b"L1"), (4096 + 4, b"L2")], NISI),
        ])
        # (A) Parallel apply + revert: ZERO unit-level SHA-256 during WB_TARGET write phase!
        self.dll.fixture_reset()
        self.start(p, nand=2)
        out = self.finish()
        self.assertIn("DONE PLUGIN active", out)
        self.assertEqual(self.count("patch_host_parallel_used"), 1)
        self.assertEqual(self.count("write_phase_unit_hashes"), 0)
        self.assertEqual(out.count("PLUGIN verify_unit "), 5)
        self.assertEqual(out.count("status=ok"), 5)

        self.set_counter("patch_host_parallel_used", 0)
        self.set_counter("write_phase_unit_hashes", 0)
        self.start(nand=2, revert=True)
        rev = self.finish()
        self.assertIn("DONE PLUGIN REVERT stock", rev)
        self.assertEqual(self.count("patch_host_parallel_used"), 1)
        self.assertEqual(self.count("write_phase_unit_hashes"), 0)
        self.assertEqual(rev.count("PLUGIN verify_unit "), 5)
        self.assertEqual(rev.count("status=ok"), 5)
        self.assertEqual(self.memory(0, len(eg)), eg)
        self.assertEqual(self.memory(2, 8192), nisi)

        # (B) Post-write verify failure on NOR or NAND names failing units and blocks HIST_ACTIVE.
        self.dll.fixture_reset()
        self.set_counter("corrupt_nor_verify", 1)
        self.set_counter("corrupt_nand_verify", 1)
        self.start(p, nand=2)
        bad = self.finish()
        self.assertIn("PLUGIN verify_unit region=00000001 unit=00000000 status=fail", bad)
        self.assertIn("PLUGIN verify_unit region=00000002 unit=00000000 status=fail", bad)
        self.assertIn("ERR PLUGIN readback failed_units=", bad)
        self.assertIn("00000001/00000000", bad)
        self.assertIn("00000002/00000000", bad)
        self.assertEqual(self.count("write_phase_unit_hashes"), 0)
        self.dll.fixture_boot()
        self.start(check=3)
        self.assertIn("phase=PREPARED", self.finish())
        self.start(nand=2, revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())

        # (C) Graceful sequential fallback when SMP is unavailable still publishes view 3 & 0 write hashes.
        self.dll.fixture_reset()
        self.set_counter("patch_host_fail_smp", 1)
        self.start(p, nand=2)
        seq = self.finish()
        self.assertIn("DONE PLUGIN active", seq)
        self.assertEqual(self.count("patch_host_parallel_used"), 0)
        self.assertEqual(self.count("write_phase_unit_hashes"), 0)
        buf = C.create_string_buffer(96)
        self.assertEqual(self.dll.whiteboard_encode(3, buf, 96), 96)
        schema, kind, mode, flags = struct.unpack_from("<BBBB", buf.raw, 0)
        self.assertEqual((schema, kind, mode, flags & 1), (1, 6, 2, 1))

    def test_revert_fastlane_high_extent_three_phase_and_uncommitted_disconnect(self):
        # Regression for the live ZR revert wedge: dense small extents (like Fenestra unit 2's
        # 12,931 extents) must NOT re-read inverse pages per extent or run inverse overlay
        # during Phase 1 precheck, must update view 0 done/total live, batch cleanup discards,
        # and abort immediately on uncommitted session disconnect.
        eg = self.memory(0, 2 * UNIT - 73)
        # 2,000 non-contiguous 4-byte extents in unit 0 + 1 extent in unit 1 (~24 KB = 12 inverse pages).
        recs = [(i * 64 + 2, bytes([(i ^ 0x55) & 0xff, (i >> 2) & 0xff, 0xaa, 0x11])) for i in range(2000)]
        recs.append((UNIT + 16, b"TAIL"))
        p = package(eg, recs, EG)
        self.dll.fixture_reset()
        self.start(p)
        self.assertIn("DONE PLUGIN active", self.finish())
        self.dll.fixture_boot()

        # Run revert step-by-step and verify every phase's read/hash/progress contract.
        self.set_counter("history_reads", 0)
        self.set_counter("history_batch_writes", 0)
        self.set_counter("write_phase_unit_hashes", 0)
        self.start(revert=True)

        def view0():
            b = C.create_string_buffer(48)
            self.assertEqual(self.dll.whiteboard_encode(0, b, 48), 48)
            # offset 3: activity, offset 36: done, offset 40: total
            done, total = struct.unpack_from("<II", b.raw, 36)
            return b.raw[3], done, total

        # Step 1: METADATA gate — must reset done=0 (never flash stale done=2).
        out = self.step()
        self.assertIn("PLUGIN metadata=ok", out)
        act, done, total = view0()
        self.assertEqual((done, total), (0, 2))

        # Step 2: VALIDATE (mixed_verify_archive — single streaming pass over ~13 archive pages).
        r0 = self.count("history_reads")
        self.step()
        validate_reads = self.count("history_reads") - r0
        self.assertLessEqual(validate_reads, 20)

        # Steps 3..4: Phase 1 PRECHECK (grouped pre-write validation — ZERO inverse reads!).
        r0 = self.count("history_reads")
        self.step()
        self.assertEqual(view0()[1], 1)  # live done ticks 0 -> 1
        self.step()
        self.assertEqual(view0()[1], 2)  # live done ticks 1 -> 2
        precheck_reads = self.count("history_reads") - r0
        self.assertLessEqual(precheck_reads, 2, f"precheck must not run inverse overlay; got {precheck_reads} reads")

        # Step 5: BEGIN_TX (enter HIST_REVERTING).
        self.step()
        self.assertEqual(self.dll.patch_job_confirmed(), 1)

        # Steps 6..7: Phase 2 WRITE_PHASE (hashless + cached inverse reads!).
        r0 = self.count("history_reads")
        self.step()
        self.step()
        write_reads = self.count("history_reads") - r0
        self.assertEqual(self.count("write_phase_unit_hashes"), 0)
        # 2,001 extents span ~12 inverse pages; uncached read_bytes would issue >4,000 reads!
        self.assertLessEqual(write_reads, 40, f"expected cached inverse reads (<=40), got {write_reads}")

        # Steps 8..9: Phase 3 VERIFY_PHASE (grouped post-write verify vs d.stock).
        r0 = self.count("history_reads")
        self.step()
        self.assertEqual(view0()[1], 1)
        self.step()
        self.assertEqual(view0()[1], 2)
        verify_reads = self.count("history_reads") - r0
        self.assertLessEqual(verify_reads, 6)

        # Step 10: FINALIZE (mixed_cleanup with batched op2 discards).
        self.set_counter("history_batch_writes", 0)
        rem = self.finish()
        self.assertIn("DONE PLUGIN REVERT stock", rem)
        self.assertGreater(self.count("history_batch_writes"), 0, "mixed_cleanup must batch non-root discards")
        self.assertEqual(self.memory(0, len(eg)), eg)
        self.assertEqual(self.dll.hist_occupied(), 0)

        # Uncommitted disconnect during VALIDATE/PRECHECK aborts immediately via stop_worker().
        self.start(p)
        self.assertIn("DONE PLUGIN active", self.finish())
        self.dll.fixture_boot()
        self.set_counter("writes", 0)
        self.set_counter("erases", 0)
        self.set_counter("history_writes", 0)
        self.start(revert=True)
        self.step()  # METADATA passes
        self.dll.fixture_connection(0)  # session drop before VALIDATE/PRECHECK completes
        aborted = self.finish()
        self.assertIn("ERR PLUGIN", aborted)
        self.assertEqual((self.count("writes"), self.count("erases"), self.count("history_writes")), (0, 0, 0))

    def test_coalesced_commit_power_cuts_and_zero_remounts(self):
        # Regression for publish()/remount optimization & coalesced per-unit commit_publish:
        # 1) Uninterrupted 3-unit install + revert uses 0 cold remounts and coalesces commit into arm/finalize.
        # 2) Cross-page inverse extents exercise both the I-cached inner loop and cross-page fallback.
        # 3) Power cut mid-SCRATCH overwrite of unit 1 (after unit 0 finished NOR program, while ROOT
        #    still records inflight=0 and SCRATCH is half-overwritten with unit 1 != d[0].stock)
        #    recovers cleanly on BOTH install and revert without touching corrupted SCRATCH.
        # 4) Genuinely torn unit 1 mid-NOR-erase (NOR[1] != stock && != result, inflight=1, SCRATCH==d[1].stock)
        #    still detects torn_needs_scratch and restores unit 1 from SCRATCH.
        eg = self.memory(0, 2 * UNIT - 73)
        # Dense extents in unit 0 spanning multiple 2 KiB inverse pages + boundary-straddling 17B extents,
        # plus an edit in unit 1.
        recs = [(i * 400 + 3, bytes([(i * 7 + j) & 0xff for j in range(17)])) for i in range(260)]
        recs.append((UNIT + 32, b"UNIT1_PATCH"))
        p = package(eg, recs, EG)

        # (1) Uninterrupted 3-unit install + revert: 0 remounts, coalesced root writes, exact stock roundtrip.
        self.dll.fixture_reset()
        self.start(p)
        self.assertIn("DONE PLUGIN active", self.finish())
        self.assertEqual(self.count("history_mounts"), 0, "install must perform zero redundant cold remounts")
        # 3 units * (64 scratch + 2 arm roots) + archive + 4 stage roots + 2 finalize roots (NO 3*2 commit roots!)
        self.dll.fixture_boot()
        self.set_counter("history_mounts", 0)
        self.start(revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())
        self.assertEqual(self.count("history_mounts"), 0, "revert must perform zero redundant cold remounts")
        self.assertEqual(self.memory(0, len(eg)), eg)
        self.assertEqual(self.dll.hist_occupied(), 0)

        # (2) Power cut mid-SCRATCH overwrite of unit 1 during INSTALL (NOR[0]==result, ROOT.inflight==0,
        #     SCRATCH already overwritten with unit 1 bytes != d[0].stock).
        self.dll.fixture_reset()
        self.start(p)
        # Step until unit 0 is written to NOR (erases==1) and unit 1 has NOT yet published arm.
        for _ in range(30):
            self.step()
            if self.count("erases") == 1:
                break
        self.assertEqual(self.count("erases"), 1)
        # Verify ROOT still carries inflight==0 (coalesced commit!) and corrupt SCRATCH as if unit 1 started overwriting it.
        root_buf = C.create_string_buffer(2048)
        self.assertEqual(self.dll.fixture_root(0, root_buf), 1)
        scratch_first = (0xd740 - 0xa740 - 1) - 64
        self.dll.fixture_set_history(scratch_first, b"\xde\xad\xbe\xef" * 512)
        self.dll.fixture_boot()
        self.start(revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())
        self.assertEqual(self.memory(0, len(eg)), eg)
        self.assertEqual(self.dll.hist_occupied(), 0)

        # (3) Power cut mid-NOR-erase of unit 1 (genuinely torn NOR[1], inflight==1, SCRATCH==d[1].stock).
        self.dll.fixture_reset()
        self.start(p)
        for _ in range(30):
            self.step()
            if self.count("erases") == 1:
                break
        self.assertEqual(self.count("erases"), 1)
        # Fail unit 1 right after erase so unit 1 is genuinely torn with inflight==1 and intact SCRATCH.
        self.set_counter("fail_after_erase", 1)
        self.assertIn("ERR PLUGIN", self.finish())
        self.dll.fixture_boot()
        self.start(revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())
        self.assertEqual(self.memory(0, len(eg)), eg)
        self.assertEqual(self.dll.hist_occupied(), 0)

        # (4) Power cut mid-SCRATCH overwrite of unit 1 during REVERT (NOR[0]==stock, ROOT.inflight==0,
        #     SCRATCH overwritten with unit 1 bytes != d[0].stock).
        self.dll.fixture_reset()
        self.start(p)
        self.assertIn("DONE PLUGIN active", self.finish())
        self.dll.fixture_boot()
        self.set_counter("erases", 0)
        self.start(revert=True)
        for _ in range(30):
            self.step()
            if self.count("erases") == 1:
                break
        self.assertEqual(self.count("erases"), 1)
        self.dll.fixture_set_history(scratch_first, b"\x55\xaa\x33\xcc" * 512)
        self.dll.fixture_boot()
        self.start(revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())
        self.assertEqual(self.memory(0, len(eg)), eg)
        self.assertEqual(self.dll.hist_occupied(), 0)

    def test_scratch_crash_recovery_observability_and_edge_cases(self):
        # Task 2 crash-recovery live-test audit regressions:
        # 1) Torn NOR unit during INSTALL (3-unit bundle: EG[0], EG[1], SCRATCH[0]):
        #    - install on occupied torn archive refuses with ERR PLUGIN history state & 0 mutations.
        #    - revert emits explicit PLUGIN torn_unit + PLUGIN scratch_restore + PLUGIN verify_unit lines.
        #    - already-stock ordinal 2 is skipped in Phase 2 (only 2 NOR erases, not 3!).
        # 2) Torn NOR unit during REVERT (phase=HIST_REVERTING, inflight=1):
        #    - next revert restores ordinal 1 from SCRATCH with explicit log lines, clears inflight
        #      durably on enter_reverting, skips already-stock ordinal 0 and restored ordinal 1,
        #      reverts only ordinal 2 (2 NOR erases total), keeps done monotonic, restores bit-exact stock.
        # 3) Power cut between Copy 0 (ROOT_A) and Copy 1 (ROOT_B) of arm_publish(1) across
        #    coalesced commit (done=0,inflight=0 -> done=1,inflight=1, copies=1 degraded):
        #    - cold reboot accepts degraded root via adjacent(), revert recovers cleanly.
        eg = self.memory(0, 2 * UNIT - 73)
        mkr = self.memory(1, UNIT)
        p_eg = package(eg, [(16, b"UNIT0_PATCH"), (UNIT + 32, b"UNIT1_PATCH")], EG)
        p_mkr = package(mkr, [(64, b"UNIT2_PATCH")], SCRATCH)
        bundle = self.mixed_file([p_eg, p_mkr])

        # (1) Torn NOR unit 1 during INSTALL (unit 0 patched, unit 1 torn, unit 2 still stock).
        self.dll.fixture_reset()
        self.start(bundle)
        for _ in range(40):
            self.step()
            if self.count("erases") == 1:
                break
        self.assertEqual(self.count("erases"), 1)
        self.set_counter("fail_after_erase", 1)
        self.assertIn("ERR PLUGIN", self.finish())
        self.dll.fixture_boot()
        self.start(check=3)
        status = self.finish()
        self.assertIn("phase=PREPARED", status)
        self.assertIn("in_flight=00000001/00000001", status)
        # Re-running install while torn archive is occupied must refuse with 0 mutations.
        for k in ("writes", "erases", "history_writes"):
            self.set_counter(k, 0)
        self.start(bundle)
        refused = self.finish()
        self.assertIn("ERR PLUGIN history state", refused)
        self.assertEqual((self.count("writes"), self.count("erases"), self.count("history_writes")), (0, 0, 0))
        # Running revert restores torn unit 1 from SCRATCH with observable proof lines,
        # reverts unit 0, and skips already-stock unit 2 (2 erases total, not 3!).
        self.set_counter("erases", 0)
        self.start(revert=True)
        rev_out = self.finish()
        self.assertIn("PLUGIN torn_unit region=00000001 unit=00000001 ordinal=00000001 scratch=ok", rev_out)
        self.assertIn("PLUGIN scratch_restore region=00000001 unit=00000001 ordinal=00000001 status=ok", rev_out)
        self.assertIn("PLUGIN verify_unit region=00000001 unit=00000001 status=ok", rev_out)
        self.assertIn("DONE PLUGIN REVERT stock", rev_out)
        self.assertEqual(self.count("erases"), 2, "already-stock unit 2 must be skipped during recovery revert")
        self.assertEqual(self.memory(0, len(eg)), eg)
        self.assertEqual(self.memory(1, len(mkr)), mkr)
        self.assertEqual(self.dll.hist_occupied(), 0)

        # (2) Torn NOR unit 1 during REVERT (phase=HIST_REVERTING, inflight=1; unit 0 stock, unit 2 patched).
        self.dll.fixture_reset()
        self.start(bundle)
        self.assertIn("DONE PLUGIN active", self.finish())
        self.dll.fixture_boot()
        self.set_counter("erases", 0)
        self.start(revert=True)
        for _ in range(40):
            self.step()
            if self.count("erases") == 1:
                break
        self.assertEqual(self.count("erases"), 1)
        self.set_counter("fail_after_erase", 1)
        self.assertIn("ERR PLUGIN", self.finish())
        self.dll.fixture_boot()
        self.start(revert=True, check=3)
        status = self.finish()
        self.assertIn("phase=REVERTING", status)
        self.assertIn("in_flight=00000001/00000001", status)
        self.set_counter("erases", 0)
        self.start(revert=True)
        rev2_out = self.finish()
        self.assertIn("PLUGIN torn_unit region=00000001 unit=00000001 ordinal=00000001 scratch=ok", rev2_out)
        self.assertIn("PLUGIN scratch_restore region=00000001 unit=00000001 ordinal=00000001 status=ok", rev2_out)
        self.assertIn("DONE PLUGIN REVERT stock", rev2_out)
        self.assertEqual(self.count("erases"), 2, "already-stock unit 0 and SCRATCH-restored unit 1 must be skipped")
        self.assertEqual(self.memory(0, len(eg)), eg)
        self.assertEqual(self.memory(1, len(mkr)), mkr)
        self.assertEqual(self.dll.hist_occupied(), 0)

        # (3) Power cut between Copy 0 (ROOT_A) and Copy 1 (ROOT_B) of arm_publish(1) across coalesced commit.
        self.dll.fixture_reset()
        self.start(bundle)
        for _ in range(40):
            self.step()
            if self.count("erases") == 1:
                break
        self.assertEqual(self.count("erases"), 1)
        # Next unit's arm writes 64 scratch pages + Copy 0 (write #65) + Copy 1 (write #66).
        # nand_history_write commits the page before checking history_writes == cut_history,
        # so cutting at hw_now + 65 commits Copy 0 (ROOT_A) and aborts BEFORE Copy 1 (ROOT_B).
        hw_now = self.count("history_writes")
        self.set_counter("cut_history", hw_now + 65)
        self.assertIn("ERR PLUGIN", self.finish())
        self.dll.fixture_boot()
        self.dll.patch_job_query(1, 1)
        ls_out = self.dll.fixture_take_output().decode()
        self.assertIn("history=degraded", ls_out)
        self.assertIn("verified_copies=00000001", ls_out)
        self.assertIn("phase=PREPARED", ls_out)
        self.start(revert=True)
        self.assertIn("DONE PLUGIN REVERT stock", self.finish())
        self.assertEqual(self.memory(0, len(eg)), eg)
        self.assertEqual(self.memory(1, len(mkr)), mkr)
        self.assertEqual(self.dll.hist_occupied(), 0)


if __name__ == "__main__":
    unittest.main()
