"""Offline regressions for the v5/v4 wire layout, CRC32 records, string vendor/model metadata, exact runs and preflight."""
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

import mksappatch as patch


class PatchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "fixture.zplugin"
        self.model = "zr"
        self.region = "nor-test-885"
        self.vendor_pkg = bytes(range(32))
        self.old = b"\xff" * 0x20000
        self.new = b"one" + self.old[3:9] + b"two" + self.old[12:]

    def build(self, new, **kwargs):
        return patch.build_verified(self.path, self.model, self.region, self.vendor_pkg,
                                    self.old, new, **kwargs)

    def check(self, original=None, **kwargs):
        return patch.verify_patch(self.path, self.model, self.region, self.vendor_pkg,
                                  self.old if original is None else original, **kwargs)

    def test_exact_diff_across_chunks_and_small_gaps(self):
        after = bytearray(self.old)
        runs = [(0, 1), (2, 3), (19, 22), (65535, 65538), (131070, 131072)]
        for lo, hi in runs:
            after[lo:hi] = bytes(hi - lo)
        self.assertEqual(list(patch.changed_runs(self.old, after)), runs)
        self.assertEqual(self.build(after).literal_bytes, 10)
        with self.assertRaisesRegex(ValueError, "length"):
            list(patch.changed_runs(self.old, self.old[:-1]))

    def test_declared_windows_emit_only_maximal_changes(self):
        after = bytearray(self.old)
        runs = [(1, 2), (3, 6), (7, 8), (65535, 65538)]
        for lo, hi in runs:
            after[lo:hi] = bytes(hi - lo)
        windows = [(0, 4), (4, 9), (20, 24), (65534, 65539)]
        summary = patch.build_verified(self.path, self.model, self.region, self.vendor_pkg,
                                       self.old, after, spans=iter(windows))
        data = self.path.read_bytes()
        hs = patch.HEADER.size
        rs = patch.RECORD.size
        self.assertEqual(rs, 32)
        stored = [patch.RECORD.unpack_from(data, hs + i * rs) for i in range(summary.records)]
        self.assertEqual([(pos, pos + length) for _, length, pos, *_ in stored], runs)
        self.assertEqual(data[hs + rs * len(runs):], bytes(8))
        self.build(after)
        self.assertEqual(data, self.path.read_bytes())
        for outside in (10, 65539):
            invalid = after.copy()
            invalid[outside] = 0
            with self.subTest(outside=outside), self.assertRaisesRegex(ValueError, "outside the declared"):
                patch.build_verified(self.path, self.model, self.region, self.vendor_pkg,
                                     self.old, invalid, spans=windows)
            self.assertEqual(data, self.path.read_bytes())

    def test_reject_nonminimal_files_with_valid_digests_and_replay(self):
        # Assemble a v6 file independently of the writer. These layouts all
        # reconstruct exactly self.new and have valid record CRC32s, region and body hashes.
        def digest(data):
            return hashlib.sha256(data).digest()

        def crc(data):
            return zlib.crc32(data) & 0xFFFFFFFF

        hs, rs = patch.HEADER.size, patch.RECORD.size
        vendor_raw = patch.encode_id_string("Nikon", 32, "vendor")
        model_raw = patch.encode_id_string("ZR", 32, "model")
        for spans, error in (
                ([(0, 12)], "unchanged literal byte at region offset 0x3"),
                ([(0, 4), (9, 12)], "unchanged literal byte at region offset 0x3"),
                ([(0, 3), (8, 12)], "unchanged literal byte at region offset 0x8"),
                ([(0, 1), (1, 3), (9, 12)], "adjacent records")):
            with self.subTest(spans=spans):
                table, literals = bytearray(), bytearray()
                data_at = hs + rs * len(spans)
                region = patch.REGION_IDS[self.region]
                for lo, hi in spans:
                    replacement = self.new[lo:hi]
                    table.extend(patch.RECORD.pack(region, hi - lo, lo, data_at + len(literals),
                                                   crc(self.old[lo:hi]), crc(replacement)))
                    literals.extend(replacement)
                body = table + literals
                header = patch.HEADER.pack(patch.MAGIC, patch.VERSION, hs, rs, 0, len(spans), region,
                                           0x1000a, 0, vendor_raw, model_raw, len(self.old), hs, data_at,
                                           hs + len(body), self.vendor_pkg, digest(self.old),
                                           digest(self.new), digest(body))
                self.path.write_bytes(header + body)
                with self.assertRaisesRegex(ValueError, error):
                    patch.verify_patch(self.path, self.model, self.region, self.vendor_pkg, self.old, self.new)

    def test_wire_and_noop(self):
        summary = self.build(self.new)
        raw = self.path.read_bytes()
        self.assertEqual(patch.HEADER.size, 256)
        self.assertEqual(patch.RECORD.size, 32)
        self.assertEqual(patch.ENVELOPE.size, 128)
        self.assertEqual((summary.records, summary.literal_bytes, summary.units), (2, 6, {885}))
        self.assertEqual((summary.vendor, summary.model, summary.firmware), ("Nikon", "ZR", 0x0001000A))
        self.assertEqual(raw[:16], b"ZPLUGIN\0\x06\x00\x00\x01\x20\x00\x00\x00")
        self.assertEqual(raw[20:28], bytes.fromhex("010000800a000100"))
        self.assertEqual(raw[32:64], b"Nikon" + bytes(27))
        self.assertEqual(raw[64:96], b"ZR" + bytes(30))
        self.assertEqual(int.from_bytes(raw[104:112], "little"), 256)
        self.assertEqual(int.from_bytes(raw[112:120], "little"), 320)
        self.assertEqual(raw[128:160], self.vendor_pkg)
        self.assertEqual(raw[224:256], hashlib.sha256(raw[256:]).digest())
        self.assertEqual(raw[320:], b"onetwo")
        self.assertEqual(self.check().expected_hash, hashlib.sha256(self.new).digest())
        # Old v3/v5 headers and old SAPATCH magic are explicitly rejected (v6-only).
        legacy_v3 = bytearray(raw)
        struct.pack_into("<HH", legacy_v3, 8, 3, 256)
        struct.pack_into("<H", legacy_v3, 12, 88)
        self.path.write_bytes(legacy_v3)
        with self.assertRaisesRegex(ValueError, "invalid v6 header"):
            self.check()
        old_magic_v5 = bytearray(raw)
        old_magic_v5[:8] = b"SAPATCH\0"
        struct.pack_into("<H", old_magic_v5, 8, 5)
        self.path.write_bytes(old_magic_v5)
        with self.assertRaisesRegex(ValueError, "invalid v6 header"):
            self.check()
        old_magic_v6 = bytearray(raw)
        old_magic_v6[:8] = b"SAPATCH\0"
        self.path.write_bytes(old_magic_v6)
        with self.assertRaisesRegex(ValueError, "invalid v6 header"):
            self.check()
        empty = self.build(self.old)
        self.assertEqual((empty.records, empty.file_size, empty.units), (0, 256, set()))

    def test_vendor_model_string_gate_and_informational_package_digest(self):
        self.build(self.new)
        valid = self.path.read_bytes()
        # Structural + identity fields refuse on flip.
        for at in (0, 8, 10, 12, 14, 16, 20, 24, 28, 32, 64, 96, 104, 112, 120, 160, 192, 224):
            with self.subTest(at=at):
                changed = bytearray(valid)
                changed[at] ^= 1
                self.path.write_bytes(changed)
                with self.assertRaises(ValueError):
                    self.check()
        # Package digest (offset 128..159) is provenance/informational only: flipping or zeroing STILL PASSES!
        alt_pkg = bytearray(valid)
        alt_pkg[128:160] = bytes(32)
        self.path.write_bytes(alt_pkg)
        s = self.check()
        self.assertEqual(s.package_hash, bytes(32))
        self.assertEqual(s.expected_hash, hashlib.sha256(self.new).digest())

        # Wrong baseline, wrong vendor, wrong model, wrong region fail explicitly.
        self.path.write_bytes(valid)
        with self.assertRaisesRegex(ValueError, "original installed"):
            self.check(bytes(len(self.old)))
        with self.assertRaisesRegex(ValueError, "vendor mismatch"):
            patch.verify_patch(self.path, "ZR", self.region, self.vendor_pkg, self.old, vendor="Other")
        with self.assertRaisesRegex(ValueError, "model mismatch"):
            patch.verify_patch(self.path, "Z8", "nor-eg", self.vendor_pkg, self.old)
        with self.assertRaisesRegex(ValueError, "region id mismatch"):
            patch.verify_patch(self.path, "ZR", "nor-eg", self.vendor_pkg, self.old)

        # Future multi-model strings (Zf, Z50II, custom) and optional --vendor-pkg work cleanly.
        for model_str in ("Z6III", "Zf", "Z5II", "Z50II", "Z9"):
            p = Path(self.tmp.name) / f"{model_str}.zplugin"
            s = patch.build_verified(p, model_str, "nor-eg", None, self.old, self.new,
                                     fw_version=0x00020001, vendor="Nikon")
            self.assertEqual((s.vendor, s.model, s.firmware, s.package_hash),
                             ("Nikon", model_str, 0x00020001, bytes(32)))
            self.assertEqual(patch.verify_patch(p, model_str, "nor-eg", None, self.old,
                                                fw_version=0x00020001, vendor="Nikon").records, 2)

    def test_reject_bad_records_even_with_matching_body_hash(self):
        self.build(self.new)
        valid = self.path.read_bytes()
        hs, rs = patch.HEADER.size, patch.RECORD.size
        second = hs + rs
        data_at = hs + 2 * rs
        for at, size, value, error in (
            (second, 4, 1, "target"), (second + 4, 4, 0, "empty"),
            (second + 8, 8, 1, "overlapping"), (second + 8, 8, len(self.old) - 1, "outside"),
            (second + 16, 8, data_at, "file offset"), (second + 24, 4, 0, "original-range CRC32"),
            (second + 28, 4, 0, "replacement CRC32"), (data_at, 1, 0, "replacement CRC32"),
        ):
            with self.subTest(at=at, value=value):
                changed = bytearray(valid)
                changed[at:at + size] = value.to_bytes(size, "little")
                changed[224:256] = hashlib.sha256(changed[hs:]).digest()
                self.path.write_bytes(changed)
                with self.assertRaisesRegex(ValueError, error):
                    self.check()
        trailing = bytearray(valid) + b"!"
        trailing[120:128] = len(trailing).to_bytes(8, "little")
        trailing[224:256] = hashlib.sha256(trailing[hs:]).digest()
        self.path.write_bytes(trailing)
        with self.assertRaisesRegex(ValueError, "unreferenced"):
            self.check()

    def test_all_catalog_preimages_including_alternatives(self):
        catalog = Path(self.tmp.name) / "catalog.json"
        rows = [{"offset": "0x1", "bytes": n, "old_sha256": hashlib.sha256(self.old[1:1+n]).hexdigest()}
                for n in (1, 2)]
        catalog.write_text(json.dumps({"schema": 2, "patches": rows}))
        self.assertEqual(patch.check_nfp_preimages(catalog, self.old), 2)
        broken = self.old[:2] + b"X" + self.old[3:]
        with self.assertRaisesRegex(ValueError, "preimage 1"):
            patch.check_nfp_preimages(catalog, broken)

    def test_failed_rebuild_keeps_prior_file(self):
        self.build(self.new)
        valid = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "length"):
            self.build(self.new[:-1])
        self.assertEqual(self.path.read_bytes(), valid)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_host_suffix_defaults_and_explicit_card_filename(self):
        original, candidate = self.path.parent / "stock.bin", self.path.parent / "candidate.bin"
        original.write_bytes(self.old)
        candidate.write_bytes(self.new)
        args = ["--model", "ZR", "--region", self.region, "--vendor-pkg", self.vendor_pkg.hex(),
                "--orig", str(original), "--patched", str(candidate)]
        with redirect_stdout(io.StringIO()):
            patch.main(args)
            expected = (self.path.parent / "candidate.zplugin").read_bytes()
            patch.main(args + ["--out", str(self.path.parent / "bare")])
            self.assertEqual((self.path.parent / "bare.zplugin").read_bytes(), expected)
            card = self.path.parent / "TEST.SPT"
            patch.main(args + ["--out", str(card)])
            patch.main(args + ["--check", str(card)])
            self.assertEqual(card.read_bytes(), expected)
        # --vendor-pkg is optional on CLI (defaults to all-zero provenance).
        no_pkg = self.path.parent / "nopkg.zplugin"
        with redirect_stdout(io.StringIO()) as buf:
            patch.main(["--model", "ZR", "--region", self.region, "--orig", str(original),
                        "--patched", str(candidate), "--out", str(no_pkg)])
            patch.main(["--model", "ZR", "--region", self.region, "--orig", str(original),
                        "--check", str(no_pkg)])
        self.assertIn('vendor="Nikon" model="ZR"', buf.getvalue())
        self.assertEqual(no_pkg.read_bytes()[128:160], bytes(32))

    def test_fw_version_override_cli_and_api(self):
        self.assertEqual(patch.FW_VERSIONS["zr"], 0x0001000A)
        self.assertEqual(patch.FW_VERSIONS["z8"], 0x0003000B)
        self.assertEqual(patch.FW_VERSIONS["z6iii"], 0x00020000)
        self.assertEqual(patch.FW_VERSIONS["zf"], 0x00030001)
        self.assertEqual(patch.FW_VERSIONS["z5ii"], 0x0001000A)
        self.assertEqual(patch.FW_VERSIONS["z9"], 0x0005001E)
        original, candidate = self.path.parent / "stock.bin", self.path.parent / "candidate.bin"
        original.write_bytes(self.old)
        candidate.write_bytes(self.new)
        base_args = ["--model", self.model, "--region", self.region, "--vendor-pkg", self.vendor_pkg.hex(),
                     "--orig", str(original)]
        hex_out = self.path.parent / "override-hex.zplugin"
        dec_out = self.path.parent / "override-dec.zplugin"
        with redirect_stdout(io.StringIO()):
            patch.main(base_args + ["--patched", str(candidate), "--fw-version", "0x0001000c",
                                    "--out", str(hex_out)])
            patch.main(base_args + ["--patched", str(candidate), "--fw-version", str(0x0001000C),
                                    "--out", str(dec_out)])
            patch.main(base_args + ["--check", str(hex_out), "--fw-version", "0x1000c"])
            patch.main(base_args + ["--check", str(dec_out), "--fw-version", str(0x0001000C)])
        raw = hex_out.read_bytes()
        self.assertEqual(raw, dec_out.read_bytes())
        self.assertEqual(int.from_bytes(raw[24:28], "little"), 0x0001000C)
        with self.assertRaisesRegex(ValueError, "firmware version"):
            patch.verify_patch(hex_out, self.model, self.region, self.vendor_pkg, self.old)
        self.assertEqual(patch.verify_patch(hex_out, self.model, self.region, self.vendor_pkg,
                                            self.old, fw_version=0x0001000C).records, 2)
        for bad in ("-1", "0x100000000", "not-a-fw", "0o10", ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                patch.parse_fw_version(bad)
        with self.assertRaises(SystemExit) as cm:
            with redirect_stdout(io.StringIO()):
                patch.main(base_args + ["--check", str(hex_out), "--fw-version", "bogus"])
        self.assertNotEqual(cm.exception.code, 0)
        # Bundle v7 carries ZPLUGIN magic + vendor+model strings and rejects cross-version/cross-model mixing,
        # while allowing members with different provenance package digests.
        default_out = self.path.parent / "default.zplugin"
        patch.build_verified(default_out, self.model, self.region, self.vendor_pkg, self.old, self.new)
        eg_out = self.path.parent / "eg.zplugin"
        patch.build_verified(eg_out, self.model, "nor-eg", bytes(32), self.old, self.new,
                             fw_version=0x0001000C)
        bundle_out = self.path.parent / "bundle.zplugin"
        patch.build_bundle([hex_out, eg_out], bundle_out)
        braw = bundle_out.read_bytes()
        self.assertEqual(braw[:16], b"ZPLUGIN\0\x07\x00\x80\x00\x18\x00\x00\x00")
        self.assertEqual(int.from_bytes(braw[16:20], "little"), 0x0001000C)
        self.assertEqual(braw[32:64], b"Nikon" + bytes(27))
        self.assertEqual(braw[64:96], b"ZR" + bytes(30))
        with self.assertRaisesRegex(ValueError, "different vendor, model or firmware"):
            patch.build_bundle([default_out, hex_out], self.path.parent / "mixed.zplugin")
        # Bundle builder also refuses old-magic SAPATCH members.
        old_member = self.path.parent / "old_magic.zplugin"
        old_raw = bytearray(eg_out.read_bytes())
        old_raw[:8] = b"SAPATCH\0"
        struct.pack_into("<H", old_raw, 8, 5)
        old_member.write_bytes(old_raw)
        with self.assertRaisesRegex(ValueError, "invalid member"):
            patch.build_bundle([old_member], self.path.parent / "old_bundle.zplugin")

    def test_z6iii_eg_nisi_extents_and_bundle(self):
        self.assertEqual(patch.EXTENTS[("z6iii", "nor-eg")],
                         patch.Extent(0x160000, 88_830_365, 0x20000, "NOR units"))
        self.assertEqual(patch.EXTENTS[("z6iii", "nand-nisi")],
                         patch.Extent(0, 27_389_952, 2048, "logical NAND pages"))
        eg_old = b"\xaa" * 0x20000
        eg_new = b"Z6EG" + eg_old[4:]
        li_old = b"\x55" * 4096
        li_new = li_old[:2048] + b"Z6LI" + li_old[2052:]
        eg_path = self.path.parent / "z6iii-eg.zplugin"
        li_path = self.path.parent / "z6iii-nisi.zplugin"
        bundle_path = self.path.parent / "z6iii-bundle.zplugin"
        eg_sum = patch.build_verified(eg_path, "z6iii", "nor-eg", None, eg_old, eg_new)
        li_sum = patch.build_verified(li_path, "z6iii", "nand-nisi", None, li_old, li_new)
        self.assertEqual((eg_sum.model, eg_sum.firmware, eg_sum.units), ("Z6III", 0x00020000, {11}))
        self.assertEqual((li_sum.model, li_sum.firmware, li_sum.units), ("Z6III", 0x00020000, {1}))
        patch.build_bundle([eg_path, li_path], bundle_path)
        braw = bundle_path.read_bytes()
        self.assertEqual(braw[:16], b"ZPLUGIN\0\x07\x00\x80\x00\x18\x00\x00\x00")
        self.assertEqual(int.from_bytes(braw[16:20], "little"), 0x00020000)
        self.assertEqual(braw[64:96], b"Z6III" + bytes(27))

    def test_zf_eg_nisi_extents_and_bundle(self):
        self.assertEqual(patch.EXTENTS[("zf", "nor-eg")],
                         patch.Extent(0x160000, 79_144_341, 0x10000, "NOR units"))
        self.assertEqual(patch.EXTENTS[("zf", "nand-nisi")],
                         patch.Extent(0, 27_254_784, 2048, "logical NAND pages"))
        eg_old = b"\xaa" * 0x10000
        eg_new = b"ZFEG" + eg_old[4:]
        li_old = b"\x55" * 4096
        li_new = li_old[:2048] + b"ZFLI" + li_old[2052:]
        eg_path = self.path.parent / "zf-eg.zplugin"
        li_path = self.path.parent / "zf-nisi.zplugin"
        bundle_path = self.path.parent / "zf-bundle.zplugin"
        eg_sum = patch.build_verified(eg_path, "zf", "nor-eg", None, eg_old, eg_new)
        li_sum = patch.build_verified(li_path, "zf", "nand-nisi", None, li_old, li_new)
        self.assertEqual((eg_sum.model, eg_sum.firmware, eg_sum.units), ("Zf", 0x00030001, {22}))
        self.assertEqual((li_sum.model, li_sum.firmware, li_sum.units), ("Zf", 0x00030001, {1}))
        patch.build_bundle([eg_path, li_path], bundle_path)
        braw = bundle_path.read_bytes()
        self.assertEqual(braw[:16], b"ZPLUGIN\0\x07\x00\x80\x00\x18\x00\x00\x00")
        self.assertEqual(int.from_bytes(braw[16:20], "little"), 0x00030001)
        self.assertEqual(braw[64:96], b"Zf" + bytes(30))

    def test_z5ii_eg_nisi_extents_and_bundle(self):
        self.assertEqual(patch.EXTENTS[("z5ii", "nor-eg")],
                         patch.Extent(0x160000, 80_050_549, 0x10000, "NOR units"))
        self.assertEqual(patch.EXTENTS[("z5ii", "nand-nisi")],
                         patch.Extent(0, 27_379_712, 2048, "logical NAND pages"))
        eg_old = b"\xaa" * 0x10000
        eg_new = b"Z5EG" + eg_old[4:]
        li_old = b"\x55" * 4096
        li_new = li_old[:2048] + b"Z5LI" + li_old[2052:]
        eg_path = self.path.parent / "z5ii-eg.zplugin"
        li_path = self.path.parent / "z5ii-nisi.zplugin"
        bundle_path = self.path.parent / "z5ii-bundle.zplugin"
        eg_sum = patch.build_verified(eg_path, "z5ii", "nor-eg", None, eg_old, eg_new)
        li_sum = patch.build_verified(li_path, "z5ii", "nand-nisi", None, li_old, li_new)
        self.assertEqual((eg_sum.model, eg_sum.firmware, eg_sum.units), ("Z5II", 0x0001000A, {22}))
        self.assertEqual((li_sum.model, li_sum.firmware, li_sum.units), ("Z5II", 0x0001000A, {1}))
        patch.build_bundle([eg_path, li_path], bundle_path)
        braw = bundle_path.read_bytes()
        self.assertEqual(braw[:16], b"ZPLUGIN\0\x07\x00\x80\x00\x18\x00\x00\x00")
        self.assertEqual(int.from_bytes(braw[16:20], "little"), 0x0001000A)
        self.assertEqual(braw[64:96], b"Z5II" + bytes(28))

    def test_z9_eg_nisi_extents_and_bundle(self):
        self.assertEqual(patch.EXTENTS[("z9", "nor-eg")],
                         patch.Extent(0x160000, 81_823_629, 0x10000, "NOR units"))
        self.assertEqual(patch.EXTENTS[("z9", "nand-nisi")],
                         patch.Extent(0, 17_940_480, 2048, "logical NAND pages"))
        eg_old = b"\xaa" * 0x10000
        eg_new = b"Z9EG" + eg_old[4:]
        li_old = b"\x55" * 4096
        li_new = li_old[:2048] + b"Z9LI" + li_old[2052:]
        eg_path = self.path.parent / "z9-eg.zplugin"
        li_path = self.path.parent / "z9-nisi.zplugin"
        bundle_path = self.path.parent / "z9-bundle.zplugin"
        eg_sum = patch.build_verified(eg_path, "z9", "nor-eg", None, eg_old, eg_new)
        li_sum = patch.build_verified(li_path, "z9", "nand-nisi", None, li_old, li_new)
        self.assertEqual((eg_sum.model, eg_sum.firmware, eg_sum.units), ("Z9", 0x0005001E, {22}))
        self.assertEqual((li_sum.model, li_sum.firmware, li_sum.units), ("Z9", 0x0005001E, {1}))
        patch.build_bundle([eg_path, li_path], bundle_path)
        braw = bundle_path.read_bytes()
        self.assertEqual(braw[:16], b"ZPLUGIN\0\x07\x00\x80\x00\x18\x00\x00\x00")
        self.assertEqual(int.from_bytes(braw[16:20], "little"), 0x0005001E)
        self.assertEqual(braw[64:96], b"Z9" + bytes(30))


if __name__ == "__main__":
    unittest.main()
