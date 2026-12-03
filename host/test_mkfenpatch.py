"""Hook selection and publication of offline forward/inverse pairs on synthetic inputs."""
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import mkfenpatch as fen
import mksappatch as wire


def row(name, at, before, after, status="resolved"):
    return dict(name=name, group="menu", eg_offset=at, original_hex=before,
                replacement_hex=after, status=status)


class HookPatchTest(unittest.TestCase):
    def test_full_stock_window_skips_and_order(self):
        rows = [row("last", 5, "050607", "0506ff"), row("first", "0x1", "0102", "8102"),
                row("bad", 1, "01ff", "8102"), row("missing", None, None, None, "unresolved"),
                row("no change", 8, "08", "08"), row("no literal", 8, "08", None)]
        selected, skipped, matched = fen.select_hooks({"entries": rows}, bytes(range(16)))
        self.assertEqual(matched, 4)
        self.assertEqual([(h.offset, h.literal) for h in selected], [(1, b"\x81\x02"), (5, b"\x05\x06\xff")])
        self.assertEqual(len(skipped), 4)
        self.assertIn("at EG+0x2, table=ff stock=02", skipped[0])
        self.assertIn("unresolved", skipped[1])

    def test_producer_schema_and_distinct_stock_and_hook_status(self):
        common = dict(name="menu text", feature_group="core", feature="menu", width_bytes=2,
                      c110_eg_file_offset=2, c110_original_bytes="0203", target_status="resolved-identical",
                      status="unresolved", prior_replacement_bytes="dddd", replacement_bytes=None)
        table = dict(c110_eg_sha256=fen.STOCK.hex(), hooks=[
            common, dict(common, name="located", replacement_bytes="aabb"),
            dict(common, name="old literal only", status="resolved"),
            dict(common, name="verified", status="verified", replacement_bytes="7788"),
            dict(common, name="outside", status="resolved", c110_target_outside_eg=True),
            dict(common, name="unlocated", status="resolved", target_status="unresolved",
                 replacement_bytes="aabb")])
        stock = bytes(range(16))
        selected, skipped, matched = fen.select_hooks(table, stock)
        self.assertEqual([(h.name, h.group, h.offset, h.literal) for h in selected],
                         [("verified", "core", 2, b"\x77\x88")])
        self.assertEqual((matched, len(skipped)), (5, 5))
        self.assertIn("stock verified", skipped[0])
        self.assertIn("replacement unavailable", skipped[2])
        with self.assertRaisesRegex(ValueError, "different C1.10"):
            fen.select_hooks(dict(table, c110_eg_sha256="00" * 32), stock)
        with self.assertRaisesRegex(ValueError, "width"):
            fen.select_hooks([dict(common, width_bytes=4)], stock)

    def test_invalid_window_and_overlap(self):
        stock = bytes(range(16))
        for bad in [row("range", 16, "00", "01"), row("negative", -1, "00", "01"),
                    row("size", 1, "01", "ffee"), row("empty", 1, "", ""),
                    row("hex", 1, "xx", "ee")]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                fen.select_hooks([bad], stock)
        with self.assertRaisesRegex(ValueError, "overlapping"):
            fen.select_hooks([row("a", 0, "0001", "ff01"), row("b", 1, "0102", "01aa")], stock)

    def test_explicit_full_window_write(self):
        changed = dict(row("menu", 0, "010203", "918293"), requires_full_window_write=True)
        selected, _, _ = fen.select_hooks([changed], b"\x01\x02\x03")
        self.assertEqual(selected[0].literal, bytes.fromhex("918293"))
        with self.assertRaisesRegex(ValueError, "menu.*full-window write.*unchanged"):
            fen.select_hooks([dict(changed, replacement_hex="910293")], b"\x01\x02\x03")

    def test_offline_pair_across_erase_unit_boundary(self):
        extent = wire.Extent(fen.EXTENT.base, 0x40000, 0x20000, "NOR units")
        original = bytes(extent.length)
        with tempfile.TemporaryDirectory() as d, patch.object(fen, "EXTENT", extent), \
                patch.object(fen, "STOCK", hashlib.sha256(original).digest()), \
                patch.dict(wire.EXTENTS, {("zr", "nor-eg"): extent}):
            folder = Path(d)
            stock, hooks, bare = folder / "stock", folder / "hooks.json", folder / "result"
            stock.write_bytes(original)
            limit = extent.unit_size - wire.HEADER.size - wire.RECORD.size
            for extra in (0, 1):
                with self.subTest(extra=extra):
                    n = limit + extra
                    # Only the changed interior belongs in either file.
                    modified = b"\x01" * n
                    replacement = b"\x00" + modified + b"\x00"
                    hooks.write_text(json.dumps([row("one", 5, bytes(n + 2).hex(), replacement.hex())]))
                    with redirect_stdout(io.StringIO()):
                        receipt = fen.generate(hooks, stock, bare)
                    fwd = folder / "result.zplugin"
                    rev = folder / "result-rev.zplugin"
                    self.assertEqual(receipt.records, 1)
                    self.assertEqual((receipt.literal_bytes, receipt.file_size), (n, extent.unit_size + extra))
                    raw = fwd.read_bytes()
                    self.assertEqual(int.from_bytes(raw[24:28], "little"), 0x0001000A)
                    self.assertEqual(raw[32:64], b"Nikon" + bytes(27))
                    self.assertEqual(raw[64:96], b"ZR" + bytes(30))
                    self.assertEqual(raw[128:160], fen.VENDOR)
                    self.assertEqual(raw[wire.HEADER.size + wire.RECORD.size:], modified)
                    candidate = original[:5] + replacement + original[5 + n + 2:]
                    wire.verify_patch(rev, "zr", "nor-eg", fen.VENDOR, candidate, original)

    def test_pinned_stock_and_no_matching_entry_preserve_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            hooks, src, out = folder / "hooks.json", folder / "stock", folder / "saved.zplugin"
            src.write_bytes(b"other")
            hooks.write_text(json.dumps([row("bad", 0, "ff", "02")]))
            out.write_bytes(b"existing forward")
            rev = fen.reverse_path(out)
            rev.write_bytes(b"existing inverse")
            with self.assertRaises(ValueError):
                fen.generate(hooks, src, out)
            with patch.object(fen, "read_stock", return_value=b"\x01"), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "no matching"):
                    fen.generate(hooks, src, out)
            self.assertEqual((out.read_bytes(), rev.read_bytes()), (b"existing forward", b"existing inverse"))

    def test_failed_forward_rename_restores_pair(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            stage, forward = folder / "staged", folder / "test.zplugin"
            stage.mkdir()
            reverse = fen.reverse_path(forward)
            forward.write_bytes(b"original forward")
            reverse.write_bytes(b"original reverse")
            (stage / "inverse").write_bytes(b"new inverse")
            with fen.publication_lock(forward), self.assertRaises(FileNotFoundError):
                fen.publish(stage, forward, reverse)
            self.assertEqual((forward.read_bytes(), reverse.read_bytes()), (b"original forward", b"original reverse"))


if __name__ == "__main__":
    unittest.main()
