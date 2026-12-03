"""Verify publish release-version stamping (VERSION/stamp file) and whiteboard view-4 publication."""
import ctypes as C
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAYLOAD = ROOT / "payload"
sys.path.insert(0, str(ROOT / "scripts"))
import build as builder


class TestBuildVersionIdentity(unittest.TestCase):
    def test_read_release_stamp_from_version_and_stamp_file(self):
        # Default reads ROOT/VERSION with zero git dependency.
        stamp = builder.read_release_stamp(ROOT, "zr")
        self.assertEqual(stamp["product"], "ZFlashCore")
        self.assertEqual(stamp["version"], "0.1.0")
        self.assertEqual(stamp["model"], "M1")

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            (tdp / "VERSION").write_text("0.2.3\n", encoding="utf-8")
            s2 = builder.read_release_stamp(tdp, "zr")
            self.assertEqual((s2["product"], s2["version"], s2["model"]), ("ZFlashCore", "0.2.3", "M1"))
            sf = tdp / "stamp.json"
            sf.write_text(json.dumps({"product": "ZFlashCore", "version": "1.0.0", "model": "M1", "date": "2026-12-03"}))
            s3 = builder.read_release_stamp(tdp, "zr", stamp_file=sf)
            self.assertEqual(s3, {"product": "ZFlashCore", "version": "1.0.0", "model": "M1", "date": "2026-12-03"})

    def test_generated_header_whiteboard_view4_and_banner(self):
        inputs_hex = "fedcba9876543210fedcba987654321000112233445566778899aabbccddeeff"
        epoch = 1796256000
        old_sde = os.environ.get("SOURCE_DATE_EPOCH")
        try:
            os.environ["SOURCE_DATE_EPOCH"] = str(epoch)
            got_epoch, utc_iso = builder.build_utc_now()
        finally:
            if old_sde is None:
                os.environ.pop("SOURCE_DATE_EPOCH", None)
            else:
                os.environ["SOURCE_DATE_EPOCH"] = old_sde
        self.assertEqual(got_epoch, epoch)
        self.assertEqual(utc_iso, "2026-12-03T00:00:00Z")

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            header, tag, banner = builder.format_build_version_header(
                "", False, inputs_hex, epoch, utc_iso,
                product="ZFlashCore", release_version="0.1.0", display_model="M1", build_date="2026-12-03")
            self.assertEqual(tag, "0.1.0 ifedcba98")
            self.assertEqual(banner, "ZFlashCore 0.1.0 (M1 2026-12-03) [ifedcba98]")
            for bad in ("rev43", "milestone", "gunknown", "+dirty"):
                self.assertNotIn(bad, banner.lower())
            hdr_path = tdp / "build_version.h"
            hdr_path.write_text(header)
            stub = tdp / "stub.c"
            stub.write_text(
                '#include "whiteboard.h"\n'
                '#include "client_framed.h"\n'
                '#include "probe.h"\n'
                'struct probe_boot_state probe_boot;\n'
                'unsigned sap1_request(void) { return 0; }\n'
                'unsigned sap1_operation(void) { return 0; }\n'
                'void sap1_retired(unsigned a) { (void)a; }\n'
                'unsigned fixture_ep0(unsigned view, void *out, unsigned len) {\n'
                '    return whiteboard_ep0(1u, 0xc0u, 0x53u, 1u, view, len, out);\n'
                '}\n'
                'const char *fixture_banner(void) {\n'
                '    const char *m = 0, *b = 0;\n'
                '    (void)sap1_identity(&m, &b);\n'
                '    return b;\n'
                '}\n'
                'const char *fixture_model(void) {\n'
                '    const char *m = 0, *b = 0;\n'
                '    (void)sap1_identity(&m, &b);\n'
                '    return m;\n'
                '}\n'
            )
            banner_c = tdp / "banner.c"
            banner_c.write_text(
                '#include "build_version.h"\n'
                '#include "nand.h"\n'
                'const unsigned char sapp_wire_policy[12] = {0};\n'
                'const uint8_t *sap1_identity(const char **model, const char **build) {\n'
                '    *model = SAPP_BUILD_DISPLAY_MODEL;\n'
                '    *build = SAPP_BUILD_BANNER;\n'
                '    return sapp_wire_policy + 8;\n'
                '}\n'
            )
            lib = tdp / "wb.so"
            subprocess.run([
                "cc", "-fPIC", "-shared", "-O2", "-Wall", "-Wextra", "-Werror", "-std=gnu11",
                "-DUSB_HOST_TEST", "-DUSB_SHELL", "-DPAYLOAD_MODEL_ZR",
                "-DPAYLOAD_MILESTONE_C", "-DPAYLOAD_MILESTONE_N",
                "-DPAYLOAD_SAP1=1", "-DPAYLOAD_DEV_EXTRACT=0",
                "-DPAYLOAD_TEXT_SHELL=0", "-DPAYLOAD_USB_WCID=0",
                "-include", str(hdr_path), "-I", str(PAYLOAD),
                str(PAYLOAD / "client_whiteboard.c"), str(banner_c), str(stub),
                "-o", str(lib),
            ], check=True)
            d = C.CDLL(str(lib))
            d.fixture_banner.restype = C.c_char_p
            d.fixture_model.restype = C.c_char_p
            d.whiteboard_init()
            buf = C.create_string_buffer(112)
            self.assertEqual(d.whiteboard_encode(4, buf, 112), 112)
            ep0 = C.create_string_buffer(112)
            self.assertEqual(d.fixture_ep0(4, ep0, 112), 112)
            self.assertEqual(ep0.raw, buf.raw)
            schema, flags, profile, r0, r1, got_utc = struct.unpack_from("<BBBBIQ", buf.raw, 0)
            self.assertEqual((schema, profile, r0, r1, got_utc), (1, 1, 0, 0, epoch))
            self.assertEqual(flags, 4 | 64)  # INPUTS_VALID | RELEASE (dirty=0, git_valid=0)
            self.assertEqual(buf.raw[16:36].split(b"\0", 1)[0].decode(), "ZFlashCore 0.1.0")
            self.assertEqual(buf.raw[36:68].hex(), inputs_hex)
            self.assertEqual(buf.raw[68:92].split(b"\0", 1)[0].decode(), utc_iso)
            self.assertEqual(buf.raw[92:108].split(b"\0", 1)[0].decode(), "M1")
            self.assertEqual(d.fixture_model().decode(), "M1")
            self.assertEqual(d.fixture_banner().decode(), banner)


if __name__ == "__main__":
    unittest.main(verbosity=2)
