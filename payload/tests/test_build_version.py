"""Verify build-time version identity generation and whiteboard view-4 publication."""
import ctypes as C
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
    def test_git_build_state_clean_dirty_untracked_and_nongit(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            (repo / "payload").mkdir()
            (repo / "payload" / "main.c").write_text("int main(void) { return 0; }\n")
            env = dict(os.environ,
                       GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.com",
                       GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.com")
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True, env=env)
            subprocess.run(["git", "add", "payload/main.c"], cwd=repo, check=True, env=env)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True, env=env)
            head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

            # 1) Clean repo.
            commit, dirty = builder.git_build_state(repo)
            self.assertEqual(commit, head)
            self.assertFalse(dirty)

            # 2) Tracked modification -> dirty.
            (repo / "payload" / "main.c").write_text("int main(void) { return 1; }\n")
            commit, dirty = builder.git_build_state(repo)
            self.assertEqual(commit, head)
            self.assertTrue(dirty)

            # 3) Revert tracked change + add untracked file under payload/ -> dirty.
            subprocess.run(["git", "checkout", "--", "payload/main.c"], cwd=repo, check=True, env=env)
            (repo / "payload" / "new_file.c").write_text("int x;\n")
            commit, dirty = builder.git_build_state(repo)
            self.assertEqual(commit, head)
            self.assertTrue(dirty)

            # 4) Remove untracked payload file; untracked noise outside payload/scripts/support stays clean.
            (repo / "payload" / "new_file.c").unlink()
            (repo / "notes.tmp").write_text("unrelated\n")
            commit, dirty = builder.git_build_state(repo)
            self.assertEqual(commit, head)
            self.assertFalse(dirty)

            # 5) Non-git directory -> empty hash, dirty=True.
            nongit = Path(td) / "nongit"
            nongit.mkdir()
            commit, dirty = builder.git_build_state(nongit)
            self.assertEqual(commit, "")
            self.assertTrue(dirty)

    def test_generated_header_whiteboard_view4_and_banner(self):
        git_hex = "0123456789abcdef0123456789abcdef01234567"
        inputs_hex = "fedcba9876543210fedcba987654321000112233445566778899aabbccddeeff"
        epoch = 1796208300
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
        self.assertEqual(utc_iso, "2026-12-02T10:45:00Z")

        for dirty in (False, True):
            with self.subTest(dirty=dirty), tempfile.TemporaryDirectory() as td:
                tdp = Path(td)
                header, tag = builder.format_build_version_header(
                    git_hex, dirty, inputs_hex, epoch, utc_iso)
                want_tag = f"g{git_hex[:8]}{'+dirty' if dirty else ''} i{inputs_hex[:8]}"
                self.assertEqual(tag, want_tag)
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
                )
                # Also compile client_framed_dispatch.c's sap1_identity helper via minimal defs
                lib = tdp / "wb.so"
                banner_c = tdp / "banner.c"
                banner_c.write_text(
                    '#include "build_version.h"\n'
                    '#include "nand.h"\n'
                    'const unsigned char sapp_wire_policy[12] = {0};\n'
                    'const uint8_t *sap1_identity(const char **model, const char **build) {\n'
                    '    *model = PAYLOAD_MODEL_NAME;\n'
                    '    *build = "ZR shutdown-v1 / " NAND_BUILD_ID " [" SAPP_BUILD_TAG "]";\n'
                    '    return sapp_wire_policy + 8;\n'
                    '}\n'
                )
                subprocess.run([
                    "cc", "-fPIC", "-shared", "-O2", "-Wall", "-Wextra", "-Werror", "-std=gnu11",
                    "-DUSB_HOST_TEST", "-DUSB_SHELL", "-DPAYLOAD_MODEL_ZR",
                    "-DPAYLOAD_MILESTONE_C", "-DPAYLOAD_MILESTONE_N",
                    "-DPAYLOAD_SAP1=1", "-DPAYLOAD_DEV_EXTRACT=1",
                    "-DPAYLOAD_TEXT_SHELL=0", "-DPAYLOAD_USB_WCID=1",
                    "-include", str(hdr_path),
                    "-I", str(PAYLOAD),
                    str(PAYLOAD / "client_whiteboard.c"), str(banner_c), str(stub),
                    "-o", str(lib),
                ], check=True)
                d = C.CDLL(str(lib))
                d.fixture_banner.restype = C.c_char_p
                d.whiteboard_init()

                buf = C.create_string_buffer(112)
                self.assertEqual(d.whiteboard_encode(4, buf, 112), 112)
                ep0 = C.create_string_buffer(112)
                self.assertEqual(d.fixture_ep0(4, ep0, 112), 112)
                self.assertEqual(ep0.raw, buf.raw)
                # Must reject short length and invalid view 5.
                self.assertEqual(d.fixture_ep0(4, ep0, 111), 0)
                self.assertEqual(d.whiteboard_encode(5, ep0, 112), 0)
                # Must survive whiteboard_begin() unchanged.
                d.whiteboard_begin(0x15, 7)
                after = C.create_string_buffer(112)
                self.assertEqual(d.whiteboard_encode(4, after, 112), 112)
                self.assertEqual(after.raw, buf.raw)

                schema, flags, profile, r0, r1, got_utc = struct.unpack_from("<BBBBIQ", buf.raw, 0)
                self.assertEqual(schema, 1)
                self.assertEqual(profile, 1)  # SAPP_PROFILE_N
                self.assertEqual((r0, r1), (0, 0))
                self.assertEqual(got_utc, epoch)
                self.assertEqual(bool(flags & 1), dirty)
                self.assertTrue(flags & 2)   # git_valid
                self.assertTrue(flags & 4)   # inputs_valid
                self.assertTrue(flags & 8)   # dev_extract
                self.assertFalse(flags & 16) # text_shell
                self.assertTrue(flags & 32)  # wcid
                self.assertEqual(buf.raw[16:36].hex(), git_hex)
                self.assertEqual(buf.raw[36:68].hex(), inputs_hex)
                self.assertEqual(buf.raw[68:92].split(b"\0", 1)[0].decode(), utc_iso)
                self.assertEqual(buf.raw[92:108].split(b"\0", 1)[0].decode(), "ZR")
                self.assertEqual(buf.raw[108:112], bytes(4))
                self.assertIn(f"[{want_tag}]".encode(), d.fixture_banner())


if __name__ == "__main__":
    unittest.main(verbosity=2)
