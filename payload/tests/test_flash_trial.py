"""Fixed-destination update qualification through SAP1, the scheduler and real FatFs."""
import ctypes as C
from pathlib import Path
import struct
import subprocess
import unittest
import zlib

import test_client_surface as surface
import test_sap1_product as sap
from test_client_update import NAMES, crc


UNIT = 128 * 1024
LPAGE = 2048
NAME = b"trial.dec"


def member_package(role, data):
    header = b" " * 32 + struct.pack(">II8x", 1, 80)
    row = struct.pack(">16sII8x", NAMES[0][role].encode(), 80, len(data) + 2)
    body = header + row + data + crc(data)
    body += bytes(-len(body) % 16)
    return body + crc(body) + bytes(14)


class Trial(unittest.TestCase):
    fallback = False
    extra_flags = ("-DPAYLOAD_SAP1=1", "-DPAYLOAD_TEXT_SHELL=0",
                   "client_framed.c", "client_framed_dispatch.c")
    mutation_profile = ("-DPAYLOAD_FLASH_SCRATCH_TRIAL=1", "client_flash_trial.c")
    wire = sap.Product.wire
    send = sap.Product.send
    reconnect = sap.Product.reconnect
    handshake = sap.Product.handshake
    tearDown = sap.Product.tearDown

    @classmethod
    def setUpClass(cls):
        surface.CardOperations.setUpClass.__func__(cls)
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.d = cls.qualified
        cls.d.fixture_request.restype = C.c_void_p

    def setUp(self):
        sap.Product.setUp(self)
        self.d.fixture_identity(1)       # Boot identity read from synthetic stock NOR.
        self.d.fixture_trial_archive(1)  # The boot attach found an empty archive.

    def count(self, name):
        return C.c_uint.in_dll(self.d, name)

    def put(self, data, name=NAME):
        self.d.fixture_put(b"0:/" + name, data, len(data))

    def start(self, li=False, auth=None, name=NAME):
        size = LPAGE if li else UNIT
        if auth is None:
            auth = zlib.crc32(bytes(size) if li else b"\xff" * size)
        return self.send(0x17, bytes([3 if li else 2]) + struct.pack("<I", auth) + name)

    def until(self, events, kind):
        for _ in range(64):
            if any(f[:len(kind)] == kind for f in events):
                return events
            events.extend(sap.frames(self.wire()))
        self.fail(f"missing {kind!r} in {events!r}")

    def challenge(self, li=False, auth=None, name=NAME):
        events = self.until(self.start(li, auth, name), (130, 3))
        challenge, = [f for f in events if f[:2] == (130, 3)]
        text = b"".join(f[3][12:] for f in events if f[0] == 129)
        self.assertIn(b"body_crc32=", text)
        self.assertEqual(challenge[2], self.id)
        return challenge[3]

    def confirm(self, token):
        return sap.frames(self.wire(sap.request(4, self.id, token)))

    def terminal(self, events, code):
        events = self.until(events, (128,))
        self.assertEqual([e[:3] for e in events if e[0] == 128], [(128, code, self.id)])
        return b"".join(e[3][12:] for e in events if e[0] == 129)

    def scratch_bytes(self):
        data = C.create_string_buffer(UNIT)
        for off in range(0, UNIT, 512):
            self.assertEqual(self.d.nor_stream_read(885 * UNIT + off, C.byref(data, off), 512), 0)
        return data.raw

    def test_eg_verified_member_is_frozen_crc_excluded_ff_to_end(self):
        data = bytes(range(256)) + bytes(range(77))
        self.put(member_package(4, data))
        token = self.challenge()
        self.assertEqual(self.count("mutations").value, 0)
        # Another file with the same basename must not replace the checked bytes.
        self.put(member_package(4, b"replacement"))
        receipt = self.terminal(self.confirm(token), 0)
        self.assertIn(b"DONE FLASH SCRATCH", receipt)
        if hasattr(self.d, "nor_eg_program"):
            self.assertRegex(receipt, rb"PERF EG batch=(00000100|00000800) hz=00001f40")
            self.assertIn(b" busy_slices=", receipt)
            self.assertIn(b" compare=", receipt)
        self.assertEqual(self.scratch_bytes(), data.ljust(UNIT, b"\xff"))
        self.assertEqual((self.count("trial_erases").value, self.count("trial_programs").value), (1, 512))

    def mapped_li_page(self):
        dest, mapped = C.create_string_buffer(LPAGE), C.c_uint()
        self.assertEqual(self.d.nand_ftl_patch_page(5000, dest, C.byref(mapped)), 0)
        self.assertEqual(mapped.value, 1)
        return dest.raw

    def test_hole_same_lpn_full_readback_and_shared_budget(self):
        data = bytes(range(256)) * 8
        self.put(member_package(2, data))
        self.terminal(self.start(li=True, auth=zlib.crc32(b"\xff" * LPAGE)), 4)
        self.assertEqual(self.count("mutations").value, 0)
        self.count("trial_read_faults").value = 2
        self.terminal(self.confirm(self.challenge(li=True)), 0)
        self.assertEqual(self.count("trial_writes").value, 3)
        self.assertEqual(self.mapped_li_page(), data)

    def test_mapped_li_two_packages_restore_with_current_crc(self):
        original = bytes(reversed(range(256))) * 8
        test_page = bytes(range(256)) * 8
        self.d.fixture_trial_seed_li(original, LPAGE)
        backup = self.mapped_li_page()
        self.put(member_package(2, test_page), b"LI001.BIN")
        self.put(member_package(2, backup), b"RESTORE.BIN")
        original_crc = zlib.crc32(backup)
        token = self.challenge(li=True, auth=original_crc, name=b"LI001.BIN")
        self.assertEqual(self.count("mutations").value, 0)
        self.terminal(self.confirm(token), 0)
        current = self.mapped_li_page()
        self.assertEqual(current, test_page)

        self.terminal(self.start(li=True, auth=original_crc, name=b"RESTORE.BIN"), 4)
        self.assertEqual(self.count("trial_writes").value, 1)
        token = self.challenge(li=True, auth=zlib.crc32(current), name=b"RESTORE.BIN")
        self.terminal(self.confirm(token), 0)
        self.assertEqual(self.count("trial_writes").value, 2)
        self.assertEqual(self.mapped_li_page(), original)

    def test_mapped_li_preimage_rechecked_after_consent(self):
        original = b"o" * LPAGE
        self.d.fixture_trial_seed_li(original, LPAGE)
        self.put(member_package(2, b"t" * LPAGE))
        token = self.challenge(li=True, auth=zlib.crc32(original))
        changed = original[:-1] + b"!"
        self.d.fixture_trial_seed_li(changed, LPAGE)
        self.terminal(self.confirm(token), 4)
        self.assertEqual(self.count("mutations").value, 0)
        self.assertEqual(self.mapped_li_page(), changed)

    def test_three_last_byte_faults_publish_uncertain(self):
        self.put(member_package(2, b"L" * LPAGE))
        self.count("trial_read_faults").value = 3
        output = self.terminal(self.confirm(self.challenge(li=True)), 4)
        self.assertIn(b"changed_possible=00000001", output)
        view = C.create_string_buffer(48)
        self.assertEqual(self.d.whiteboard_encode(0, view, 48), 48)
        self.assertEqual(view.raw[20], 4)  # WB_RECOVERY
        self.assertEqual(self.count("trial_writes").value, 3)

    def test_production_nor_controller_and_ftl_after_remount(self):
        exe = Path(self.tmp.name) / "trial-media"
        subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-DUSB_HOST_TEST",
                        "-DUSB_SHELL", "-DPAYLOAD_TEXT_SHELL=1", "-DPAYLOAD_MODEL_ZR", "-DPAYLOAD_MILESTONE_N", "-DPAYLOAD_FLASH_SCRATCH_TRIAL=1",
                        "-DNOR_HOST_TEST", "-DMODEL_FLASH_UNITS=887", "-I.", "-Ifatfs", "-include", "shell_ffconf.h",
                        "tests/flash_trial_media.c", "tests/nor_model.c", "nor.c", "client_flash_trial.c",
                        "client_flash_seq.c", "client_update.c", "client_whiteboard.c",
                        "-o", exe], cwd=surface.P, check=True)
        subprocess.run([exe], check=True)

    def test_bad_crc_size_or_current_hash_never_mutate(self):
        data = member_package(4, b"x" * 333)
        corrupt = bytearray(data)
        corrupt[-16] ^= 1
        self.put(bytes(corrupt))
        self.terminal(self.start(), 4)
        self.put(data)
        self.terminal(self.start(auth=123), 4)
        self.put(member_package(4, bytes(UNIT + 1)))
        self.terminal(self.start(), 4)
        self.put(member_package(2, bytes(2 * LPAGE)))
        self.terminal(self.start(li=True), 4)
        self.put(b"r" * LPAGE)  # Raw page without the decoded package directory.
        self.terminal(self.start(li=True), 4)
        self.assertEqual(self.count("mutations").value, 0)

    def test_archive_ownership_and_hash_retype(self):
        self.put(member_package(4, b"x"))
        self.d.fixture_trial_archive(2)  # Active transaction.
        self.terminal(self.start(), 9)
        self.d.fixture_trial_archive(1)
        token = bytearray(self.challenge())
        token[-1] ^= 1
        self.terminal(self.confirm(bytes(token)), 4)
        token = self.challenge()
        self.d.fixture_trial_change(UNIT - 1, 0)
        self.terminal(self.confirm(token), 4)
        self.assertEqual(self.count("mutations").value, 0)

    def test_frozen_source_crc_is_rechecked(self):
        self.put(member_package(4, b"c" * 333))
        token = self.challenge()
        stage = (C.c_ubyte * UNIT).in_dll(self.d, "nor_upload_buffer")
        stage[332] ^= 1
        output = self.terminal(self.confirm(token), 4)
        self.assertIn(b"changed_possible=00000000", output)
        self.assertEqual(self.count("mutations").value, 0)

    def test_preconsent_disconnect_and_posterase_cancel(self):
        self.put(member_package(4, b"example"))
        self.challenge()
        self.reconnect()
        self.handshake()
        self.assertEqual(self.count("mutations").value, 0)
        token = self.challenge()
        self.confirm(token)
        for _ in range(16):
            if self.count("trial_erases").value:
                break
            self.wire()
        self.assertEqual(self.count("trial_erases").value, 1)
        state = sap.frames(self.wire(sap.request(2, self.id, self.epoch + b"\0")))[0]
        self.assertEqual(state[:3], (130, 1, self.id))
        view = state[3][13:]
        self.assertEqual((view[2], view[21]), (0x17, 1))
        done, total = struct.unpack_from("<II", view, 28)
        self.assertTrue(0 < done < total == UNIT)
        cancel = sap.request(3, self.id, self.epoch + view[12:16])
        answer = self.terminal(sap.frames(self.wire(cancel)), 5)
        self.assertIn(b"changed_possible=00000001", answer)
        self.assertEqual(self.count("trial_programs").value, 0)

    def test_confirmed_disconnect_finishes_once_without_resubmission(self):
        self.put(member_package(4, b"once"))
        self.confirm(self.challenge())
        self.d.fixture_link(0)
        for _ in range(32):
            self.wire()
        self.assertEqual(self.count("mutations").value, 513)
        self.reconnect()
        self.handshake()
        state = self.send(2, b"\0")[0][3][25:]
        self.assertEqual((state[2], state[3], state[20]), (0x17, 0, 1))
        self.assertEqual(self.count("mutations").value, 513)


class TextScratch(unittest.TestCase):
    mutation_profile = Trial.mutation_profile
    extra_flags = ("-DPAYLOAD_SAP1=1", "-DPAYLOAD_TEXT_SHELL=1", "client_framed.c", "client_framed_dispatch.c")
    setUpClass = classmethod(Trial.setUpClass.__func__)
    setUp = Trial.setUp
    tearDown = Trial.tearDown
    wire = Trial.wire
    put = Trial.put

    def handshake(self):
        self.assertIn(b"> ", self.wire())

    def test_quoted_name_text_confirm_and_ram_status(self):
        self.put(member_package(2, b"x" * LPAGE))
        request = f'flash --scratch-li {zlib.crc32(bytes(LPAGE)):08x} "trial.dec"\r\n'.encode()
        self.assertIn(b"type the target hash again", self.wire(request))
        self.assertIn(b"STATUS flash=consent", self.wire(b"flash --status\r\n"))
        self.assertIn(b"DONE FLASH SCRATCH", self.wire(f"{zlib.crc32(bytes(LPAGE)):08x}\r\n".encode()))
        self.assertIn(b"STATUS flash=complete scratch=LI", self.wire(b"flash --status\r\n"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
