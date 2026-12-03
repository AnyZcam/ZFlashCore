"""Exercise the shipped card operations on FAT32 and exFAT with synthetic NVMe and patch targets."""
import ctypes as C
import hashlib
import re
import struct
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_sappatch import H, package, UNIT
P = Path(__file__).resolve().parents[1]
VENDOR = bytes.fromhex("43bf4f5f1278fa6b0a551ceb6fa4ee749dc74bbc8a5ef4fba19b30062184e546")


def patch(value=b"!", bad_live=False):
    p = bytearray(package(bytes([255])*UNIT, [(12,value)], pkg=VENDOR))
    if bad_live:
        p[H.size+24] ^= 1
        p[224:256] = hashlib.sha256(p[H.size:]).digest()
    return bytes(p)


class CardOperations:
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        lib = Path(cls.tmp.name)/"client.so"
        compiler=["cc","-fPIC","-shared","-O2","-Wall","-Wextra","-Werror","-std=gnu11",
                        "-DUSB_HOST_TEST","-DUSB_SHELL","-DPAYLOAD_MODEL_ZR","-DPAYLOAD_MILESTONE_C",
                        "-include","shell_ffconf.h","-I.","-Ifatfs","tests/client_surface_fixture.c",
                        "client_whiteboard.c","client_shell.c","client_card.c","client_update.c","client_protocol.c","client_dispatch.c",
                        "sappatch.c","patch_bundle.c","patch_job.c","patch_regions.c","crc32.c","sha256.c",
                        "diskio.c","fatfs/ff.c","fatfs/ffunicode.c",
                        "-Wl,--wrap=f_open,--wrap=f_read,--wrap=f_rename,--wrap=shell_storage_writes_allowed"]
        compiler.extend(getattr(cls,"extra_flags",("-DPAYLOAD_TEXT_SHELL=1",)))
        subprocess.run(compiler+["-o",str(lib)],cwd=P,check=True)
        cls.d=C.CDLL(str(lib)); cls.d.fixture_request.restype=C.c_char_p
        qualified=Path(cls.tmp.name)/"client-n.so"
        mutation_profile=getattr(cls,"mutation_profile",("-DPAYLOAD_NAND_HISTORY_QUALIFIED=1",
                                                         "-DPAYLOAD_NISI_QUALIFIED=1"))
        subprocess.run(compiler+["-DPAYLOAD_MILESTONE_N",*mutation_profile,"history_mixed.c","nand_history.c",
                       "client_flash_file.c","client_flash_seq.c",
                       "-Wl,--wrap=patch_find_region","-o",str(qualified)],cwd=P,check=True)
        cls.qualified=C.CDLL(str(qualified))
        cls.qualified.fixture_request.restype=C.c_char_p
        if getattr(cls,"test_readonly_journal",False):
            readonly=Path(cls.tmp.name)/"readonly-n.so"
            subprocess.run(compiler+["-DPAYLOAD_MILESTONE_N","history_mixed.c","nand_history.c",
                           "client_flash_file.c","client_flash_seq.c",
                           "-Wl,--wrap=patch_find_region","-o",str(readonly)],cwd=P,check=True)
            cls.readonly=C.CDLL(str(readonly))
            cls.readonly.fixture_request.restype=C.c_void_p

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.vol=tempfile.TemporaryDirectory()
        self.addCleanup(self.vol.cleanup)
        self.image=Path(self.vol.name)/"partition.img"
        with self.image.open("wb") as f: f.truncate(self.volume_bytes)
        subprocess.run([*self.format_args,str(self.image)],capture_output=True,check=True)
        self.mount()
        self.d.fixture_put(b"0:/notes.bin",b"test",4)
        self.d.fixture_put(b"0:/test.ZPT",b"wrong",5)
        self.d.fixture_put(b"0:/other.SPT.BIN",b"wrong",5)
        self.d.fixture_dir(b"0:/dir.zplugin")
        self.reset_counts()

    def mount(self):
        writes_before = self.count("card_writes").value
        self.assertEqual(self.d.fixture_mount(bytes(self.image),self.partition_type), self.fs_type)
        self.assertEqual(self.d.fixture_cluster_bytes(), self.cluster_bytes)
        self.send(b"")
        self.assertIn("card=mounted",self.send("info"))
        self.assertEqual(self.count("card_writes").value, writes_before)

    def tearDown(self):
        self.d.fixture_unmount()
        result=subprocess.run([self.fsck,"-n",str(self.image)],capture_output=True,text=True)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def readback(self,name,data):
        buf=C.create_string_buffer(len(data))
        self.assertTrue(self.d.fixture_get(name.encode(),buf,len(data)))
        self.assertEqual(buf.raw,data)

    def count(self,k): return C.c_uint.in_dll(self.d,k)
    def reset_counts(self):
        for k in ("card_reads","card_writes","target_reads","content_opens","publish_calls"): self.count(k).value=0
    def send(self,p):
        if isinstance(p,str): p=(p+"\r\n").encode()
        return self.d.fixture_request(p,len(p)).decode()

    def test_surface(self):
        for cmd in ("help","ls","check","peek 0","poke 0 1","mem read","mem write","dump 1",
                    "nor patch","nor read","nor hash","nor pull","nor dump","nor push","nor erase",
                    "nor sfdp","nand lpull","nand lread","nand raw","nand scan","nand lstat",
                    "nand write","nand ldiscard","nand stage","card read","card push","card pull",
                    "card hash","recv","get","cat","crc","inp regs","noc replay","nf init","reboot"):
            self.assertEqual(self.send(cmd),"ERR unsupported\r\n> ",cmd)
        for cmd in ("patch","patch --check","patch --full TEST.SPT","patch --card A.SPT",
                    "patch --ls x","revert --ls x","revert --info","ver abc","info extra",
                    'patch --upload "A.SPT"', 'patch --upload "A.SPT" --check',
                    "patch --apply ../TEST.SPT","patch --upload A.ZPT",
                    "patch --check 0:/A.SPT","patch --upload x.bin"):
            self.assertEqual(self.send(cmd),"ERR usage\r\n> ",cmd)
        self.assertIn("nonce=1234abcd",self.send("ver 1234abcd"))
        self.assertIn("ERR unavailable",self.send("flash"))
        self.assertEqual(sum(self.count(k).value for k in ("content_opens","card_reads","target_reads","card_writes")),0)

    def test_identity_views_are_ram_only(self):
        def view(which,n):
            buf=C.create_string_buffer(n)
            self.assertEqual(self.d.whiteboard_encode(which,buf,n),n)
            return buf.raw
        for mode,calls,fw in ((1,65,"Ver.01.11.00"),(2,1,"unknown"),(3,65,"unknown"),(4,2,"unknown")):
            self.d.fixture_identity(mode)
            self.assertEqual(self.count("identity_reads").value,calls)
            expected=view(2,200)
            expected3=view(3,96)
            expected4=view(4,112)
            self.assertEqual(self.d.whiteboard_encode(5,C.create_string_buffer(112),112),0)
            for i in range(2):
                if i: self.d.fixture_link(0); self.d.fixture_link(1)
                self.reset_counts(); before=self.count("readiness_queries").value
                self.assertIn("fw_stock="+fw,self.send("info"))
                self.assertIn("nonce=1234abcd",self.send("ver 1234abcd"))
                self.send("patch --status"); self.send("revert --ls")
                self.assertEqual(view(2,200),expected)
                self.assertEqual(view(3,96),expected3)
                self.assertEqual(view(4,112),expected4)
                self.assertEqual(self.count("identity_reads").value,calls)
                self.assertEqual(self.count("readiness_queries").value,before)
                self.assertEqual(sum(self.count(k).value for k in ("content_opens","card_reads","target_reads","card_writes")),0)
            self.d.whiteboard_nor_changed()
            self.assertIn("fw_stock="+("stale" if mode==1 else "unknown"),self.send("info"))
        self.d.fixture_identity(0)

    def test_update_crc_across_read_window_and_reopen(self):
        from test_client_update import package
        # With one directory row, the member starts at 80. Its stored
        # big-endian CRC straddles offsets 65535 and 65536.
        data=package(large=65535-80,roles=(4,))
        path=b"0:/Split.dec"
        self.d.fixture_put(path,data,len(data))
        self.assertIn("DONE FLASH VERIFY",self.send("flash --verify Split.dec"))
        damaged=bytearray(data); damaged[65536]^=1
        self.d.fixture_put(path,bytes(damaged),len(data))
        self.reset_counts()
        self.assertIn("ERR flash_verify member_crc16",self.send("flash --verify Split.dec"))
        self.assertEqual(self.count("card_writes").value,0)

    def test_cancel_during_window_fill(self):
        from test_client_update import package
        data=package(large=192*1024,roles=(4,))
        self.d.fixture_put(b"0:/Cancel.dec",data,len(data))
        self.reset_counts()
        self.count("sectors_after_cancel").value=0
        self.count("cancel_during_file_read").value=1
        try:
            self.assertIn("CANCELLED",self.send("flash --verify Cancel.dec"))
            sectors=self.count("sectors_after_cancel").value
            self.assertGreater(sectors,0)
            self.assertLessEqual(sectors,16384//512)
        finally:
            self.count("cancel_during_file_read").value=0
        self.assertIn("DONE FLASH VERIFY",self.send("flash --verify Cancel.dec"))
        self.assertEqual(self.count("card_writes").value,0)

    def test_read_only_update_plan_and_cancel(self):
        from test_client_update import package, ROLES
        # fixture_request advances 80 turns; leave work for both STATUS and CANCEL.
        data=package(large=4*1024*1024,wrapped=True)
        self.d.fixture_put(b"0:/Update check.dec",data,len(data))
        self.reset_counts()
        for cmd in ('flash --verify "../x.dec"','flash --verify','flash --apply x.dec'):
            self.assertIn("ERR usage",self.send(cmd))
        self.assertIn("STATUS flash=idle",self.send("flash --status"))
        self.assertEqual(self.count("card_reads").value,0)
        start='flash --verify "Update check.dec"'
        self.assertNotIn("DONE",self.send(start))
        self.assertIn("STATUS flash=verifying",self.send("flash  --status"))
        self.assertIn("CANCELLED",self.send("cancel"))
        self.assertIn("STATUS flash=cancelled",self.send("flash --status"))
        output=self.send(start)
        for _ in range(40):
            if "DONE FLASH VERIFY" in output: break
            output+=self.send(b"")
        self.assertEqual([line.split()[1] for line in output.splitlines() if line.startswith("PLAN ")],list(ROLES))
        self.assertIn("DONE FLASH VERIFY members=5 aggregate_crc16=",output)
        self.assertIn("STATUS flash=verified",self.send("flash --status"))
        self.assertEqual(self.count("card_writes").value,0)
        self.assertEqual(self.count("target_reads").value,0)
        broken=bytearray(package())
        broken[-16]^=1
        self.d.fixture_put(b"0:/bad.dec",bytes(broken),len(broken))
        self.reset_counts()
        output=self.send("flash --verify bad.dec")
        self.assertIn("ERR flash_verify aggregate_crc16",output)
        self.assertNotIn("PLAN ",output)
        self.assertIn("STATUS flash=failed",self.send("flash --status"))
        self.assertEqual(self.count("card_writes").value,0)
        self.assertEqual(self.count("target_reads").value,0)

    def test_list_check_and_names(self):
        a,b=patch(),patch(b"B",bad_live=True)
        self.d.fixture_put(b"0:/First Test.zplugin",a,len(a))
        self.d.fixture_put(b"0:/SECOND.SPT",b,len(b))
        self.reset_counts()
        ls=self.send("patch --ls")
        self.assertIn('name="First Test.zplugin"',ls)
        self.assertIn('name="SECOND.SPT"',ls)
        self.assertEqual(ls.count("FILE name="),2)
        self.assertEqual(self.count("content_opens").value,0)
        self.assertIn("DONE PLUGIN CHECK",self.send('patch --check "First Test.zplugin"'))
        self.assertIn("record preimage",self.send("patch --check SECOND.SPT"))
        self.assertEqual(self.count("card_writes").value,0)
        self.d.fixture_put(b"0:/PREPLACED.SPT",a,len(a))
        self.assertIn("DONE PLUGIN CHECK",self.send("patch --check PREPLACED.SPT"))
        self.d.fixture_put(b"0:/Original Long Patch.SPT",a,len(a))
        # FAT32 creates this short alias; client selection uses the stored name on both.
        buf=C.create_string_buffer(len(a))
        has_alias=self.d.fixture_get(b"0:/ORIGIN~1.SPT",buf,len(a))
        self.assertEqual(bool(has_alias),self.fs_type==FAT32.fs_type)
        self.assertIn("ERR plugin_file",self.send("patch --check ORIGIN~1.SPT"))
        for name in (".local.zplugin", "é"*30 + " name.SPT", "A"*246+".SPT"):
            self.d.fixture_put(("0:/"+name).encode(),a,len(a))
            self.assertIn('name="'+name+'"',self.send("patch --ls"))
            self.assertIn("DONE PLUGIN CHECK",self.send('patch --check "'+name+'"'))
        self.assertIn("unavailable",self.send("patch --apply PREPLACED.SPT"))

    def test_status_serviced_inside_scan_and_blocked_tx_after_commit(self):
        self.d.fixture_unmount()
        self.d=self.qualified
        self.d.fixture_targets_reset()
        self.mount()
        data=package(b"\xff"*UNIT, [(0,b"V"*UNIT)], pkg=VENDOR)
        self.d.fixture_put(b"0:/LONG.SPT",data,len(data))
        out=self.send(b"patch --apply LONG.SPT\r\npatch --status\r\npatch --status\r\n")
        self.assertGreaterEqual(out.count("STATUS operation=plugin"),2)
        self.assertIn("phase=validating",out)
        self.assertIn(f"bytes_total={len(data):016x}",out)
        self.assertLess(out.index("STATUS operation=plugin"),out.index("PLUGIN plan=apply"))
        self.assertNotIn("target_crc32=",out)
        self.assertIn("DONE PLUGIN active",out)
        self.assertEqual(self.d.fixture_pixel(),ord("V"))
        self.d.fixture_link(0); self.d.fixture_link(1); self.send(b"")
        self.assertIn("phase=ACTIVE",self.send("patch --status"))
        self.count("cut_usb").value=1
        self.send("revert")
        self.assertEqual(self.d.fixture_pixel(),255)
        self.d.fixture_link(0); self.d.fixture_link(1); self.send(b"")
        self.assertIn("history=none",self.send("revert --ls"))

    def test_named_apply_continues_without_usb(self):
        self.d.fixture_unmount()
        self.d=self.qualified
        self.d.fixture_targets_reset()
        self.mount()
        a,b=patch(b"A"),patch(b"B")
        self.d.fixture_put(b"0:/A.zplugin",a,len(a))
        self.d.fixture_put(b"0:/B.zplugin",b,len(b))
        self.count("cut_usb").value=1
        out=self.send("patch --apply a.ZPLUGIN")
        self.assertNotIn("target_crc32=",out)
        self.assertEqual(self.d.fixture_pixel(),ord("A"))
        self.d.fixture_link(1); self.send(b"")
        self.assertIn("phase=ACTIVE",self.send("patch --status"))
        self.d.fixture_unmount()
        self.reset_counts()
        meta=self.send("revert --ls")
        self.assertEqual([self.count(k).value for k in ("card_reads","card_writes","content_opens")],[0,0,0])
        self.assertIn('name="A.zplugin"',meta)
        self.assertIn(hashlib.sha256(a).hexdigest(),meta)
        self.count("cut_usb").value=1
        rev=self.send("revert")
        self.assertNotIn("target_crc32=",rev)
        self.assertEqual(self.d.fixture_pixel(),255)
        self.d.fixture_link(0); self.d.fixture_link(1); self.send(b"")
        self.assertIn("history=none",self.send("revert --ls"))
        self.assertIn("result=ok",self.send("revert --status"))


class FAT32(CardOperations, unittest.TestCase):
    format_args=("mkfs.fat","-F","32","-S","512","-s","1","-h","2048")
    volume_bytes=64<<20
    fs_type, partition_type, cluster_bytes=3, 0x0c, 512
    fsck="fsck.fat"


class ExFAT(CardOperations, unittest.TestCase):
    format_args=("mkfs.exfat","-c","128K")
    volume_bytes=64<<30  # Sparse host file; exercise a card larger than 32 GiB.
    fs_type, partition_type, cluster_bytes=4, 0x07, 128<<10
    fsck="fsck.exfat"

    def root_entry(self,name):
        """Read a file entry set from the first root cluster of this small test directory."""
        with self.image.open("rb") as image:
            boot=image.read(512)
            heap=struct.unpack_from("<I",boot,88)[0]
            root=struct.unpack_from("<I",boot,96)[0]
            start=(heap<<boot[108])+(root-2)*self.cluster_bytes
            image.seek(start)
            directory=image.read(self.cluster_bytes)
        for pos in range(0,len(directory),32):
            if directory[pos] != 0x85:
                continue
            entry=bytearray(directory[pos:pos+(1+directory[pos+1])*32])
            names=b"".join(entry[i+2:i+32] for i in range(64,len(entry),32) if entry[i]==0xc1)
            if names[:entry[35]*2].decode("utf-16-le")==name:
                return start+pos,entry
        self.fail(f"missing exFAT root entry for {name}")

    def test_preallocated_zero_tail(self):
        # A PC can leave a valid zero tail backed by nonzero disk sectors.
        name="Preallocated.SPT"
        data=patch(bytes(UNIT-12))
        valid=777
        self.assertFalse(any(data[valid:]))
        physical=data[:valid]+b"X"*(len(data)-valid)
        self.d.fixture_put(("0:/"+name).encode(),physical,len(data))
        self.d.fixture_unmount()
        pos,entry=self.root_entry(name)
        struct.pack_into("<Q",entry,40,valid)
        checksum=0
        for i,b in enumerate(entry):
            if i not in (2,3):
                checksum=(((checksum>>1)|((checksum&1)<<15))+b)&0xffff
        struct.pack_into("<H",entry,2,checksum)
        with self.image.open("r+b") as image:
            image.seek(pos)
            image.write(entry)
        self.mount()
        self.reset_counts()
        self.assertIn("DONE PLUGIN CHECK",self.send("patch --check "+name))
        self.readback("0:/"+name,data)
        self.assertEqual(self.count("card_writes").value,0)

    def test_large_size_listing(self):
        size=(1<<32)+123
        self.d.fixture_size.argtypes=[C.c_char_p,C.c_uint64]
        self.d.fixture_size(b"0:/LARGE.SPT",size)
        self.mount()
        self.reset_counts()
        self.assertIn(f'FILE name="LARGE.SPT" bytes={size}',self.send("patch --ls"))
        self.assertEqual(self.count("content_opens").value,0)
        self.assertEqual(self.count("card_writes").value,0)
