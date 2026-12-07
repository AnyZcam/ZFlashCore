"""Exercise framed product operations through the real executor, patcher and FatFs."""
import ctypes as C
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
import zlib
import test_client_surface as surface
from test_sappatch import EG

def request(op,rid,body):
    prefix=struct.pack("<2sBBHHI",b"\x01\xf1",1,op,rid,len(body),zlib.crc32(body))
    return prefix+struct.pack("<I",zlib.crc32(prefix))+body

def frames(wire):
    answer=[]
    while wire:
        assert len(wire)>=16
        magic,kind,code,rid,n,pcrc,hcrc=struct.unpack_from("<2sBBHHII",wire)
        assert magic==b"\x01\xf1" and zlib.crc32(wire[:12])==hcrc and n<=1036
        body=wire[16:16+n]; assert len(body)==n and zlib.crc32(body)==pcrc
        answer.append((kind,code,rid,body)); wire=wire[16+n:]
    return answer

class Product(unittest.TestCase):
    fallback=False
    test_readonly_journal=True
    @classmethod
    def setUpClass(cls):
        cls.extra_flags=("-DPAYLOAD_SAP1=1",f"-DPAYLOAD_TEXT_SHELL={int(cls.fallback)}",
                         "client_framed.c","client_framed_dispatch.c")
        surface.CardOperations.setUpClass.__func__(cls)
        cls.d=cls.qualified
        cls.d.fixture_request.restype=C.c_void_p
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def setUp(self):
        self.vol=tempfile.TemporaryDirectory(); self.addCleanup(self.vol.cleanup)
        self.volume=getattr(self,"filesystem",surface.FAT32)
        self.image=Path(self.vol.name)/"card.img"
        with self.image.open("wb") as f: f.truncate(self.volume.volume_bytes)
        subprocess.run([*self.volume.format_args,str(self.image)],check=True,capture_output=True)
        self.d.fixture_targets_reset()
        self.assertEqual(self.d.fixture_mount(bytes(self.image),self.volume.partition_type),self.volume.fs_type)
        C.c_uint.in_dll(self.d,"publish_calls").value=0
        self.d.fixture_request.restype=C.c_void_p
        self.gen=self.d.cdc_generation(); self.nonce=0x102030405060708
        self.epoch=struct.pack("<IQ",self.gen,self.nonce)
        self.id=0;self.handshake()
    def tearDown(self):
        self.d.fixture_unmount()
    def wire(self,data=b""):
        p=self.d.fixture_request(data,len(data)); return C.string_at(p,self.d.fixture_out_size())
    def handshake(self):
        if self.fallback:
            self.wire()
            self.assertEqual(self.wire(b"api 1\r\n"),b"OK API 1\r\n")
        reply=frames(self.wire(request(1,0,struct.pack("<BBHQ",1,1,0,self.nonce))))
        self.assertEqual(len(reply),1); h=reply[0]
        self.assertEqual(h[:3],(128,0,0)); self.assertEqual(h[3][:12],self.epoch)
        self.assertEqual(h[3][12:15],bytes((1,0,int(self.fallback))))
        self.assertEqual(h[3][20:52],bytes.fromhex('1e00ff017c02')+bytes(26))
    def send(self,op,arg=b""):
        self.id+=1
        return frames(self.wire(request(op,self.id,self.epoch+arg)))
    def test_observers_and_refusals(self):
        self.d.fixture_identity(1)
        counters=[C.c_uint.in_dll(self.d,name) for name in ("card_reads","card_writes","target_reads","identity_reads","content_opens")]
        before=[v.value for v in counters]
        for v,n in enumerate((48,416,200,96,112)):
            payload=self.send(2,bytes([v]))[0][3]; self.assertEqual(len(payload),25+n)
            buf=C.create_string_buffer(n); self.assertEqual(self.d.whiteboard_encode(v,buf,n),n)
            self.assertEqual(payload[25:],buf.raw)
        self.assertEqual(self.send(2,bytes([5]))[-1][:3],(128,1,self.id))
        for op,arg,code in ((16,b"",0),(17,b"",0),(23,b"",9),(20,b"not.spt\x00ok.spt",1),
                            (0x12,b"x",1),(0x18,b"x",1),(0x16,b"\0",1),
                            (0x20,b"",2),(0x21,b"",2),(0x27,b"\0"*8,2),(0x28,b"\x01",2),
                            (0x30,b"",2),(0x40,b"",2),(0x50,b"",2)):
            f=self.send(op,arg); self.assertEqual(f[-1][:3],(128,code,self.id))
        self.assertEqual([v.value for v in counters],before)

    def test_production_card_family(self):
        # 1. CARD_PUSH (0x25) + CARD_PULL (0x24) + CARD_HASH (0x26) across 0, small, and multi-chunk sizes.
        payloads = (b"", b"hello\x00world", bytes((i * 17 + 3) & 0xff for i in range(40000)))
        for idx, body in enumerate(payloads):
            name = f"ITEM{idx}.BIN".encode()
            f = self.send(0x25, struct.pack("<I", len(body)) + name)
            self.assertEqual(f[0][:3], (130, 4, self.id))
            self.assertEqual(struct.unpack_from("<Q", f[0][3], 20)[0], len(body))
            reply = list(f[1:])
            if body:
                pos = 0
                while pos < len(body):
                    reply.extend(frames(self.wire(body[pos:pos + 16384])))
                    pos += 16384
            for _ in range(64):
                if any(r[0] == 128 for r in reply): break
                reply.extend(frames(self.wire()))
            fin = reply[-1]
            self.assertEqual(fin[:3], (128, 0, self.id))
            crc = zlib.crc32(body) & 0xffffffff
            self.assertEqual(struct.unpack_from("<I", fin[3], 56)[0], crc)
            self.check_file(name, body)

            # CARD_HASH (0x26)
            hreply = self.send(0x26, name)
            for _ in range(64):
                if hreply and hreply[-1][0] == 128: break
                hreply.extend(frames(self.wire()))
            self.assertEqual(hreply[-1][:3], (128, 0, self.id))
            self.assertEqual(struct.unpack_from("<II", hreply[-1][3], 24), (len(body), crc))

            # CARD_PULL (0x24): READY frame + raw body bytes + FIN frame
            self.id += 1
            raw = self.wire(request(0x24, self.id, self.epoch + name))
            # First frame is READY_STREAM (16 hdr + 12 epoch + 16 body = 44 bytes)
            ready = frames(raw[:44])
            self.assertEqual(ready[0][:3], (130, 4, self.id))
            self.assertEqual(ready[0][3][12:14], bytes((2, 1)))
            self.assertEqual(struct.unpack_from("<Q", ready[0][3], 20)[0], len(body))
            rest = bytearray(raw[44:])
            for _ in range(64):
                if len(rest) >= len(body) + 16 + 12 + 12 + 36: break
                rest.extend(self.wire())
            self.assertEqual(bytes(rest[:len(body)]), body)
            pfin = frames(bytes(rest[len(body):]))
            self.assertEqual(pfin[-1][:3], (128, 0, self.id))
            self.assertEqual(struct.unpack_from("<I", pfin[-1][3], 56)[0], crc)

        # 2. CARD_LIST (0x22)
        self.d.fixture_dir(b"0:/SUBDIR")
        lines = self.diagnostic(0x22)
        self.assertIn("- 11 ITEM1.BIN", lines)
        self.assertIn("d 0 SUBDIR", lines)

        # 3. CARD_READ (0x23) preserves raw bytes incl. NUL
        rreply = self.send(0x23, b"ITEM1.BIN")
        for _ in range(32):
            if rreply and rreply[-1][0] == 128: break
            rreply.extend(frames(self.wire()))
        self.assertEqual(rreply[-1][:3], (128, 0, self.id))
        self.assertEqual(b"".join(row[3][12:] for row in rreply if row[0] == 129), b"hello\x00world\r\n")
        self.assertEqual(self.send(0x23, b"MISSING.BIN")[-1][:3], (128, 4, self.id))

        # 4. CARD_ACTIVATE (0x29) over SAP1 wire + parking + invalid names
        act1 = self.send(0x29, b"ITEM1.BIN")
        self.assertEqual(act1[-1][:3], (128, 0, self.id))
        self.assertIn(b"ACTIVE SAPPLED.BIN parked=none", b"".join(r[3][12:] for r in act1 if r[0] == 129))
        self.check_file(b"SAPPLED.BIN", b"hello\x00world")
        act2 = self.send(0x29, b"item2.bin")
        self.assertEqual(act2[-1][:3], (128, 0, self.id))
        self.assertIn(b"ACTIVE SAPPLED.BIN parked=PARK.BIN", b"".join(r[3][12:] for r in act2 if r[0] == 129))
        self.check_file(b"PARK.BIN", b"hello\x00world")
        self.assertEqual(self.send(0x29, b"BAD.TXT")[-1][:3], (128, 4, self.id))

        # 5. Argument validation (oversize push, traversal, NUL, extra bytes)
        self.assertEqual(self.send(0x25, struct.pack("<I", 134217729) + b"L.BIN")[-1][:3], (128, 1, self.id))
        self.assertEqual(self.send(0x24, b"../X.BIN")[-1][:3], (128, 1, self.id))
        self.assertEqual(self.send(0x26, b"A\x00B")[-1][:3], (128, 1, self.id))
        self.assertEqual(self.send(0x22, b"x")[-1][:3], (128, 1, self.id))
        self.assertEqual(self.send(0x29, b"")[-1][:3], (128, 1, self.id))

    # Exercise the developer worker on both real FatFs volumes. The product
    # wire rejection above is intentional; the developer wire suite drives 0x29.
    def check_file(self,name,data):
        buf=C.create_string_buffer(len(data))
        self.assertTrue(self.d.fixture_get(b"0:/"+name,buf,len(data)))
        self.assertEqual(buf.raw,data)

    def test_activate_first_then_swap_and_park_collisions(self):
        root=b"0:/"
        sequence=[(b"IMG-X.BIN",b"first"),(b"IMG-Y.bin",b"second"),(b"NEXT.BIN",b"third"),(b"KEEP.BIN",b"fourth")]
        self.d.fixture_put(root+b"PARK.BIN",b"saved",5)
        for name,data in sequence:
            self.d.fixture_put(root+name,data,len(data))
            cluster=self.d.fixture_file_cluster(root+name,0)
            opens=C.c_uint.in_dll(self.d,"content_opens")
            before=opens.value
            self.assertEqual(self.d.client_card_activate(name.lower()),0)
            self.assertEqual(opens.value,before)
            self.assertEqual(self.d.fixture_file_cluster(root+b"SAPPLED.BIN",0),cluster)
            self.assertFalse(self.d.fixture_get(root+name,C.create_string_buffer(len(data)),len(data)))
        self.d.fixture_unmount()
        self.assertEqual(self.d.fixture_mount(bytes(self.image),self.volume.partition_type),self.volume.fs_type)
        for name,data in ((b"PARK.BIN",b"saved"),(b"PARK1.BIN",b"first"),
                          (b"PARK2.BIN",b"second"),(b"PARK3.BIN",b"third"),(b"SAPPLED.BIN",b"fourth")):
            self.check_file(name,data)

    def test_activate_sappled_source_strays_noop_and_bad_sources(self):
        self.d.fixture_put(b"0:/sappled.bin",b"old",3)
        self.d.fixture_put(b"0:/IMG-X.BIN",b"new",3)
        self.d.fixture_put(b"0:/PLAIN",b"raw",3)
        self.d.fixture_dir(b"0:/DIR.BIN")
        calls=C.c_uint.in_dll(self.d,"publish_calls")
        before=calls.value
        for name,err in ((b"SAPPLED.txt",6),(b"PLAIN",6),(b"../IMG-X.BIN",6),
                         (b"MISSING.BIN",4),(b"DIR.BIN",7)):
            self.assertEqual(self.d.client_card_activate(name),err,name)
        # Activating SAPPLED.BIN when it is the sole SAPPLED* file succeeds as a no-op.
        self.assertEqual(self.d.client_card_activate(b"sAppLeD.bin"),0)
        self.assertEqual(calls.value,before)
        self.check_file(b"SAPPLED.BIN",b"old")
        # Activating a SAPPLED-prefixed source parks both the old SAPPLED.BIN and any other SAPPLED* stray.
        self.d.fixture_put(b"0:/SAPPLED2.BIN",b"v2",2)
        self.d.fixture_put(b"0:/Sappled-Old.BIN",b"extra",5)
        self.assertEqual(self.d.client_card_activate(b"sappled2.bin"),0)
        self.check_file(b"SAPPLED.BIN",b"v2")
        self.assertFalse(self.d.fixture_get(b"0:/SAPPLED2.BIN",C.create_string_buffer(2),2))
        self.assertFalse(self.d.fixture_get(b"0:/Sappled-Old.BIN",C.create_string_buffer(5),5))
        parked_contents={b"old",b"extra"}
        seen=set()
        for p in (b"PARK.BIN",b"PARK1.BIN"):
            for expected in parked_contents:
                buf=C.create_string_buffer(len(expected))
                if self.d.fixture_get(b"0:/"+p,buf,len(expected)) and buf.raw==expected:
                    seen.add(expected)
        self.assertEqual(seen,parked_contents)
        # Activating a regular .BIN file also parks a stray SAPPLED* alongside SAPPLED.BIN.
        self.d.fixture_put(b"0:/SAPPLED-STRAY.BIN",b"stray",5)
        self.assertEqual(self.d.client_card_activate(b"IMG-X.BIN"),0)
        self.check_file(b"SAPPLED.BIN",b"new")
        self.assertFalse(self.d.fixture_get(b"0:/SAPPLED-STRAY.BIN",C.create_string_buffer(5),5))
        seen2=set()
        for p in (b"PARK2.BIN",b"PARK3.BIN"):
            for expected in (b"v2",b"stray"):
                buf=C.create_string_buffer(len(expected))
                if self.d.fixture_get(b"0:/"+p,buf,len(expected)) and buf.raw==expected:
                    seen2.add(expected)
        self.assertEqual(seen2,{b"v2",b"stray"})

    def test_activate_publish_and_rollback_failures(self):
        self.d.fixture_put(b"0:/sappled.bin",b"old",3)
        self.d.fixture_put(b"0:/IMG.BIN",b"new",3)
        faults=C.c_uint.in_dll(self.d,"rename_faults")
        for injected in (1,2):  # parking fails; publication fails and rollback succeeds
            faults.value=injected
            self.assertEqual(self.d.client_card_activate(b"IMG.BIN"),1)
            self.check_file(b"SAPPLED.BIN",b"old")
            self.check_file(b"IMG.BIN",b"new")
            self.assertFalse(self.d.client_card_writing())
        faults.value=6  # publication and rollback both fail
        self.assertEqual(self.d.client_card_activate(b"IMG.BIN"),1)
        self.check_file(b"PARK.BIN",b"old")
        self.check_file(b"IMG.BIN",b"new")
        self.assertEqual(self.d.client_card_activate(b"PARK.BIN"),0)
        self.check_file(b"SAPPLED.BIN",b"old")

    def test_activate_preserves_directory_at_active_name(self):
        self.d.fixture_dir(b"0:/sappled.bin")
        self.d.fixture_put(b"0:/IMG.BIN",b"img",3)
        calls=C.c_uint.in_dll(self.d,"publish_calls")
        before=calls.value
        self.assertEqual(self.d.client_card_activate(b"IMG.BIN"),7)
        self.assertEqual(calls.value,before)
        self.check_file(b"IMG.BIN",b"img")

    def diagnostic(self,op,result=0):
        reply=self.send(op)
        for _ in range(32):
            if reply and reply[-1][0]==128: break
            reply.extend(frames(self.wire()))
        self.assertEqual(reply[-1][:3],(128,result,self.id))
        self.assertTrue(all(row[:3]==(129,0,self.id) for row in reply[:-1]))
        return b"".join(row[3][12:] for row in reply[:-1]).decode().splitlines()

    def test_list_sniffs_root_heads(self):
        image=bytes.fromhex("420601f57f69308e")
        files={"renamed.dat":(surface.patch(),"zplugin"),"dual.zplugin":(b"ZPLUGIN\0\x07"+bytes(120),"zplugin"),
               "My marker.sPt":(surface.patch(),"spt"),
               "update.spt":(image+bytes(1024),"image")," leading.bin":(image,"image"),"prefix.bin":(image[:7],"data"),
               "oldmagic.zplugin":(b"SAPATCH\0\x05"+bytes(120),"data"),
               "wrong.zplugin":(b"ZPLUGINx","data"),"else.bin":(bytes(32)+image,"data"),
               "SAPPLED.BIN":(b"\x80\x05\0\x14"+bytes(28),"data"),"empty":(b"","data")}
        self.d.fixture_dir(b"0:/SUBDIR")
        self.d.fixture_put(b"0:/SUBDIR/hidden.zplugin",b"ZPLUGIN\0",8)
        for name,(data,_) in files.items():
            self.d.fixture_put(b"0:/"+name.encode(),data,len(data))
        def counter(k): return C.c_uint.in_dll(self.d,k)
        for k in ("head_reads","head_max","content_opens","card_writes"): counter(k).value=0
        lines=self.diagnostic(0x12)
        self.assertEqual(lines[-1],"DONE LIST")
        self.assertCountEqual(lines[:-1],[f'FILE name="{n}" bytes={len(b)} kind={kind}' for n,(b,kind) in files.items()])
        self.assertEqual([counter(k).value for k in ("head_reads","content_opens","head_max","card_writes")],
                         [len(files),len(files),32,0])
        counter("fail_head_read").value=1
        self.assertEqual(self.diagnostic(0x12,4),["ERR card"])
        self.assertEqual(self.diagnostic(0x12),lines)

    def run_patch(self,op,args=b"",result=0):
        reply=self.send(op,args)
        for _ in range(64):
            if reply and reply[-1][0]==128: break
            reply.extend(frames(self.wire()))
        self.assertFalse(any(row[:2]==(130,3) for row in reply))
        self.assertEqual(reply[-1][:3],(128,result,self.id))
        return reply

    def history(self,result=0):
        def snapshot():
            return tuple(C.c_uint.in_dll(self.d,k).value for k in
                         ("card_reads","card_writes","content_opens","target_reads","mutations"))+(self.d.nand_history_sequence(),)
        before=snapshot()
        reads=C.c_uint.in_dll(self.d,"history_reads")
        start=reads.value
        lines=self.diagnostic(0x18,result)
        self.assertEqual(snapshot(),before)
        self.assertEqual(reads.value-start,2)
        return lines

    def test_history_empty_active_bundle_and_whole_revert(self):
        from test_sappatch import EG, UNIT, build_bundle, package
        empty=["HISTORY state=empty entry_count=00000000 last_tag=none pending_tag=none revertable=no"]
        self.assertEqual(self.history(),empty)
        self.d.fixture_full_eg()
        stock=b"\xff"*UNIT
        eg=package(stock,[(12,b"E")],EG,pkg=surface.VENDOR)
        nisi=package(bytes(4096),[(0,b"N")],2,pkg=surface.VENDOR)
        folder=Path(self.vol.name)
        (folder/"eg.spt").write_bytes(eg)
        (folder/"nisi.spt").write_bytes(nisi)
        bundle=folder/"combined.zplugin"
        build_bundle([folder/"nisi.spt",folder/"eg.spt"],bundle)
        blob=bundle.read_bytes()
        self.d.fixture_put(b"0:/combined.zplugin",blob,len(blob))
        self.run_patch(0x15,b"combined.zplugin")
        self.assertEqual(self.d.fixture_pixel(),ord("E"))
        # Remount the client, losing RAM publications. The NAND roots remain.
        self.assertEqual(self.d.fixture_mount(bytes(self.image),self.volume.partition_type),self.volume.fs_type)
        self.gen=self.d.cdc_generation(); self.epoch=struct.pack("<IQ",self.gen,self.nonce)
        self.id=0;self.handshake()
        lines=self.history()
        self.assertEqual(lines[0],'HISTORY state=present name="combined.zplugin" vendor="Nikon" model="ZR" '
            'firmware=0001000a format=00000007 members=00000002 entry_count=00000002 phase=ACTIVE '
            'last_tag=00000002/00000000 pending_tag=none revertable=yes')
        expected=[]
        for idx,(region,member) in enumerate(((EG,eg),(2,nisi))):
            expected.append(f'MEMBER index={idx:08x} region={region:08x} units=00000001 '
                f'stock_sha256={member[160:192].hex()} result_sha256={member[192:224].hex()} revertable=yes')
        self.assertEqual(lines[1:],expected)
        self.assertEqual(self.send(0x16,b"\x01")[-1][:3],(128,1,self.id))
        self.assertEqual(self.history(),lines)
        self.run_patch(0x16)
        self.assertEqual(self.d.fixture_pixel(),255)
        self.assertEqual(self.history(),empty)

    def test_history_interrupted_and_degraded(self):
        marker=surface.patch()
        self.d.fixture_put(b"0:/marker.spt",marker,len(marker))
        C.c_uint.in_dll(self.d,"fail_target_program").value=1
        self.run_patch(0x15,b"marker.spt",result=4)
        lines=self.history()
        self.assertIn("phase=PREPARED last_tag=none pending_tag=00000001/00000000 revertable=yes",lines[0])
        self.assertRegex(lines[1],r"revertable=yes$")
        self.d.fixture_damage_root(0)
        self.assertEqual(self.history(),[lines[0].replace("state=present","state=degraded"),lines[1]])
        self.d.fixture_damage_root(1)
        self.assertEqual(self.history(result=4),["HISTORY state=orphaned revertable=no"])

    def test_history_with_writes_disabled_and_card_absent(self):
        marker=surface.patch()
        self.d.fixture_put(b"0:/marker.spt",marker,len(marker))
        self.run_patch(0x15,b"marker.spt")
        expected=[line.replace("revertable=yes","revertable=no") for line in self.history()]
        self.readonly.fixture_targets_reset()
        for copy,lpn in enumerate((0xa740,0xd73f)):
            page=C.create_string_buffer(2048)
            mapped=C.c_uint()
            self.assertEqual(self.d.nand_history_read(None,lpn,page,C.byref(mapped)),0)
            self.assertEqual(mapped.value,1)
            self.readonly.fixture_copy_root(copy,page)
        self.d.fixture_unmount()
        self.d=self.readonly
        self.assertEqual(self.d.fixture_mount(bytes(self.image),self.volume.partition_type),self.volume.fs_type)
        self.gen=self.d.cdc_generation(); self.epoch=struct.pack("<IQ",self.gen,self.nonce)
        self.id=0;self.handshake()
        self.d.fixture_unmount(); self.d.client_boot_identity(1)
        self.assertEqual(self.history(),expected)
        self.d.whiteboard_mount(3,1,0)  # NF unavailable
        self.assertEqual(self.diagnostic(0x18,9),["HISTORY state=unavailable revertable=no"])

    def test_flash_verify_status_cancel_and_reopen(self):
        from test_client_update import package, ROLES
        # fixture_request advances 80 turns; leave work for both STATUS and CANCEL.
        data=package(large=4*1024*1024,shuffled=True)
        self.d.fixture_put(b"0:/verify.dec",data,len(data))
        writes=C.c_uint.in_dll(self.d,"card_writes").value
        reads=C.c_uint.in_dll(self.d,"target_reads").value
        mutations=C.c_uint.in_dll(self.d,"mutations").value
        sequence=self.d.nand_history_sequence()
        for arg in (b"\x01",b"\x02verify.dec",b"\x01a\x00b",b"\x01../a"):
            self.assertEqual(self.send(0x17,arg)[-1][:3],(128,1,self.id))
        args=b"\x01verify.dec"
        self.assertEqual(self.send(0x17,args),[])
        state=frames(self.wire(request(2,self.id,self.epoch+b"\x00")))
        self.assertEqual(state[0][:3],(130,1,self.id))
        summary=state[0][3][13:]
        self.assertEqual((summary[2],summary[3],summary[21]),(0x17,8,1))
        done,total=struct.unpack_from("<II",summary,28)
        self.assertTrue(0<done<total)
        serial=summary[12:16]
        cancelled=frames(self.wire(request(3,self.id,self.epoch+serial)))
        self.assertEqual([f[:3] for f in cancelled if f[0]==128],[(128,5,self.id)])
        # A reconnect during verification closes its read handle and retires this owner.
        self.assertEqual(self.send(0x17,args),[])
        self.reconnect()
        self.handshake()
        answer=self.send(0x17,args)
        for _ in range(40):
            if any(f[0]==128 for f in answer): break
            answer.extend(frames(self.wire()))
        self.assertEqual([f[:3] for f in answer if f[0]==128],[(128,0,self.id)])
        output=b"".join(f[3][12:] for f in answer if f[0]==129).decode()
        self.assertEqual([s.split()[1] for s in output.splitlines() if s.startswith("PLAN ")],list(ROLES))
        self.assertIn("DONE FLASH VERIFY",output)
        self.assertEqual(C.c_uint.in_dll(self.d,"card_writes").value,writes)
        self.assertEqual(C.c_uint.in_dll(self.d,"target_reads").value,reads)
        self.assertEqual(C.c_uint.in_dll(self.d,"mutations").value,mutations)
        self.assertEqual(self.d.nand_history_sequence(),sequence)
        broken=bytearray(package())
        broken[208]^=1
        self.d.fixture_put(b"0:/bad.dec",bytes(broken),len(broken))
        writes=C.c_uint.in_dll(self.d,"card_writes").value
        answer=self.send(0x17,b"\x01bad.dec")
        self.assertEqual([f[:3] for f in answer if f[0]==128],[(128,4,self.id)])
        output=b"".join(f[3][12:] for f in answer if f[0]==129)
        self.assertIn(b"ERR flash_verify member_crc16 ex2210_010100.b",output)
        self.assertNotIn(b"PLAN ",output)
        self.assertEqual(C.c_uint.in_dll(self.d,"card_writes").value,writes)
        self.assertEqual(C.c_uint.in_dll(self.d,"mutations").value,mutations)
        self.assertEqual(self.d.nand_history_sequence(),sequence)
        # Missing file reports explicit FatFs FRESULT (FR_NO_FILE=4) with ENGINE_ERROR/WB_VERIFY/PATCH_IO.
        missing=self.send(0x17,b"\x01NO_SUCH_PKG")
        self.assertEqual([f[:3] for f in missing if f[0]==128],[(128,4,self.id)])
        m_fin=[f[3] for f in missing if f[0]==128][0]
        self.assertEqual(struct.unpack_from("<BBHI",m_fin,12),(0x17,8,0,1))
        self.assertIn(b"ERR package_open fr=00000004",b"".join(f[3][12:] for f in missing if f[0]==129))
    def upload(self,body,sha,name=b"A.SPT",chunk_sizes=None):
        f=self.send(19,struct.pack("<I",len(body))+sha+name)
        self.assertEqual(f[-1][:3],(130,4,self.id))
        self.assertEqual(struct.unpack_from("<Q",f[-1][3],20)[0],len(body))
        pos=0; reply=[]
        if chunk_sizes is None:
            chunk_sizes=(65536,)
        ci=0
        while pos<len(body):
            step=chunk_sizes[ci%len(chunk_sizes)]; ci+=1
            reply.extend(frames(self.wire(body[pos:pos+step])))
            pos+=step
        for _ in range(64):
            if any(row[0]==128 for row in reply): break
            reply.extend(frames(self.wire()))
        return reply[-1]
    def check_patch(self,name):
        reply=self.send(20,name)
        for _ in range(256):
            if any(row[0]==128 for row in reply): break
            reply.extend(frames(self.wire()))
        text=b"".join(row[3][12:] for row in reply if row[0]==129).decode()
        return reply[-1],text
    def count(self,k): return C.c_uint.in_dll(self.d,k)
    def fin_detail(self,fin):
        op,phase,_,detail,job=struct.unpack_from("<BBHiI",fin[3],12)
        return phase,detail
    def test_upload_and_direct_apply(self):
        data=surface.patch(); digest=hashlib.sha256(data).digest()
        self.count("head_reads").value=0
        failed=self.upload(data,bytes(32))
        self.assertEqual(failed[:3],(128,4,self.id))
        self.assertEqual(self.fin_detail(failed),(9,5))  # WB_TRANSFER, PATCH_FILE_HASH
        self.assertEqual(self.count("publish_calls").value,0)
        self.assertEqual(self.count("head_reads").value,0)
        done=self.upload(data,digest)
        self.assertEqual(done[:3],(128,0,self.id)); self.assertEqual(done[3][56:],digest+b"A.SPT")
        self.assertEqual(self.count("publish_calls").value,0)
        self.assertEqual(self.count("head_reads").value,0)
        buf=C.create_string_buffer(len(data)); self.assertTrue(self.d.fixture_get(b"0:/A.SPT",buf,len(data)))
        self.assertEqual(buf.raw,data)
        # Preimage mismatch aborts before any mutation with ZERO CHALLENGE frames.
        bad=surface.patch(b"B",bad_live=True)
        self.assertEqual(self.upload(bad,hashlib.sha256(bad).digest(),b"BAD.SPT")[:3],(128,0,self.id))
        self.run_patch(21,b"BAD.SPT",result=4)
        self.assertEqual(self.count("mutations").value,0)
        # Valid apply executes straight through in one invocation with ZERO CHALLENGE frames.
        reply=self.run_patch(21,b"A.SPT",result=0)
        text=b"".join(row[3][12:] for row in reply if row[0]==129).decode()
        self.assertNotIn("target_crc32=",text)
        self.assertIn("PLUGIN plan=apply",text)
        self.assertIn("DONE PLUGIN active",text)
        self.assertEqual(self.d.fixture_pixel(),ord("!"))

    def test_upload_staging_conflict_and_errors(self):
        from test_sappatch import UNIT, package
        self.count("target_reads").value=0
        self.count("head_reads").value=0
        a,b=surface.patch(),surface.patch(b"B",bad_live=True)
        da,db=hashlib.sha256(a).digest(),hashlib.sha256(b).digest()
        done=self.upload(a,da,b"First Test.zplugin")
        self.assertEqual(done[:3],(128,0,self.id))
        self.assertEqual(done[3][56:],da+b"First Test.zplugin")
        self.assertEqual(self.upload(b,db,b"SECOND.SPT")[:3],(128,0,self.id))
        # Direct-write upload: zero staging directory, zero f_rename, zero f_read.
        self.assertEqual(self.count("publish_calls").value,0)
        self.assertEqual(self.count("head_reads").value,0)
        self.assertFalse(self.d.fixture_get(b"0:/SAPPSTG/INCOMING.TMP",C.create_string_buffer(len(a)),len(a)))
        # Case-insensitive re-upload and replacement overwrite directly while
        # preserving the on-disk canonical spelling.
        same=self.upload(a,da,b"FIRST TEST.ZPLUGIN")
        self.assertEqual(same[:3],(128,0,self.id))
        self.assertEqual(same[3][56:],da+b"First Test.zplugin")
        replaced=self.upload(b,db,b"first test.zplugin")
        self.assertEqual(replaced[:3],(128,0,self.id))
        self.assertEqual(replaced[3][56:],db+b"First Test.zplugin")
        self.assertEqual(self.count("head_reads").value,0)
        self.check_file(b"First Test.zplugin",b)
        self.assertEqual(self.count("publish_calls").value,0)
        # Different-size replacement also overwrites cleanly (e.g. v1->v3 or rebuilt patch).
        bigger=package(b"\xff"*UNIT,[(0,bytes(range(256))*8)],region=EG,pkg=surface.VENDOR)
        self.assertNotEqual(len(bigger),len(b))
        dbig=hashlib.sha256(bigger).digest()
        self.count("head_reads").value=0
        rep_big=self.upload(bigger,dbig,b"FIRST TEST.ZPLUGIN")
        self.assertEqual(rep_big[:3],(128,0,self.id))
        self.assertEqual(rep_big[3][56:],dbig+b"First Test.zplugin")
        self.assertEqual(self.count("head_reads").value,0)
        self.check_file(b"First Test.zplugin",bigger)
        self.assertEqual(self.count("target_reads").value,0)
        fin,text=self.check_patch(b"First Test.zplugin")
        self.assertEqual(fin[:3],(128,0,self.id))
        self.assertIn("DONE PLUGIN CHECK",text)
        self.count("target_reads").value=0
        # Upload is pure transfer (no patch-content validation): valid transfer SHA
        # succeeds even for old-magic v5 or wrong-target blobs; validation lives in check/install ONLY.
        self.count("head_reads").value=0
        old_magic_v5=bytearray(a)
        old_magic_v5[:8]=b"SAPATCH\0"
        struct.pack_into("<H",old_magic_v5,8,5)
        old_magic_v5=bytes(old_magic_v5)
        up_old=self.upload(old_magic_v5,hashlib.sha256(old_magic_v5).digest(),b"OLDMAG.zplugin")
        self.assertEqual(up_old[:3],(128,0,self.id))
        self.assertEqual(self.count("head_reads").value,0)
        fin,text=self.check_patch(b"OLDMAG.zplugin")
        self.assertEqual(fin[:3],(128,4,self.id))
        self.assertIn("PLUGIN metadata=fail error=format",text)
        self.count("head_reads").value=0
        v1_blob=b"SAPATCH\0"+struct.pack("<HHHH",1,192,88,0)+bytes(512)
        up_v1=self.upload(v1_blob,hashlib.sha256(v1_blob).digest(),b"BADFMT.zplugin")
        self.assertEqual(up_v1[:3],(128,0,self.id))
        self.assertEqual(self.count("head_reads").value,0)
        fin,text=self.check_patch(b"BADFMT.zplugin")
        self.assertEqual(fin[:3],(128,4,self.id))
        self.assertIn("PLUGIN metadata=fail error=format",text)
        self.count("head_reads").value=0
        wrong_target=package(b"\xff"*UNIT,[(12,b"X")],region=EG,model="Z8",pkg=surface.VENDOR)
        up_tgt=self.upload(wrong_target,hashlib.sha256(wrong_target).digest(),b"BADTGT.zplugin")
        self.assertEqual(up_tgt[:3],(128,0,self.id))
        self.assertEqual(self.count("head_reads").value,0)
        fin,text=self.check_patch(b"BADTGT.zplugin")
        self.assertEqual(fin[:3],(128,4,self.id))
        self.assertIn("PLUGIN metadata=fail error=target",text)
        # Bad stream SHA fails with WB_TRANSFER / PATCH_FILE_HASH.
        self.count("head_reads").value=0
        bad_sha=self.upload(a,bytes(32),b"BADSHA.SPT")
        self.assertEqual(bad_sha[:3],(128,4,self.id))
        self.assertEqual(self.fin_detail(bad_sha),(9,5))  # WB_TRANSFER, PATCH_FILE_HASH
        self.assertEqual(self.count("head_reads").value,0)
        # Directory collision refuses before READY_STREAM with PATCH_STATE.
        self.d.fixture_dir(b"0:/dir.zplugin")
        dir_err=self.send(19,struct.pack("<I",len(a))+da+b"DIR.ZPLUGIN")[-1]
        self.assertEqual(dir_err[:3],(128,4,self.id))
        self.assertEqual(self.fin_detail(dir_err),(9,10))  # WB_TRANSFER, PATCH_STATE
        # FAT32 short-alias collision refuses before READY_STREAM and preserves the LFN file.
        if self.volume.fs_type==surface.FAT32.fs_type:
            self.d.fixture_put(b"0:/Original Long Patch.SPT",a,len(a))
            alias_err=self.send(19,struct.pack("<I",len(b))+db+b"ORIGIN~1.SPT")[-1]
            self.assertEqual(alias_err[:3],(128,4,self.id))
            self.assertEqual(self.fin_detail(alias_err),(9,10))  # WB_TRANSFER, PATCH_STATE
            self.check_file(b"Original Long Patch.SPT",a)
        # Direct-write open failure reports PATCH_IO (1).
        self.count("fail_open_write").value=1
        eo=self.send(19,struct.pack("<I",len(a))+da+b"ERRO.SPT")[-1]
        self.assertEqual(eo[:3],(128,4,self.id))
        self.assertEqual(self.fin_detail(eo),(9,1))  # WB_TRANSFER, PATCH_IO
        self.count("fail_open_write").value=0
        self.assertEqual(self.count("target_reads").value,0)
        self.assertEqual(self.count("publish_calls").value,0)
        # Verify filesystem integrity after direct overwrites.
        self.d.fixture_unmount()
        fsck=subprocess.run([self.volume.fsck,"-n",str(self.image)],capture_output=True,text=True)
        self.assertEqual(fsck.returncode,0,fsck.stdout+fsck.stderr)
        self.assertEqual(self.d.fixture_mount(bytes(self.image),self.volume.partition_type),self.volume.fs_type)

    def test_upload_fastpath_boundaries_and_fragmented(self):
        from test_sappatch import H, R, UNIT, package
        # Exact 16 KiB, 32 KiB, 64 KiB total file sizes and trailing partial chunk (64 KiB + 13).
        for total_size in (16384, 32768, 65536, 65536 + 13):
            literal_len=total_size-H.size-R.size
            data=package(b"\xff"*UNIT,[(0,bytes(i&255 for i in range(literal_len)))],region=EG,pkg=surface.VENDOR)
            self.assertEqual(len(data),total_size)
            digest=hashlib.sha256(data).digest()
            name=f"BOUND{total_size}.SPT".encode()
            for k in ("rx_leases","rx_lease_releases","max_write_sectors","head_reads"):
                self.count(k).value=0
            done=self.upload(data,digest,name,chunk_sizes=(16384,))
            self.assertEqual(done[:3],(128,0,self.id),total_size)
            self.assertEqual(done[3][56:],digest+name)
            self.assertEqual(self.count("head_reads").value,0)
            self.assertEqual(self.count("rx_leases").value,total_size//16384,total_size)
            self.assertEqual(self.count("rx_lease_releases").value,self.count("rx_leases").value)
            want_sectors=min(32,self.volume.cluster_bytes//512)
            self.assertEqual(self.count("max_write_sectors").value,want_sectors,total_size)
            self.check_file(name,data)
            fin,text=self.check_patch(name)
            self.assertEqual(fin[:3],(128,0,self.id))
            self.assertIn("DONE PLUGIN CHECK",text)
        # Fragmented odd-sized delivery exercises the 4 KiB-aligned staging path.
        frag_len=65536+13-H.size-R.size
        data=package(b"\xff"*UNIT,[(0,bytes((i*7+3)&255 for i in range(frag_len)))],region=EG,pkg=surface.VENDOR)
        digest=hashlib.sha256(data).digest()
        for k in ("rx_leases","rx_lease_releases","max_write_sectors","head_reads"):
            self.count(k).value=0
        done=self.upload(data,digest,b"FRAG.SPT",chunk_sizes=(513,1000,4097,777))
        self.assertEqual(done[:3],(128,0,self.id))
        self.assertEqual(self.count("head_reads").value,0)
        self.assertEqual(self.count("rx_leases").value,0)
        self.assertEqual(self.count("max_write_sectors").value,min(32,self.volume.cluster_bytes//512))
        self.check_file(b"FRAG.SPT",data)
        fin,text=self.check_patch(b"FRAG.SPT")
        self.assertEqual(fin[:3],(128,0,self.id))
        self.assertIn("DONE PLUGIN CHECK",text)

    def test_upload_multicluster_publish_and_remount(self):
        from test_sappatch import UNIT, package
        data=package(b"\xff"*UNIT,[(0,bytes(range(256))*(UNIT//256))],region=EG,pkg=surface.VENDOR)
        name=b"Card qualification.zplugin"
        digest=hashlib.sha256(data).digest()
        cluster=self.volume.cluster_bytes
        split=max(cluster,16384)
        f=self.send(19,struct.pack("<I",len(data))+digest+name)
        self.assertEqual(f[-1][:3],(130,4,self.id))
        self.assertEqual(frames(self.wire(data[:split])),[])
        self.d.fixture_put(b"0:/blocker.bin",b"B",1)
        reply=frames(self.wire(data[split:]))
        for _ in range(64):
            if any(row[0]==128 for row in reply): break
            reply.extend(frames(self.wire()))
        self.assertEqual(reply[-1][:3],(128,0,self.id))
        self.assertEqual(reply[-1][3][56:],digest+name)
        self.assertEqual(self.d.fixture_mount(bytes(self.image),self.volume.partition_type),self.volume.fs_type)
        self.gen=self.d.cdc_generation(); self.epoch=struct.pack("<IQ",self.gen,self.nonce)
        self.id=0; self.handshake()
        path=b"0:/"+name
        first=self.d.fixture_file_cluster(path,0)
        second=self.d.fixture_file_cluster(path,split)
        self.assertGreaterEqual(first,2); self.assertGreaterEqual(second,2)
        self.assertNotIn(second,(first,first+1))
        self.check_file(name,data)
        self.count("card_writes").value=0
        fin,text=self.check_patch(name)
        self.assertEqual(fin[:3],(128,0,self.id))
        self.assertIn("DONE PLUGIN CHECK",text)
        self.assertEqual(self.count("card_writes").value,0)

    def test_upload_and_check_large_multimegabyte_patch(self):
        from test_sappatch import EG, FW, H, R, UNIT, id_bytes
        # 4 MiB EG region, 25,000 records touching 20 of 32 units (~2.45 MiB file).
        # Table (~2.2 MiB) and literals (~250 KiB) sit >2 MiB apart: proves O(file_size)
        # 2-slot LRU reads instead of O(records) thrashing on BOTH upload verify and check.
        eg_len=4<<20
        self.d.fixture_large_eg(eg_len)
        count=25000
        touched_units=20
        rec_len=10
        orig_crc=zlib.crc32(b"\xff"*rec_len)&0xffffffff
        table=bytearray(count*R.size)
        literals=bytearray(count*rec_len)
        data_start=H.size+count*R.size
        for i in range(count):
            unit_idx=i//(count//touched_units)
            off=unit_idx*UNIT+(i%(count//touched_units))*64
            lit=struct.pack("<IH4s",i,unit_idx,b"FAST")
            literals[i*rec_len:(i+1)*rec_len]=lit
            R.pack_into(table,i*R.size,EG,rec_len,off,data_start+i*rec_len,orig_crc,zlib.crc32(lit)&0xffffffff)
        body=bytes(table)+bytes(literals)
        stock_sha=hashlib.sha256(b"\xff"*eg_len).digest()
        header=H.pack(b"ZPLUGIN\0",6,H.size,R.size,0,count,EG,FW,0,
                      id_bytes("Nikon"),id_bytes("ZR"),eg_len,H.size,data_start,
                      H.size+len(body),surface.VENDOR,stock_sha,bytes(32),hashlib.sha256(body).digest())
        blob=header+body
        self.assertGreater(len(blob),1_000_000)
        digest=hashlib.sha256(blob).digest()
        for k in ("rx_leases","rx_lease_releases","max_write_sectors","card_reads","head_reads"):
            self.count(k).value=0
        done=self.upload(blob,digest,b"BIG25K.zplugin",chunk_sizes=(16384,))
        self.assertEqual(done[:3],(128,0,self.id))
        self.assertEqual(done[3][56:],digest+b"BIG25K.zplugin")
        self.assertGreaterEqual(self.count("rx_leases").value,60)
        self.assertEqual(self.count("rx_lease_releases").value,self.count("rx_leases").value)
        self.assertEqual(self.count("max_write_sectors").value,min(32,self.volume.cluster_bytes//512))
        # Direct-write upload: ZERO file reads (head_reads == 0) and minimal FS metadata reads.
        self.assertEqual(self.count("head_reads").value,0)
        if self.volume.cluster_bytes>=32768:
            self.assertLess(self.count("card_reads").value,32)
        read_cap=1000 if self.volume.cluster_bytes>=32768 else 30000
        self.count("card_reads").value=0
        self.count("target_reads").value=0
        self.count("card_writes").value=0
        fin,text=self.check_patch(b"BIG25K.zplugin")
        self.assertEqual(fin[:3],(128,0,self.id))
        self.assertIn("DONE PLUGIN CHECK",text)
        self.assertEqual(text.count("PLUGIN unit="),touched_units)
        check_reads=self.count("card_reads").value
        self.assertLess(check_reads,read_cap,f"check thrashed card: {check_reads} reads")
        # Only the 20 touched units were read from NOR; the 12 untouched units were never scanned.
        self.assertEqual(self.count("target_reads").value,touched_units*(UNIT//512))
        self.assertEqual(self.count("card_writes").value,0)

    def test_real_fenestra_v5_upload_replaces_stale_v1_and_checks(self):
        from test_sappatch import EG, FW, H, R, UNIT, id_bytes
        import os
        real_env=os.environ.get("SAPP_REAL_PLUGIN","")
        real_path=Path(real_env) if real_env else None
        if real_path is not None and real_path.is_file():
            blob=real_path.read_bytes()
            eg_len=struct.unpack_from("<Q",blob,96)[0]
        else:
            # Portable fallback matching the real 33,499-record ~1.39 MB v5 shape.
            eg_len=88157349
            count=33499; rec_len=9
            orig_crc=zlib.crc32(b"\xff"*rec_len)&0xffffffff
            table=bytearray(count*R.size); literals=bytearray(count*rec_len)
            data_start=H.size+count*R.size
            for i in range(count):
                lit=struct.pack("<IH3s",i,i&0xffff,b"FEN")
                literals[i*rec_len:(i+1)*rec_len]=lit
                R.pack_into(table,i*R.size,EG,rec_len,(i%20)*UNIT+(i//20)*16,data_start+i*rec_len,orig_crc,zlib.crc32(lit)&0xffffffff)
            body=bytes(table)+bytes(literals)
            header=H.pack(b"ZPLUGIN\0",6,H.size,R.size,0,count,EG,FW,0,
                          id_bytes("Nikon"),id_bytes("ZR"),eg_len,H.size,data_start,
                          H.size+len(body),surface.VENDOR,bytes(32),bytes(32),hashlib.sha256(body).digest())
            blob=header+body
        self.d.fixture_large_eg(eg_len)
        name=b"zr-fenestra-c110.zplugin"
        # Pre-populate a stale v1 file of different length under the same filename.
        stale_v1=b"SAPATCH\0"+struct.pack("<HHHH",1,192,88,0)+bytes(max(len(blob)-64-16,1024))
        self.d.fixture_put(b"0:/"+name,stale_v1,len(stale_v1))
        digest=hashlib.sha256(blob).digest()
        for k in ("card_reads","card_writes","head_reads"):
            self.count(k).value=0
        done=self.upload(blob,digest,name,chunk_sizes=(65536,))
        self.assertEqual(done[:3],(128,0,self.id))
        self.assertEqual(done[3][56:],digest+name)
        # Direct-write overwrite: ZERO f_reads, single write pass, minimal metadata reads.
        self.assertEqual(self.count("head_reads").value,0)
        if self.volume.cluster_bytes>=32768:
            self.assertLess(self.count("card_reads").value,32)
            self.assertLess(self.count("card_writes").value,300)
        self.check_file(name,blob)
        fin,text=self.check_patch(name)
        self.assertIn('PLUGIN metadata=ok vendor="Nikon" model="ZR" firmware=0001000a members=00000001',text)
        self.d.fixture_unmount()
        fsck=subprocess.run([self.volume.fsck,"-n",str(self.image)],capture_output=True,text=True)
        self.assertEqual(fsck.returncode,0,fsck.stdout+fsck.stderr)
        self.assertEqual(self.d.fixture_mount(bytes(self.image),self.volume.partition_type),self.volume.fs_type)
    def reconnect(self):
        self.d.fixture_link(0)
        self.d.fixture_link(1)
        self.gen=self.d.cdc_generation()
        self.epoch=struct.pack("<IQ",self.gen,self.nonce)
        self.id=0

    def test_body_boundary_pre_ready_refusal(self):
        data=surface.patch()
        meta=struct.pack("<I",len(data))+hashlib.sha256(data).digest()+b"A.SPT"
        # The first body byte was already delivered with the control record.
        self.assertEqual(self.wire(request(19,1,self.epoch+meta)+data[:1]),b"")
        self.assertEqual(self.d.sap1_link(),5)
        self.assertEqual(C.c_uint.in_dll(self.d,"publish_calls").value,0)
        self.reconnect()
        self.handshake()

    def test_queued_ready_must_reach_usb_before_body(self):
        data=surface.patch()
        meta=struct.pack("<I",len(data))+hashlib.sha256(data).digest()+b"A.SPT"
        pending=C.c_uint.in_dll(self.d,"fixture_tx_in_flight")
        pending.value=1
        self.addCleanup(setattr,pending,"value",0)
        self.assertEqual(self.send(19,meta)[-1][:2],(130,4))
        self.assertEqual(self.wire(data),b"")
        self.assertEqual(self.d.sap1_link(),5)
        self.assertEqual(C.c_uint.in_dll(self.d,"publish_calls").value,0)
        self.reconnect()

    def test_incomplete_and_oversize_bodies_fault_and_recover(self):
        data=surface.patch(); digest=hashlib.sha256(data).digest()
        meta=struct.pack("<I",len(data))+digest+b"A.SPT"
        self.assertEqual(self.send(19,meta)[-1][:2],(130,4))
        self.assertEqual(self.wire(data[:10]),b"")
        self.d.shell_tick(30000001)
        self.assertEqual(self.wire(),b"")
        self.assertEqual(self.d.sap1_link(),5)
        self.reconnect()
        self.handshake()
        self.assertEqual(self.send(19,meta)[-1][:2],(130,4))
        self.assertEqual(self.wire(data+b"\n"),b"")
        self.assertEqual(self.d.sap1_link(),5)
        self.assertEqual(C.c_uint.in_dll(self.d,"publish_calls").value,0)
        # Reconnect and re-upload cleanly overwrites any partial direct-write target.
        self.reconnect()
        self.handshake()
        done=self.upload(data,digest,b"A.SPT")
        self.assertEqual(done[:3],(128,0,self.id))
        self.check_file(b"A.SPT",data)
        fin,text=self.check_patch(b"A.SPT")
        self.assertEqual(fin[:3],(128,0,self.id))
        self.assertIn("DONE PLUGIN CHECK",text)

    def test_version_failure_preserves_the_established_nonce(self):
        self.assertEqual(self.send(17)[-1][:3],(128,0,1))
        def hello(low,high,nonce):
            return request(1,0,struct.pack("<BBHQ",low,high,0,nonce))
        self.assertEqual(frames(self.wire(hello(2,3,self.nonce)))[0][:3],(128,7,0))
        self.assertEqual(self.d.sap1_link(),1)
        self.assertEqual(self.wire(request(17,2,self.epoch)),b"")
        self.assertEqual(frames(self.wire(hello(1,1,self.nonce+1)))[0][:3],(128,8,0))
        self.assertEqual(frames(self.wire(hello(1,1,self.nonce)))[0][:3],(128,0,0))
        self.assertEqual(self.send(17)[-1][:3],(128,0,2))

    def test_timeout_and_epoch_recovery(self):
        data=request(17,1,self.epoch)
        self.assertEqual(self.wire(data[:9]),b"")
        self.d.shell_tick(30000001); self.assertEqual(self.d.sap1_link(),5)
        self.assertEqual(self.wire(data[9:]),b"")
        self.d.fixture_link(0); self.d.fixture_link(1)
        self.gen=self.d.cdc_generation(); self.epoch=struct.pack("<IQ",self.gen,self.nonce)
        self.handshake()

class Fallback(Product):
    fallback=True
    filesystem=surface.ExFAT
    def test_access_dates(self):
        data=surface.patch(); digest=hashlib.sha256(data).digest()
        done=self.upload(data,digest,b"Published.zplugin")
        self.assertEqual(done[:3],(128,0,self.id))
        self.d.fixture_unmount()
        self.cluster_bytes=self.volume.cluster_bytes
        _,entry=surface.ExFAT.root_entry(self,"Published.zplugin")
        modified,accessed=struct.unpack_from("<II",entry,12)
        self.assertNotEqual(modified,0)
        self.assertEqual(accessed,modified)
        # No SAPPSTG staging directory is created by direct-write upload.
        with self.assertRaises(AssertionError):
            surface.ExFAT.root_entry(self,"SAPPSTG")
    def test_upgrade_is_a_separate_exchange(self):
        hello=request(1,0,struct.pack("<BBHQ",1,1,0,self.nonce))
        self.reconnect()
        self.wire()
        self.assertEqual(self.wire(b"api 1\r\n"+hello),b"")
        self.assertEqual(self.d.sap1_link(),5)
        self.reconnect()
        self.wire()
        self.assertEqual(self.wire(b"api 1\r"),b"OK API 1\r\n")
        self.assertEqual(frames(self.wire(b"\n"+hello))[0][:3],(128,0,0))

if __name__=="__main__": unittest.main(verbosity=2)
