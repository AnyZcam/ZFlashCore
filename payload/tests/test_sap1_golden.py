"""Replay all golden cases in their specified direction against the external CDC fixture."""
import ctypes as C
import json
import os
from pathlib import Path
import struct
import unittest

import test_sap1_model as fixture

U=C.c_uint32
class Stream(C.Structure):
    _fields_=[("bytes",C.c_uint64),("first",U),("requested",U),("job",U),("nonce",U),
              ("direction",C.c_uint8),("format",C.c_uint8)]

class End(C.Structure):
    _fields_=[("bytes",C.c_uint64),("extent",U),("errors",U),("holes",U),("crc",U),
              ("sha",C.c_char_p),("name",C.c_char_p),("end",C.c_uint8)]

def number(n):
    return int(n,16) if isinstance(n,str) else n

vector_file=Path(os.environ.get("SAP1_VECTORS",Path.home()/"agyResearch/sap1-vectors/out/vectors.json"))
if not vector_file.is_file():
    raise unittest.SkipTest("set SAP1_VECTORS to the independent vectors.json")
vectors=json.loads(vector_file.read_text())
if len(vectors)!=97 or len({v["name"] for v in vectors})!=len(vectors):
    raise ValueError("expected 97 distinct SAP1 golden cases")

class Golden(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.Sap1FixtureTests.setUpClass()
        cls.pipe=fixture.Sap1FixtureTests()
        cls.d=cls.pipe.d
        cls.bits=[bytes.fromhex(v["args"]["op_bits_hex"]) for v in vectors if v["name"].startswith("hello_fin_ok")]
    @classmethod
    def tearDownClass(cls):
        fixture.Sap1FixtureTests.tearDownClass()
    def session(self,role=1,record=0,hello=True):
        self.pipe.reset(dev=role,text=0,gen=7)
        self.d.fixture_golden_ops((b"client-1",b"zr-n-dev")[role],self.bits[role],record)
        if hello: self.pipe.do_hello()
    def pop(self):
        # No parsing should run between constructing a response and reading it.
        self.d.fixture_golden_flush()
        return self.pipe.pop_tx()
    def prepare(self,rid,op,job,phase,serial=0):
        self.d.golden_owner(rid,op,job,phase,serial)
    def req(self,v,w):
        name,op,rid=v["name"],w[3],v["req_id"]
        self.session(record=0 if op<=4 or name.startswith("malformed") else 1,
                     hello=(op!=1 and name!="malformed_non_hello_before_hello"))
        if "sideband" in name or name=="confirm_req":
            self.prepare(5,0x15,17,4,3);self.d.fixture_seed_worker(1,0)
            self.d.fixture_set_target_crc(0xa1b2c3d4)
        calls=self.pipe.cnt(fixture.model.CNT_DISPATCH)
        raw=self.pipe.push_and_deliver(w)
        f=fixture.model.unpack_all_frames(raw); outcome=v["expect"]["outcome"]
        if name.startswith("malformed"):
            self.assertEqual(self.pipe.cnt(fixture.model.CNT_DISPATCH),calls)
            if outcome=="epoch_fault":
                self.assertFalse(raw);self.assertEqual(self.d.fixture_get_link_state(),5)
                self.assertFalse(self.pipe.push_and_deliver(fixture.model.pack_hello(1)))
            elif outcome in ("drop_foreign_epoch","discard_pre_hello"):
                self.assertFalse(raw);self.assertEqual(self.d.fixture_get_link_state(),1 if outcome=="discard_pre_hello" else 2)
            elif outcome=="control_reject": self.assertEqual((f[0][:3],f[0][3][-2:]),((130,5,rid),bytes((op,6))))
            elif outcome=="fin_error": self.assertEqual(f[0][:3],(128,number(v["expect"]["fin_code_hex"]),rid))
            else: self.fail(outcome)
        elif op==1: self.assertEqual(f[0][:3],(128,7 if "unsupported" in name else 0,0))
        elif op in (2,3):
            if "sideband" in name: self.assertEqual(f[0][:3],(130,1 if op==2 else 2,rid))
            else: self.assertEqual(f[0][:3],(128,0 if op==2 else 8,rid))
        elif op==4: self.assertEqual(self.pipe.cnt(fixture.model.CNT_CONFIRM),1)
        else:
            buf=C.create_string_buffer(291)
            n=self.d.fixture_recorded(buf)
            self.assertEqual(buf.raw[:n],w[28:]);self.assertEqual(n,len(w)-28)
            self.assertEqual(f[0][:3],(128,0,rid))
    def seed_stream(self,d,e):
        self.d.fixture_seed_stream(C.byref(d),C.byref(e))
    def response(self,v,w):
        a=v["args"];name=v["name"]; rid=v["req_id"]
        self.session(role=a.get("dev",1),record=2,hello=not name.startswith("hello_fin"))
        if name.startswith("hello_fin"):
            return self.pipe.push_and_deliver(fixture.model.pack_hello(0x0102030405060708,2 if "version" in name else 1,3 if "version" in name else 1))
        kind,code=w[2:4]
        if name.startswith("status_fin") or name.startswith("resp_state"):
            view=a["view"]; raw=w[(41 if kind==128 else 29):]
            self.d.fixture_capture_view(view,raw)
            if kind==130:
                self.prepare(rid,21,17,7);self.d.fixture_seed_worker(0,1)
            return self.pipe.push_and_deliver(fixture.model.pack_req(2,rid,7,0x0102030405060708,bytes([view])),pumps=1)
        if name=="resp_challenge":
            self.prepare(rid,number(a["origin_op"]),a["job_serial"],4)
            self.d.fixture_seed_worker(1,0);self.d.fixture_set_target_crc(number(a["target_crc32"]))
            self.d.golden_challenge_next(a["challenge_serial"]);self.d.fixture_pump(1)
            return self.pipe.pop_tx()
        if name=="resp_cancel_requested":
            self.prepare(rid,21,a["job_serial"],7);self.d.fixture_seed_worker(0,1)
            return self.pipe.push_and_deliver(fixture.model.pack_req(3,rid,7,0x0102030405060708,struct.pack("<I",a["job_serial"])),pumps=1)
        if name=="resp_control_reject":
            self.d.golden_stale(rid,number(a["rejected_op"]),number(a["result_code"]))
        elif kind==129:
            self.prepare(rid,17,0,0); self.d.golden_text(a["text"].encode())
        elif name.startswith("ready_stream"):
            d=Stream(a["wire_bytes"],a.get("first",0),a.get("requested_pages",a["wire_bytes"]),a.get("native_job",0),
                     number(a.get("native_nonce",0)),a["direction"],a["format"])
            self.prepare(rid,0x4b,a["job_serial"],9);self.seed_stream(d,End());self.d.golden_stream(0,0,9,0)
        else:
            # Some FIN examples document only extension fields in args. Take
            # the native worker phase/detail/serial from the common FIN tuple.
            op,phase,res,detail,serial=struct.unpack_from("<BBHiI",w,28); self.assertEqual(res,0)
            if "end" in a:
                fmt,end=a["format"],a["end"]; count=a.get("requested",a["body_bytes"])
                d=Stream(a["body_bytes"] if fmt==1 else 2688+((count+6)//7)*64+count*(2088 if fmt==2 else 2064),
                         0,count,a.get("native_job",0),0,1 if op==19 else 2,fmt)
                e=End(a["body_bytes"],a.get("extent",count),a.get("page_errors",0),a.get("holes",0),
                      number(a.get("crc32",0)),bytes.fromhex(a.get("sha256","")),a.get("canonical_name","").encode(),end)
                self.prepare(rid,op,serial,phase);self.seed_stream(d,e);self.d.golden_stream(1,code,phase,detail)
            elif "byte_count" in a:
                self.prepare(rid,op,serial,phase);self.seed_stream(Stream(),End(extent=a["byte_count"],crc=number(a["crc32"])))
                self.d.golden_value(code)
            else:
                self.d.golden_fin(rid,code,number(a.get("origin_op",op)),a.get("phase",phase),a.get("detail",detail),a.get("job_serial",serial))
        return self.pop()
    def window(self,v,w):
        a=v["args"];name=v["name"];rid=v["req_id"];self.session()
        if v["direction"]=="H2D":
            body=bytes.fromhex(a["body_hex"])
            self.d.fixture_seed_serial(a["job_serial"]-1)
            ready=self.pipe.push_and_deliver(w[:-len(body)])
            self.assertEqual(ready,bytes.fromhex(a["ready_d2h_hex"]))
            tail=self.pipe.push_and_deliver(w[-len(body):])
            self.assertEqual(tail,bytes.fromhex(a["fin_d2h_hex"]))
            buf=C.create_string_buffer(len(body));crc=U()
            self.assertEqual(self.d.fixture_get_rx_sink(buf,len(body),C.byref(crc)),len(body))
            self.assertEqual(buf.raw,body);return
        native="ndp2" in name
        if native:
            # The vector supplies the envelope and FIN separately, no body blob.
            base=fixture.model.make_synthetic_ndp2(1,2088,0x12345678)
            req=fixture.model.pack_req(0x4b,rid,7,0x0102030405060708,struct.pack("<I",0x12345678))
            self.d.fixture_seed_serial(22)
            expected=w+base+bytes.fromhex(a["fin_hex"])
        else:
            n=a["body_len"];base=w[44:44+n]
            req=fixture.model.pack_req(0x24,rid,7,0x0102030405060708,a["name"].encode())
            self.d.fixture_seed_serial(a["job_serial"]-1);expected=w
        self.d.fixture_set_tx_stream_source(base,len(base),int(native),0,0,0,0)
        self.assertEqual(self.pipe.push_and_deliver(req,pumps=32),expected)
    def check_vector(self,v):
        w=bytes.fromhex(v["wire"]); name=v["name"];a=v["args"]
        if name.startswith("stream_window"): self.window(v,w)
        elif v["direction"]=="H2D": self.req(v,w)
        elif v["direction"]=="EP0_IN":
            self.session(record=2)
            if w: self.d.fixture_capture_view(a["view"],w)
            rc,b=self.pipe.ep0_read(a["wIndex"],a["wLength"],number(a["bmRequestType"]),number(a["bRequest"]),a["wValue"])
            self.assertEqual(rc==0,v["expect"]["outcome"]=="ep0_reply");self.assertEqual(b,w)
        elif name=="malformed_oversize_len_d2h_1037":
            # This corpus entry targets a host receiver, outside H2D
            # dispatch. Even provision of its entire body cannot legalize it.
            from test_sap1_product import frames
            with self.assertRaises(AssertionError): frames(w+bytes(1037))
        else: self.assertEqual(self.response(v,w),w)

def golden_test(vector):
    def run(self):
        self.check_vector(vector)
    return run

for vector in vectors:
    setattr(Golden,"test_"+vector["name"],golden_test(vector))

if __name__=="__main__": unittest.main(verbosity=2)
