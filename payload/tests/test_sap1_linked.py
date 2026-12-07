"""Run connect, identity and all three observers in the linked AArch64 image."""
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2
from test_sap1_product import frames, request
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from verify_build import ELF

def verify(path, expected_text=None):
    elf=ELF(Path(path)); m=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    mapped=set()
    def reserve(addr,size):
        for p in range(addr&~4095,addr+size,4096):
            if p not in mapped: m.mem_map(p,4096);mapped.add(p)
    for sec in elf.sections:
        if sec["size"] and sec["flags"]&2:
            reserve(sec["addr"],sec["size"])
            if sec["type"]!=8: m.mem_write(sec["addr"],elf.at(sec["addr"],sec["size"]))
    stack=elf.addr("__stack_top");reserve(stack-32768,32768)
    lowest_stack=stack-16
    def note_stack(_machine,_access,address,_size,_value,_user):
        nonlocal lowest_stack
        lowest_stack=min(lowest_stack,address)
    m.hook_add(UC_HOOK_MEM_WRITE,note_stack,begin=stack-32768,end=stack-1)
    end=0x70000000;reserve(end,4096)
    rx=bytearray();tx=bytearray()
    def hook(name,fn):
        if name not in elf.symbols: return
        def wrapper(m,pc,size,context):
            v=fn(m.reg_read(UC_ARM64_REG_X0),m.reg_read(UC_ARM64_REG_X1))
            m.reg_write(UC_ARM64_REG_X0,v);m.reg_write(UC_ARM64_REG_PC,m.reg_read(UC_ARM64_REG_LR))
        a=elf.addr(name);m.hook_add(UC_HOOK_CODE,wrapper,begin=a,end=a)
    def call(name,*args):
        for reg,value in zip((UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2),args):m.reg_write(reg,value)
        m.reg_write(UC_ARM64_REG_SP,stack-16);m.reg_write(UC_ARM64_REG_LR,end)
        m.emu_start(elf.addr(name),end,count=2000000)
        assert m.reg_read(UC_ARM64_REG_PC)==end,name
        return m.reg_read(UC_ARM64_REG_X0)
    def read(addr,n):
        k=min(n,len(rx),11);m.mem_write(addr,bytes(rx[:k]));del rx[:k];return k
    def write(addr,n):
        k=min(n,7);tx.extend(m.mem_read(addr,k));return k
    def trap(*args): raise AssertionError(f"observer entered storage at {m.reg_read(UC_ARM64_REG_PC):#x}")
    for name in elf.symbols:
        if name.startswith(("f_open","f_read","f_write","f_mount","f_stat","blk_read","blk_write",
                            "nor_read","nor_stream","nand_history_read","nand_ftl_patch_open",
                            "mount_ftl","client_firmware","probe_read32","probe_write32",
                            "probe_load32","probe_store32")): hook(name,trap)
    hook("cdc_connected",lambda *_:1);hook("cdc_generation",lambda *_:7)
    hook("cdc_rx_pending",lambda *_:int(bool(rx)));hook("cdc_tx_idle",lambda *_:1)
    hook("cdc_read_block",read);hook("cdc_read",lambda p,_:read(p,1));hook("cdc_write",write)
    hook("crc32_hardware",lambda *_:0);hook("shell_storage_poll",lambda *_:0)
    def exchange(data):
        rx.extend(data);tx.clear()
        for _ in range(650+len(data)//2): call("shell_service")
        assert not rx
        return bytes(tx)
    call("whiteboard_init");call("whiteboard_mount",7,1,1);call("sap1_init")
    cap=elf.at(elf.addr("sapp_wire_policy"),12)
    if expected_text is not None:
        assert cap[9]==expected_text,(path,cap[9],expected_text)
    if cap[9]:
        exchange(b"")
        if cap[8]:
            for line, diagnostic in (
                ("mem", "use mem read or mem write (0)"),
                ("mem unknown", "use mem read or mem write (0)"),
                ("peek ?", "use mem read <addr> [len] (0)"),
                ("mem read ?", "use mem read <addr> [len] (0)"),
                ("poke ?", "use mem write <addr> <u32> (0)"),
                ("mem write ?", "use mem write <addr> <u32> (0)"),
                ("mem read 1 4", "unaligned address (need 4 bytes) (1)"),
                ("mem read 0 0", "length must be 4..0x400, multiple of 4 (2)"),
            ):
                assert exchange((line+"\n").encode())==f"ERR {diagnostic}\r\n> ".encode(),line
            for line in (f"peek {end} 4",f"mem read {end} 4",f"poke {end} 0",f"mem write {end} 0"):
                assert exchange((line+"\n").encode())==b"ERR unsupported (2)\r\n> ",line
            for spelling in ("nor program","nor erase","nor write","nor push"):
                reply=exchange((spelling+"  ?\n").encode("ascii"))
                assert reply.startswith(b"ERR ") and reply.endswith(b" (100)\r\n> "),(spelling,reply)
            for spelling in ("nand write","nand erase","nand lwrite","nand ldiscard"):
                reply=exchange((spelling+"  ?\n").encode("ascii"))
                assert reply==b"ERR unsupported (2)\r\n> ",(spelling,reply)
        assert exchange(b"api 1\n")==b"OK API 1\r\n"
    else:
        assert exchange(b"")==b"" and "client_parse" not in elf.symbols
    # Only normal transport polling can run while these observers are active.
    for name in ("sap1_worker_active","sap1_worker_local","sap1_worker_step","sap1_worker_challenge",
                 "sap1_worker_stream","sap1_worker_end","patch_job_active","client_card_active",
                 "nvme_is_ready","sd_is_ready","nf_read_ready","platform_console_ticks","perf_clock"):
        hook(name,trap)
    nonce=0x0102030405060708;epoch=struct.pack("<IQ",7,nonce)
    h=frames(exchange(request(1,0,struct.pack("<BBHQ",1,1,0,nonce))))
    assert len(h)==1 and h[0][:3]==(128,0,0) and h[0][3][:12]==epoch
    assert h[0][3][13:16]==cap[8:11] and h[0][3][20:52]==elf.at(elf.addr("sapp_framed_ops"),32)
    for rid in range(1,4):
        f=frames(exchange(request(2,rid,epoch+bytes([rid-1]))))
        n=(48,416,200)[rid-1];assert f[0][:3]==(128,0,rid) and len(f[0][3])==25+n
        dst=end+256;assert call("whiteboard_encode",rid-1,dst,n)==n
        assert f[0][3][25:]==bytes(m.mem_read(dst,n))
    for rid,op in ((4,16),(5,17)):
        f=frames(exchange(request(op,rid,epoch))); assert f[-1][:3]==(128,0,rid)
        assert any(x[0]==129 and x[2]==rid for x in f)
    ops=range(0x20,0x64)
    bitmap=h[0][3][20:52]
    result=frames(exchange(b"".join(request(op,6+i,epoch+bytes(21)) for i,op in enumerate(ops))))
    assert len(result)==len(ops)
    for i,(op,reply) in enumerate(zip(ops,result)):
        routed=bool(bitmap[op//8] & (1<<(op%8)))
        assert reply[:3]==(128,1 if routed else 2,6+i) and reply[3][12]==op,(op,reply)
        assert not routed or cap[8] or op in (0x22,0x23,0x24,0x25,0x26,0x29),op
    reboot_id=6+len(ops)
    reboot=frames(exchange(request(0x28,reboot_id,epoch)))
    assert reboot==[(0x80,9 if cap[8] else 2,reboot_id,epoch+b"\x28"+bytes(11))],reboot
    assert bitmap[0x18//8]&1
    for rid,op in enumerate((0x12,0x16),reboot_id+1):
        reply=frames(exchange(request(op,rid,epoch+b"\x01")))
        assert len(reply)==1 and reply[0][:3]==(128,1,rid)
    rid=reboot_id+3
    reply=frames(exchange(request(0x18,rid,epoch+b"\x02")))
    assert len(reply)==1 and reply[0][:3]==(128,1,rid)
    rid=reboot_id+4
    reply=frames(exchange(request(0x18,rid,epoch)))
    assert reply[-1][:3]==(128,9,rid)
    assert b"".join(x[3][12:] for x in reply[:-1])==b"HISTORY state=unavailable revertable=no\r\n"
    rid=reboot_id+5
    reply=frames(exchange(request(0x18,rid,epoch+b"\x01")))
    assert reply[-1][:3]==(128,9,rid)
    assert b"".join(x[3][12:] for x in reply[:-1])==b"HISTORY state=unavailable\r\n"
    print(f"PASS legacy argumentless 0x28 returned {'UNAVAILABLE' if cap[8] else 'UNSUPPORTED'}, one FIN and no job")
    print(f"PASS {len(ops)} dev IDs incl. holes, installed boundary and bad operands under storage traps")
    print(f"PASS linked SAP1 dev={cap[8]} text={cap[9]} gates={cap[10]} short I/O, observer traps, deepest stack write {stack-16-lowest_stack} B")
if __name__=="__main__":
    if sys.argv[1:]:
        for name in sys.argv[1:]:verify(name)
    else:
        out=Path(__file__).resolve().parents[2]/"out"
        for model in ("zr","z8","z6iii","zf","z5ii","z9"):
            verify(out/f"{model}-n-framed"/"build/payload.elf", expected_text=0)
