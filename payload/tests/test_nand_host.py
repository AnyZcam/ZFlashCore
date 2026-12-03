#!/usr/bin/env python3
"""Recorded native wire + malformed-frame fixtures; local files only, no tty/device."""
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/'usb'))
import nand_pull as n

class Recorded:
    def __init__(self,stream):self.stream=stream;self.commands=[]
    def exact(self,size):
        b=self.stream.read(size)
        if len(b)!=size:raise n.ProtocolError('truncated')
        return b
    def prompt(self):n.check(self.exact(2)==b'> ','missing prompt')
    def stage(self,s):pass
    def write(self,b):self.commands.append(b)

def repair(raw,offset=0):
    size=struct.unpack_from('<I',raw,offset+32)[0]
    struct.pack_into('<I',raw,offset+36,zlib.crc32(raw[offset+64:offset+64+size]))
    struct.pack_into('<I',raw,offset+60,zlib.crc32(raw[offset:offset+60]))

def main():
    records=[]
    with tempfile.TemporaryDirectory(prefix='nand-offline-') as tmp:
        root=Path(tmp)
        for name,count,complete,first in [('nand-short-hs.bin',71,True,0),('nand-short-fs.bin',71,True,0),('nand-mixed.bin',71,True,0),('nand-full.bin',65536,True,0),('nand-subrange.bin',8,True,66),('nand-first-error.bin',8,True,66)]:
            path=HERE/'build-shell'/name
            with path.open('rb') as f:
                peer=Recorded(f);r=n.receive(peer,root/name,first=first,count=count,nonce=0x12345678)
                assert len(peer.commands)==1 and peer.commands[0].startswith(b'nand pull 12345678 ')
                assert r['complete']==complete and r['received']==(count if complete else 0 if first else 20)
                assert r['per_page_roundtrips']==0
                assert f.read()==b''
            mainfile=root/name/('nand-main.bin' if complete else 'nand-main.bin.partial')
            metafile=root/name/('nand-meta24.bin' if complete else 'nand-meta24.bin.partial')
            assert mainfile.stat().st_size==(first+r['received'])*2048
            with metafile.open('rb') as f:
                f.seek(first*24)
                for row in range(first,first+r['received']):
                    b=f.read(24);assert b[0]==(0 if row%64==0 and row//64%17==0 else 255)
            records.append(dict(test=name,**r,wire_sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
            shutil.rmtree(root/name)
        raw=(HERE/'build-shell/nand-short-hs.bin').read_bytes()
        second=64+2048
        for index in range(10):
            damaged=bytearray(raw)
            if index==0:damaged[0]^=1
            if index==1:damaged[second+80]^=1
            if index==2:struct.pack_into('<I',damaged,second+8,0);repair(damaged,second)
            if index==3:struct.pack_into('<I',damaged,second+12,999);repair(damaged,second)
            if index==4:struct.pack_into('<I',damaged,second+16,0);repair(damaged,second)
            if index==5:struct.pack_into('<I',damaged,second+56,999);repair(damaged,second)
            if index==6:struct.pack_into('<I',damaged,second+20,1);repair(damaged,second)
            if index==7:struct.pack_into('<I',damaged,second+32,0x100000);struct.pack_into('<I',damaged,second+60,zlib.crc32(damaged[second:second+60]))
            if index==8:damaged=damaged[:second+80]
            if index==9:
                damaged[-514+130]^=1
                # Footer CRC recalculated: end-to-end main digest still rejects.
                footer=len(raw)-2-512-64;repair(damaged,footer)
            peer=Recorded(io.BytesIO(damaged))
            try:n.receive(peer,root/str(index),count=71,nonce=0x12345678)
            except n.ProtocolError:pass
            else:raise AssertionError(index)
            result=json.loads((root/str(index)/'capture.json').read_text())
            assert not result['complete'] and not (root/str(index)/'nand-main.bin').exists()
            records.append(dict(test='corruption',case=index,retained=result['received'],error=result['error']))
        with tempfile.TemporaryFile() as errors:
            process=subprocess.Popen([str(HERE/'build-shell/tests/shell'),'--wire-nand'],cwd=HERE,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=errors)
            try:
                channel=n.Channel(process.stdout.fileno(),process.stdin.fileno(),10)
                channel.hello();assert channel.version==n.VERSION
                r=n.receive(channel,root/'pipe',first=65450,count=80)
                assert r['complete'] and r['received']==80 and r['host_commands']==1 and not r['per_page_roundtrips']
                records.append(dict(test='native-pipe-hello-and-single-job',**r))
                process.stdin.close();assert process.wait(timeout=10)==0
            finally:
                if process.poll() is None:process.kill();process.wait()
                errors.seek(0);error=errors.read();assert not error,error
    result=dict(status='PASS',scope=__doc__,records=records)
    (HERE/'build-shell/nand-host.json').write_text(json.dumps(result,indent=2)+'\n')
    print(f'PASS NAND host: {len(records)} recorded-wire/corruption cases; complete chunks, bad-block offsets, partial files and full65536-page stream')
if __name__=='__main__':main()
