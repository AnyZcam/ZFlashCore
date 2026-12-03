#!/usr/bin/env python3
"""Offline saved-memory decoder checks. Synthetic counters, never hardware time."""
from pathlib import Path
import json
import struct
import sys

HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/'usb'))
from perf_decode import decode


def capture(words,base):
    data=struct.pack('<'+'I'*len(words),*words)
    return ''.join(f'{base+i:016x}  '+data[i:i+16].hex(' ')+'  ................\n'
                   for i in range(0,len(data),16))


def main():
    words=[0x36465250,264]+[0]*64
    extension=[0x37325850,136]+[0]*32
    for start,ex,mode,seq in [(2,2,4,1),(34,18,3,2)]:
        words[start:start+14]=[seq,2,mode,43,67108864,67108864,8000,0,1,8000,10000,4,1,0]
        extension[ex:ex+4]=[seq,2,mode,43]
    words[2+20]=6000;words[2+29]=4096  # NOR inclusive ticks/calls
    words[2+22]=3000;words[2+31]=131072  # USB inclusive
    words[34+19]=4000;words[34+28]=4096  # hash CRC
    extension[6:14]=[4000,2000,800,400,4096,4096,4096,4097]
    extension[14:18]=[32768,2,16384,3]
    text=capture(words,0x84021f518);extra=capture(extension,0x84021f490-136)
    old=decode(text)
    assert 'extra' not in old and old['records']['transfer']['MB_per_s']==67.108864
    assert old['records']['hash']['stages']['CRC']['effective_MB_per_s']==134.217728
    joined=decode(text,extra)
    assert decode(text+extra)==joined
    r=joined['records']['transfer']['extra']
    assert r['stages']['NOR_copy_guard_CRC_exclusive']['seconds']==0.5
    assert r['stages']['NOR_nested_USB']['seconds']==0.25
    assert r['rx_loan_bytes']==32768 and r['rx_copy_calls']==3
    flagged=words.copy();flagged[9]=16
    result=decode(capture(flagged,0x84021f518),extra)
    assert result['records']['transfer']['seconds'] is None
    assert result['records']['transfer']['extra']['stages']['USB_command']['seconds'] is None
    assert result['records']['transfer']['flags_decoded']==['invalid nested stage accounting']
    rejected=[]
    bad=[('PRF6 truncated',text.rsplit('\n',2)[0]+'\n',None),('PRF6 repeated',text+text,None),
         ('PX27 truncated',text,extra.rsplit('\n',2)[0]+'\n'),('PX27 repeated',text,extra+extra),
         ('PX27 absent',text,text)]
    for index,label in [(1,'size'),(2,'sequence'),(3,'status'),(4,'mode'),(5,'generation'),(6,'partition')]:
        corrupt=extension.copy();corrupt[index]+=1
        bad.append(('PX27 '+label,text,capture(corrupt,0x84021f490-136)))
    for label,main_text,extra_text in bad:
        try:decode(main_text,extra_text)
        except ValueError:rejected.append(label)
        else:raise AssertionError('invalid capture accepted: '+label)
    b=HERE/'build-shell'
    (b/'perf-decoder-example.txt').write_text(text)
    (b/'perf-extra-example.txt').write_text(extra)
    (b/'perf-decoder-check.json').write_text(json.dumps(dict(status='PASS',
        synthetic=True,old_PRF6_supported=True,combined_and_separate_equal=True,
        exclusive_seconds=0.5,nested_seconds=0.25,rejections=rejected),indent=2)+'\n')
    print('PASS profiler decoder: rev26 PRF6; rev27 PX27 independent records, partitions, units, flags; 11 malformed/stale refusals')


if __name__=='__main__':main()
