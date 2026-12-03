#!/usr/bin/env python3
"""Independently decode rev37 tail captures and retain rev34-36 compatibility."""
import json,struct,sys
from pathlib import Path
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/'usb'))
from scout_decode import decode_record,decode_control,crc_record

def main():
    b=HERE/'build-shell';records=[];controls=[];rejected=[]
    for p in sorted(b.glob('scan-*.nsr4')):
        d=decode_record(p.read_bytes())
        assert d['candidate_mapping']=='block-page0' and d['candidate_index'] in (1022,1023)
        assert d['row']==d['candidate_index']*64 and d['outcome']==1 and d['crc_valid']
        assert (d['scout_state_after'],d['stop_reason_after'])==((2,0) if d['candidate_index']==1022 else (4,2))
        records.append(dict(file=p.name,**d))
    for p in sorted(b.glob('scan-*.nsc4')):
        d=decode_control(p.read_bytes())
        assert d['candidate_mapping']=='block-page0' and d['used_mask_basis']=='first_index'
        assert d['candidate_table_crc32']==0 and d['candidate_count']==1024 and d['per_boot_limit']==4
        assert d['first_index']==1022 and d['used_mask']==3 and d['admitted']==d['published']==2
        assert d['state']==4 and d['stop_reason']==2 and not d['continuation_allowed']
        controls.append(dict(file=p.name,**d))
    assert len(records)==8 and len(controls)==4
    record=(b/'scan-a64-tail-0-1.nsr4').read_bytes()
    for offset,value in ((0x14,1024),(0x18,0xffc1),(0x18,0xfffc0)):
        buf=bytearray(record);struct.pack_into('<I',buf,offset,value);struct.pack_into('<I',buf,0x60,crc_record(buf))
        try:decode_record(buf)
        except ValueError:rejected.append(dict(kind='record',offset=offset,value=value))
        else:raise AssertionError('invalid range/row accepted')
    control=(b/'scan-a64-tail-0.nsc4').read_bytes()
    for offset,value in ((0x5c,1),(0x60,1025),(0x64,5),(0x38,0x10)):
        buf=bytearray(control);struct.pack_into('<I',buf,offset,value)
        try:decode_control(buf)
        except ValueError:rejected.append(dict(kind='control',offset=offset,value=value))
        else:raise AssertionError('invalid domain/mask accepted')
    old=HERE/'evidence/shell-rev36'
    d=decode_record((old/'scout-native-four-0.nsr4').read_bytes());assert d['candidate_mapping']=='legacy-nine' and d['row']==256
    c=decode_control((old/'scout-native-four.nsc4').read_bytes());assert c['candidate_mapping']=='legacy-nine' and c['used_mask_basis']=='absolute-index'
    result=dict(status='PASS',scope=__doc__,records=records,controls=controls,rejected=rejected,legacy_rev36_retained=True)
    (b/'scan-decoder.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS scan decoder: 8 range-tail records, 4 controls, 7 invalid domain/row/mask cases; legacy mapping retained')

if __name__=='__main__':main()
