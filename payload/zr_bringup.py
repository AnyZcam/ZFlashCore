"""Reviewed ZR/Z8/Z6III/Z9 delta on the pinned rev43 prefix, not a new hardware recipe.
Called by make_bringup.py --zr/--z8/--z6iii/--z9. The 106 register records and first four
admin commands retain their exact operands/order. Stock low RAM stays put.
"""
import re


def generate(raw, model='zr'):
    assert model in ('zr','z8','z6iii','z9')
    base = 0x800200000 if model == 'zr' else 0x840200000
    s=raw.decode()
    def replace(a,b):
        nonlocal s
        assert s.count(a)==1, a
        s=s.replace(a,b)
    constants={
        'CNTFRQ_VAL':'24000000','STACK_TOP':hex(base+0x14000),
        'SCRATCH':hex(base+0x15000),'VEC_VA':hex(base+0x16000),'QSTATE':hex(base+0x15100),
        'TICK_ITCAP':'0x00400000','POLL_CAP':'0x00400000',
        'CAL_ITERS':'65536','FB_DOT':'590000','FB_DASH':'2360000',
        'FB_GAP':'590000','FB_FRAME':'9440000',
        'D1S':'24000000','D60MS':'1440000','D20MS':'480000',
        'D1500MS':'36000000','D5S':'120000000','D25S':'600000000',
    }
    for name,value in constants.items():
        s,n=re.subn(r'(    \.set '+name+r',)[^\n]*',r'\g<1> '+value+' /* ZR profile */',s)
        assert n==1,name
    a=s.index('    load x9, CNTFRQ_VAL\n');b=s.index('\ninterp:',a)
    s=s[:a]+'''    /* Keep the service M=C=I=0 state. No I-cache enable in ZR C. */
    load x19, LED_ADDR
    mov x20, #0                        /* reserved step 0: counter startup */
    adr x21, transcript
    mov x22, #0
    bl led_on
    /* Stock enable, ZR SRAM 082021dc..08202204; no stock call. */
    load x9, 0x0d140000
    load w10, CNTFRQ_VAL
    str w10, [x9, #0x20]
    ldr w10, [x9]
    orr w10, w10, #3
    str w10, [x9]
    dsb sy
    load x9, CNTFRQ_VAL
    msr cntfrq_el0, x9
    isb
    mrs x10, cntpct_el0
    load x9, SCRATCH
    str x10, [x9, #0x78]              /* retained counter startup samples */
    load w12, 65536
zr_counter_check:
    isb
    mrs x11, cntpct_el0
    cmp x11, x10
    b.hi zr_counter_ready
    subs w12, w12, #1
    b.ne zr_counter_check
    b step_fail                       /* 01 + 00000000, bounded failure */
zr_counter_ready:
    str x11, [x9, #0x80]
    /* One 250ms entry dot and 500ms dark, using the checked counter. */
    load w0, 6000000
    bl tick_wait
    bl led_off
    load w0, 12000000
    bl tick_wait
''' + s[b:]
    # No success on an exhausted timer cap (counter may freeze later).
    replace('    b.ne 1b\n2:  ret\n\nspin:', '    b.ne 1b\n    b step_fail\n2:  ret\n\nspin:')
    # Match A's 3-instruction C-loop shape for finite failure fallback pulses.
    replace('spin:\n1:  subs w10, w10, #1\n    b.ne 1b\n    ret',
            'spin:\n    sub w10, w10, #1\n1:  sub w10, w10, #1\n    cmn w10, #1\n    b.ne 1b\n    ret')
    replace('    load x24, 251658240                /* ~10s CQ deadline @25.2MHz (stock: 5000 units) */',
            '    load x24, 240000000                /* 10s CQ deadline @24MHz */')
    # Progress light during potentially long hardware polls. x17 is scratch
    # in both intervals; CQ head/phase, cap, deadline and descriptor unchanged.
    for anchor in ('    sub x10, x10, x27\n', '    sub x10, x10, x23\n'):
        replace(anchor, anchor+'''    ubfx x17, x10, #23, #1          /* ~350ms half-period at 24MHz */
    lsl w17, w17, #14
    orr w17, w17, #0x40000000
    str w17, [x19]
''')
    # Remove legacy naked 16M-loop counter calibration from log initialization.
    replace('    load w10, 0x01000000               /* ~16.7M iters between samples */\n1:  subs w10, w10, #1\n    b.ne 1b', '    isb                              /* startup progress already verified */')
    # Raw-write table tail is absent, not merely behind the C branch.
    a=s.index('    /* W01 write logbuf page');b=s.index('    .word 0xff',a)
    s=s[:a]+s[b:]
    s='/* GENERATED ZR milestone C: 24MHz checked counter; no I-cache enable; four admin commands only. */\n'+s
    if model in ('z8', 'z6iii', 'z9'):
        # Z8, Z6III, and Z9 stop/restart are byte-identical at SRAM 082021b0..08202208.
        tag = model.upper()
        s=s.replace('ZR',tag).replace('zr_counter_',f'{model}_counter_')
    return s.encode(),constants
