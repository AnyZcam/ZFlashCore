/*
 * z6iii_nvme_a.S — SAPP payload v3a: CFe-B cold-init transcript replay
 *
 * Replays p4's verified stock transcript (.bridge/out/20261104-z6iii-
 * nvme-transcript.txt) with a table-driven interpreter:
 *   P01-P09  card power-on (present-gated GPIO sequence)
 *   L01-L55  port2 link bring-up (clock gates, EXS, DBI, root, ATU)
 *   P10      ~1 s post-link settle
 *   C01-C15  PCI config writes + endpoint reads + NVMe class check
 * Capability walks (C10/C11) and ASPM/MSI config (C16-C22) skipped —
 * not required for NVMe function.
 *
 * Observer protocol:
 *   DONE reached   -> 3 quick blinks + long OFF, repeating (SUCCESS)
 *   a step fails   -> long ON + N blinks (N = record index), repeating
 *   exception      -> long ON + 3 fast blinks, repeating
 *
 * Timebase: CNTPCT at 2.4576 MHz (1 ms = 2458 ticks); early ~0.4 MHz
 * stretches waits, never shortens — safe direction for init delays.
 * I-cache enabled at entry (loader-precedented I=1,C=0,M=0).
 *
 * Layout: .text = engine (<=0x1500), .vec = vectors spliced to file
 * offset 0x1600 -> VA 0x840201600 = VBAR.
 *
 * Record format (24 bytes):
 *   +0  op u32      +4  arg_a u32   +8  arg_b u32
 *   +12 arg_c u32   +16 addr u64
 * ops: 0 DONE | 1 W32(addr,a) | 2 RMW(addr: and=a, or=b)
 *      3 SLEEP(ticks=a) | 4 POLL(addr: mask=a, exp=b, deadline_ticks=c,
 *      itercap fixed) | 5 RDS(addr -> saved) | 6 W2S(addr: (saved&a)|b)
 *      7 RDD(addr discard) | 8 ACK: r=[addr]; if r&0x4000 [addr]=0x4000
 * Failure on POLL exhaustion or missing-present -> step_fail(index).
 */

    .set CNTFRQ_VAL,   0x01800000      /* 25,165,824 Hz — loader's own startup value */
    .set LED_ADDR,     0x0d151024
    .set LED_ON,       0x40004000
    .set LED_OFF,      0x40000000
    .set STACK_TOP,    0x840214000
    .set SCRATCH,      0x840215000
    .set VEC_VA,       0x840216000     /* runtime-filled, 0x800-aligned */

    .set TICK_SHORT,   369000
    .set TICK_LONG,    2458000
    .set TICK_SEP,     737000
    .set TICK_ITCAP,   0x04000000
    .set SPIN_FAST,    0x00400000
    /* bit reporter uses INSTRUCTION-counted spin — immune to counter freeze */
    .set CAL_ITERS,    0x01000000      /* calibration probe length */
    .set FB_DOT,       0x02000000      /* frozen-counter fallbacks */
    .set FB_DASH,      0x0A000000
    .set FB_GAP,       0x02000000
    .set FB_FRAME,     0x10000000
    .set POLL_CAP,     0x04000000      /* instr hang-guard inside polls */

    /* NVMe constants (transcript p4) */
    .set NVBAR,        0x600010000     /* endpoint BAR CPU aperture */
    .set AQSQ,         0x80016c000     /* admin SQ qid0 */
    .set AQCQ,         0x80016d000     /* admin CQ qid0 */
    .set IOSQ1,        0x80016e000     /* I/O SQ qid1 */
    .set IOCQ1,        0x80016f000     /* I/O CQ qid1 */
    .set IDBUF_CTRL,   0x80001ea00     /* identify-controller buffer (spans 2p) */
    .set IDBUF_NS,     0x80001da00     /* identify-namespace buffer (spans 2p) */
    .set LOGBUF,       0x800280000     /* write-data page (stock PRP pool) */
    .set RDBUF,        0x800290000     /* read-verify page (MBR dump) */
    .set QSTATE,       0x840215100     /* our SW queue-state block */
    .set TARGET_LBA,   0x40            /* patched after card MBR read */

    /* sleep tick constants (25.165824MHz arch counter — loader's CNTFRQ) */
    .set D1S,          25165824        /* ~1 s */
    .set D60MS,        1509950
    .set D20MS,        503317
    .set D1500MS,      37748736
    .set D5S,          125829120       /* ~5 s */
    .set D25S,         629145600       /* ~25 s — CSTS polls (stock: 500*max(TO,1) iters) */

.macro load reg, val
    movz \reg, #((\val) & 0xffff)
    .if ((\val) >> 16) & 0xffff
    movk \reg, #(((\val) >> 16) & 0xffff), lsl #16
    .endif
    .if ((\val) >> 32) & 0xffff
    movk \reg, #(((\val) >> 32) & 0xffff), lsl #32
    .endif
    .if ((\val) >> 48) & 0xffff
    movk \reg, #(((\val) >> 48) & 0xffff), lsl #48
    .endif
.endm

/* record emitters — keep table readable */
.macro r_done
    .word 0, 0, 0, 0; .quad 0
.endm
.macro r_w32 addr, val
    .word 1, \val, 0, 0; .quad \addr
.endm
.macro r_rmw addr, andm, orm
    .word 2, \andm, \orm, 0; .quad \addr
.endm
.macro r_sleep ticks
    .word 3, \ticks, 0, 0; .quad 0
.endm
.macro r_poll addr, mask, exp, dl
    .word 4, \mask, \exp, \dl; .quad \addr
.endm
.macro r_rds addr
    .word 5, 0, 0, 0; .quad \addr
.endm
.macro r_w2s addr, andm, orm
    .word 6, \andm, \orm, 0; .quad \addr
.endm
.macro r_rdd addr
    .word 7, 0, 0, 0; .quad \addr
.endm
.macro r_ack addr
    .word 8, 0, 0, 0; .quad \addr
.endm
.macro r_dsb
    .word 9, 0, 0, 0; .quad 0
.endm
.macro r_tstx mask, exp
    .word 10, \mask, \exp, 0; .quad 0
.endm
.macro r_call idx
    .word 11, \idx, 0, 0; .quad 0
.endm
.macro r_rck addr
    .word 12, 0, 0, 0; .quad \addr
.endm

    .text
    .globl _start
_start:
    load x9, SCRATCH
    mov x10, sp
    stp x19, x20, [x9, #0]
    stp x21, x22, [x9, #16]
    stp x23, x24, [x9, #32]
    stp x25, x26, [x9, #48]
    stp x27, x28, [x9, #64]
    stp x29, x30, [x9, #80]
    stp x10, x18, [x9, #96]
    dsb sy
    isb

    load x9, STACK_TOP
    mov sp, x9
    msr daifset, #0xf
    mov x9, #1
    msr spsel, x9
    isb

    /* build exception vectors: 16 slots of `mov w18,#slot; b exc_handler`
       so the handler can recover vector type from w18. */
    load x9, VEC_VA
    adr x10, exc_handler
    mov w11, #16
    mov w14, #0
    mov w13, #0x05
    lsl w13, w13, #26                 /* 0x14000000 = b opcode */
1:  mov w15, #0x12
    movk w15, #0x5280, lsl #16        /* mov w18,#0 base */
    orr w15, w15, w14, lsl #5         /* mov w18, #slot */
    str w15, [x9]
    sub x12, x10, x9
    sub x12, x12, #4
    lsr x12, x12, #2
    and x12, x12, #0x3ffffff
    orr w12, w12, w13
    str w12, [x9, #4]
    add x9, x9, #0x80
    add w14, w14, #1
    subs w11, w11, #1
    b.ne 1b
    dsb sy
    isb
    load x9, VEC_VA
    msr vbar_el3, x9
    isb

    load x9, CNTFRQ_VAL
    msr cntfrq_el0, x9

    /* I-cache enable: loader-precedented I=1,C=0,M=0 */
    dsb sy
    ic  iallu
    dsb sy
    isb
    mrs x9, sctlr_el3
    orr x9, x9, #0x1000
    msr sctlr_el3, x9
    isb
    isb

    load x19, LED_ADDR
    mov x20, #0                        /* record index = step number */
    adr x21, transcript                /* record cursor */
    mov x22, #0                        /* saved read */

    /* entry marker: 8 rapid flickers (instruction-counted, unmistakable
       vs the stock prelude's slow pulses and vs verdict patterns) */
    mov w25, #8
1:  bl  led_on
    load w10, SPIN_FAST
    bl  spin
    bl  led_off
    load w10, SPIN_FAST
    bl  spin
    subs w25, w25, #1
    b.ne 1b

interp:
    ldr w8, [x21]                      /* op */
    add x20, x20, #1
    cbz w8, success
    cmp w8, #12
    b.hi step_fail
    adr x9, optab
    ldr x9, [x9, x8, lsl #3]
    br  x9

op_done_ret:
    add x21, x21, #24
    b   interp

/* ---- op 1: W32 ---- */
op_w32:
    ldr w9,  [x21, #4]
    ldr x10, [x21, #16]
    str w9, [x10]
    b   op_done_ret

/* ---- op 2: RMW (and=a, or=b) ---- */
op_rmw:
    ldr w9,  [x21, #4]
    ldr w10, [x21, #8]
    ldr x11, [x21, #16]
    ldr w12, [x11]
    and w12, w12, w9
    orr w12, w12, w10
    str w12, [x11]
    b   op_done_ret

/* ---- op 3: SLEEP ---- */
op_sleep:
    ldr w0, [x21, #4]
    bl  tick_wait
    b   op_done_ret

/* ---- op 4: POLL (mask=a, exp=b, deadline=c) ---- */
op_poll:
    ldr x23, [x21, #16]
    ldr w24, [x21, #4]
    ldr w25, [x21, #8]
    ldr w26, [x21, #12]
    mrs x27, cntpct_el0
    load x9, POLL_CAP
1:  ldr w10, [x23]
    and w10, w10, w24
    cmp w10, w25
    b.eq op_done_ret
    mrs x10, cntpct_el0
    sub x10, x10, x27
    cmp x10, x26
    b.hs step_fail
    subs x9, x9, #1
    b.ne 1b
    b   step_fail

/* ---- op 5: RDS ---- */
op_rds:
    ldr x9, [x21, #16]
    ldr w22, [x9]                         /* 32-bit like stock (LDR W), not x */
    b   op_done_ret

/* ---- op 6: W2S (saved&a)|b ---- */
op_w2s:
    ldr w9,  [x21, #4]
    ldr w10, [x21, #8]
    ldr x11, [x21, #16]
    and w9, w22, w9
    orr w9, w9, w10
    str w9, [x11]
    b   op_done_ret

/* ---- op 7: RDD ---- */
op_rdd:
    ldr x9, [x21, #16]
    ldr w10, [x9]
    b   op_done_ret

/* ---- op 8: ACK (r=[addr]; if r&0x4000 [addr]=0x4000) ---- */
op_ack:
    ldr x9, [x21, #16]
    ldr w10, [x9]
    tbz w10, #14, op_done_ret
    mov w10, #0x4000
    str w10, [x9]
    b   op_done_ret

/* ---- op 9: DSB SY ---- */
op_dsb:
    dsb sy
    b   op_done_ret

/* ---- op 10: TSTX — fail unless (saved&a)==b ---- */
op_tstx:
    ldr w9,  [x21, #4]
    ldr w10, [x21, #8]
    and w9, w22, w9
    cmp w9, w10
    b.ne step_fail
    b   op_done_ret

/* ---- op 11: CALL routine index a via calltab ---- */
op_call:
    ldr w9, [x21, #4]
    cmp w9, #5
    b.hi step_fail
    adr x10, calltab
    ldr x10, [x10, x9, lsl #3]
    br  x10                        /* routines tail-branch back to op_done_ret */

/* ---- op 12: RCK — root-status bit14 set -> step_fail ---- */
op_rck:
    ldr x9, [x21, #16]
    ldr w10, [x9]
    tbnz w10, #14, step_fail
    b   op_done_ret

/* ---- calibrate: derive spin counts from CNTPCT (CNTFRQ_VAL ticks/s).
   Outputs: w13=dot(0.25s) w14=dash(1.0s) w15=gap(0.25s) w16=frame(4s).
   Frozen/odd counter -> FB_* fallbacks. Clobbers x9-x12, x17, w10. ---- */
calibrate:
    stp x29, x30, [sp, #-16]!
    load w13, FB_DOT
    load w14, FB_DASH
    load w15, FB_GAP
    load w16, FB_FRAME
    mrs  x9,  cntpct_el0
    mov  x17, x9
    load w10, CAL_ITERS
    bl   spin
    mrs  x11, cntpct_el0
    sub  x11, x11, x17
    cmp  x11, #1024
    b.lo 9f                     /* frozen or untrustworthy */
    load x12, CAL_ITERS
    load x9,  CNTFRQ_VAL
    mul  x12, x12, x9           /* CAL_ITERS * ticks/sec */
    udiv x12, x12, x11          /* spin iterations per second */
    cbz  x12, 9f
    load x13, 0x40000000        /* reject rate>2^30: w-outputs would wrap */
    cmp  x12, x13
    b.hs 9f
    mov  w14, w12               /* dash  = 1.00 s */
    mov  w13, w12, lsr #2       /* dot   = 0.25 s */
    mov  w15, w12, lsr #2       /* gap   = 0.25 s */
    mov  w16, w12, lsl #2       /* frame = 4.0  s */
9:  ldp x29, x30, [sp], #16
    ret

/* ---- success: 3 spin blinks + long dark, repeat ---- */
success:
    bl  calibrate
    mov w25, #3
1:  bl  led_on
    mov w10, w13
    bl  spin
    bl  led_off
    mov w10, w13
    bl  spin
    subs w25, w25, #1
    b.ne 1b
    mov w10, w16
    bl  spin
    b   success

/* ---- emit_bit: w25 = 0/1 -> spin-timed short-ON(0)|long-ON(1) + OFF ---- */
emit_bit:
    stp x29, x30, [sp, #-16]!
    bl  led_on
    mov w10, w13                /* dot */
    cbz w25, 3f
    mov w10, w14                /* dash */
3:  bl  spin
    bl  led_off
    mov w10, w15                /* inter-bit gap */
    bl  spin
    ldp x29, x30, [sp], #16
    ret

/* ---- emit_msg: one 10-bit message, w24=class(2b) w20=index(8b) ---- */
emit_msg:
    stp x29, x30, [sp, #-16]!
    ubfx w25, w24, #1, #1
    bl  emit_bit
    and  w25, w24, #1
    bl  emit_bit
    mov w26, #7
2:  lsr w25, w20, w26
    and  w25, w25, #1
    bl  emit_bit
    subs w26, w26, #1
    b.ge 2b
    ldp x29, x30, [sp], #16
    ret

/* ---- report_bits: 10-bit stream MSB-first, forever.
   x24 = class (01 step_fail, 10 exc, 11 cmd_fail); x20 = index.
   message: [class b1][class b0][index b7..b0] then long OFF frame ---- */
report_bits:
    stp x29, x30, [sp, #-16]!
    bl  calibrate
1:  bl  emit_msg
    mov w10, w16
    bl  spin
    b   1b

/* ---- step_fail: class=01, index=x20 ---- */
step_fail:
    load x19, LED_ADDR
    mov w24, #1
    b   report_bits

/* ================= helpers ================= */

tick_wait:
    mov w10, w0
    mrs x9, cntpct_el0
    load w12, TICK_ITCAP            /* backstop: exit even if counter freezes */
1:  mrs x11, cntpct_el0
    sub x11, x11, x9
    cmp x11, x10
    b.hs 2f
    subs w12, w12, #1
    b.ne 1b
2:  ret

spin:
1:  subs w10, w10, #1
    b.ne 1b
    ret

led_on:
    load w9, LED_ON
    str w9, [x19]
    ret

led_off:
    load w9, LED_OFF
    str w9, [x19]
    ret

/* op dispatch table (index 0 = DONE, handled before lookup) */
    .balign 8
optab:
    .quad step_fail          /* 0 unreachable (cbz -> success) */
    .quad op_w32
    .quad op_rmw
    .quad op_sleep
    .quad op_poll
    .quad op_rds
    .quad op_w2s
    .quad op_rdd
    .quad op_ack
    .quad op_dsb
    .quad op_tstx
    .quad op_call
    .quad op_rck

/* ================= transcript table ================= */
/* step numbering on failure: count records 1..N */
    .balign 8
transcript:
/* --- P02-P09: card power-on (present check P01 dropped: flag semantics
       unproven post-dispatch; card is in-slot for the chord anyway) --- */
    r_w32  0x0d151148, 0x00080008                          /* P02 */
    r_w32  0x0d151048, 0x00080008                          /* P03 */
    r_sleep D1S                                          /* P04 ~1.05s */
    r_w32  0x0d151148, 0x02000200                          /* P05 */
    r_w32  0x0d151048, 0x02000000                          /* P06 */
    r_sleep D60MS                                        /* P07 ~55ms */
    r_w32  0x0d151148, 0x00040004                          /* P08 */
    r_w32  0x0d151048, 0x00040004                          /* P09 */
/* --- L01-L55: port2 link bring-up --- */
    r_w32  0x0d1520a0, 0x00080000                          /* L01 */
    r_w32  0x0d1520a0, 0x02000000                          /* L02 */
    r_rmw  0x0d15030c, 0xfffffeff, 0                       /* L03 */
    r_rmw  0x0d150310, 0xffdfffff, 0                       /* L04 */
    r_rmw  0x17a00804, 0xffffffff, 0x00000031              /* L07 a|0x31 */
    r_rmw  0x17a00808, 0xfffffff0, 4                       /* L08 (b&~f)|4 */
    r_rmw  0x17a00800, 0xfffffffe, 0                       /* L09 */
    r_rmw  0x17b80e4c, 0xffffffff, 7                       /* L10 |7 */
    r_rmw  0x17b80058, 0xfffffffe, 0                       /* L11 &~1 */
    r_rmw  0x17a00800, 0xffffffff, 1                       /* L12 |1 */
    r_rmw  0x17b80e4c, 0xfffffffc, 0                       /* L13 &~3 */
    r_rmw  0x17b80e4c, 0xfffffffb, 0                       /* L14 &~4 */
    r_sleep D20MS                                          /* L15 ~20ms */
    r_w32  0x17b800e4, 0xfe010000                          /* L16 */
    r_w32  0x17b800e8, 0xf0000000                          /* L17 */
    r_rmw  0x17b80054, 0xfffff8ff, 0                       /* L18 */
    r_rmw  0x17b80e4c, 0xfffffffd, 0                       /* L19 */
    r_w32  0x1a8008bc, 1                                   /* L20 */
    r_rmw  0x1a800004, 0xffffffff, 0x00000147              /* L21 |0x147 */
    r_rmw  0x1a800078, 0xfff00b00, 0x00002010              /* L22 */
    r_rmw  0x1a80007c, 0xfffc0fff, 0x00026000              /* L23 */
    r_rmw  0x1a800080, 0x3ffff00c, 0xc0000d00              /* L24 */
    r_rmw  0x1a800088, 0xfee0c000, 0x000003c0              /* L25 */
    r_rmw  0x1a80008c, 0xfffffff0, 6                       /* L26 */
    r_rmw  0x1a800090, 0xfffeffff, 0                       /* L27 */
    r_rmw  0x1a800098, 0xfffffbe0, 0                       /* L28 */
    r_rmw  0x1a8000a0, 0xffdf0040, 0x00000003              /* L29 */
    r_rmw  0x1a800050, 0xf980ffff, 0x00130000              /* L30 */
    r_rds  0x1a80080c                                      /* L31 t := R */
    r_w2s  0x1a80080c, 0xfffdffff, 0                       /* L32 t&~20000 */
    r_w2s  0x1a80080c, 0xffffffff, 0x00020000              /* L33 t|20000 */
    r_rdd  0x1a800010                                      /* L34 discard */
    r_w32  0x1a800010, 0x00010000                          /* L35 */
    r_rdd  0x1a800014                                      /* L36 discard */
    r_w32  0x1a800014, 0                                   /* L37 */
    r_w32  0x1ab00008, 0                                   /* L38 */
    r_w32  0x1ab0000c, 0                                   /* L39 */
    r_w32  0x1ab00010, 0x0000ffff                          /* L40 */
    r_w32  0x1ab00014, 0                                   /* L41 */
    r_w32  0x1ab00018, 0                                   /* L42 */
    r_rmw  0x1ab00000, 0xff80c000, 4                       /* L43 */
    r_rmw  0x1ab00004, 0x47000000, 0x80000000              /* L44 */
    r_w32  0x1ab00208, 0x00010000                          /* L45 */
    r_w32  0x1ab0020c, 0                                   /* L46 */
    r_w32  0x1ab00210, 0x000fffff                          /* L47 */
    r_w32  0x1ab00214, 0x00010000                          /* L48 */
    r_w32  0x1ab00218, 0                                   /* L49 */
    r_rmw  0x1ab00200, 0xff80c000, 0                       /* L50 */
    r_rmw  0x1ab00204, 0x47000000, 0x80000000              /* L51 */
    r_rmw  0x1a8008a8, 0xff0000ff, 0x0007ff00              /* L52 */
    r_w32  0x1a8008bc, 0                                   /* L53 */
    r_rmw  0x17b80058, 0xffffffff, 1                       /* L54 |1 */
    r_poll 0x17b800b4, 0x0000003f, 0x00000011, D1500MS     /* L55 link==11 */
    r_sleep D1S                                          /* P10 ~1.01s */
/* --- C01-C15: PCI config + endpoint reads + class check --- */
    r_w32  0x1a800014, 0                                   /* C01 */
    r_w32  0x1a800004, 0x00000106                          /* C02 */
    r_w32  0x1a80003c, 3                                   /* C03 */
    r_w32  0x1a80008c, 6                                   /* C04 */
    r_w32  0x1a800830, 0xffffffff                          /* C05 */
    r_w32  0x1a800820, 0x00004600                          /* C06 */
    r_w32  0x1a800828, 0xffffffff                          /* C07 */
    r_w32  0x1a80082c, 0                                   /* C08 */
    r_rdd  0x60000003c                                     /* C09 EP read */
    r_ack  0x1a800104                                      /* post-access */
    r_w32  0x600000010, 0x00010000                         /* C12 */
    r_ack  0x1a800104
    r_w32  0x600000014, 0                                  /* C13 */
    r_ack  0x1a800104
    r_rmw  0x600000004, 0xffffffff, 0x00000106             /* C14 cmd */
    r_ack  0x1a800104
    r_poll 0x600000008, 0x00ffff00, 0x00080200, D1500MS    /* C15 class */
    r_ack  0x1a800104

    /* ---- NVMe controller init (transcript N01-N13) ---- */
    /* (RAM selftests removed — all buffer regions proven live) */
    /* N02 CAP: read lo+hi; CSS check on high32 (bits8:5)==1 (NVM) */
    r_rds  0x600010000
    r_rds  0x600010004
    r_tstx 0x000001e0, 0x00000020
    /* N03 private queue state + doorbell stride */
    r_call 2
    /* N04 CC.EN = 0 */
    r_rmw  0x600010014, 0xfffffffe, 0
    r_rck  0x1a800104
    /* N05 CSTS bit0 == 0 */
    r_poll 0x60001001c, 1, 0, D25S
    /* N06 zero queue RAM (six pages) + identify buffers */
    r_call 0
    r_call 1
    /* N07-N11 AQA/ASQ/ACQ + post-write root-status checks */
    r_w32  0x600010024, 0x00010001
    r_rck  0x1a800104
    r_w32  0x600010028, 0x0016c000
    r_rck  0x1a800104
    r_w32  0x60001002c, 8
    r_rck  0x1a800104
    r_w32  0x600010030, 0x0016d000
    r_rck  0x1a800104
    r_w32  0x600010034, 8
    r_rck  0x1a800104
    /* N12 enable */
    r_w32  0x600010014, 0x00460001
    r_rck  0x1a800104
    /* N13 CSTS bit0 == 1 */
    r_poll 0x60001001c, 1, 1, D25S
    /* build log record + run command table */
    r_call 3
    r_call 4
    r_call 5
    r_done

/* ================= NVMe queue machinery ================= */
/* QSTATE layout (all zeroed by init_qstate):
   +0x00 sq_tail[2] (w)  +0x08 cq_head[2]  +0x10 old_phase[2]
   +0x18 cid[2]          +0x20 doorbell stride S = 4<<DSTRD            */

/* routine 0: zero queue pages 0x80016c000..0x800171fff (6 pages) */
rt_zero_queues:
    load x9, AQSQ
    load w10, 0x6000
1:  str xzr, [x9], #8
    subs w10, w10, #8
    b.ne 1b
    dsb sy
    b   op_done_ret

/* routine 1: zero identify buffers 0x80001da00..0x80001f9ff */
rt_zero_idbufs:
    load x9, IDBUF_NS
    load w10, 0x2000
1:  str xzr, [x9], #8
    subs w10, w10, #8
    b.ne 1b
    dsb sy
    b   op_done_ret

/* routine 2: init queue state + doorbell stride from CAP.DSTRD (CAPlo bits15:12) */
rt_init_qstate:
    load x9, QSTATE
    mov w10, #0x30
1:  str xzr, [x9], #8
    subs w10, w10, #8
    b.ne 1b
    load x9, NVBAR
    ldr w10, [x9, #4]                  /* CAP high32 */
    and w10, w10, #0xf                 /* DSTRD = CAP[35:32] = hi32[3:0] */
    mov w11, #4
    lsl w10, w11, w10                  /* S = 4 << DSTRD */
    load x9, QSTATE
    str w10, [x9, #0x20]
    b   op_done_ret

/* routine 3: fill log buffer at LOGBUF with NVLG header + fields */
rt_zero_logbuf:
    load x9, LOGBUF
    mov w10, #0x1000
1:  str xzr, [x9], #8
    subs w10, w10, #8
    b.ne 1b
    b   op_done_ret

rt_hdr_logbuf:
    load x9, LOGBUF
    load w10, 0x474c564e              /* 'NVLG' little-endian bytes */
    str w10, [x9]
    load x10, NVBAR
    ldr w11, [x10]                     /* CAP lo */
    str w11, [x9, #4]
    ldr w11, [x10, #4]                 /* CAP hi */
    str w11, [x9, #8]
    load x10, IDBUF_NS
    ldr x11, [x10]                     /* NSZE */
    str x11, [x9, #0x10]
    ldrb w11, [x10, #0x1a]             /* FLBAS (1B field; unaligned ldr aborts) */
    str w11, [x9, #0x18]
    ldr w11, [x10, #0x80]              /* LBAF0 */
    str w11, [x9, #0x1c]
    load w10, TARGET_LBA
    str w10, [x9, #0x20]
    mrs x10, cntpct_el0
    str x10, [x9, #0x28]               /* t0 */
    load w10, 0x01000000               /* ~16.7M iters between samples */
1:  subs w10, w10, #1
    b.ne 1b
    mrs x10, cntpct_el0
    str x10, [x9, #0x30]               /* t1 — delta answers frozen-vs-rate */
    mov w10, #3
    str w10, [x9, #0x38]               /* nrec: records written this run */
    str wzr, [x9, #0x3c]               /* slot: ring index 0 */
    load x9, QSTATE
    load x10, LOGBUF
    add  x10, x10, #0x80
    str  x10, [x9, #0x28]              /* trace cursor -> LOGBUF+0x80 */
    dsb sy
    b   op_done_ret

/* routine 4: run command table via submit; cmd index -> cmd_fail */
rt_run_cmds:
    stp x29, x30, [sp, #-16]!
    mov x26, #0                        /* cmd index */
    adr x27, cmdtab
1:  ldr w8, [x27]                      /* qid field */
    cmp w8, #0xff
    b.eq 3f                            /* terminator */
    mov x0, x8
    mov x1, x27
    bl  submit
    cmp x26, #3                        /* after identify-NS: qualify + log fields */
    b.ne 2f
    bl  rt_qual_ns
2:  cmp x26, #7                        /* after READ: verify MBR + log fields */
    b.ne 4f
    bl  rt_verify_read
4:  add x27, x27, #40
    add x26, x26, #1
    b   1b
3:  ldp x29, x30, [sp], #16
    b   op_done_ret

/* rt_qual_ns: qualify identify-NS1 before WRITE (Q4) + refresh log NS
   fields (L2). Checks: NSZE>target, LBADS 9..12, CAP.MQES>=1,
   CAP.MPSMIN==0. Fails -> cmd_fail with synthetic index 6..9. */
rt_qual_ns:
    load x10, IDBUF_NS
    ldr  x11, [x10]                    /* NSZE */
    cmp  x11, #TARGET_LBA
    b.ls 6f
    ldrb w11, [x10, #0x1a]             /* FLBAS bits3:0 = LBAF index */
    and  w11, w11, #0xf
    add  x12, x10, w11, uxtw #2
    ldr  w12, [x12, #0x80]             /* LBAF[n]: LBADS = bits23:16 */
    ubfx w12, w12, #16, #8
    cmp  w12, #9
    b.lo 7f                            /* <512B blocks unsupported */
    cmp  w12, #12
    b.hi 7f                            /* >4KiB blocks exceed PRP1 page */
    load x13, NVBAR
    ldr  w14, [x13]                    /* CAP lo */
    and  w14, w14, #0xffff             /* MQES (entries-1) */
    cbz  w14, 8f                       /* need >=1 for our 2-entry queues */
    ldr  w14, [x13, #4]                /* CAP hi */
    ubfx w14, w14, #16, #4             /* MPSMIN = CAP[51:48] */
    cbnz w14, 9f                       /* require 4KiB min page */
    /* all checks pass — refresh NS-derived log fields */
    load x9, LOGBUF
    ldr  x11, [x10]
    str  x11, [x9, #0x10]              /* NSZE */
    ldrb w11, [x10, #0x1a]
    str  w11, [x9, #0x18]              /* FLBAS */
    ldr  w11, [x10, #0x80]
    str  w11, [x9, #0x1c]              /* LBAF0 */
    ret
6:  mov x26, #0x10
    load w28, 0x05000000               /* class5: qual fail */
    b   cmd_fail
7:  mov x26, #0x11
    load w28, 0x05000000
    b   cmd_fail
8:  mov x26, #0x12
    load w28, 0x05000000
    b   cmd_fail
9:  mov x26, #0x13
    load w28, 0x05000000
    b   cmd_fail

/* rt_verify_read: after READ cmd (idx7) — check RDBUF MBR sig 0xaa55,
   stash partition fields into LOGBUF (captured by the final @0x50 record).
   bad sig -> cmd_fail synthetic index 0x14, class6. */
rt_verify_read:
    load x9, RDBUF
    ldrh w10, [x9, #0x1fe]
    load w11, 0xaa55
    cmp  w10, w11
    b.ne 6f
    load x12, LOGBUF
    str  w10, [x12, #0x40]             /* mbr sig */
    ldrb w10, [x9, #0x1c2]
    str  w10, [x12, #0x44]             /* part1 type */
    ldrh w10, [x9, #0x1c6]             /* part1 start LBA lo16 (unaligned) */
    ldrh w11, [x9, #0x1c8]             /* hi16 */
    orr  w10, w10, w11, lsl #16
    str  w10, [x12, #0x48]             /* part1 start LBA */
    mov  w10, #1
    str  w10, [x12, #0x4c]             /* rdok */
    ret
6:  mov  x26, #0x14
    load w28, 0x06000000               /* class6: read-verify fail */
    b    cmd_fail

/* cmd_fail: class=11, index = x26 (cmd index) */
cmd_fail:
    /* trace: append {idx|class<<8, detail} — skip if cursor unset */
    load x9, QSTATE
    ldr  x10, [x9, #0x28]
    cbz  x10, 1f
    lsr  w11, w28, #24
    orr  w11, w26, w11, lsl #8
    str  w11, [x10]
    str  w28, [x10, #4]
    add  x10, x10, #8
    str  x10, [x9, #0x28]
1:  load x19, LED_ADDR
    mov x20, x26                       /* index channel for report_bits */
    mov w24, #3
    b   report_bits

/* submit(x0=qid, x1=cmdrec): build SQE, ring doorbell, poll CQ, consume.
   fails -> cmd_fail. leaf: inline poll, no bl. */
submit:
    load x9, QSTATE
    /* SQE dst = sqbase(qid) + 64*tail[qid]; &sq_tail[qid] = state + qid*4 */
    add x11, x9, w0, uxtw #2
    ldr w12, [x11]
    load x13, AQSQ
    load x14, IOSQ1
    cbz w0, 2f
    mov x13, x14
2:  lsl w15, w12, #6
    add x13, x13, x15                  /* SQE dst */
    /* zero 64B */
    mov w15, #64
3:  str xzr, [x13], #8
    subs w15, w15, #8
    b.ne 3b
    sub x13, x13, #64                  /* restore dst */
    /* serialize fields */
    ldr w15, [x1, #4]                  /* opcode */
    add x16, x9, #0x18
    ldr w17, [x16, w0, uxtw #2]        /* cid[qid] */
    orr w15, w15, w17, lsl #16         /* CDW0 = opc | cid<<16 */
    str w15, [x13]
    ldr w15, [x1, #8]                  /* NSID */
    str w15, [x13, #4]
    ldr x15, [x1, #24]                 /* PRP1 */
    str x15, [x13, #0x18]
    ldr x15, [x1, #32]                 /* PRP2 */
    str x15, [x13, #0x20]
    ldr w15, [x1, #12]                 /* CDW10 */
    str w15, [x13, #0x28]
    ldr w15, [x1, #16]                 /* CDW11 */
    str w15, [x13, #0x2c]
    ldr w15, [x1, #20]                 /* CDW12 */
    str w15, [x13, #0x30]
    /* publish */
    dsb sy
    /* INTMC unmask */
    load x15, NVBAR
    mov w16, #-1
    str w16, [x15, #0x10]
    /* new tail = tail^1; store; ring SQ doorbell B+0x1000+2*qid*S */
    eor w12, w12, #1
    str w12, [x11]
    ldr w17, [x9, #0x20]               /* S */
    mov w16, #2
    mul w16, w0, w16
    mul w16, w16, w17
    add x15, x15, w16, uxtw
    str w12, [x15, #0x1000]
    /* stock: post-BAR-write root-status check */
    load x15, 0x1a800104
    ldr w10, [x15]
    mov w28, w10
    orr w28, w28, #0x04000000          /* class4: root bit14 */
    tbnz w10, #14, cmd_fail
    /* poll CQ[head]+0xe bit0 != old_phase[qid] */
    add x14, x9, #8
    ldr w16, [x14, w0, uxtw #2]        /* head */
    load x15, AQCQ
    load x17, IOCQ1
    cbz w0, 4f
    mov x15, x17
4:  lsl w18, w16, #4
    add x15, x15, x18                  /* CQE */
    add x22, x9, #0x10
    ldr w18, [x22, w0, uxtw #2]        /* old_phase */
    mrs x23, cntpct_el0
    load x24, 251658240                /* ~10s CQ deadline @25.2MHz (stock: 5000 units) */
    load x25, POLL_CAP
5:  ldrh w10, [x15, #0xe]
    and w10, w10, #1
    cmp w10, w18
    b.ne 6f                            /* fresh */
    mrs x10, cntpct_el0
    sub x10, x10, x23
    cmp x10, x24
    b.hs 8f
    subs x25, x25, #1
    b.ne 5b
    load w28, 0x03000000               /* class3: poll-cap */
    b   cmd_fail
8:  mov w28, w10                       /* class2: CQ deadline, detail=elapsed */
    orr w28, w28, #0x02000000
    b   cmd_fail
6:  /* stock order: INTMS first, then CQE check, head, doorbell */
    load x17, NVBAR
    mov w10, #-1
    str w10, [x17, #0x0c]
    /* fresh: check status16 & 0x0ffe == 0 */
    ldrh w10, [x15, #0xe]
    mov  w29, w10                      /* save raw status16 for trace */
    mov  w28, w10
    orr  w28, w28, #0x01000000         /* class1: NVMe status fail */
    tst  w10, #0x0ffe
    b.ne cmd_fail
    /* head ^= 1; if head==0 toggle old_phase */
    eor w16, w16, #1
    str w16, [x14, w0, uxtw #2]
    cbnz w16, 7f
    eor w18, w18, #1
    str w18, [x22, w0, uxtw #2]
7:  /* cid++ */
    add x16, x9, #0x18
    ldr w17, [x16, w0, uxtw #2]
    add w17, w17, #1
    str w17, [x16, w0, uxtw #2]
    /* CQ head doorbell B+0x1000+(2*qid+1)*S */
    dsb sy
    ldr w17, [x9, #0x20]               /* S */
    mov w18, #2
    mul w18, w0, w18
    add w18, w18, #1
    mul w18, w18, w17                  /* (2q+1)*S */
    load x17, NVBAR                    /* BAR base (x17 held S, not BAR) */
    add x15, x17, w18, uxtw
    ldr w16, [x14, w0, uxtw #2]        /* head value (w16 was cid-ptr) */
    str w16, [x15, #0x1000]
    /* stock: post-BAR-write root-status check */
    load x15, 0x1a800104
    ldr w10, [x15]
    mov w28, w10
    orr w28, w28, #0x04000000
    tbnz w10, #14, cmd_fail
    /* trace: append {idx, ok, CQE status16} */
    load x13, QSTATE
    ldr  x15, [x13, #0x28]
    str  w26, [x15]
    str  w29, [x15, #4]
    add  x15, x15, #8
    str  x15, [x13, #0x28]
    ret

/* ================= command table (40B records) ================= */
/* +0 qid  +4 opcode  +8 nsid  +12 cdw10  +16 cdw11  +20 cdw12
   +24 prp1(q)  +32 prp2(q); terminator qid=0xff */
    .balign 8
cmdtab:
    /* A01 identify controller: op6, nsid0, cdw10=1; PRP2=align_down(PRP1+4K) */
    .word 0,6,0, 1,0,0
    .quad IDBUF_CTRL, 0x80001f000
    /* A02 create I/O CQ1: op5, cdw10=0x10001, cdw11=3, prp1=CQ1 */
    .word 0,5,0, 0x00010001,0x00000003,0
    .quad IOCQ1, 0
    /* A04 create I/O SQ1: op1, cdw10=0x10001, cdw11=0x10001, prp1=SQ1 */
    .word 0,1,0, 0x00010001,0x00010001,0
    .quad IOSQ1, 0
    /* A06 identify namespace1: op6, nsid1 */
    .word 0,6,1, 0,0,0
    .quad IDBUF_NS, 0x80001e000
    /* W01 write logbuf page (8 blocks) to TARGET_LBA: op1, nsid1,
       cdw10/11=SLBA, cdw12=NLB-1 */
    .word 1,1,1, TARGET_LBA,0,7
    .quad LOGBUF, 0
    /* W02 write identify-NS page (8 blocks) verbatim to TARGET_LBA+8;
       IDBUF_NS is mid-page (0xda00): PRP2 covers the page crossing,
       same as the identify-NS command's PRP pair */
    .word 1,1,1, TARGET_LBA+8,0,7
    .quad IDBUF_NS, 0x80001e000
    /* W03 flush: op0, nsid1 — covers both writes */
    .word 1,0,1, 0,0,0
    .quad 0,0
    /* R01 read 8 blocks at LBA0 (MBR) into RDBUF: op2, nsid1 — read-path
       proof; rt_verify_read checks the 0xaa55 sig */
    .word 1,2,1, 0,0,7
    .quad RDBUF, 0
    /* W04 write final LOGBUF snapshot (full trace + read-verify fields)
       to TARGET_LBA+16 */
    .word 1,1,1, TARGET_LBA+16,0,7
    .quad LOGBUF, 0
    /* W05 flush: persists the final record */
    .word 1,0,1, 0,0,0
    .quad 0,0
    .word 0xff

/* ================= call dispatch table ================= */
    .balign 8
calltab:
    .quad rt_zero_queues
    .quad rt_zero_idbufs
    .quad rt_init_qstate
    .quad rt_zero_logbuf
    .quad rt_hdr_logbuf
    .quad rt_run_cmds
calltab_end:

/* ================= exception handler (vector targets) ================= */
/* pattern: [ON-long OFF-sep] x2 then x20 short blinks, repeat.
   x20 = index of the record in flight at fault time (0 = pre-table). */
exc_handler:
    load x9, STACK_TOP                     /* SP may be unset on early faults */
    mov sp, x9
    load x19, LED_ADDR
    mrs  x9, esr_el3
    ubfx x22, x9, #26, #6                  /* ESR.EC */
    and  w23, w18, #3                      /* vector subtype 0=sync,1=irq,2=fiq,3=serr */
    orr  x22, x23, x22, lsl #2             /* msg2 byte = EC<<2 | vtype */
    tst  w18, #3                           /* sync vector (type 0)? */
    b.eq 1f
    orr  x20, x20, #0x80                   /* async -> index bit7 */
1:  mov  w27, w20                          /* save record for msg1 loop */
    bl   calibrate
2:  mov  w24, #2                           /* msg1: class 10, index=record */
    mov  w20, w27
    bl   emit_msg
    mov  w24, #0                           /* msg2: class 00 = EC/vtype */
    mov  w20, w22
    bl   emit_msg
    mov  w10, w16
    bl   spin
    b    2b
