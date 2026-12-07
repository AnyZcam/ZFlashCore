/*
 * zf_bringup.S — NVMe-free SAPP bring-up for Nikon Zf (Model 4, 0x840200000).
 *
 * Nikon Zf has no CFexpress/PCIe NVMe slot (SDH30 0x17820000 is cold-initialized
 * in C by sd_c.c). This bring-up keeps ONLY the proven Milestone C/N prelude:
 *   - Save entry registers to SCRATCH (0x840215000), set EL3 stack (0x840214000)
 *   - Install 16-slot VBAR_EL3 exception table at 0x840216000 -> exc_handler
 *   - Keep service M=C=I=0 state (no I-cache enable)
 *   - Enable & verify 24 MHz system counter (0x0d140000, stock 082021dc recipe)
 *   - Emit 1 x 250 ms entry dot + 500 ms dark on LED (0x0d151024)
 *   - Branch directly to c_entry (no calltab / NVMe transcript indirection)
 */

    .set CNTFRQ_VAL,   24000000
    .set LED_ADDR,     0x0d151024
    .set LED_ON,       0x40004000
    .set LED_OFF,      0x40000000
    .set STACK_TOP,    0x840214000
    .set SCRATCH,      0x840215000
    .set VEC_VA,       0x840216000
    .set TICK_ITCAP,   0x00400000
    .set CAL_ITERS,    65536
    .set FB_DOT,       590000
    .set FB_DASH,      2360000
    .set FB_GAP,       590000
    .set FB_FRAME,     9440000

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

    /* Build 16 exception slots: `mov w18, #slot; b exc_handler`. */
    load x9, VEC_VA
    adr x10, exc_handler
    mov w11, #16
    mov w14, #0
    mov w13, #0x05
    lsl w13, w13, #26
1:  mov w15, #0x12
    movk w15, #0x5280, lsl #16
    orr w15, w15, w14, lsl #5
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

    /* Keep service M=C=I=0 state; enable & verify 24 MHz generic counter. */
    load x19, LED_ADDR
    mov x20, #0
    bl led_on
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
    str x10, [x9, #0x78]
    load w12, 65536
zf_counter_check:
    isb
    mrs x11, cntpct_el0
    cmp x11, x10
    b.hi zf_counter_ready
    subs w12, w12, #1
    b.ne zf_counter_check
    b step_fail
zf_counter_ready:
    str x11, [x9, #0x80]

    /* One 250 ms entry dot and 500 ms dark, then direct handoff to C. */
    load w0, 6000000
    bl tick_wait
    bl led_off
    load w0, 12000000
    bl tick_wait
    b c_entry

/* ---- diagnostic LED reporter for counter failure or unexpected exception ---- */
calibrate:
    stp x29, x30, [sp, #-16]!
    load w13, FB_DOT
    load w14, FB_DASH
    load w15, FB_GAP
    load w16, FB_FRAME
    mrs x9, cntpct_el0
    mov x17, x9
    load w10, CAL_ITERS
    bl spin
    mrs x11, cntpct_el0
    sub x11, x11, x17
    cmp x11, #1024
    b.lo 9f
    load x12, CAL_ITERS
    load x9, CNTFRQ_VAL
    mul x12, x12, x9
    udiv x12, x12, x11
    cbz x12, 9f
    load x13, 0x40000000
    cmp x12, x13
    b.hs 9f
    mov w14, w12
    mov w13, w12, lsr #2
    mov w15, w12, lsr #2
    mov w16, w12, lsl #2
9:  ldp x29, x30, [sp], #16
    ret

emit_bit:
    stp x29, x30, [sp, #-16]!
    bl led_on
    mov w10, w13
    cbz w25, 3f
    mov w10, w14
3:  bl spin
    bl led_off
    mov w10, w15
    bl spin
    ldp x29, x30, [sp], #16
    ret

emit_msg:
    stp x29, x30, [sp, #-16]!
    ubfx w25, w24, #1, #1
    bl emit_bit
    and w25, w24, #1
    bl emit_bit
    mov w26, #7
2:  lsr w25, w20, w26
    and w25, w25, #1
    bl emit_bit
    subs w26, w26, #1
    b.ge 2b
    ldp x29, x30, [sp], #16
    ret

step_fail:
    load x19, LED_ADDR
    mov w24, #1
    bl calibrate
1:  bl emit_msg
    mov w10, w16
    bl spin
    b 1b

tick_wait:
    mov w10, w0
    mrs x9, cntpct_el0
    load w12, TICK_ITCAP
1:  mrs x11, cntpct_el0
    sub x11, x11, x9
    cmp x11, x10
    b.hs 2f
    subs w12, w12, #1
    b.ne 1b
    b step_fail
2:  ret

spin:
    sub w10, w10, #1
1:  sub w10, w10, #1
    cmn w10, #1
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

#ifdef USB_SHELL
.globl exc_handler
#endif
exc_handler:
    load x9, STACK_TOP
    mov sp, x9
    load x19, LED_ADDR
    mrs x9, esr_el3
    ubfx x22, x9, #26, #6
    and w23, w18, #3
    orr x22, x23, x22, lsl #2
    tst w18, #3
    b.eq 1f
    orr x20, x20, #0x80
1:  mov w27, w20
    bl calibrate
2:  mov w24, #2
    mov w20, w27
    bl emit_msg
    mov w24, #0
    mov w20, w22
    bl emit_msg
    mov w10, w16
    bl spin
    b 2b
