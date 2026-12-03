#include "model_profile.h"
#include "cpu_zr.h"
/* EL3h, MMU/D-cache off, masked asynchronous exceptions. No C exception
 * handler, no longjmp, no GIC access. Only the marked scalar accesses
 * below may recover; all other paths retain the original LED reporter. */
.macro address reg, symbol
    adrp \reg, \symbol
    add \reg, \reg, :lo12:\symbol
.endm
.macro fault_slot reg, tmp
#if ZR_SMP
    address \reg, probe_fault_slots
    mrs \tmp, mpidr_el1
    and \tmp, \tmp, #3
    add \reg, \reg, \tmp, lsl #6
#else
    address \reg, probe_fault
#endif
.endm
.section .text.probe_vectors_install,"ax"
.global probe_vectors_install
.type probe_vectors_install,%function
probe_vectors_install:
    mrs x9, CurrentEL
    str x9, [x0]
    cmp x9, #12
    b.ne 9f
    mrs x9, sctlr_el3
    str x9, [x0, #8]
    tbnz x9, #0, 9f                 /* M must be off */
    tbnz x9, #2, 9f                 /* C must be off; I may be on */
    mrs x9, scr_el3
    str x9, [x0, #16]
    tbnz x9, #19, 9f                /* EASE must select synchronous vectors */
    mrs x9, SPSel
    str x9, [x0, #24]
    cmp x9, #1
    b.ne 9f
    mrs x9, daif
    str x9, [x0, #32]
    and x9, x9, #0x3c0
    cmp x9, #0x3c0
    b.ne 9f
    mov x9, sp
    tst x9, #15
    b.ne 9f
    address x9, __vectors
    tst x9, #0x7ff
    b.ne 9f
    address x10, probe_exception
    address x11, probe_vector_template
    ldp w12, w13, [x11]
    ldr w14, [x11, #8]
    mov w15, #0
1:  stp w12, w13, [x9]
    orr w16, w14, w15, lsl #5       /* mov w18, #slot */
    str w16, [x9, #8]
    add x16, x9, #12
    sub x16, x10, x16
    asr x16, x16, #2
    and w16, w16, #0x03ffffff
    mov w17, #0x14000000
    orr w16, w16, w17              /* b probe_exception, runtime PC */
    str w16, [x9, #12]
    add x9, x9, #128
    add w15, w15, #1
    cmp w15, #16
    b.ne 1b
    dsb sy
    ic iallu                         /* bring-up enabled I-cache */
    dsb sy
    isb
    address x9, __vectors
    msr vbar_el3, x9
    isb
    mrs x10, vbar_el3
    str x10, [x0, #40]
    cmp x9, x10
    b.ne 9f
    mov w0, #0
    ret
9:  mov w0, #-1
    ret
.size probe_vectors_install, .-probe_vectors_install

.section .text.probe_context_ready,"ax"
.global probe_context_ready
.type probe_context_ready,%function
probe_context_ready:
    mrs x9, CurrentEL
    cmp x9, #12
    b.ne 9f
    mrs x9, sctlr_el3
    tst x9, #1
    b.ne 9f
    tst x9, #4
    b.ne 9f
    mrs x9, scr_el3
    tbnz x9, #19, 9f
    mrs x9, SPSel
    cmp x9, #1
    b.ne 9f
    mrs x9, daif
    and x9, x9, #0x3c0
    cmp x9, #0x3c0
    b.ne 9f
    mov x9, sp
    tst x9, #15
    b.ne 9f
    address x9, __vectors
    mrs x10, vbar_el3
    cmp x9, x10
    b.ne 9f
    mov w0, #0
    ret
9:  mov w0, #-1
    ret
.size probe_context_ready, .-probe_context_ready

.section .rodata.probe_vector_template,"a"
.balign 4
probe_vector_template:
    stp x16, x17, [sp, #-32]!
    stp x18, x30, [sp, #16]
    mov w18, #0

.section .text.probe_exception,"ax"
.global probe_exception
.type probe_exception,%function
probe_exception:
    cmp w18, #4                     /* synchronous, current EL using SP_EL3 */
    b.ne probe_fatal
    mrs x17, spsr_el3
    and x17, x17, #0x1f
    cmp x17, #0xd                   /* interrupted AArch64 EL3h */
    b.ne probe_fatal
    mrs x17, esr_el3
    ubfx x30, x17, #26, #6
    cmp x30, #0x25                  /* data abort at same EL only */
    b.ne probe_fatal
    tbz x17, #25, probe_fatal       /* A64 instruction length */
    tst x17, #0x1800                /* refuse nonzero RAS SET severity */
    b.ne probe_fatal
    fault_slot x16, x30
    ldr w30, [x16]
#if ZR_SMP
    cmp w30, #6
    b.ne 7f
    tbz x17, #6, probe_fatal
    address x17, cpu_vector_insn
    b 2f                            /* Recover only the marked 64-bit SRAM store. */
7:
#endif
#ifndef PAYLOAD_NO_NOR
#if PAYLOAD_FLASH_FILE
    cmp w30, #5
    b.eq probe_eg_fault
#endif
    cmp w30, #4
    b.eq 5f
    cmp w30, #3
    b.eq 3f
#endif
    cmp w30, #1
    b.eq 1f
    cmp w30, #2
    b.ne probe_fatal
    tbz x17, #6, probe_fatal        /* store must report WnR=1 */
    address x17, probe_write_insn
    b 2f
1:  tbnz x17, #6, probe_fatal       /* load must report WnR=0 */
    address x17, probe_read_insn
2:  mrs x30, elr_el3
    cmp x17, x30
    b.ne probe_fatal                /* never swallow a fault in C/USB/handler */
    str x30, [x16, #24]
    add x30, x30, #4               /* the marked instruction's continuation */
    msr elr_el3, x30
    b 4f
#ifndef PAYLOAD_NO_NOR
3:  tbnz x17, #6, probe_fatal       /* streamed NOR load must be a read */
    address x17, probe_copy_insn
    mrs x30, elr_el3
    cmp x17, x30
    b.ne probe_fatal
    str x30, [x16, #24]
    address x30, probe_copy_abort  /* do not store a failed word or read later words */
    msr elr_el3, x30
    b 4f
5:  tbnz x17, #6, probe_fatal
    mrs x30, elr_el3
    address x17, probe_fused_read0
    cmp x17, x30
    b.eq 6f
    address x17, probe_fused_read1
    cmp x17, x30
    b.ne probe_fatal
6:  str x30, [x16, #24]
    address x30, probe_fused_abort /* no failed pair store or CRC publication */
    msr elr_el3, x30
#if PAYLOAD_FLASH_FILE
    b 4f
probe_eg_fault:
    tbz x17, #6, probe_fatal
    mrs x30, elr_el3
    address x17, probe_eg_store_insn
    cmp x17, x30
    b.ne probe_fatal
    str x30, [x16, #24]
    address x30, probe_eg_feed_abort
    msr elr_el3, x30
#endif
#endif
4:
    mrs x17, esr_el3
    str x17, [x16, #8]
    mrs x17, far_el3
    str x17, [x16, #16]
    mov w17, #1
    str w17, [x16, #4]
    str wzr, [x16]
    ldp x18, x30, [sp, #16]
    ldp x16, x17, [sp], #32
    eret                            /* restores PSTATE/NZCV/DAIF from SPSR */
probe_fatal:
    ldr x30, [sp, #24]
    ldp x16, x17, [sp], #32
    b exc_handler                   /* retain w18=slot for original reporter */
.size probe_exception, .-probe_exception

.section .text.probe_load32,"ax"
.global probe_load32, probe_read_insn, probe_read_resume
.type probe_load32,%function
probe_load32:
    dsb sy                          /* previous unrelated work stays unarmed */
    fault_slot x9, x10
    mov w10, #1
    str w10, [x9]
    dsb sy
probe_read_insn:
    ldr w10, [x0]                   /* ONLY target read; never byte/halfword */
probe_read_resume:
    dsb sy
    str wzr, [x9]
    ldr w0, [x9, #4]
    cbnz w0, 1f
    str w10, [x1]                   /* output untouched on fault */
1:  ret
.size probe_load32, .-probe_load32

.section .text.probe_copy32,"ax"
.global probe_copy32, probe_copy_insn, probe_copy_abort
.type probe_copy32,%function
probe_copy32:
    cbz w2, 2f
    dsb sy
    fault_slot x9, x10
    mov w10, #3
    str w10, [x9]
    dsb sy
probe_copy_insn:
    ldr w10, [x0]                  /* Same proven 32-bit NOR access width. */
    str w10, [x1], #4
    add x0, x0, #4
    subs w2, w2, #1
    b.ne probe_copy_insn
    dsb sy
    str wzr, [x9]
2:  mov w0, #0
    ret
probe_copy_abort:
    dsb sy
    mov w0, #1                    /* handler already disarmed and recorded fault */
    ret
.size probe_copy32, .-probe_copy32

.section .text.probe_store32,"ax"
.global probe_store32, probe_write_insn, probe_write_resume
.type probe_store32,%function
probe_store32:
    dsb sy
    fault_slot x9, x10
    mov w10, #2
    str w10, [x9]
    dsb sy
probe_write_insn:
    str w1, [x0]                    /* ONLY target write; no retries */
probe_write_resume:
    dsb sy                          /* a late SError is NOT a recovered abort */
    str wzr, [x9]
    ldr w0, [x9, #4]
    ret
.size probe_store32, .-probe_store32

#if !defined(PAYLOAD_NO_NOR) && PAYLOAD_FLASH_FILE
.section .text.probe_eg_feed_page,"ax"
.global probe_eg_feed_page, probe_eg_store_insn, probe_eg_feed_abort
.type probe_eg_feed_page,%function
probe_eg_feed_page:
    dsb sy
    fault_slot x9, x10
    mov w10, #5
    str w10, [x9]
    dsb sy
    mov w2, #64
1:  ldr w10, [x1], #4
probe_eg_store_insn:
    str w10, [x0], #4
    subs w2, w2, #1
    b.ne 1b
    dsb sy                         /* complete page feed before the fresh +70 poll */
    str wzr, [x9]
    mov w0, #0
    ret
probe_eg_feed_abort:
    dsb sy                         /* synchronous store fault already recorded and disarmed */
    mov w0, #1
    ret
.size probe_eg_feed_page, .-probe_eg_feed_page
#endif

#if ZR_SMP
/* CPU0 only. Stock publishes a secondary entry with one aligned STR X. */
.section .text.cpu_store_vector,"ax"
.global cpu_store_vector, cpu_vector_insn
.type cpu_store_vector,%function
cpu_store_vector:
    dsb sy
    fault_slot x9, x10
    mov w10, #6
    str w10, [x9]
    dsb sy
cpu_vector_insn:
    str x1, [x0]
    dsb sy
    str wzr, [x9]
    ldr w0, [x9, #4]
    ret
.size cpu_store_vector, .-cpu_store_vector
#endif
.section .note.GNU-stack,"",%progbits
