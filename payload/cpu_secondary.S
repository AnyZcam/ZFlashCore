#include "cpu_zr.h"
#if ZR_SMP
/* Stackless arrival proof + EL3 worker pen for ZR secondary cores.
 * cpu_secondary_entry publishes (mpidr, el, sctlr) and CPU_SLOT_ARRIVED with
 * zero stack, VBAR, or MMIO accesses. On EL3 with M=C=0, it then enters
 * cpu_secondary_wait, sleeping in WFE until CPU0 publishes a C worker call. */
.section .text.cpu_secondary_entry,"ax"
.balign 16
.global cpu_secondary_entry
.type cpu_secondary_entry,%function
cpu_secondary_entry:
    msr daifset, #15
    mrs x0, mpidr_el1
    and x1, x0, #255
    sub x2, x1, #1
    cmp x2, #2
    b.hi .Lpark
    mrs x2, CurrentEL
    lsr x2, x2, #2
    cmp x2, #3
    b.eq .Lel3
    cmp x2, #2
    b.eq .Lel2
    cmp x2, #1
    b.ne .Lpark
    mrs x3, sctlr_el1
    b .Lreport
.Lel2:
    mrs x3, sctlr_el2
    b .Lreport
.Lel3:
    mrs x3, sctlr_el3
.Lreport:
    tbnz x3, #0, .Lpark       /* Physical addresses only. */
    adrp x4, cpu_slots
    add x4, x4, :lo12:cpu_slots
    add x4, x4, x1, lsl #CPU_SLOT_SHIFT
    ldr w5, [x4]
    cmp w5, #CPU_SLOT_ARMED
    b.ne .Lpark
    dmb sy
    str x0, [x4, #CPU_SLOT_MPIDR]
    str x2, [x4, #CPU_SLOT_EL]
    str x3, [x4, #CPU_SLOT_SCTLR]
    dmb sy
    mov w5, #CPU_SLOT_ARRIVED
    str w5, [x4]
    tbz x3, #2, .Lpublished
    dc cvac, x4               /* Full A53 cache line includes flag + data. */
.Lpublished:
    dsb sy
    sev
#if PAYLOAD_FLASH_FILE
    cmp x2, #3
    b.ne .Lpark
    tbz x3, #2, cpu_secondary_wait /* M=0 already checked above; require C=0 too. */
#endif
.Lpark:
    wfe
    b .Lpark
.size cpu_secondary_entry, .-cpu_secondary_entry

#if PAYLOAD_FLASH_FILE
.section .text.cpu_secondary_wait,"ax"
.balign 16
.global cpu_secondary_wait
.type cpu_secondary_wait,%function
cpu_secondary_wait:
    ldr x5, [x4, #CPU_SLOT_WORK_FN]
    cbnz x5, .Lrun
    wfe
    b cpu_secondary_wait
.Lrun:
    dmb sy
    ldr x6, [x4, #CPU_SLOT_STACK]
    ldr x7, [x4, #CPU_SLOT_VBAR]
    cbz x6, .Lwait_park
    cbz x7, .Lwait_park
    ldr x0, [x4, #CPU_SLOT_WORK_ARG]
    msr daifset, #15
    msr spsel, #1
    mov sp, x6
    msr vbar_el3, x7
    ic iallu
    dsb sy
    isb
    mov x19, x4               /* Callee-saved slot pointer across C call. */
    blr x5
    mov x4, x19
    dsb sy
    str xzr, [x4, #CPU_SLOT_WORK_FN]
    dsb sy
    sev
    b cpu_secondary_wait
.Lwait_park:
    wfe
    b .Lwait_park
.size cpu_secondary_wait, .-cpu_secondary_wait
#endif
.section .note.GNU-stack,"",%progbits
#endif
