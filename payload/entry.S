#include "model_profile.h"
#if defined(PAYLOAD_MILESTONE_A) || defined(PAYLOAD_MILESTONE_B5)
#define PAYLOAD_DIRECT_ENTRY
#endif
    .section .text.c_entry,"ax"
    .globl c_entry
    .type c_entry,%function
#ifdef PAYLOAD_DIRECT_ENTRY
    .globl _start
_start:
#endif
c_entry:
#ifdef PAYLOAD_DIRECT_ENTRY
    /* Direct stock SAPP entry: EL3, inherited M/C off, no device bring-up. */
    msr  daifset, #0xf
    mrs  x9, CurrentEL
    cmp  x9, #0xc
    b.ne milestone_halt
    msr  SPSel, #1
    ldr  x9, =__stack_top
    mov  sp, x9
    ldr  x9, =__vectors
    msr  VBAR_EL3, x9
    isb
#else
    /* B from successful rt_qual_ns: discard the asm command-runner frame. */
    msr  daifset, #0xf
    ldr  x9, =PAYLOAD_C_STACK_TOP /* stack top (above image, below vectors) */
    mov  sp, x9
#endif
    /* zero .bss */
    ldr  x9, =__bss_start
    ldr  x10, =__bss_end
1:  cmp  x9, x10
    b.hs 2f
    str  xzr, [x9], #8
    b    1b
2:
#ifdef PAYLOAD_MILESTONE_A
    bl   platform_success
#else
    bl   main
#endif
#ifdef PAYLOAD_DIRECT_ENTRY
    .globl milestone_halt
milestone_halt:
#endif
3:  b    3b                        /* main must not return; halt if it does */
    .size c_entry, .-c_entry
#ifdef PAYLOAD_DIRECT_ENTRY
    .ltorg
    /* All sixteen EL3 slots halt locally without touching a device. */
    .section .vectors,"ax"
    .balign 0x800
    .rept 16
    b    milestone_halt
    .space 124, 0
    .endr
    .section .rodata.model_profile,"a"
    .globl model_profile_string
model_profile_string:
#ifdef PAYLOAD_MILESTONE_A
    .asciz PAYLOAD_MODEL_NAME " rev43 milestone-A LED"
#else
    .asciz PAYLOAD_MODEL_NAME " rev43 milestone-B.5 USB-enum"
#endif
#endif
    .section .note.GNU-stack,"",%progbits
