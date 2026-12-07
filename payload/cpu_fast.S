/* General registers only, IEEE CRC (not CRC32C). Caller checks FEAT_CRC32.
 * Byte edges avoid unaligned or out-of-bounds loads with MMU/D-cache off. */
.arch_extension crc
.section .text.crc32_accel_update,"ax"
.global crc32_accel_update
.type crc32_accel_update,%function
crc32_accel_update:
    cbz x2, 5f
1:  tst x1, #7
    b.eq 2f
    ldrb w3, [x1], #1
    crc32b w0, w0, w3
    subs x2, x2, #1
    b.ne 1b
    ret
2:  subs x2, x2, #64
    b.lo 7f
    /* Aligned bulk: 64 bytes per branch. With the I-cache off every
     * instruction is a bus fetch, so the per-word loop below (5 fetches
     * per 8 bytes) capped CRC at ~9.5 MB/s on ZR/Z8; this is 15 per 64. */
6:  ldp x3, x4, [x1]
    ldp x5, x6, [x1, #16]
    crc32x w0, w0, x3
    crc32x w0, w0, x4
    ldp x3, x4, [x1, #32]
    crc32x w0, w0, x5
    crc32x w0, w0, x6
    ldp x5, x6, [x1, #48]
    add x1, x1, #64
    crc32x w0, w0, x3
    crc32x w0, w0, x4
    crc32x w0, w0, x5
    crc32x w0, w0, x6
    subs x2, x2, #64
    b.hs 6b
7:  add x2, x2, #64
    cmp x2, #8
    b.lo 4f
3:  ldr x3, [x1], #8
    crc32x w0, w0, x3
    sub x2, x2, #8
    cmp x2, #8
    b.hs 3b
4:  cbz x2, 5f
    ldrb w3, [x1], #1
    crc32b w0, w0, w3
    sub x2, x2, #1
    b 4b
5:  ret
.size crc32_accel_update, .-crc32_accel_update

/* State after w1 (>0) further all-zero 64-bit words, from registers only.
 * nand_frame_crc uses it to advance a frame CRC over a page whose bytes were
 * already folded into the page CRC, instead of loading them a second time. */
.section .shell_stream,"ax"
.global crc32_zero_words
.type crc32_zero_words,%function
crc32_zero_words:
    ands w2, w1, #7
    b.eq 2f
1:  crc32x w0, w0, xzr
    subs w2, w2, #1
    b.ne 1b
2:  lsr w1, w1, #3
    cbz w1, 4f
3:  crc32x w0, w0, xzr
    crc32x w0, w0, xzr
    crc32x w0, w0, xzr
    crc32x w0, w0, xzr
    crc32x w0, w0, xzr
    crc32x w0, w0, xzr
    crc32x w0, w0, xzr
    crc32x w0, w0, xzr
    subs w1, w1, #1
    b.ne 3b
4:  ret
.size crc32_zero_words, .-crc32_zero_words

/* NAND dump capture: copy aligned 64-bit words out of the NF slot and fold
 * each one into two IEEE CRC states in the same pass. x0 source, x1 target
 * (both 8-aligned ordinary RAM), w2 word count, w3 page CRC state (returned),
 * x4 -> running file CRC state (updated). Caller checks FEAT_CRC32. An odd
 * count takes one single word first; no load or store beyond the count.
 * Source may equal target. Placed in the .shell_stream code gap. */
.section .shell_stream,"ax"
.global nand_copy_crc2
.type nand_copy_crc2,%function
nand_copy_crc2:
    ldr w5, [x4]
    tbz w2, #0, 1f
    ldr x6, [x0], #8
    crc32x w3, w3, x6
    crc32x w5, w5, x6
    str x6, [x1], #8
    sub w2, w2, #1
1:  cbz w2, 3f
2:  ldp x6, x7, [x0], #16
    crc32x w3, w3, x6
    crc32x w5, w5, x6
    crc32x w3, w3, x7
    crc32x w5, w5, x7
    stp x6, x7, [x1], #16
    subs w2, w2, #2
    b.ne 2b
3:  str w5, [x4]
    mov w0, w3
    ret
.size nand_copy_crc2, .-nand_copy_crc2

#if defined(PAYLOAD_MILESTONE_C) && !defined(PAYLOAD_NO_ICACHE_WINDOW)
/* Scoped instruction-cache window (contract in icache.h). ZR/Z8 only: their
 * bring-up keeps M=C=I=0 and every counted wait is sized for that rate, so
 * instruction caching is switched on around a hot kernel and switched off
 * again before anything is serviced or waited on.
 *
 * icache_window_open: x0 = SCTLR_EL3 to hand to icache_window_close, or 0 when
 * nothing was changed. Refuses unless probe_init proved EL3h, M=C=0 and our
 * vectors at boot, and unless M, C and I all still read 0 now.
 *   1. dc ivac over __vectors..__vectors_end. The vector page is the only
 *      executable memory written after load, with caches off, and a probe
 *      abort inside a window fetches it through the cache. The first window
 *      after entry sweeps the whole image instead (vectors included), so no
 *      line from before the load can ever be hit; later fetches are only
 *      cached inside windows, from text that never changes.
 *   2. ic iallu; dsb sy; isb.
 *   3. SCTLR_EL3.I=1; isb.
 * No MMU, no data cache: data accesses stay uncached device-type accesses.
 * Leaf routines, x9-x15 only, no stack. The one word of state is a common
 * symbol so that link.ld places it after every existing .bss object: no
 * diagnostic address printed by `ver` moves. */
.comm icache_swept,4,4
/* Own input section (same output name) so that --gc-sections can still drop
 * the NAND kernels above from images built without NAND. */
.section .shell_stream,"ax",%progbits,unique,1
.global icache_window_open, icache_window_close
.type icache_window_open,%function
icache_window_open:
    adrp x9, probe_ready
    ldr w9, [x9, :lo12:probe_ready]
    cbz w9, 3f
    mrs x0, sctlr_el3
    mov x9, #0x1005                 /* I | C | M */
    tst x0, x9
    b.ne 3f
    adrp x9, __vectors
    add x9, x9, :lo12:__vectors
    adrp x10, __vectors_end
    add x10, x10, :lo12:__vectors_end
    adrp x13, icache_swept
    ldr w14, [x13, :lo12:icache_swept]
    cbnz w14, 1f
    adrp x9, __image_start
    add x9, x9, :lo12:__image_start
    adrp x15, __image_end
    add x15, x15, :lo12:__image_end
    cmp x15, x10
    csel x10, x15, x10, hi          /* never stop short of the vector page */
    mov w14, #1
    str w14, [x13, :lo12:icache_swept]
1:  mrs x11, ctr_el0
    ubfx x11, x11, #16, #4          /* DminLine: log2(words), smallest D/unified line */
    mov x12, #4
    lsl x12, x12, x11
    sub x11, x12, #1
    bic x9, x9, x11
2:  dc ivac, x9
    add x9, x9, x12
    cmp x9, x10
    b.lo 2b
    ic iallu
    dsb sy
    isb
    orr x9, x0, #0x1000
    msr sctlr_el3, x9
    isb
    ret
3:  mov x0, #0
    ret
.size icache_window_open, .-icache_window_open

/* x0 = value from icache_window_open. Restores exactly that SCTLR_EL3. */
.type icache_window_close,%function
icache_window_close:
    cbz x0, 1f
    msr sctlr_el3, x0
    isb
1:  ret
.size icache_window_close, .-icache_window_close
#endif

/* Bounded NOR observer: x0 source (4-aligned), x1 RAM (8-aligned),
 * w2 even word count, x3 CRC state. Caller checks FEAT_CRC32/range.
 * Both source operations retain the proven 32-bit width. CRC is published
 * only on success; an abort can leave only complete 8-byte destination pairs. */
#include "cpu_zr.h"
.section .text.probe_copy_crc32,"ax"
.global probe_copy_crc32, probe_fused_read0, probe_fused_read1, probe_fused_abort
.type probe_copy_crc32,%function
probe_copy_crc32:
    cbz w2, 2f
    ldr w4, [x3]
    dsb sy
#if ZR_SMP
    adrp x9, probe_fault_slots
    add x9, x9, :lo12:probe_fault_slots
    mrs x10, mpidr_el1
    and x10, x10, #3
    add x9, x9, x10, lsl #6
#else
    adrp x9, probe_fault
    add x9, x9, :lo12:probe_fault
#endif
    mov w10, #4
    str w10, [x9]
    dsb sy
probe_fused_read0:
    ldr w10, [x0]
probe_fused_read1:
    ldr w11, [x0, #4]
    crc32w w4, w4, w10
    crc32w w4, w4, w11
    orr x10, x10, x11, lsl #32
    str x10, [x1], #8
    add x0, x0, #8
    subs w2, w2, #2
    b.ne probe_fused_read0
    dsb sy
    str wzr, [x9]
    str w4, [x3]
2:  mov w0, #0
    ret
probe_fused_abort:
    dsb sy
    mov w0, #1
    ret
.size probe_copy_crc32, .-probe_copy_crc32

/* Register-resident SHA-256 block compression for D-cache-off AArch64.
 * x0 = uint32_t state[8] (4-aligned), x1 = 4-aligned input blocks, x2 = block count.
 * Keeps all 8 state words (w5..w12) and all 16 schedule words (w13..w28) in GPRs
 * and materializes K[0..63] from I-cached immediates: 16 uncached DRAM ops per
 * 64-byte block instead of 384. General registers only, strict-aligned. */
.macro sha256_rnd a, b, c, d, e, f, g, h, wi, k
    ror  w4, \e, #6
    eor  w4, w4, \e, ror #11
    eor  w4, w4, \e, ror #25
    eor  w29, \f, \g
    and  w29, w29, \e
    eor  w29, w29, \g
    movz w3, #(\k & 0xffff)
    movk w3, #((\k >> 16) & 0xffff), lsl #16
    add  w3, w3, \wi
    add  w3, w3, \h
    add  w3, w3, w4
    add  w3, w3, w29
    add  \d, \d, w3
    ror  w4, \a, #2
    eor  w4, w4, \a, ror #13
    eor  w4, w4, \a, ror #22
    orr  w29, \a, \b
    and  w30, \a, \b
    and  w29, w29, \c
    orr  w29, w29, w30
    add  \h, w3, w4
    add  \h, \h, w29
.endm

.macro sha256_sched_rnd a, b, c, d, e, f, g, h, w0, w1, w9, w14, k
    ror  w3, \w1, #7
    eor  w3, w3, \w1, ror #18
    eor  w3, w3, \w1, lsr #3
    ror  w4, \w14, #17
    eor  w4, w4, \w14, ror #19
    eor  w4, w4, \w14, lsr #10
    add  \w0, \w0, \w9
    add  \w0, \w0, w3
    add  \w0, \w0, w4
    sha256_rnd \a, \b, \c, \d, \e, \f, \g, \h, \w0, \k
.endm

.section .text.sha256_blocks_aarch64,"ax"
.global sha256_blocks_aarch64
.type sha256_blocks_aarch64,%function
sha256_blocks_aarch64:
    cbz  x2, 2f
    stp  x19, x20, [sp, #-96]!
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    stp  x25, x26, [sp, #48]
    stp  x27, x28, [sp, #64]
    stp  x29, x30, [sp, #80]
    ldp  w5,  w6,  [x0, #0]
    ldp  w7,  w8,  [x0, #8]
    ldp  w9,  w10, [x0, #16]
    ldp  w11, w12, [x0, #24]
1:
    ldp  w13, w14, [x1, #0]
    ldp  w15, w16, [x1, #8]
    ldp  w17, w18, [x1, #16]
    ldp  w19, w20, [x1, #24]
    ldp  w21, w22, [x1, #32]
    ldp  w23, w24, [x1, #40]
    ldp  w25, w26, [x1, #48]
    ldp  w27, w28, [x1, #56]
    add  x1, x1, #64
    rev  w13, w13
    rev  w14, w14
    rev  w15, w15
    rev  w16, w16
    rev  w17, w17
    rev  w18, w18
    rev  w19, w19
    rev  w20, w20
    rev  w21, w21
    rev  w22, w22
    rev  w23, w23
    rev  w24, w24
    rev  w25, w25
    rev  w26, w26
    rev  w27, w27
    rev  w28, w28

    sha256_rnd w5,  w6,  w7,  w8,  w9,  w10, w11, w12, w13, 0x428a2f98
    sha256_rnd w12, w5,  w6,  w7,  w8,  w9,  w10, w11, w14, 0x71374491
    sha256_rnd w11, w12, w5,  w6,  w7,  w8,  w9,  w10, w15, 0xb5c0fbcf
    sha256_rnd w10, w11, w12, w5,  w6,  w7,  w8,  w9,  w16, 0xe9b5dba5
    sha256_rnd w9,  w10, w11, w12, w5,  w6,  w7,  w8,  w17, 0x3956c25b
    sha256_rnd w8,  w9,  w10, w11, w12, w5,  w6,  w7,  w18, 0x59f111f1
    sha256_rnd w7,  w8,  w9,  w10, w11, w12, w5,  w6,  w19, 0x923f82a4
    sha256_rnd w6,  w7,  w8,  w9,  w10, w11, w12, w5,  w20, 0xab1c5ed5
    sha256_rnd w5,  w6,  w7,  w8,  w9,  w10, w11, w12, w21, 0xd807aa98
    sha256_rnd w12, w5,  w6,  w7,  w8,  w9,  w10, w11, w22, 0x12835b01
    sha256_rnd w11, w12, w5,  w6,  w7,  w8,  w9,  w10, w23, 0x243185be
    sha256_rnd w10, w11, w12, w5,  w6,  w7,  w8,  w9,  w24, 0x550c7dc3
    sha256_rnd w9,  w10, w11, w12, w5,  w6,  w7,  w8,  w25, 0x72be5d74
    sha256_rnd w8,  w9,  w10, w11, w12, w5,  w6,  w7,  w26, 0x80deb1fe
    sha256_rnd w7,  w8,  w9,  w10, w11, w12, w5,  w6,  w27, 0x9bdc06a7
    sha256_rnd w6,  w7,  w8,  w9,  w10, w11, w12, w5,  w28, 0xc19bf174

    sha256_sched_rnd w5,  w6,  w7,  w8,  w9,  w10, w11, w12, w13, w14, w22, w27, 0xe49b69c1
    sha256_sched_rnd w12, w5,  w6,  w7,  w8,  w9,  w10, w11, w14, w15, w23, w28, 0xefbe4786
    sha256_sched_rnd w11, w12, w5,  w6,  w7,  w8,  w9,  w10, w15, w16, w24, w13, 0x0fc19dc6
    sha256_sched_rnd w10, w11, w12, w5,  w6,  w7,  w8,  w9,  w16, w17, w25, w14, 0x240ca1cc
    sha256_sched_rnd w9,  w10, w11, w12, w5,  w6,  w7,  w8,  w17, w18, w26, w15, 0x2de92c6f
    sha256_sched_rnd w8,  w9,  w10, w11, w12, w5,  w6,  w7,  w18, w19, w27, w16, 0x4a7484aa
    sha256_sched_rnd w7,  w8,  w9,  w10, w11, w12, w5,  w6,  w19, w20, w28, w17, 0x5cb0a9dc
    sha256_sched_rnd w6,  w7,  w8,  w9,  w10, w11, w12, w5,  w20, w21, w13, w18, 0x76f988da
    sha256_sched_rnd w5,  w6,  w7,  w8,  w9,  w10, w11, w12, w21, w22, w14, w19, 0x983e5152
    sha256_sched_rnd w12, w5,  w6,  w7,  w8,  w9,  w10, w11, w22, w23, w15, w20, 0xa831c66d
    sha256_sched_rnd w11, w12, w5,  w6,  w7,  w8,  w9,  w10, w23, w24, w16, w21, 0xb00327c8
    sha256_sched_rnd w10, w11, w12, w5,  w6,  w7,  w8,  w9,  w24, w25, w17, w22, 0xbf597fc7
    sha256_sched_rnd w9,  w10, w11, w12, w5,  w6,  w7,  w8,  w25, w26, w18, w23, 0xc6e00bf3
    sha256_sched_rnd w8,  w9,  w10, w11, w12, w5,  w6,  w7,  w26, w27, w19, w24, 0xd5a79147
    sha256_sched_rnd w7,  w8,  w9,  w10, w11, w12, w5,  w6,  w27, w28, w20, w25, 0x06ca6351
    sha256_sched_rnd w6,  w7,  w8,  w9,  w10, w11, w12, w5,  w28, w13, w21, w26, 0x14292967

    sha256_sched_rnd w5,  w6,  w7,  w8,  w9,  w10, w11, w12, w13, w14, w22, w27, 0x27b70a85
    sha256_sched_rnd w12, w5,  w6,  w7,  w8,  w9,  w10, w11, w14, w15, w23, w28, 0x2e1b2138
    sha256_sched_rnd w11, w12, w5,  w6,  w7,  w8,  w9,  w10, w15, w16, w24, w13, 0x4d2c6dfc
    sha256_sched_rnd w10, w11, w12, w5,  w6,  w7,  w8,  w9,  w16, w17, w25, w14, 0x53380d13
    sha256_sched_rnd w9,  w10, w11, w12, w5,  w6,  w7,  w8,  w17, w18, w26, w15, 0x650a7354
    sha256_sched_rnd w8,  w9,  w10, w11, w12, w5,  w6,  w7,  w18, w19, w27, w16, 0x766a0abb
    sha256_sched_rnd w7,  w8,  w9,  w10, w11, w12, w5,  w6,  w19, w20, w28, w17, 0x81c2c92e
    sha256_sched_rnd w6,  w7,  w8,  w9,  w10, w11, w12, w5,  w20, w21, w13, w18, 0x92722c85
    sha256_sched_rnd w5,  w6,  w7,  w8,  w9,  w10, w11, w12, w21, w22, w14, w19, 0xa2bfe8a1
    sha256_sched_rnd w12, w5,  w6,  w7,  w8,  w9,  w10, w11, w22, w23, w15, w20, 0xa81a664b
    sha256_sched_rnd w11, w12, w5,  w6,  w7,  w8,  w9,  w10, w23, w24, w16, w21, 0xc24b8b70
    sha256_sched_rnd w10, w11, w12, w5,  w6,  w7,  w8,  w9,  w24, w25, w17, w22, 0xc76c51a3
    sha256_sched_rnd w9,  w10, w11, w12, w5,  w6,  w7,  w8,  w25, w26, w18, w23, 0xd192e819
    sha256_sched_rnd w8,  w9,  w10, w11, w12, w5,  w6,  w7,  w26, w27, w19, w24, 0xd6990624
    sha256_sched_rnd w7,  w8,  w9,  w10, w11, w12, w5,  w6,  w27, w28, w20, w25, 0xf40e3585
    sha256_sched_rnd w6,  w7,  w8,  w9,  w10, w11, w12, w5,  w28, w13, w21, w26, 0x106aa070

    sha256_sched_rnd w5,  w6,  w7,  w8,  w9,  w10, w11, w12, w13, w14, w22, w27, 0x19a4c116
    sha256_sched_rnd w12, w5,  w6,  w7,  w8,  w9,  w10, w11, w14, w15, w23, w28, 0x1e376c08
    sha256_sched_rnd w11, w12, w5,  w6,  w7,  w8,  w9,  w10, w15, w16, w24, w13, 0x2748774c
    sha256_sched_rnd w10, w11, w12, w5,  w6,  w7,  w8,  w9,  w16, w17, w25, w14, 0x34b0bcb5
    sha256_sched_rnd w9,  w10, w11, w12, w5,  w6,  w7,  w8,  w17, w18, w26, w15, 0x391c0cb3
    sha256_sched_rnd w8,  w9,  w10, w11, w12, w5,  w6,  w7,  w18, w19, w27, w16, 0x4ed8aa4a
    sha256_sched_rnd w7,  w8,  w9,  w10, w11, w12, w5,  w6,  w19, w20, w28, w17, 0x5b9cca4f
    sha256_sched_rnd w6,  w7,  w8,  w9,  w10, w11, w12, w5,  w20, w21, w13, w18, 0x682e6ff3
    sha256_sched_rnd w5,  w6,  w7,  w8,  w9,  w10, w11, w12, w21, w22, w14, w19, 0x748f82ee
    sha256_sched_rnd w12, w5,  w6,  w7,  w8,  w9,  w10, w11, w22, w23, w15, w20, 0x78a5636f
    sha256_sched_rnd w11, w12, w5,  w6,  w7,  w8,  w9,  w10, w23, w24, w16, w21, 0x84c87814
    sha256_sched_rnd w10, w11, w12, w5,  w6,  w7,  w8,  w9,  w24, w25, w17, w22, 0x8cc70208
    sha256_sched_rnd w9,  w10, w11, w12, w5,  w6,  w7,  w8,  w25, w26, w18, w23, 0x90befffa
    sha256_sched_rnd w8,  w9,  w10, w11, w12, w5,  w6,  w7,  w26, w27, w19, w24, 0xa4506ceb
    sha256_sched_rnd w7,  w8,  w9,  w10, w11, w12, w5,  w6,  w27, w28, w20, w25, 0xbef9a3f7
    sha256_sched_rnd w6,  w7,  w8,  w9,  w10, w11, w12, w5,  w28, w13, w21, w26, 0xc67178f2

    ldp  w3,  w4,  [x0, #0]
    add  w5,  w5,  w3
    add  w6,  w6,  w4
    stp  w5,  w6,  [x0, #0]
    ldp  w3,  w4,  [x0, #8]
    add  w7,  w7,  w3
    add  w8,  w8,  w4
    stp  w7,  w8,  [x0, #8]
    ldp  w3,  w4,  [x0, #16]
    add  w9,  w9,  w3
    add  w10, w10, w4
    stp  w9,  w10, [x0, #16]
    ldp  w3,  w4,  [x0, #24]
    add  w11, w11, w3
    add  w12, w12, w4
    stp  w11, w12, [x0, #24]
    subs x2,  x2,  #1
    b.ne 1b

    ldp  x29, x30, [sp, #80]
    ldp  x27, x28, [sp, #64]
    ldp  x25, x26, [sp, #48]
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp], #96
2:  ret
.size sha256_blocks_aarch64, .-sha256_blocks_aarch64
.section .note.GNU-stack,"",%progbits

#include "model_profile.h"
#if SAPP_ZR_POWEROFF
/* ZR and Z8 loaders F+0x9360c..0x93630. GPIO writes use mask in
 * bits 31:16. AP22.0 must go low before we release AP3.11. */
.section .text.zr_loader_power_exit,"ax"
.balign 4
.global zr_loader_power_exit
.type zr_loader_power_exit,%function
zr_loader_power_exit:
    movz w8, #0x100c
    movk w8, #0x0d15, lsl #16
    orr w9, wzr, #0x40000000
    str w9, [x8, #0x18]      /* lamp9.14 low */
1:  ldr w9, [x8, #0x4c]      /* AP22.0 */
    tbnz w9, #0, 1b
    orr w9, wzr, #0x08000000
    str w9, [x8]             /* AP3.11 low */
2:  b 2b
.size zr_loader_power_exit, .-zr_loader_power_exit
#endif
