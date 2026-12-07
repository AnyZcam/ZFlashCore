#include "platform.h"
#include "model_profile.h"
#ifdef PAYLOAD_MILESTONE_N
#include "whiteboard.h"
#include "nand.h"
#include "probe.h"
/* Before nand_cold_init or any NF transaction: prove each CPU word can hold
 * a distinct pattern. Separate write/read passes detect intra-arena aliasing.
 * Scalar abort guards are installed first. The next cold init clears all
 * patterns. This checks CPU access only, never NF DMA or physical ownership. */
unsigned platform_nand_arena_probe(void) {
    if (!probe_ready) return 1;
    for (uint64_t p=NAND_BASE;p<NAND_END;p+=4) {
        probe_reset();
        if (probe_store32(p,0xa5c30000u^(uint32_t)(p-NAND_BASE))) return 2;
    }
    for (uint64_t p=NAND_BASE;p<NAND_END;p+=4) {
        uint32_t value;
        probe_reset();
        if (probe_load32(p,&value)) return 3;
        if (value!=(0xa5c30000u^(uint32_t)(p-NAND_BASE))) return 4;
    }
    return 0;
}
#endif
#define LED (*(volatile uint32_t *)(uintptr_t)0x0d151024)
/* rev16b: nominal 2 ms / 1M iterations from the observed 1.3..3 ms range.
 * CNTPCT is frozen: retain the exact instruction-counted loop. Durations are
 * estimates until measured on the target, not a calibrated wall clock.
 * pulse() already includes OFF; add only the remainder for a 500 ms group gap.
 * Per-model profiles may predefine these for slower service clocks. */
#ifndef DOT_ON_ITERS
#define DOT_ON_ITERS       125000000u /* ~250 ms */
#endif
#ifndef PULSE_OFF_ITERS
#define PULSE_OFF_ITERS     87500000u /* ~175 ms */
#endif
#ifndef LONG_ON_ITERS
#define LONG_ON_ITERS      500000000u /* ~1 s */
#endif
#ifndef GROUP_EXTRA_ITERS
#define GROUP_EXTRA_ITERS  162500000u /* ~325 ms + the existing 175 ms OFF */
#endif
static void delay(unsigned n) { while (n--) __asm__ volatile("" ::: "memory"); }
/* Same delay loop as A. ZR uses 3 iterations/requested us (~1.27us of loop
 * work at the reported 2.36M/s); Z6III retains 1000. No counter assumptions.
 * Instruction/MMIO overhead is additional; a different cache/clock state
 * invalidates the estimate. Chunking bounds multiplication and B.5 LED
 * service latency in polling waits without changing protocol delay floors. */
#ifdef PAYLOAD_MILESTONE_C
uint64_t platform_ticks(void) {
    uint64_t ticks; __asm__ volatile("isb; mrs %0, cntpct_el0" : "=r"(ticks)); return ticks;
}
/* Keep storage deadlines on the real counter. Only the console may use the
 * model's counted-delay fallback after boot has published a failed attach. */
#ifdef PAYLOAD_MILESTONE_N
static uint64_t console_ticks;
#endif
uint64_t platform_console_ticks(void) {
#ifdef PAYLOAD_MILESTONE_N
    if (console_ticks) return console_ticks;
#endif
    return platform_ticks();
}
void platform_delay_us(unsigned us) {
    while (us) {
        unsigned part=us>1000 ? 1000 : us;
        uint64_t ticks=(uint64_t)part*PAYLOAD_COUNTER_TICKS_US;
#ifdef PAYLOAD_MILESTONE_N
        if (!console_ticks) {
#endif
            uint64_t begin=platform_ticks();
            unsigned cap=65536;
            while (platform_ticks()-begin < ticks) {
                if (--cap) continue;
#ifdef PAYLOAD_MILESTONE_N
                if (whiteboard_get()->info.boot_mount==WB_FAILED) {
                    console_ticks=begin ? begin : 1;
                    break;
                }
#endif
                platform_failure(30);
            }
#ifdef PAYLOAD_MILESTONE_N
        }
        if (console_ticks) {
            delay(part*PLATFORM_DELAY_ITERS_PER_US);
            console_ticks+=ticks;
        }
#endif
        platform_delay_progress(part);
        us-=part;
    }
}
#else
void platform_delay_us(unsigned us) {
    while (us >= 1000) {
        delay(1000u * PLATFORM_DELAY_ITERS_PER_US);
#ifdef PAYLOAD_MILESTONE_B5
        platform_delay_progress(1000);
#endif
        us -= 1000;
    }
    if (us) {
        delay(us * PLATFORM_DELAY_ITERS_PER_US);
#ifdef PAYLOAD_MILESTONE_B5
        platform_delay_progress(us);
#endif
    }
}
#endif
void platform_led_set(unsigned on) { LED = on ? 0x40004000u : 0x40000000u; }
static void pulse(unsigned on) {
    LED = 0x40004000u; delay(on);
    LED = 0x40000000u; delay(PULSE_OFF_ITERS);
}
void platform_dots(unsigned count) {
#ifdef PAYLOAD_MILESTONE_C
    while (count--) { platform_led_set(1); platform_delay_us(250000);
        platform_led_set(0); platform_delay_us(175000); }
    platform_delay_us(325000);
#else
    while (count--) pulse(DOT_ON_ITERS);
    delay(GROUP_EXTRA_ITERS);
#endif
}
_Noreturn void platform_success(void) { for (;;) platform_dots(5); }
_Noreturn void platform_failure(unsigned stage) {
    for (;;) { pulse(LONG_ON_ITERS); delay(GROUP_EXTRA_ITERS);
#ifdef PAYLOAD_MILESTONE_C
        for (unsigned i=0;i<stage;++i) pulse(DOT_ON_ITERS);
        delay(GROUP_EXTRA_ITERS);
#else
        platform_dots(stage);
#endif
    }
}
