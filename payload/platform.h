#ifndef ZFLASH_PLATFORM_H
#define ZFLASH_PLATFORM_H
#include <stdint.h>
#include "model_profile.h"
void platform_dots(unsigned count);
void platform_delay_us(unsigned us);
#if defined(PAYLOAD_MILESTONE_B5) || defined(PAYLOAD_MILESTONE_C)
/* LED/accounting only; must not recursively delay, pump USB, or issue MMIO
 * other than the LED. Called after each <=1000us spin chunk. */
void platform_delay_progress(unsigned us);
#endif
#ifdef PAYLOAD_MILESTONE_C
uint64_t platform_ticks(void);
uint64_t platform_console_ticks(void);
#endif
#ifdef PAYLOAD_MILESTONE_N
unsigned platform_nand_arena_probe(void);
#endif
void platform_led_set(unsigned on);
#if SAPP_ZR_POWEROFF
/* Stock loader terminal GPIO sequence. Enter only after the poweroff FIN retires. */
_Noreturn void zr_loader_power_exit(void);
#endif
_Noreturn void platform_success(void);
_Noreturn void platform_failure(unsigned stage);
#endif
