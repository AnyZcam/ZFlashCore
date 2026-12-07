#ifndef PAYLOAD_ICACHE_H
#define PAYLOAD_ICACHE_H
#include <stdint.h>
/* Scoped instruction-cache window for ZR/Z8, whose bring-up leaves
 * SCTLR_EL3.I clear and whose bounded waits are counted at that rate.
 *
 *     uint64_t window=icache_window_open();
 *     ... one hot kernel: straight-line calls, no service, no wait ...
 *     icache_window_close(window);
 *
 * Between the two calls there must be NO USB service (usb_pump, cdc_service,
 * shell_storage_poll), NVMe or FatFs call, platform_delay_us or other counted
 * wait, vector installation, endpoint/TRB work or flash program/erase, and
 * every exit path must reach the close. The implementation and the exact
 * sequence are in cpu_fast.S; out/DESIGN.md lists the five windows and the
 * bounds that were audited against them.
 *
 * open returns 0 and changes nothing when the boot did not prove the probe
 * context, when M or C is set, or when I is already set (a nested window).
 * close(0) is a no-op, so SCTLR_EL3 is written only by a matched pair.
 * Z6III (bring-up already enabled the I-cache) and the native test build
 * compile both calls away. -DPAYLOAD_NO_ICACHE_WINDOW does the same on ZR/Z8. */
#if defined(PAYLOAD_MILESTONE_C) && defined(__aarch64__) && !defined(USB_HOST_TEST) && !defined(PAYLOAD_NO_ICACHE_WINDOW)
uint64_t icache_window_open(void);
void icache_window_close(uint64_t saved);
#else
static inline uint64_t icache_window_open(void) { return 0; }
static inline void icache_window_close(uint64_t saved) { (void)saved; }
#endif
#endif
