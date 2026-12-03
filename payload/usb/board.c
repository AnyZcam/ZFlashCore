/* Original implementation of the MAIN replay contract (2026-11-06).
 * FACT labels mean firmware-derived, never hardware-qualified in this build.
 */
#include "internal.h"

static void prepare(void) {
    /* FACT rows21..25, repeated verbatim as26..30. */
    usb_write(0x17a00504, 0x00120030);
    usb_rmw(0x17a00500, 0xffffffff, 0x0e);
    usb_rmw(0x17a00500, 0xffffffff, 0x01);
    usb_rmw(0x17a00504, 0xffffffff, 0x03);
    usb_rmw(0x17a40010, 0xffffffff, 0x10);
    usb_barrier();
}

int usb_board_init(unsigned portparam) {
    usb_diag.row = 1;
    /* FACT: all four saved reads precede all four writes (rows1..8). */
    uint32_t a = usb_read(0x17a00010), b = usb_read(0x17a00014);
    uint32_t c = usb_read(0x17a00018), d = usb_read(0x17a0001c);
    usb_write(0x17a00010, a | 1);
    usb_write(0x17a00014, (b & 0xfffffcff) | 0x01000000);
    usb_write(0x17a00018, c | 1);
    usb_write(0x17a0001c, (d & 0xfffffcff) | 0x01000000);
    usb_barrier();
    usb_diag.row = 9;
    usb_rmw(0x17a00500, 0xfffffff0, 0);
    usb_write(0x17a00604, 0x00120030);
    usb_write(0x17a60020, 0x000fe188);
    usb_write(0x17a60028, 0x00086800);
    usb_write(0x17a60038, 0x04c6001a);
    usb_write(0x17a60018, 0x0000042b);
    usb_write(0x17a00500, 0x0000000f);
    usb_write(0x17a00600, 0x00000006);
    usb_rmw(0x17a00600, 0xffffffff, 1);
    usb_rmw(0x17a00604, 0xffffffff, 0x03000003);
    usb_rmw(0x17a60010, 0xffffffff, 0x0003c000);
    usb_barrier();

    /* INFERENCE: exclusively reserved arena; CPU reachability only, not DMA
     * proof. Clear after B and before E, as MAIN. No heap, no packed access. */
    for (unsigned i = 0; i < USB_ARENA_SIZE; i += 4096) {
        volatile uint32_t *p = (volatile uint32_t *)(usb.mem.cpu + i);
        *p = 0x55aa0000u | i; usb_barrier();
        if (*p != (0x55aa0000u | i)) return usb_fail(USB_E_MEMORY);
    }
    for (unsigned i = 0; i < USB_ARENA_SIZE; ++i) usb.mem.cpu[i] = 0;
    usb_barrier();
    usb_diag.row = 20;
    usb_write(0x0d1520ac, 0x2000); /* FACT paired-mask clock gate; NEVER RMW. */
    usb_barrier();
    usb_diag.row = 21; prepare();
    usb_diag.row = 26; prepare();

    /* INFERENCE: brief overrides transcript F's GIC writes. Read-only GIC:
     * reject active/edge-configured IRQ141, require peripheral ack alone to
     * deassert stale pending. No routing/enables/config/ICPENDR/IAR/EOI writes.
     * UNKNOWN: inherited GIC visibility/ownership/level behavior at EL3. */
    usb_diag.row = 31;
    if (usb_read(0x0d000310) & PHY_BIT) return usb_fail(USB_E_GIC_ACTIVE);
    if (usb_read(0x0d000c20) & 0x0c000000) return usb_fail(USB_E_GIC_ACTIVE);
    usb_diag.row = 38;
    usb_write(0x17a40024, 0x00016e36);
    usb_rmw(0x17a40010, 0xfffffffd, 0x11);
    usb_write(0x17a40040, 0x35);
    usb_write(0x17a40008, 0xffff);
    usb_barrier();
    usb_diag.row = 44;
    USB_TRY(usb_poll(PHY_PENDING, PHY_BIT, 0, 100, 1000, USB_E_PHY_STALE));
    usb_diag.row = 45;
    usb_rmw(0x17a40004, 0xffffffff, 3);
    usb_barrier(); usb_delay(10000); /* FACT >=10 ms phase-1 floor. */
    usb_diag.row = 47;
    usb_rmw(0x17a40008, 0xffffffff, 3);
    usb_barrier();
    usb_diag.row = 50;
    USB_TRY(usb_poll(PHY_PENDING, PHY_BIT, 0, 100, 1000, USB_E_PHY_STALE));
    usb_diag.row = 51;
    /* UNKNOWN electrical interpretation; explicit input, no auto retry. */
    usb_rmw(0x17a40014, 0xffffffe0, portparam == 0 ? 0x11 : 0x15);
    usb_barrier(); usb_delay(10000); /* FACT >=10 ms before completion. */
    usb_diag.row = 54;
    USB_TRY(usb_poll(PHY_PENDING, PHY_BIT, PHY_BIT, 990, 1000, USB_E_PHY_TIMEOUT));
    usb_diag.row = 55;
    usb_rmw(0x17a40008, 0xffffffff, 3); /* FACT ISR ack moved to poller. */
    usb_barrier();
    usb_diag.row = 58;
    return usb_poll(PHY_PENDING, PHY_BIT, 0, 100, 1000, USB_E_PHY_ACK);
}

int usb_core_reset(void) {
    usb_diag.row = 59;
    usb_rmw(0x17a20010, 0xfffc3fff, 0);
    usb_rmw(GCTL, 0xffffffff, 0x800);
    usb_barrier(); usb_delay(2000);
    usb_rmw(GCTL, 0xfffff7ff, 0);
    usb_barrier(); usb_delay(2000);
    usb_rmw(DCTL, 0x1fff1e00, 0x40000000);
    usb_barrier();
    usb_diag.row = 65;
    /* FACT 1ms BEFORE each read, <=1000 reads; INFERENCE fail on exhaustion. */
    USB_TRY(usb_poll(DCTL, 0x40000000, 0, 1000, 1000, USB_E_RESET));
    usb_write(GUCTL, 0x0a414802);
    usb_barrier();
    return 0;
}
