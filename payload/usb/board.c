/* Original implementation of the MAIN replay contract (2026-11-06).
 * FACT labels mean firmware-derived, never hardware-qualified in this build.
 */
#include "internal.h"

#if defined(PAYLOAD_MODEL_Z9) && !defined(USB_HOST_TEST)
/* Z9 single USB-C port routes USB 2.0 D+/D- through a PI3USB9201-class BC1.2
 * switch at 7-bit I2C addr 0x5f on Cadence I2C2 (0x0e005800). Reproduces Z9
 * MAIN 0x40316064..0x4031743c (bounce-safe cold attach, >=475 ms settle, CC
 * orientation on 0x0d151058 bit 7 -> TCA portparam) with pure-RAM telemetry. */
#define Z9_I2C2_BASE  0x0e005800u
#define Z9_BC12_ADDR  0x5fu
#define Z9_GPIO_BANK8 0x0d151020u /* bit0 = 0x6d (out), bit1 = 0x6e (INTB in) */
#define Z9_VBUS_GPIO  0x0d151038u /* SoC GPIO 0xc8 (bank 14 bit 10 = VBUS) */
#define Z9_VBUS_BIT   0x00000400u

enum {
    Z9_I2C_ACK = 1u,
    Z9_I2C_NACK = 2u,
    Z9_I2C_ERR = 3u,
    Z9_I2C_TIMEOUT = 4u,
    Z9_I2C_BUSY = 5u,
};

volatile struct z9_usb_bisect_diag z9_bisect_diag;
volatile uint8_t z9_bisect_fail_stage;
volatile uint8_t z9_bisect_fail_code;
static uint64_t z9_cc_t0;
static unsigned z9_attach_prepared;

unsigned z9_vbus_present(void) {
    return (*(volatile uint32_t *)Z9_VBUS_GPIO & Z9_VBUS_BIT) != 0u;
}

static unsigned z9_i2c2_tx2(uint8_t reg, uint8_t val, uint32_t *cr_out,
                            uint32_t *s_out, uint32_t *q_out) {
    const uintptr_t b = Z9_I2C2_BASE;
    usb_write(b + 0x28, 0x2ffu);
    usb_write(b + 0x18, 0x0au);
    usb_write(b + 0x1c, 0x1fu);
    usb_write(b + 0x00, 0x0b26u);
    usb_barrier();
    uint32_t c = usb_read(b + 0x00), s = usb_read(b + 0x04);
    if (cr_out) *cr_out = c;
    if (s_out) *s_out = s;
    if (!(c & 0x10u) && (s & 0x100u)) return Z9_I2C_BUSY;
    usb_write(b + 0x00, usb_read(b + 0x00) | 0x40u); /* FIFO clear */
    usb_write(b + 0x00, usb_read(b + 0x00) & ~1u);   /* TX direction */
    usb_write(b + 0x0c, reg);
    usb_write(b + 0x0c, val);
    c = usb_read(b + 0x00) | 0x10u;                  /* hold */
    usb_write(b + 0x10, usb_read(b + 0x10));         /* W1C pending */
    usb_write(b + 0x00, c | 0x08u);                  /* start */
    usb_write(b + 0x24, 0x2e7u);                     /* unmask status bits */
    usb_write(b + 0x08, Z9_BC12_ADDR);               /* 7-bit addr triggers TX */
    usb_barrier();
    for (unsigned i = 0; i < 2000u; ++i) {
        uint32_t q = usb_read(b + 0x10);
        usb_write(b + 0x10, q);
        uint32_t eff = q & ~usb_read(b + 0x20);
        if (eff >= 4u) {
            if (q_out) *q_out = eff;
            usb_write(b + 0x28, 0x2ffu);
            usb_write(b + 0x00, (usb_read(b + 0x00) & ~0x10u) | 0x40u);
            usb_barrier();
            return (eff & 4u) ? Z9_I2C_NACK : Z9_I2C_ERR;
        }
        if (!(eff & 3u)) { usb_delay(10); continue; }
        uint32_t entry_c = usb_read(b + 0x00);
        if (eff & 1u) {
            if (q_out) *q_out = eff;
            usb_write(b + 0x28, 0x2ffu);
            usb_write(b + 0x00, entry_c & ~0x10u);
            usb_barrier();
            return Z9_I2C_ACK;
        }
        usb_write(b + 0x00, usb_read(b + 0x00) & ~0x10u);
        usb_delay(10);
    }
    if (q_out) *q_out = 0u;
    usb_write(b + 0x28, 0x2ffu);
    usb_write(b + 0x00, (usb_read(b + 0x00) & ~0x10u) | 0x40u);
    usb_write(b + 0x10, usb_read(b + 0x10));
    usb_barrier();
    return Z9_I2C_TIMEOUT;
}

/* Combined write(1B, retain=1) + read(1B, retain=0) per REPORT.txt §3 (Z9 0x403173c0). */
static unsigned z9_i2c2_read1(uint8_t reg, uint8_t *out) {
    const uintptr_t b = Z9_I2C2_BASE;
    usb_write(b + 0x28, 0x2ffu);
    usb_write(b + 0x18, 0x0au);
    usb_write(b + 0x1c, 0x1fu);
    usb_write(b + 0x00, 0x0b26u);
    usb_barrier();
    uint32_t c = usb_read(b + 0x00), s = usb_read(b + 0x04);
    if (!(c & 0x10u) && (s & 0x100u)) return Z9_I2C_BUSY;
    /* Phase 1: 1-byte register pointer TX with retain=1 (keep HOLD set). */
    usb_write(b + 0x00, usb_read(b + 0x00) | 0x40u);
    usb_write(b + 0x00, usb_read(b + 0x00) & ~1u);
    usb_write(b + 0x0c, reg);
    c = usb_read(b + 0x00) | 0x10u;
    usb_write(b + 0x10, usb_read(b + 0x10));
    usb_write(b + 0x00, c | 0x08u);
    usb_write(b + 0x24, 0x2e7u);
    usb_write(b + 0x08, Z9_BC12_ADDR);
    usb_barrier();
    unsigned tx_ok = 0u;
    for (unsigned i = 0; i < 2000u; ++i) {
        uint32_t q = usb_read(b + 0x10);
        usb_write(b + 0x10, q);
        uint32_t eff = q & ~usb_read(b + 0x20);
        if (eff >= 4u) {
            usb_write(b + 0x28, 0x2ffu);
            usb_write(b + 0x00, (usb_read(b + 0x00) & ~0x10u) | 0x40u);
            usb_barrier();
            return (eff & 4u) ? Z9_I2C_NACK : Z9_I2C_ERR;
        }
        if (eff & 1u) {
            usb_write(b + 0x28, 0x2ffu); /* retain=1: keep C.bit4 set */
            usb_barrier();
            tx_ok = 1u;
            break;
        }
        usb_delay(10);
    }
    if (!tx_ok) {
        usb_write(b + 0x28, 0x2ffu);
        usb_write(b + 0x00, (usb_read(b + 0x00) & ~0x10u) | 0x40u);
        usb_write(b + 0x10, usb_read(b + 0x10));
        usb_barrier();
        return Z9_I2C_TIMEOUT;
    }
    /* Phase 2: 1-byte RX with retain=0 (repeated start while HOLD=1). */
    usb_write(b + 0x00, usb_read(b + 0x00) | 0x40u);
    usb_write(b + 0x00, usb_read(b + 0x00) | 1u);    /* RX direction */
    usb_write(b + 0x14, 1u);                         /* transfer size = 1 */
    usb_write(b + 0x10, usb_read(b + 0x10));
    usb_write(b + 0x00, usb_read(b + 0x00) | 0x18u);
    usb_write(b + 0x24, 0x2e7u);
    usb_write(b + 0x08, Z9_BC12_ADDR);
    usb_barrier();
    for (unsigned i = 0; i < 2000u; ++i) {
        uint32_t q = usb_read(b + 0x10);
        usb_write(b + 0x10, q);
        uint32_t eff = q & ~usb_read(b + 0x20);
        if (eff >= 4u) {
            usb_write(b + 0x28, 0x2ffu);
            usb_write(b + 0x00, (usb_read(b + 0x00) & ~0x10u) | 0x40u);
            usb_barrier();
            return (eff & 4u) ? Z9_I2C_NACK : Z9_I2C_ERR;
        }
        if (!(eff & 3u)) { usb_delay(10); continue; }
        uint32_t entry_c = usb_read(b + 0x00);
        if (usb_read(b + 0x04) & 0x20u) {            /* S.bit5 = RXDV */
            *out = (uint8_t)(usb_read(b + 0x0c) & 0xffu);
            usb_write(b + 0x00, usb_read(b + 0x00) & ~0x08u);
            usb_write(b + 0x28, usb_read(b + 0x28) | 2u);
            usb_write(b + 0x28, 0x2ffu);
            usb_write(b + 0x00, entry_c & ~0x10u);
            usb_barrier();
            return Z9_I2C_ACK;
        }
        usb_delay(10);
    }
    usb_write(b + 0x28, 0x2ffu);
    usb_write(b + 0x00, (usb_read(b + 0x00) & ~0x10u) | 0x40u);
    usb_write(b + 0x10, usb_read(b + 0x10));
    usb_barrier();
    return Z9_I2C_TIMEOUT;
}

static void z9_bisect_commit(const uint8_t st[6]) {
    z9_bisect_fail_stage = 0u;
    z9_bisect_fail_code = 0u;
    for (unsigned i = 0; i < 6u; ++i) {
        z9_bisect_diag.stage[i] = st[i];
        if (!z9_bisect_fail_stage && st[i] > (i == 0u ? 2u : 1u)) {
            z9_bisect_fail_stage = (uint8_t)(i + 1u);
            z9_bisect_fail_code = st[i];
        }
    }
    z9_bisect_diag.fail_stage = z9_bisect_fail_stage;
    z9_bisect_diag.fail_code = z9_bisect_fail_code;
}

/* Bounce-safe PI3USB9201 cold-attach prepare called BEFORE usb_init() commits
 * to EXS/PHY/TCA/DWC3: returns 1 on Stage-D ACK (ready for usb_init), 0 if
 * VBUS dropped during POR settle or Stage-D retry (clean return to WAIT_VBUS),
 * or -1 if Stage D failed all 5 attempts under steady VBUS. */
int z9_usb_attach_prepare(void) {
    uint8_t st[6] = {0, 0, 0, 0, 0, 0};

    /* 20 ms post-debounce POR settle before touching I2C2/PI3USB9201. */
    usb_delay(20000u);
    if (!z9_vbus_present()) return 0;

    z9_bisect_diag.cc_pre = *(volatile uint32_t *)0x0d151058u;
#ifdef PAYLOAD_MILESTONE_C
    z9_cc_t0 = platform_console_ticks();
#endif

    /* Stage A: I2C clock gate 0x0d1520a4 = 2 (paired mask: bit0=0 running, 1 stopped). */
    uint32_t a0 = usb_read(0x0d1520a4u);
    usb_write(0x0d1520a4u, 2u);
    usb_barrier();
    uint32_t a1 = usb_read(0x0d1520a4u);
    z9_bisect_diag.clk_before = a0;
    z9_bisect_diag.clk_after = a1;
    st[0] = ((a0 & 1u) && !(a1 & 1u)) ? 1u
          : (!(a0 & 1u) && !(a1 & 1u)) ? 2u
          : ((a0 & 1u) && (a1 & 1u)) ? 3u : 4u;

    /* Stage B: Bank0 pinmux bits 5 & 4 -> I2C2 peripheral func 1. */
    usb_write(0x0d151200u, 0x00200020u);
    usb_write(0x0d151200u, 0x00100010u);
    usb_barrier();
    uint32_t pfr = usb_read(0x0d151200u);
    z9_bisect_diag.pfr_after = pfr;
    st[1] = ((pfr & 0x30u) == 0x30u) ? 1u
          : ((pfr & 0x30u) != 0u) ? 2u : 3u;

    /* Stage C: GPIO 0x6d pulse (HIGH 1 ms -> LOW 1 ms) + I2C2 CR readback on TX1. */
    usb_write(Z9_GPIO_BANK8, 0x00010001u); usb_barrier(); usb_delay(1000);
    uint32_t ghi = usb_read(Z9_GPIO_BANK8);
    usb_write(Z9_GPIO_BANK8, 0x00010000u); usb_barrier(); usb_delay(1000);
    uint32_t glo = usb_read(Z9_GPIO_BANK8);
    z9_bisect_diag.gpio_hi = ghi;
    z9_bisect_diag.gpio_lo = glo;

    /* Stage D: first I2C2 TX to 7-bit 0x5F: {0x00, 0x08} (Client BC1.2 mode),
     * retried up to 5x spaced 50 ms while VBUS stays HIGH. */
    uint32_t c0 = 0u, s0 = 0u, q0 = 0u;
    unsigned r1 = 0u;
    for (unsigned attempt = 0u; attempt < 5u; ++attempt) {
        if (!z9_vbus_present()) return 0;
#ifdef PAYLOAD_MILESTONE_C
        if (attempt > 0u) z9_cc_t0 = platform_console_ticks();
#endif
        r1 = z9_i2c2_tx2(0x00u, 0x08u, &c0, &s0, &q0);
        z9_bisect_diag.stage_d_tries = (uint8_t)(attempt + 1u);
        if (r1 == Z9_I2C_ACK) break;
        if (attempt + 1u < 5u) usb_delay(50000u);
    }
    z9_bisect_diag.i2c_cr_rb = c0;
    z9_bisect_diag.i2c_s_tx1 = s0;
    z9_bisect_diag.i2c_q_tx1 = q0;
    if (!(ghi & 1u)) st[2] = 4u;
    else if (glo & 1u) st[2] = 5u;
    else if ((c0 & 0xff9fu) == 0x0b06u) st[2] = 1u; /* bit5 SLVMON reads 0 in Master mode */
    else if (c0 == 0u) st[2] = 2u;
    else st[2] = 3u;
    st[3] = (uint8_t)r1;
    if (r1 != Z9_I2C_ACK) {
        if (!z9_vbus_present()) return 0;
        st[4] = 4u; st[5] = 5u;
        z9_bisect_commit(st);
        return -1;
    }
    usb_delay(100);

    /* Stage E: second I2C2 TX {0x01, 0x08} + GPIO 0x6e INTB poll (5x5 ms, cap 255). */
    unsigned r2 = z9_i2c2_tx2(0x01u, 0x08u, 0, 0, 0);
    uint32_t hist = 0u;
    unsigned polls = 0u;
    for (; polls < 255u; ++polls) {
        hist = (hist << 1) | ((usb_read(Z9_GPIO_BANK8) & 2u) == 0u ? 1u : 0u);
        if ((hist & 0x1fu) == 0x1fu) break;
        usb_delay(5000);
    }
    unsigned intb_ok = ((hist & 0x1fu) == 0x1fu);
    z9_bisect_diag.intb_polls = polls;
    st[4] = (r2 == Z9_I2C_ACK) ? (intb_ok ? 1u : 2u) : (intb_ok ? 3u : 4u);

    /* Cold-attach Z9 MAIN 0x403172e4 (0x403173c0..0x4031743c): if INTB polled
     * low, read PI3USB9201 reg 0x02 (CLIENT_STS) before {0x00, 0x0e} to clear
     * INTB and capture the BC1.2 port classification. */
    uint8_t cs = 0xffu;
    unsigned rcs = intb_ok ? z9_i2c2_read1(0x02u, &cs) : 0u;
    if (intb_ok) usb_delay(100);
    z9_bisect_diag.cs_status = rcs;
    z9_bisect_diag.cs_val = cs;
    z9_bisect_diag.gpio_post_cs = usb_read(Z9_GPIO_BANK8);

    /* Stage F: final {0x00, 0x0e} write + combined write-read verify of reg 0x00. */
    unsigned r3 = z9_i2c2_tx2(0x00u, 0x0eu, 0, 0, 0);
    usb_delay(100);
    uint8_t rb = 0xffu;
    unsigned rrb = (r3 == Z9_I2C_ACK) ? z9_i2c2_read1(0x00u, &rb) : 0u;
    z9_bisect_diag.rb_status = rrb;
    z9_bisect_diag.rb_val = rb;
    if (r3 != Z9_I2C_ACK) st[5] = 5u;
    else if (rrb == Z9_I2C_ACK && rb == 0x0eu) st[5] = 1u;
    else if (rrb == Z9_I2C_ACK && rb == 0x08u) st[5] = 2u;
    else if (rrb == Z9_I2C_ACK && rb == 0x00u) st[5] = 3u;
    else st[5] = 4u;

    z9_bisect_commit(st);
    z9_attach_prepared = 1u;
    return 1;
}
#endif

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
#if defined(PAYLOAD_MODEL_Z9) && !defined(USB_HOST_TEST)
    /* Match Z9 MAIN 0x40316064..0x403161bc: run PI3USB9201 cold attach FIRST
     * (normally via z9_usb_attach_prepare before usb_init), enforce >=475 ms
     * (0x1db) settle floor from entry, THEN sample GPIO 0x12d (0x0d151058
     * bit 7) for portparam = (bit7 == 0) before TCA programming. */
    if (!z9_attach_prepared) (void)z9_usb_attach_prepare();
    z9_attach_prepared = 0u;
#ifdef PAYLOAD_MILESTONE_C
    uint64_t elapsed_ms = (platform_console_ticks() - z9_cc_t0) / PAYLOAD_COUNTER_TICKS_MS;
    if (elapsed_ms < 475u) usb_delay((unsigned)(475u - elapsed_ms) * 1000u);
#else
    usb_delay(475000u);
#endif
    uint32_t cc_post = *(volatile uint32_t *)0x0d151058u;
    z9_bisect_diag.cc_post = cc_post;
    portparam = ((cc_post >> 7) & 1u) == 0u ? 1u : 0u;
    usb_diag.portparam = portparam;
#endif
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
#if defined(PAYLOAD_MODEL_Z9) && !defined(USB_HOST_TEST)
    {
        /* Retain pre-clear 0x17a40008 status (bit0=ACK, bit1=TIMEOUT) using the
         * same single read-then-write as usb_rmw(0x17a40008, ~0, 3). */
        uint32_t tca_raw = usb_read(0x17a40008);
        z9_bisect_diag.tca_sts_pre = tca_raw;
        usb_write(0x17a40008, tca_raw | 3u);
    }
#else
    usb_rmw(0x17a40008, 0xffffffff, 3); /* FACT ISR ack moved to poller. */
#endif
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
