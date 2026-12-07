/* Polled physical-input driver (buttons, command dials, joystick) over the
 * EX MCU synchronous serial link (S_tx=0x0e700000, S_rx=0x0e700100).
 * Spec: analysis/input-driver-20261114/REPORT.md (Q1-Q5 + JSON tables). */
#include "inp.h"
#include "probe.h"
#include "platform.h"
#include "model_profile.h"
#include <stddef.h>
#include <string.h>

#if (defined(PAYLOAD_MODEL_ZR) + defined(PAYLOAD_MODEL_Z8)) != 1
#error "inp.c requires exactly one of PAYLOAD_MODEL_ZR or PAYLOAD_MODEL_Z8"
#endif

/* GPIO bank 3 & bank 4 MMIO addresses (masked writes: mask[31:16] | val[15:0]).
 * SAFETY INVARIANT (REPORT.md Q4.4): PDR3 (0x0d15100c) is READ-ONLY here and
 * bank 3 pin 7 (held-chord reset gate -> EX PG12 -> SYSRESETREQ) is NEVER
 * write-enabled in DDR3 or touched in any register. */
#define INP_GPIO_PDR3       UINT64_C(0x0d15100c) /* read-only: 3.2 ready, 3.3 rx_rdy */
#define INP_GPIO_PDR4       UINT64_C(0x0d151010) /* 4.3 tx_ack (in), 4.7 rx_ack (out) */
#define INP_GPIO_DDR3       UINT64_C(0x0d15110c) /* 3.2=in, 3.3=in (mask 0x000c) */
#define INP_GPIO_DDR4       UINT64_C(0x0d151110) /* 4.7=out, 4.3=in (mask 0x0088) */
#define INP_GPIO_PFR4       UINT64_C(0x0d151210) /* 4.2,4.4,4.5=serial (mask 0x0034) */

#define INP_PDR3_TX_READY   (1u << 2) /* 3.2: EX SPI1 RX DMA armed / runtime up */
#define INP_PDR3_RX_READY   (1u << 3) /* 3.3: EX SPI4 TX frame queued */
#define INP_PDR4_TX_ACK     (1u << 3) /* 4.3: EX validated outbound frame */

#define INP_PDR4_ACK_LOW    0x00800000u /* 4.7 <- 0 */
#define INP_PDR4_ACK_HIGH   0x00800080u /* 4.7 <- 1 */
#define INP_DDR4_SETUP      0x00880080u /* 4.7=1 (out), 4.3=0 (in) */
#define INP_DDR3_SETUP      0x000c0000u /* 3.2=0 (in), 3.3=0 (in); 3.7 untouched */
#define INP_PFR4_SETUP      0x00340034u /* 4.2=1, 4.4=1, 4.5=1; 4.6 untouched */

_Static_assert((INP_DDR3_SETUP & (1u << (7 + 16))) == 0,
               "bank 3 pin 7 must never be write-enabled");
_Static_assert((INP_PFR4_SETUP & (1u << (6 + 16))) == 0,
               "bank 4 pin 6 PFR must remain untouched");

/* SoC synchronous serial channels (16-bit halfwords, nominal 20 MHz, PIO). */
#define INP_SER_TX_BASE     UINT64_C(0x0e700000) /* Ch0: AP -> EX */
#define INP_SER_RX_BASE     UINT64_C(0x0e700100) /* Ch1: EX -> AP */

#define INP_SER_TXD         0x00u
#define INP_SER_RXD         0x04u
#define INP_SER_DIV         0x08u
#define INP_SER_MODE        0x0cu
#define INP_SER_FRAME       0x10u
#define INP_SER_SR          0x14u
#define INP_SER_TIM0        0x18u
#define INP_SER_TIM1        0x1cu
#define INP_SER_IER         0x20u
#define INP_SER_CFG34       0x34u
#define INP_SER_CFG38       0x38u
#define INP_SER_CTRL        0x3cu
#define INP_SER_DEPTH       0x48u
#define INP_SER_WMARK       0x4cu
#define INP_SER_OPEN        0x60u
#define INP_SER_AUX64       0x64u

#define INP_SR_TX_OK_MASK   0x00000024u /* (+0x14 & 0x24) == 0x24 -> push TX hw */
#define INP_SR_RX_EMPTY     0x00000020u /* (+0x14 & 0x20) == 0    -> pop RX hw  */
#define INP_SR_ERR          0x00000100u /* bit 8 controller error */

#define INP_FRAME_BYTES     256u
#define INP_FRAME_HWORDS    128u
#define INP_FRAG_OFF        8u
#define INP_FRAG_CAP        240u
#define INP_C2S1_LEN        0x7cu

/* Bounded polling budgets (platform_delay_us is model-scaled in model_profile.h). */
#define INP_STOP_SLICES     2000u
#define INP_STOP_SLICE_US   5u
#define INP_XFER_IDLE_BATCH 16u
#define INP_XFER_SLICES     2000u
#define INP_XFER_SLICE_US   10u
#define INP_READY_SLICES    200u
#define INP_READY_SLICE_US  250u  /* 50 ms bounded 3.2 runtime-ready check */
#define INP_ACK_SLICES      1000u
#define INP_ACK_SLICE_US    100u  /* 100 ms bounded 4.3 TX-ACK check */
#define INP_HS_SLICES       1000u
#define INP_HS_SLICE_US     250u  /* 250 ms bounded 3.3 Opcode-2 reply wait */

#ifdef PAYLOAD_MODEL_Z8
#define INP_DIAL_COUNT      4u
#else
#define INP_DIAL_COUNT      2u
#endif

#define INP_REG_SNAPSHOT_N  21u

/* Exact 256-byte Class 1 / Opcode 1 cold-handshake packets (REPORT.md Q4.2,
 * cold-handshake.json). Additive byte sum over [0..255] & 0xff == 0xff. */
static const uint8_t k_op1_frame[INP_FRAME_BYTES] = {
#ifdef PAYLOAD_MODEL_ZR
    /* [0x00..0x07] Class=1, Ch=1, Len=0x001c */
    0x01, 0x01, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* [0x08..0x23] Opcode=1, Ver=2, "01.11.00", "ZR", tag=0x72 */
    0x01, 0x02, 0x00, 0x00,
    0x30, 0x31, 0x2e, 0x31, 0x31, 0x2e, 0x30, 0x30, 0x00, 0x00, 0x00, 0x00,
    0x5a, 0x52, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x72, 0x00, 0x00, 0x00,
    /* [0x24..0xfb] zero-filled by C static initializer; [0xfc..0xff] trailer */
    [0xfc] = 0x01, [0xfd] = 0x01, [0xfe] = 0x00, [0xff] = 0x3f
#else /* PAYLOAD_MODEL_Z8 */
    /* [0x00..0x07] Class=1, Ch=1, Len=0x001c */
    0x01, 0x01, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* [0x08..0x23] Opcode=1, Ver=2, "03.11.b0", "Z 8", tag=0x6c */
    0x01, 0x02, 0x00, 0x00,
    0x30, 0x33, 0x2e, 0x31, 0x31, 0x2e, 0x62, 0x30, 0x00, 0x00, 0x00, 0x00,
    0x5a, 0x20, 0x38, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x6c, 0x00, 0x00, 0x00,
    /* [0x24..0xfb] zero-filled by C static initializer; [0xfc..0xff] trailer */
    [0xfc] = 0x01, [0xfd] = 0x01, [0xfe] = 0x00, [0xff] = 0x0b
#endif
};

_Static_assert(sizeof(k_op1_frame) == INP_FRAME_BYTES, "Opcode-1 frame must be 256B");

/* Class 2 / Subtype 1 switch-bit converter table (zr-input-map.json: 87 rows,
 * z8-input-map.json: 83 rows). Non-zero frag[frag_off] sets (1u << bit_pos)
 * in sw[word_idx]. */
struct inp_sw_map {
    uint8_t frag_off;
    uint8_t word_idx;
    uint8_t bit_pos;
};

static const struct inp_sw_map k_sw_map[] = {
    { 0x04u, 0u,  9u }, /* SW0 0x00000200 ID_SW0_MAIN */
    { 0x05u, 0u,  8u }, /* SW0 0x00000100 ID_SW0_ILLUMINATE */
    { 0x07u, 0u, 31u }, /* SW0 0x80000000 ID_SW0_RELEASE_HALF */
    { 0x08u, 0u, 30u }, /* SW0 0x40000000 ID_SW0_RELEASE_ON */
    { 0x09u, 1u, 13u }, /* SW1 0x00002000 ID_SW1_MOVIE */
#ifdef PAYLOAD_MODEL_ZR
    { 0x0au, 0u, 16u }, /* SW0 0x00010000 ID_SW0_BLANK_0x00010000u (ZR power) */
#endif
    { 0x0eu, 0u, 11u }, /* SW0 0x00000800 ID_SW0_EXP_MODE */
    { 0x10u, 1u, 27u }, /* SW1 0x08000000 ID_SW1_RELEASE_MODE */
    { 0x14u, 1u, 26u }, /* SW1 0x04000000 ID_SW1_AE_MEASURE_MODE */
    { 0x15u, 0u, 10u }, /* SW0 0x00000400 ID_SW0_EXP_CORRECT */
    { 0x16u, 1u, 29u }, /* SW1 0x20000000 ID_SW1_ISO */
    { 0x18u, 1u, 28u }, /* SW1 0x10000000 ID_SW1_AF_MODE */
    { 0x1bu, 0u, 21u }, /* SW0 0x00200000 ID_SW0_AF_ON */
    { 0x1cu, 0u, 13u }, /* SW0 0x00002000 ID_SW0_AEAF_LOCK */
    { 0x1eu, 0u, 23u }, /* SW0 0x00800000 ID_SW0_BRACKET */
    { 0x1fu, 1u, 31u }, /* SW1 0x80000000 ID_SW1_QUALITY */
    { 0x20u, 1u, 30u }, /* SW1 0x40000000 ID_SW1_WB */
    { 0x22u, 0u,  7u }, /* SW0 0x00000080 ID_SW0_RIGHT */
    { 0x23u, 0u,  6u }, /* SW0 0x00000040 ID_SW0_LEFT */
    { 0x24u, 0u,  5u }, /* SW0 0x00000020 ID_SW0_UP */
    { 0x25u, 0u,  4u }, /* SW0 0x00000010 ID_SW0_DOWN */
    { 0x26u, 0u,  3u }, /* SW0 0x00000008 ID_SW0_RIGHT_UP */
    { 0x27u, 0u,  2u }, /* SW0 0x00000004 ID_SW0_RIGHT_DOWN */
    { 0x28u, 0u,  1u }, /* SW0 0x00000002 ID_SW0_LEFT_UP */
    { 0x29u, 0u,  0u }, /* SW0 0x00000001 ID_SW0_LEFT_DOWN */
    { 0x2au, 0u, 15u }, /* SW0 0x00008000 ID_SW0_CENTER */
    { 0x2bu, 2u,  7u }, /* SW2 0x00000080 ID_SW2_SS_RIGHT */
    { 0x2cu, 2u,  6u }, /* SW2 0x00000040 ID_SW2_SS_LEFT */
    { 0x2du, 2u,  5u }, /* SW2 0x00000020 ID_SW2_SS_UP */
    { 0x2eu, 2u,  4u }, /* SW2 0x00000010 ID_SW2_SS_DOWN */
    { 0x2fu, 2u,  3u }, /* SW2 0x00000008 ID_SW2_SS_RIGHT_UP */
    { 0x30u, 2u,  2u }, /* SW2 0x00000004 ID_SW2_SS_RIGHT_DOWN */
    { 0x31u, 2u,  1u }, /* SW2 0x00000002 ID_SW2_SS_LEFT_UP */
    { 0x32u, 2u,  0u }, /* SW2 0x00000001 ID_SW2_SS_LEFT_DOWN */
    { 0x33u, 2u, 15u }, /* SW2 0x00008000 ID_SW2_SS_CENTER */
    { 0x39u, 0u, 17u }, /* SW0 0x00020000 ID_SW0_F_MIN */
    { 0x3bu, 0u, 14u }, /* SW0 0x00004000 ID_SW0_FUNCTION (Fn1) */
    { 0x3cu, 2u, 14u }, /* SW2 0x00004000 ID_SW2_FN2 */
    { 0x3du, 2u, 13u }, /* SW2 0x00002000 ID_SW2_FN3 (ZR DISP/Fn3) */
    { 0x3eu, 2u, 12u }, /* SW2 0x00001000 ID_SW2_FN4 */
    { 0x41u, 0u, 22u }, /* SW0 0x00400000 ID_SW0_FLASH */
    { 0x43u, 1u, 15u }, /* SW1 0x00008000 ID_SW1_MENU (Z8 MENU; unpop on ZR) */
    { 0x44u, 1u,  1u }, /* SW1 0x00000002 ID_SW1_PLAY */
    { 0x45u, 1u, 14u }, /* SW1 0x00004000 ID_SW1_DELETE */
    { 0x46u, 1u,  6u }, /* SW1 0x00000040 ID_SW1_HELP */
    { 0x47u, 1u,  7u }, /* SW1 0x00000080 ID_SW1_INFO */
    { 0x48u, 1u, 10u }, /* SW1 0x00000400 ID_SW1_I (ZR Menu/i; Z8 i) */
    { 0x49u, 1u,  5u }, /* SW1 0x00000020 ID_SW1_PROTECT */
    { 0x4au, 1u,  0u }, /* SW1 0x00000001 ID_SW1_OK */
    { 0x4bu, 1u,  3u }, /* SW1 0x00000008 ID_SW1_ZOOM */
    { 0x4cu, 1u,  2u }, /* SW1 0x00000004 ID_SW1_THUMBNAIL */
    { 0x4du, 1u, 11u }, /* SW1 0x00000800 ID_SW1_PICTURE_CONTROL */
    { 0x4eu, 1u, 12u }, /* SW1 0x00001000 ID_SW1_BLANK_0x00001000u */
    { 0x50u, 2u, 23u }, /* SW2 0x00800000 ID_SW2_WIFI */
    { 0x51u, 2u, 22u }, /* SW2 0x00400000 ID_SW2_MAP */
    { 0x52u, 2u, 21u }, /* SW2 0x00200000 ID_SW2_ACTION */
    { 0x53u, 2u, 20u }, /* SW2 0x00100000 ID_SW2_DISP (Z8 DISP) */
    { 0x54u, 2u, 19u }, /* SW2 0x00080000 ID_SW2_FEATURE */
    { 0x55u, 2u, 18u }, /* SW2 0x00040000 ID_SW2_BLANK_0x00040000u (Z8 Focus) */
    { 0x58u, 1u,  4u }, /* SW1 0x00000010 ID_SW1_LIVEVIEW */
    { 0x5cu, 1u,  9u }, /* SW1 0x00000200 ID_SW1_BLANK_0x00000200u */
    { 0x5du, 0u, 29u }, /* SW0 0x20000000 ID_SW0_RELEASE_HALF_VPOS */
    { 0x5eu, 0u, 28u }, /* SW0 0x10000000 ID_SW0_RELEASE_ON_VPOS */
    { 0x61u, 1u, 23u }, /* SW1 0x00800000 ID_SW1_RIGHT_VPOS */
    { 0x62u, 1u, 22u }, /* SW1 0x00400000 ID_SW1_LEFT_VPOS */
    { 0x63u, 1u, 21u }, /* SW1 0x00200000 ID_SW1_UP_VPOS */
    { 0x64u, 1u, 20u }, /* SW1 0x00100000 ID_SW1_DOWN_VPOS */
    { 0x65u, 1u, 19u }, /* SW1 0x00080000 ID_SW1_RIGHT_UP_VPOS */
    { 0x66u, 1u, 18u }, /* SW1 0x00040000 ID_SW1_RIGHT_DOWN_VPOS */
    { 0x67u, 1u, 17u }, /* SW1 0x00020000 ID_SW1_LEFT_UP_VPOS */
    { 0x68u, 1u, 16u }, /* SW1 0x00010000 ID_SW1_LEFT_DOWN_VPOS */
    { 0x69u, 1u,  8u }, /* SW1 0x00000100 ID_SW1_CENTER_VPOS */
    { 0x6au, 0u, 20u }, /* SW0 0x00100000 ID_SW0_AF_ON_VPOS */
    { 0x6bu, 0u, 12u }, /* SW0 0x00001000 ID_SW0_AEAF_LOCK_VPOS */
    { 0x6cu, 1u, 25u }, /* SW1 0x02000000 ID_SW1_FUNCTION_VPOS */
    { 0x6du, 0u, 19u }, /* SW0 0x00080000 ID_SW0_BLANK_0x00080000u */
    { 0x6eu, 0u, 18u }, /* SW0 0x00040000 ID_SW0_BLANK_0x00040000u */
    { 0x6fu, 0u, 27u }, /* SW0 0x08000000 ID_SW0_RELEASE_HALF_10PIN */
    { 0x70u, 0u, 26u }, /* SW0 0x04000000 ID_SW0_RELEASE_ON_10PIN */
    { 0x71u, 1u, 24u }, /* SW1 0x01000000 ID_SW1_FUNCTION_10PIN */
    { 0x72u, 0u, 25u }, /* SW0 0x02000000 ID_SW0_BLANK_0x02000000u */
    { 0x73u, 0u, 24u }, /* SW0 0x01000000 ID_SW0_BLANK_0x01000000u */
    { 0x74u, 2u, 17u }, /* SW2 0x00020000 ID_SW2_BLANK_0x00020000u */
    { 0x76u, 2u, 31u }, /* SW2 0x80000000 ID_SW2_BLANK_0x80000000u */
#ifdef PAYLOAD_MODEL_ZR
    { 0x77u, 2u, 30u }, /* SW2 0x40000000 ID_SW2_BLANK_0x40000000u */
    { 0x78u, 2u, 29u }, /* SW2 0x20000000 ID_SW2_BLANK_0x20000000u */
    { 0x79u, 2u, 28u }, /* SW2 0x10000000 ID_SW2_BLANK_0x10000000u */
#endif
};

struct inp_saved_ser {
    uint32_t r08, r0c, r10, r18, r1c, r20, r34, r38, r3c, r4c, r60, r64;
    uint8_t open_dirty;
    uint8_t regs_dirty;
};

struct inp_saved_hw {
    uint32_t ddr3, pdr4, ddr4, pfr4;
    uint8_t pads_dirty;
    struct inp_saved_ser ch[2];
};

static struct {
    uint8_t initialized;
    int8_t last_err;
    uint8_t pv_lever;
    uint8_t zoom_lever;
    uint32_t rx_frames;
    uint32_t c2s1_frames;
    uint32_t sw[3];
    int8_t dial[4];
    uint32_t last_hdr;
} g_inp;

static int inp_rd32(uint64_t addr, uint32_t *val) {
    return probe_read32(addr, val) == PROBE_OK ? INP_OK : INP_E_BUS;
}

static int inp_wr32(uint64_t addr, uint32_t val) {
    return probe_write32(addr, val) == PROBE_OK ? INP_OK : INP_E_BUS;
}

static int inp_validate_apertures(void) {
    static const uint8_t ser_ro[] = {
        INP_SER_RXD, INP_SER_DIV, INP_SER_MODE, INP_SER_FRAME, INP_SER_SR,
        INP_SER_TIM0, INP_SER_TIM1, INP_SER_IER, INP_SER_CFG34, INP_SER_CFG38,
        INP_SER_CTRL, INP_SER_DEPTH, INP_SER_WMARK, INP_SER_OPEN, INP_SER_AUX64
    };
    static const uint8_t ser_rw[] = {
        INP_SER_TXD, INP_SER_DIV, INP_SER_MODE, INP_SER_FRAME,
        INP_SER_TIM0, INP_SER_TIM1, INP_SER_IER, INP_SER_CFG34, INP_SER_CFG38,
        INP_SER_CTRL, INP_SER_WMARK, INP_SER_OPEN, INP_SER_AUX64
    };
    static const uint64_t gpio_ro[] = {
        INP_GPIO_PDR3, INP_GPIO_PDR4, INP_GPIO_DDR3, INP_GPIO_DDR4, INP_GPIO_PFR4
    };
    static const uint64_t gpio_rw[] = {
        INP_GPIO_PDR4, INP_GPIO_DDR3, INP_GPIO_DDR4, INP_GPIO_PFR4
    };
    static const uint64_t bases[2] = { INP_SER_TX_BASE, INP_SER_RX_BASE };

    if (!probe_ready) return INP_E_BUS;
    for (unsigned i = 0; i < sizeof(gpio_ro) / sizeof(gpio_ro[0]); ++i)
        if (probe_check(gpio_ro[i], 4, 0) != PROBE_OK) return INP_E_BUS;
    for (unsigned i = 0; i < sizeof(gpio_rw) / sizeof(gpio_rw[0]); ++i)
        if (probe_check(gpio_rw[i], 4, 1) != PROBE_OK) return INP_E_BUS;
    for (unsigned c = 0; c < 2; ++c) {
        for (unsigned i = 0; i < sizeof(ser_ro); ++i)
            if (probe_check(bases[c] + ser_ro[i], 4, 0) != PROBE_OK) return INP_E_BUS;
        for (unsigned i = 0; i < sizeof(ser_rw); ++i)
            if (probe_check(bases[c] + ser_rw[i], 4, 1) != PROBE_OK) return INP_E_BUS;
    }
    return INP_OK;
}

static int inp_ser_stop(uint64_t base) {
    uint32_t v = 0;
    int r = inp_rd32(base + INP_SER_CTRL, &v);
    if (r) return r;
    r = inp_wr32(base + INP_SER_CTRL, v & ~1u);
    if (r) return r;
    for (unsigned i = 0; ; ++i) {
        r = inp_rd32(base + INP_SER_CTRL, &v);
        if (r) return r;
        if ((v & 1u) == 0) return INP_OK;
        if (i >= INP_STOP_SLICES) return INP_E_TIMEOUT;
        platform_delay_us(INP_STOP_SLICE_US);
    }
}

static void inp_restore_hw(const struct inp_saved_hw *orig) {
    static const uint64_t bases[2] = { INP_SER_TX_BASE, INP_SER_RX_BASE };
    for (unsigned c = 2; c > 0; --c) {
        unsigned idx = c - 1;
        uint64_t b = bases[idx];
        const struct inp_saved_ser *s = &orig->ch[idx];
        if (s->regs_dirty) {
            (void)inp_wr32(b + INP_SER_IER, 0u);
            (void)inp_ser_stop(b);
            (void)inp_wr32(b + INP_SER_MODE, s->r0c);
            (void)inp_wr32(b + INP_SER_FRAME, s->r10);
            (void)inp_wr32(b + INP_SER_DIV, s->r08);
            (void)inp_wr32(b + INP_SER_CFG38, s->r38);
            (void)inp_wr32(b + INP_SER_TIM0, s->r18);
            (void)inp_wr32(b + INP_SER_TIM1, s->r1c);
            (void)inp_wr32(b + INP_SER_CFG34, s->r34);
            (void)inp_wr32(b + INP_SER_WMARK, s->r4c);
            (void)inp_wr32(b + INP_SER_AUX64, s->r64);
            (void)inp_wr32(b + INP_SER_IER, s->r20);
            (void)inp_wr32(b + INP_SER_CTRL, s->r3c);
        }
        if (s->open_dirty)
            (void)inp_wr32(b + INP_SER_OPEN, s->r60);
    }
    if (orig->pads_dirty) {
        (void)inp_wr32(INP_GPIO_PFR4, 0x00340000u | (orig->pfr4 & 0x0034u));
        (void)inp_wr32(INP_GPIO_DDR4, 0x00880000u | (orig->ddr4 & 0x0088u));
        (void)inp_wr32(INP_GPIO_PDR4, 0x00800000u | (orig->pdr4 & 0x0080u));
        /* Restore only pins 3.2 and 3.3 in DDR3; never touch pin 3.7 or PDR3. */
        (void)inp_wr32(INP_GPIO_DDR3, 0x000c0000u | (orig->ddr3 & 0x000cu));
    }
}

static int inp_ser_setup(uint64_t base, struct inp_saved_ser *save) {
    uint32_t v48 = 0, depth = 0, thr = 0;
    int r = inp_wr32(base + INP_SER_OPEN, save->r60 & ~1u);
    if (r) return r;
    save->open_dirty = 1;

    if ((r = inp_rd32(base + INP_SER_DIV, &save->r08)) ||
        (r = inp_rd32(base + INP_SER_MODE, &save->r0c)) ||
        (r = inp_rd32(base + INP_SER_FRAME, &save->r10)) ||
        (r = inp_rd32(base + INP_SER_TIM0, &save->r18)) ||
        (r = inp_rd32(base + INP_SER_TIM1, &save->r1c)) ||
        (r = inp_rd32(base + INP_SER_IER, &save->r20)) ||
        (r = inp_rd32(base + INP_SER_CFG34, &save->r34)) ||
        (r = inp_rd32(base + INP_SER_CFG38, &save->r38)) ||
        (r = inp_rd32(base + INP_SER_CTRL, &save->r3c)) ||
        (r = inp_rd32(base + INP_SER_DEPTH, &v48)) ||
        (r = inp_rd32(base + INP_SER_WMARK, &save->r4c)) ||
        (r = inp_rd32(base + INP_SER_AUX64, &save->r64)))
        return r;
    save->regs_dirty = 1;

    if ((r = inp_wr32(base + INP_SER_IER, 0u)) ||
        (r = inp_ser_stop(base)) ||
        (r = inp_wr32(base + INP_SER_MODE, 0x0000002bu)) ||
        (r = inp_wr32(base + INP_SER_FRAME, 0x00000f00u)) ||
        (r = inp_wr32(base + INP_SER_DIV, (save->r08 & ~0xffu) | 0x01u)) ||
        (r = inp_wr32(base + INP_SER_CFG38, save->r38 & ~0xffu)) ||
        (r = inp_wr32(base + INP_SER_TIM0, 0u)) ||
        (r = inp_wr32(base + INP_SER_TIM1, 0u)) ||
        (r = inp_wr32(base + INP_SER_CFG34, (save->r34 & 0xff000000u) | 0x3cu)) ||
        (r = inp_wr32(base + INP_SER_CTRL, 0u)))
        return r;

    depth = v48 & 0x1ffu;
    thr = ((depth * 50u) / 100u) & 0xffu;
    return inp_wr32(base + INP_SER_WMARK, (thr << 8) | thr);
}

/* Stock HAL mode-0 polled-PIO 128-halfword transfer (MAIN 0x40e14b04 +
 * RX drain 0x40e1592c). Full-duplex master: always clocks 128 TX halfwords
 * and pops 128 RX halfwords so SCK completes cleanly before stopping +0x3c. */
static int inp_pio_xfer_128hw(uint64_t base, const uint8_t *tx, uint8_t *rx) {
    uint32_t v = 0, sr = 0;
    unsigned tx_idx = 0, rx_idx = 0, idle = 0, slices = 0;
    int r = inp_wr32(base + INP_SER_IER, 0u);
    if (r) return r;
    if ((r = inp_ser_stop(base))) return r;
    if ((r = inp_rd32(base + INP_SER_MODE, &v))) return r;
    if ((r = inp_wr32(base + INP_SER_MODE, v & ~0x400u))) return r;
    if ((r = inp_rd32(base + INP_SER_CTRL, &v))) return r;
    if ((r = inp_wr32(base + INP_SER_CTRL, v | 1u))) return r;

    while (tx_idx < INP_FRAME_HWORDS || rx_idx < INP_FRAME_HWORDS) {
        unsigned progressed = 0;
        r = inp_rd32(base + INP_SER_SR, &sr);
        if (r) goto cleanup;
        if (sr & INP_SR_ERR) { r = INP_E_BUS; goto cleanup; }

        if (tx_idx < INP_FRAME_HWORDS && (sr & INP_SR_TX_OK_MASK) == INP_SR_TX_OK_MASK) {
            uint32_t hw = tx ? ((uint32_t)tx[2u * tx_idx] |
                                ((uint32_t)tx[2u * tx_idx + 1u] << 8)) : 0u;
            r = inp_wr32(base + INP_SER_TXD, hw);
            if (r) goto cleanup;
            ++tx_idx;
            progressed = 1;
        }

        while (rx_idx < INP_FRAME_HWORDS) {
            r = inp_rd32(base + INP_SER_SR, &sr);
            if (r) goto cleanup;
            if (sr & INP_SR_ERR) { r = INP_E_BUS; goto cleanup; }
            if (sr & INP_SR_RX_EMPTY) break;
            r = inp_rd32(base + INP_SER_RXD, &v);
            if (r) goto cleanup;
            if (rx) {
                rx[2u * rx_idx] = (uint8_t)v;
                rx[2u * rx_idx + 1u] = (uint8_t)(v >> 8);
            }
            ++rx_idx;
            progressed = 1;
        }

        if (progressed) {
            idle = 0;
        } else if (++idle >= INP_XFER_IDLE_BATCH) {
            idle = 0;
            if (++slices > INP_XFER_SLICES) { r = INP_E_TIMEOUT; goto cleanup; }
            platform_delay_us(INP_XFER_SLICE_US);
        }
    }
    r = INP_OK;

cleanup:
    if (inp_rd32(base + INP_SER_AUX64, &v) == INP_OK)
        (void)inp_wr32(base + INP_SER_AUX64, v & ~1u);
    {
        int sr_stop = inp_ser_stop(base);
        if (r == INP_OK && sr_stop != INP_OK) r = sr_stop;
    }
    return r;
}

static int inp_wait_pin(uint64_t addr, uint32_t mask, unsigned max_slices,
                        unsigned slice_us, int timeout_code) {
    uint32_t v = 0;
    for (unsigned i = 0; ; ++i) {
        int r = inp_rd32(addr, &v);
        if (r) return r;
        if (v & mask) return INP_OK;
        if (i >= max_slices) return timeout_code;
        platform_delay_us(slice_us);
    }
}

/* Frame envelope & additive checksum check (MAIN 0x40e9aac4 / 0x40c93528). */
static int inp_frame_valid(const uint8_t *rx) {
    uint32_t sum = 0;
    uint16_t total_len = (uint16_t)rx[2] | ((uint16_t)rx[3] << 8);
    uint8_t frag_cnt = rx[0xfc];
    uint8_t frag_idx = rx[0xfd];
    if (rx[0] == 0 || frag_cnt == 0 || frag_idx == 0 || frag_idx > frag_cnt)
        return 0;
    if ((uint32_t)total_len > (uint32_t)frag_cnt * INP_FRAG_CAP)
        return 0;
    for (unsigned i = 0; i < INP_FRAME_BYTES; ++i)
        sum += rx[i];
    return (sum & 0xffu) == 0xffu;
}

static void inp_decode_if_c2s1(const uint8_t *rx) {
    uint16_t total_len = (uint16_t)rx[2] | ((uint16_t)rx[3] << 8);
    const uint8_t *frag = &rx[INP_FRAG_OFF];
    uint32_t sw[3] = { 0u, 0u, 0u };

    if (rx[0] != 2u || rx[0xfc] != 1u || rx[0xfd] != 1u ||
        total_len < INP_C2S1_LEN || frag[0] != 1u)
        return;

    for (unsigned i = 0; i < sizeof(k_sw_map) / sizeof(k_sw_map[0]); ++i) {
        if (frag[k_sw_map[i].frag_off] != 0u)
            sw[k_sw_map[i].word_idx] |= (1u << k_sw_map[i].bit_pos);
    }
    g_inp.sw[0] = sw[0];
    g_inp.sw[1] = sw[1];
    g_inp.sw[2] = sw[2];
    g_inp.dial[0] = (int8_t)frag[0x0bu];
    g_inp.dial[1] = (int8_t)frag[0x0cu];
#ifdef PAYLOAD_MODEL_Z8
    g_inp.dial[2] = (int8_t)frag[0x5fu];
    g_inp.dial[3] = (int8_t)frag[0x60u];
#endif
    g_inp.pv_lever = frag[0x57u];
#ifdef PAYLOAD_MODEL_ZR
    g_inp.zoom_lever = frag[0x12u];
#endif
    ++g_inp.c2s1_frames;
}

int inp_init(void) {
    struct inp_saved_hw orig;
    uint8_t rx[INP_FRAME_BYTES];
    uint32_t pdr3 = 0;
    int r;

    /* Twice-safe check: if already initialized, verify bus + 3.2 without
     * re-transmitting Opcode 1 or disturbing active switch state. */
    if (g_inp.initialized) {
        if (!probe_ready || inp_rd32(INP_GPIO_PDR3, &pdr3) != INP_OK) {
            g_inp.last_err = (int8_t)INP_E_BUS;
            return INP_E_BUS;
        }
        if ((pdr3 & INP_PDR3_TX_READY) == 0u) {
            g_inp.initialized = 0;
            g_inp.last_err = (int8_t)INP_E_PARKED;
            return INP_E_PARKED;
        }
        g_inp.last_err = INP_OK;
        return INP_OK;
    }

    /* Phase 1: validate all probe apertures and snapshot initial hardware
     * registers BEFORE issuing any MMIO write (Contract 6). */
    memset(&orig, 0, sizeof(orig));
    r = inp_validate_apertures();
    if (r) {
        g_inp.last_err = (int8_t)r;
        return r;
    }
    if ((r = inp_rd32(INP_GPIO_PDR3, &pdr3)) ||
        (r = inp_rd32(INP_GPIO_DDR3, &orig.ddr3)) ||
        (r = inp_rd32(INP_GPIO_PDR4, &orig.pdr4)) ||
        (r = inp_rd32(INP_GPIO_DDR4, &orig.ddr4)) ||
        (r = inp_rd32(INP_GPIO_PFR4, &orig.pfr4)) ||
        (r = inp_rd32(INP_SER_TX_BASE + INP_SER_OPEN, &orig.ch[0].r60)) ||
        (r = inp_rd32(INP_SER_RX_BASE + INP_SER_OPEN, &orig.ch[1].r60))) {
        g_inp.last_err = (int8_t)r;
        return r;
    }

    /* Phase 2: pad setup (Q5.2 step 1; bank 3 pin 7 untouched). */
    orig.pads_dirty = 1;
    if ((r = inp_wr32(INP_GPIO_PDR4, INP_PDR4_ACK_LOW)) ||
        (r = inp_wr32(INP_GPIO_DDR4, INP_DDR4_SETUP)) ||
        (r = inp_wr32(INP_GPIO_DDR3, INP_DDR3_SETUP)) ||
        (r = inp_wr32(INP_GPIO_PFR4, INP_PFR4_SETUP)))
        goto fail;

    /* Phase 3: serial channel setup on 0x0e700000 and 0x0e700100 (Q5.2 step 2). */
    if ((r = inp_ser_setup(INP_SER_TX_BASE, &orig.ch[0])) ||
        (r = inp_ser_setup(INP_SER_RX_BASE, &orig.ch[1])))
        goto fail;

    /* Phase 4: bounded 3.2 runtime-mode check (Q5.2 step 3; INP_E_PARKED under
     * held-chord PE1=1 service boot). */
    r = inp_wait_pin(INP_GPIO_PDR3, INP_PDR3_TX_READY,
                     INP_READY_SLICES, INP_READY_SLICE_US, INP_E_PARKED);
    if (r) goto fail;

    /* Phase 5: cold report-enable handshake (Q5.2 steps 4-5):
     * TX Opcode-1 -> wait 4.3 ACK -> wait 3.3 RX-ready -> drop 4.7 ->
     * RX Opcode-2 -> verify sum==0xff -> raise 4.7. */
    if ((r = inp_pio_xfer_128hw(INP_SER_TX_BASE, k_op1_frame, NULL)) ||
        (r = inp_wait_pin(INP_GPIO_PDR4, INP_PDR4_TX_ACK,
                          INP_ACK_SLICES, INP_ACK_SLICE_US, INP_E_TIMEOUT)) ||
        (r = inp_wait_pin(INP_GPIO_PDR3, INP_PDR3_RX_READY,
                          INP_HS_SLICES, INP_HS_SLICE_US, INP_E_TIMEOUT)) ||
        (r = inp_wr32(INP_GPIO_PDR4, INP_PDR4_ACK_LOW)) ||
        (r = inp_pio_xfer_128hw(INP_SER_RX_BASE, NULL, rx)))
        goto fail;

    if (!inp_frame_valid(rx)) {
        r = INP_E_FRAME;
        goto fail;
    }
    r = inp_wr32(INP_GPIO_PDR4, INP_PDR4_ACK_HIGH);
    if (r) goto fail;

    memset(&g_inp, 0, sizeof(g_inp));
    g_inp.initialized = 1;
    g_inp.last_err = INP_OK;
    g_inp.rx_frames = 1u;
    g_inp.last_hdr = (uint32_t)rx[0] | ((uint32_t)rx[1] << 8) |
                     ((uint32_t)rx[INP_FRAG_OFF] << 16) | ((uint32_t)rx[0xff] << 24);
    inp_decode_if_c2s1(rx);
    return INP_OK;

fail:
    inp_restore_hw(&orig);
    g_inp.last_err = (int8_t)r;
    return r;
}

int inp_poll(void) {
    uint8_t rx[INP_FRAME_BYTES];
    uint32_t pdr3 = 0;
    int r;

    if (!g_inp.initialized) return INP_E_STATE;
    memset(g_inp.dial, 0, sizeof(g_inp.dial));

    /* Fast path when no EX report is queued (single 32-bit MMIO read). */
    r = inp_rd32(INP_GPIO_PDR3, &pdr3);
    if (r) {
        g_inp.last_err = (int8_t)r;
        return r;
    }
    if ((pdr3 & INP_PDR3_RX_READY) == 0u) {
        g_inp.last_err = INP_OK;
        return INP_OK;
    }

    if ((r = inp_wr32(INP_GPIO_PDR4, INP_PDR4_ACK_LOW)) ||
        (r = inp_pio_xfer_128hw(INP_SER_RX_BASE, NULL, rx))) {
        g_inp.last_err = (int8_t)r;
        return r;
    }

    /* On bad checksum/header, leave 4.7 low (matching MAIN 0x40e9a948) and
     * report INP_E_FRAME as plain status data. */
    if (!inp_frame_valid(rx)) {
        g_inp.last_err = (int8_t)INP_E_FRAME;
        return INP_E_FRAME;
    }

    r = inp_wr32(INP_GPIO_PDR4, INP_PDR4_ACK_HIGH);
    if (r) {
        g_inp.last_err = (int8_t)r;
        return r;
    }

    ++g_inp.rx_frames;
    g_inp.last_hdr = (uint32_t)rx[0] | ((uint32_t)rx[1] << 8) |
                     ((uint32_t)rx[INP_FRAG_OFF] << 16) | ((uint32_t)rx[0xff] << 24);
    inp_decode_if_c2s1(rx);
    g_inp.last_err = INP_OK;
    return INP_OK;
}

uint64_t inp_switches(void) {
    if (!g_inp.initialized) return 0u;
    return ((uint64_t)g_inp.sw[0] << 32) |
           ((uint64_t)(g_inp.sw[1] & 0xffffu) << 16) |
           (uint64_t)(g_inp.sw[2] & 0xffffu);
}

int inp_dial(unsigned which) {
    if (!g_inp.initialized || which >= INP_DIAL_COUNT) return -1;
    return (int)g_inp.dial[which];
}

static uint32_t inp_obs32(uint64_t addr) {
    uint32_t v = 0xffffffffu;
    if (probe_ready && probe_read32(addr, &v) == PROBE_OK) return v;
    return 0xffffffffu;
}

unsigned inp_regs(uint32_t *out, unsigned cap) {
    uint32_t snap[INP_REG_SNAPSHOT_N];
    unsigned n;

    if (!out || !cap) return 0u;

    snap[0] = (uint32_t)g_inp.initialized |
              ((uint32_t)(uint8_t)g_inp.last_err << 8) |
              ((uint32_t)g_inp.pv_lever << 16) |
              ((uint32_t)g_inp.zoom_lever << 24);
    snap[1] = g_inp.rx_frames;
    snap[2] = g_inp.c2s1_frames;
    snap[3] = g_inp.sw[0];
    snap[4] = g_inp.sw[1];
    snap[5] = g_inp.sw[2];
    snap[6] = (uint32_t)(uint8_t)g_inp.dial[0] |
              ((uint32_t)(uint8_t)g_inp.dial[1] << 8) |
              ((uint32_t)(uint8_t)g_inp.dial[2] << 16) |
              ((uint32_t)(uint8_t)g_inp.dial[3] << 24);
    snap[7] = g_inp.last_hdr;

    snap[8]  = inp_obs32(INP_GPIO_PDR3);
    snap[9]  = inp_obs32(INP_GPIO_DDR3);
    snap[10] = inp_obs32(INP_GPIO_PDR4);
    snap[11] = inp_obs32(INP_GPIO_DDR4);
    snap[12] = inp_obs32(INP_GPIO_PFR4);

    snap[13] = inp_obs32(INP_SER_TX_BASE + INP_SER_MODE);
    snap[14] = inp_obs32(INP_SER_TX_BASE + INP_SER_SR);
    snap[15] = inp_obs32(INP_SER_TX_BASE + INP_SER_CTRL);
    snap[16] = inp_obs32(INP_SER_TX_BASE + INP_SER_OPEN);

    snap[17] = inp_obs32(INP_SER_RX_BASE + INP_SER_MODE);
    snap[18] = inp_obs32(INP_SER_RX_BASE + INP_SER_SR);
    snap[19] = inp_obs32(INP_SER_RX_BASE + INP_SER_CTRL);
    snap[20] = inp_obs32(INP_SER_RX_BASE + INP_SER_OPEN);

    n = cap < INP_REG_SNAPSHOT_N ? cap : INP_REG_SNAPSHOT_N;
    memcpy(out, snap, n * sizeof(uint32_t));
    return n;
}
