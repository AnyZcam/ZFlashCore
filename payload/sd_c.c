/* Polled bare-metal F_SDH30 (0x17820000) block driver for Nikon Zf (Slot 1), Z5II (Slot 1), & Z50II (single SD slot).
 *
 * Implements the stock loader-3.01.bin legacy mode-5 cold-init sequence
 * (3.3V, 4-bit, 50 MHz High-Speed with 25 MHz fallback) and polled 32-bit
 * ADMA2 multi-block CMD18/CMD25 transfers with zero GIC/IRQ dependency.
 */
#include "sd_c.h"
#include "blk_c.h"
#include <string.h>
#ifndef SD_HOST_TEST
#include "platform.h"
#endif
#if defined(USB_SHELL) && !defined(SD_HOST_TEST)
#include "shell.h"
#ifdef PAYLOAD_SAPPATCH
#include "client_card.h"
#include "patch_job.h"
#endif
#endif

/* MMIO & timing primitives. */
#ifdef SD_HOST_TEST
#define sd_r32(a)      sd_test_read32(a)
#define sd_w32(a, v)   sd_test_write32((a), (v))
#define sd_ticks()     sd_test_ticks()
#define sd_barrier()   sd_test_barrier()
#define sd_delay_us(u) sd_test_delay_us(u)
#else
static inline u32 sd_r32(u64 a) { return *(volatile u32 *)(uintptr_t)a; }
static inline void sd_w32(u64 a, u32 v) { *(volatile u32 *)(uintptr_t)a = v; }
static inline void sd_barrier(void) { __asm__ volatile("dsb sy" ::: "memory"); }
static inline u64 sd_ticks(void) {
    u64 v;
    __asm__ volatile("mrs %0, cntpct_el0" : "=r"(v));
    return v;
}
static inline void sd_delay_us(unsigned us) { platform_delay_us(us); }
#endif

static inline u32 sdh_r(u32 off) { return sd_r32(SD_BASE + off); }
static inline void sdh_w(u32 off, u32 v) { sd_w32(SD_BASE + off, v); }

enum {
    SD_INT_CMD_DONE  = 0x00000001u,
    SD_INT_XFER_DONE = 0x00000002u,
    SD_INT_BUF_RD    = 0x00000020u,
    /* loader-3.01.bin:0x40042cfc & Z50II io.inc.S:49: real SDHCI error bits only
     * (excludes bit 15 summary and vendor bits 27:26). */
    SD_INT_ERR_MASK  = 0xf3ff0000u,
    SD_INT_STAT_EN   = 0x037f003bu,

    SD_PRS_CMD_INH   = 0x00000001u,
    SD_PRS_DAT_INH   = 0x00000002u,
    SD_PRS_CARD_INS  = 0x00010000u,
    SD_PRS_DAT0      = 0x00100000u,

    /* R1 card status error bits: full mask for data ops, stock loader-3.01.bin
     * mask (0x40045c24 / 0x40044ce4) for CMD55/CMD7/ACMD6 init commands. */
    SD_R1_ERR_MASK      = 0xfdf98008u,
    SD_R1_INIT_ERR_MASK = 0x01180000u,
    SD_R1_APP_CMD       = 0x00000020u,

    /* SDHCI Command register fields (shifted into high 16 bits of +0x0c). */
    SD_CMD_RESP_NONE = 0x00u,
    SD_CMD_RESP_136  = 0x01u,
    SD_CMD_RESP_48   = 0x02u,
    SD_CMD_RESP_48B  = 0x03u,
    SD_CMD_CRC       = 0x08u,
    SD_CMD_IDX       = 0x10u,
    SD_CMD_DATA      = 0x20u,

    /* Transfer Mode bits (low 16 bits of +0x0c). */
    SD_TM_DMA        = 0x0001u,
    SD_TM_BLKCNT     = 0x0002u,
    SD_TM_AUTO12     = 0x0004u,
    SD_TM_READ       = 0x0010u,
    SD_TM_MULTI      = 0x0020u,

    SD_ADMA_MAX_DESC = 64u /* 64 * 64 KiB = 4 MiB; SD_MAX_SECTORS uses <= 2 */
};

#define SD_CMD_VAL(idx, flags) (((u32)(idx) << 8) | (u32)(flags))

/* 4 KiB-aligned ADMA2 descriptor table in NOLOAD .sd_adma (CPU -> bus via -0x7c0000000). */
#if defined(SD_HOST_TEST) || defined(USB_HOST_TEST)
static struct sd_adma2_desc sd_adma_table[SD_ADMA_MAX_DESC] __attribute__((aligned(SD_PAGE)));
#else
static struct sd_adma2_desc sd_adma_table[SD_ADMA_MAX_DESC]
    __attribute__((section(".sd_adma"), aligned(SD_PAGE)));
#endif

volatile struct sd_diagnostics sd_diag;
volatile struct nvme_diagnostics nvme_diag;

static u64 sector_count;
static u32 card_rca;
static u32 card_ccs;
static int ready;
static int io_active;

static void sync_diag(int err) {
    sd_diag.error = err;
    if (err == SD_OK || sd_diag.stage > 1u) {
        sd_diag.post_present = sdh_r(SD_REG_PRESENT);
        sd_diag.post_clk = sdh_r(SD_REG_CLK_RST);
        sd_diag.post_pwr = sdh_r(SD_REG_HOST_PWR);
    }
    nvme_diag.error = err;
    nvme_diag.status = sd_diag.last_int ? sd_diag.last_int : sd_diag.last_r1;
    nvme_diag.root_status = sd_diag.adma_err ? sd_diag.adma_err : sd_diag.post_present;
    nvme_diag.posted = sd_diag.posted;
    nvme_diag.completed = sd_diag.completed;
}

static int sd_fail(int err, u32 stage) {
    sd_diag.stage = stage;
    sync_diag(err);
    return err;
}

static int cpu_to_bus(const void *ptr, u32 *bus_out) {
#ifdef SD_HOST_TEST
    return sd_test_cpu_to_bus(ptr, bus_out);
#else
    u64 a = (u64)(uintptr_t)ptr;
    if (a < SD_DMA_CPU_BIAS || (a - SD_DMA_CPU_BIAS) > UINT32_MAX) return SD_E_PARAM;
    *bus_out = (u32)(a - SD_DMA_CPU_BIAS);
    return SD_OK;
#endif
}

int sd_card_present(void) {
    return ((~sd_r32(SD_EXS_CD)) & 1u) != 0u;
}

static void sd_delay_ms(unsigned ms) {
    while (ms--) sd_delay_us(1000u);
}

static void sd_service_usb(void) {
#if defined(USB_SHELL) && !defined(SD_HOST_TEST)
#ifdef PAYLOAD_SAPPATCH
    if (client_card_file_io()) {
        static u64 last_control;
        u64 now = sd_ticks();
        if (now - last_control >= 2u * PAYLOAD_COUNTER_TICKS_MS) {
            last_control = now;
            patch_control_point();
        }
    } else
#endif
    if (!shell_patch_active()) shell_storage_poll();
#endif
}

static int sd_soft_reset(u32 mask) {
    /* mask: bit 24 = ALL, bit 25 = CMD, bit 26 = DAT. */
    u32 v = sdh_r(SD_REG_CLK_RST);
    sdh_w(SD_REG_CLK_RST, (v & 0x00ffffffu) | mask);
    if (mask & 0x01000000u) {
        /* loader-3.01.bin:0x4004ae14..20: SW Reset All resets F_SDH30 DLL state;
         * re-initialize DLL registers immediately before polling reset completion. */
        sdh_w(SD_REG_V_DLL0, 0x00010000u);
        sdh_w(SD_REG_V_DLL1, 0x000f0101u);
        sdh_w(SD_REG_V_DLL0, 0x00000000u);
    }
    sd_barrier();
    u64 start = sd_ticks();
    u32 polls = 0;
    while (sdh_r(SD_REG_CLK_RST) & mask) {
        if (sd_ticks() - start >= SD_TIMEOUT_TICKS) return SD_E_TIMEOUT;
        if (++polls >= SD_POLL_CAP) return SD_E_POLL_CAP;
    }
    return SD_OK;
}

static int sd_set_clock(u32 div, u32 freq_khz) {
    /* Disable SDCLK (bit 2), keep upper half (timeout/reset) intact. */
    u32 r = sdh_r(SD_REG_CLK_RST);
    r &= ~0x0000fffcu;
    sdh_w(SD_REG_CLK_RST, r);
    sd_barrier();

    /* 10-bit divided clock mode (loader-3.01.bin:0x4004299c..b40). */
    u32 clk = ((div & 0xffu) << 8) | (((div >> 8) & 3u) << 6) | 1u;
    r = (sdh_r(SD_REG_CLK_RST) & 0xffff0000u) | clk;
    sdh_w(SD_REG_CLK_RST, r);
    sd_barrier();

    u64 start = sd_ticks();
    u32 polls = 0;
    while (!(sdh_r(SD_REG_CLK_RST) & 2u)) {
        if (sd_ticks() - start >= SD_TIMEOUT_TICKS) return SD_E_TIMEOUT;
        if (++polls >= SD_POLL_CAP) return SD_E_POLL_CAP;
    }
    sdh_w(SD_REG_CLK_RST, sdh_r(SD_REG_CLK_RST) | 4u);
    sd_barrier();
    sd_diag.clock_khz = freq_khz;
    return SD_OK;
}

static int sd_wait_present_clear(u32 mask) {
    u64 start = sd_ticks();
    u32 polls = 0;
    while (sdh_r(SD_REG_PRESENT) & mask) {
        if (!sd_card_present()) return SD_E_NO_CARD;
        if (sd_ticks() - start >= SD_TIMEOUT_TICKS) return SD_E_TIMEOUT;
        if (++polls >= SD_POLL_CAP) return SD_E_POLL_CAP;
        if ((polls & 63u) == 0u) sd_service_usb();
    }
    return SD_OK;
}

static int sd_wait_dat0_ready(void) {
    u64 start = sd_ticks();
    u32 polls = 0;
    for (;;) {
        u32 p = sdh_r(SD_REG_PRESENT);
        if (!(p & (SD_PRS_CMD_INH | SD_PRS_DAT_INH)) && (p & SD_PRS_DAT0))
            return SD_OK;
        if (!sd_card_present()) return SD_E_NO_CARD;
        if (sd_ticks() - start >= SD_TIMEOUT_TICKS) return SD_E_TIMEOUT;
        if (++polls >= SD_POLL_CAP) return SD_E_POLL_CAP;
        if ((polls & 63u) == 0u) sd_service_usb();
    }
}

static int sd_wait_int(u32 want, u32 *got_out) {
    u64 start = sd_ticks();
    u32 polls = 0;
    for (;;) {
        u32 st = sdh_r(SD_REG_INT_STAT);
        if (st & SD_INT_ERR_MASK) {
            sd_diag.last_int = st;
            if (st & (1u << 25)) sd_diag.adma_err = sdh_r(SD_REG_ADMA_ERR);
            sdh_w(SD_REG_INT_STAT, st);
            return (st & (1u << 25)) ? SD_E_ADMA : SD_E_STATUS;
        }
        if ((st & want) == want) {
            sdh_w(SD_REG_INT_STAT, want);
            sd_barrier();
            if (got_out) *got_out = st;
            sd_diag.last_int = st;
            return SD_OK;
        }
        if (!sd_card_present()) return SD_E_NO_CARD;
        if (sd_ticks() - start >= SD_TIMEOUT_TICKS) return SD_E_TIMEOUT;
        if (++polls >= SD_POLL_CAP) return SD_E_POLL_CAP;
        if ((polls & 63u) == 0u) sd_service_usb();
    }
}

static void sd_recover_lines(void) {
    (void)sd_soft_reset(0x06000000u); /* CMD + DAT soft reset */
    sdh_w(SD_REG_INT_STAT, 0xffffffffu);
    sd_barrier();
}

static int sd_cmd(u32 cmd_val, u32 arg, u32 resp[4], u32 r1_err_mask) {
    u32 inhibit = SD_PRS_CMD_INH;
    if ((cmd_val & 3u) == SD_CMD_RESP_48B) inhibit |= SD_PRS_DAT_INH;
    int r = sd_wait_present_clear(inhibit);
    if (r) return r;

    sd_diag.last_cmd = cmd_val;
    sd_diag.last_int = 0;
    sd_diag.last_r1 = 0;
    sdh_w(SD_REG_INT_STAT, 0xffffffffu);
    sdh_w(SD_REG_ARG, arg);
    sd_barrier();
    sdh_w(SD_REG_XFER_CMD, cmd_val << 16);
    sd_barrier();

    r = sd_wait_int(SD_INT_CMD_DONE, NULL);
    if (r) {
        sd_recover_lines();
        return r;
    }
    if ((cmd_val & 3u) == SD_CMD_RESP_48B) {
        r = sd_wait_int(SD_INT_XFER_DONE, NULL);
        if (r) {
            sd_recover_lines();
            return r;
        }
    }
    u32 r0 = sdh_r(SD_REG_RESP0);
    if ((cmd_val & 3u) != SD_CMD_RESP_NONE) sd_diag.last_r1 = r0;
    if (resp) {
        resp[0] = r0;
        if ((cmd_val & 3u) == SD_CMD_RESP_136) {
            resp[1] = sdh_r(SD_REG_RESP1);
            resp[2] = sdh_r(SD_REG_RESP2);
            resp[3] = sdh_r(SD_REG_RESP3);
        }
    }
    if (r1_err_mask && (r0 & r1_err_mask)) return SD_E_STATUS;
    return SD_OK;
}

static int sd_acmd(u32 rca, u32 acmd_val, u32 arg, u32 resp[4], u32 r1_err_mask) {
    /* loader-3.01.bin:0x40045b74..5c68: check CMD55 R1 against 0x01180000 and
     * APP_CMD (bit 5), retrying up to 10 times. */
    u32 r55[4] = {0, 0, 0, 0};
    int r = SD_E_STATUS;
    for (unsigned tries = 0; tries < 10u; ++tries) {
        r = sd_cmd(SD_CMD_VAL(55u, SD_CMD_RESP_48 | SD_CMD_CRC | SD_CMD_IDX),
                   rca << 16, r55, SD_R1_INIT_ERR_MASK);
        if (r == SD_OK && (r55[0] & SD_R1_APP_CMD)) break;
        if (r == SD_E_NO_CARD || r == SD_E_TIMEOUT || r == SD_E_POLL_CAP) return r;
        if (r == SD_OK) r = SD_E_STATUS;
        sd_delay_ms(1u);
    }
    if (r) return r;
    return sd_cmd(acmd_val, arg, resp, r1_err_mask);
}

static u64 parse_csd_sectors(const u32 csd[4]) {
    u32 csd_ver = (csd[3] >> 22) & 3u;
    if (csd_ver == 1u) {
        /* CSD Version 2.0 (SDHC/SDXC): C_SIZE = bits [69:48] = (csd[1] >> 8) & 0x3fffff. */
        u32 c_size = (csd[1] >> 8) & 0x3fffffu;
        return ((u64)c_size + 1u) * 1024u;
    }
    if (csd_ver == 0u) {
        /* CSD Version 1.0 (SDSC). */
        u32 read_bl_len = (csd[2] >> 8) & 0xfu;
        u32 c_size = ((csd[2] & 3u) << 10) | ((csd[1] >> 22) & 0x3ffu);
        u32 c_mult = (csd[1] >> 7) & 7u;
        if (read_bl_len < 9u || read_bl_len > 11u) return 0;
        u32 shift = c_mult + 2u + read_bl_len - 9u;
        return ((u64)c_size + 1u) << shift;
    }
    return 0;
}

static int sd_try_high_speed(void) {
    /* CMD6 Mode 1 (Switch) Group 1 -> Function 1 (High-Speed 50 MHz), 64-byte PIO read. */
    int r = sd_wait_present_clear(SD_PRS_CMD_INH | SD_PRS_DAT_INH);
    if (r) return 0;

    sdh_w(SD_REG_INT_STAT, 0xffffffffu);
    sdh_w(SD_REG_BLKSIZE, (1u << 16) | 0x7040u); /* 64 B block, 1 block */
    sdh_w(SD_REG_ARG, 0x80fffff1u);
    sd_barrier();
    u32 cmd = SD_CMD_VAL(6u, SD_CMD_RESP_48 | SD_CMD_CRC | SD_CMD_IDX | SD_CMD_DATA);
    sdh_w(SD_REG_XFER_CMD, (cmd << 16) | SD_TM_READ);
    sd_barrier();

    if (sd_wait_int(SD_INT_CMD_DONE, NULL) != SD_OK) {
        sd_recover_lines();
        return 0;
    }
    u32 r1 = sdh_r(SD_REG_RESP0);
    if (r1 & SD_R1_ERR_MASK) {
        sd_recover_lines();
        return 0;
    }
    if (sd_wait_int(SD_INT_BUF_RD, NULL) != SD_OK) {
        sd_recover_lines();
        return 0;
    }
    u32 st[16];
    for (unsigned i = 0; i < 16u; ++i) st[i] = sdh_r(SD_REG_DATA_PORT);
    if (sd_wait_int(SD_INT_XFER_DONE, NULL) != SD_OK) {
        sd_recover_lines();
        return 0;
    }
    /* Byte 16 (bits [383:376]) sits in st[4] bits [7:0]; Group 1 result is [3:0]. */
    return (st[4] & 0x0fu) == 1u;
}

int sd_init_after_asm(void) {
    ready = 0;
    io_active = 0;
    sector_count = 0;
    card_rca = 0;
    card_ccs = 0;
    memset((void *)&sd_diag, 0, sizeof sd_diag);
    memset((void *)&nvme_diag, 0, sizeof nvme_diag);

    if (!sd_card_present()) return sd_fail(SD_E_NO_CARD, 1u);

    /* 1. Enable 50 MHz SoC SD clock base FIRST before touching 0x17820xxx
     *    (loader-3.01.bin:0x40040fc8 stops SD clocks via 0x40055770 at teardown;
     *    0x400405a8 + 0x4005571c..818 re-enable clocks before register access). */
    sd_w32(SD_CLK_GATE, 0x00000003u);
    sd_w32(SD_CLK_GATE, 0x0000000cu);
    sd_w32(SD_CLK_SEL,  0x00008000u);
    sd_w32(SD_CLK_GATE, 0x00000008u);
    sd_w32(SD_CLK_GATE, 0x000000a8u);
    sd_barrier();

    /* Capture loader-3.01.bin handoff state before resetting the controller. */
    sd_diag.pre_present = sdh_r(SD_REG_PRESENT);
    sd_diag.pre_hc2 = sdh_r(SD_REG_HOST_CTRL2);
    sd_diag.pre_v114 = sdh_r(SD_REG_V_IO18);

    /* 2. Power cycle SD Slot 1 via GPIO18.4 with stock 500 ms rail discharge
     *    (loader-3.01.bin:0x40040588..c0, 0x40041d1c..db4, +0x128c=0x1f4). */
    sd_w32(SD_GPIO_PWR, 0x00100000u); /* OFF */
    sd_barrier();
    sdh_w(SD_REG_V_RST, 0u);
    sd_delay_ms(1u);
    sdh_w(SD_REG_V_RST, 0x00010000u);
    sd_delay_ms(1u);
    sd_delay_ms(500u);
    sd_w32(SD_GPIO_PWR, 0x00100010u); /* ON */
    sd_barrier();
    sd_delay_ms(20u);

    /* 3. F_SDH30 vendor wrapper cold-init (loader-3.01.bin:0x40040704..834). */
    sdh_w(SD_REG_V_RST, 0u);
    sd_delay_ms(1u);
    sdh_w(SD_REG_V_RST, 1u);
    sd_barrier();
    sdh_w(SD_REG_V_RST, 0u);
    sdh_w(SD_REG_V_MUX, (sdh_r(SD_REG_V_MUX) & ~0xfu) | 1u);
    sdh_w(SD_REG_V_CFG, (sdh_r(SD_REG_V_CFG) & 0xfffcfcfcu) | 2u);
    sdh_w(SD_REG_V_PAD, 0x01100000u);
    sdh_w(SD_REG_V_PAD, sdh_r(SD_REG_V_PAD) | 0x00020000u);
    sdh_w(SD_REG_V_PAD, sdh_r(SD_REG_V_PAD) | 0x00000010u);
    sdh_w(SD_REG_V_TIME, 0x00003200u);
    sd_delay_ms(1u);
    sdh_w(SD_REG_V_DLL0, 0x00010000u);
    sdh_w(SD_REG_V_DLL1, 0x000f0101u);
    sdh_w(SD_REG_V_DLL0, 0x00000000u);
    sdh_w(SD_REG_V_RST, 1u);
    sd_barrier();
    sd_delay_ms(1u);

    /* Internal clock enable + vendor control bit 9. */
    if (!(sdh_r(SD_REG_CLK_RST) & 1u)) {
        sdh_w(SD_REG_CLK_RST, sdh_r(SD_REG_CLK_RST) | 1u);
        u64 t0 = sd_ticks();
        u32 polls = 0;
        while (!(sdh_r(SD_REG_CLK_RST) & 2u)) {
            if (sd_ticks() - t0 >= SD_TIMEOUT_TICKS) return sd_fail(SD_E_TIMEOUT, 2u);
            if (++polls >= SD_POLL_CAP) return sd_fail(SD_E_POLL_CAP, 2u);
        }
    }
    sdh_w(SD_REG_V_CTRL, sdh_r(SD_REG_V_CTRL) | 0x200u);

    /* Clear any leftover UHS-I 1.8V I/O pad / HC2 / SDR104 tuning state left by
     * loader-3.01.bin (0x40049e5c..80 inverse, 0x40042104..44, 0x4004287c..a4, 0x40046f04). */
    u32 v114 = sdh_r(SD_REG_V_IO18);
    if (v114 & 0x00040000u) {
        sdh_w(SD_REG_V_IO18, v114 | 0x00080000u);
        sdh_w(SD_REG_V_IO18, sdh_r(SD_REG_V_IO18) & ~0x00040000u);
        sdh_w(SD_REG_V_IO18, sdh_r(SD_REG_V_IO18) & ~0x00080000u);
        sd_barrier();
        sd_delay_ms(5u);
    }
    sdh_w(SD_REG_HOST_CTRL2, (sdh_r(SD_REG_HOST_CTRL2) & 0xffc0ffffu) | 0x00100000u);
    sdh_w(SD_REG_V_CLK_TAP, sdh_r(SD_REG_V_CLK_TAP) & 0xfff0f0ffu);
    sdh_w(SD_REG_V_TUNE, 0u);
    sd_barrier();

    /* 4. SDHCI SW Reset All (+ immediate DLL re-init inside sd_soft_reset). */
    sdh_w(SD_REG_INT_EN, 0u);
    sdh_w(SD_REG_SIG_EN, 0u);
    int r = sd_soft_reset(0x01000000u);
    if (r) return sd_fail(r, 3u);

    sdh_w(SD_REG_HOST_CTRL2, (sdh_r(SD_REG_HOST_CTRL2) & 0xffc0ffffu) | 0x00100000u);
    sdh_w(SD_REG_V_CLK_TAP, sdh_r(SD_REG_V_CLK_TAP) & 0xfff0f0ffu);

    /* Set max data timeout (0x0e in +0x2e) and 400 kHz SDCLK (50MHz / (2*63) = 396.8kHz). */
    sdh_w(SD_REG_CLK_RST, (sdh_r(SD_REG_CLK_RST) & 0xff00ffffu) | (0x0eu << 16));
    r = sd_set_clock(63u, 400u);
    if (r) return sd_fail(r, 4u);

    /* Bus power OFF -> 3.3V ON (+0x29 = 0x0f), 1-bit width, Default Speed (0x4004570c..c0). */
    sdh_w(SD_REG_HOST_PWR, sdh_r(SD_REG_HOST_PWR) & 0xffff00ffu);
    sd_barrier();
    sdh_w(SD_REG_HOST_PWR, (sdh_r(SD_REG_HOST_PWR) & 0xffff00ddu) | 0x00000f00u);
    sd_barrier();
    sd_delay_ms(20u);

    /* Re-apply post-SW-Reset wrapper bits (loader-3.01.bin:0x400454a4, 0x40045548, 0x40040830). */
    sdh_w(SD_REG_V_AHB, sdh_r(SD_REG_V_AHB) & ~0x40u);
    sdh_w(SD_REG_V_CFG, sdh_r(SD_REG_V_CFG) | 2u);
    sdh_w(SD_REG_V_CTRL, sdh_r(SD_REG_V_CTRL) | 0x200u);

    sdh_w(SD_REG_INT_EN, SD_INT_STAT_EN);
    sdh_w(SD_REG_SIG_EN, 0u);
    sdh_w(SD_REG_INT_STAT, 0xffffffffu);
    sd_barrier();

    sd_diag.caps0 = sdh_r(SD_REG_CAPS0);
    if (!(sdh_r(SD_REG_PRESENT) & SD_PRS_CARD_INS)) return sd_fail(SD_E_NO_CARD, 5u);

    /* 5. Standard SD 3.0 Legacy Mode-5 card init: CMD0 x2 -> CMD8 (2 tries) -> ACMD41. */
    for (unsigned i = 0; i < 2u; ++i) {
        r = sd_cmd(SD_CMD_VAL(0u, SD_CMD_RESP_NONE), 0u, NULL, 0u);
        if (r) return sd_fail(r, 6u);
        sd_delay_ms(1u);
    }

    u32 resp[4] = {0, 0, 0, 0};
    int sd_v2 = 0;
    for (unsigned i = 0; i < 2u; ++i) {
        if (sd_cmd(SD_CMD_VAL(8u, SD_CMD_RESP_48 | SD_CMD_CRC | SD_CMD_IDX),
                   0x000001aau, resp, 0u) == SD_OK && (resp[0] & 0xfffu) == 0x1aau) {
            sd_v2 = 1;
            break;
        }
        /* loader-3.01.bin:0x40045670..84: double CMD0 recovery after CMD8 failure. */
        for (unsigned j = 0; j < 2u; ++j) {
            r = sd_cmd(SD_CMD_VAL(0u, SD_CMD_RESP_NONE), 0u, NULL, 0u);
            if (r) return sd_fail(r, 6u);
            sd_delay_ms(1u);
        }
    }

    u32 ocr = 0;
    /* loader-3.01.bin:0x40045d70..b8: HCS | XPC | 2.7..3.6V, 10 ms poll cadence. */
    u32 acmd41_arg = (sd_v2 ? 0x50000000u : 0u) | 0x00ff8000u;
    u64 t0 = sd_ticks();
    u32 tries = 0;
    for (;;) {
        r = sd_acmd(0u, SD_CMD_VAL(41u, SD_CMD_RESP_48), acmd41_arg, resp, 0u);
        if (r) return sd_fail(r, 7u);
        ocr = resp[0];
        if (ocr & 0x80000000u) break;
        if (sd_ticks() - t0 >= SD_TIMEOUT_TICKS || ++tries >= 200u)
            return sd_fail(SD_E_TIMEOUT, 7u);
        sd_delay_ms(10u);
    }
    card_ccs = (ocr >> 30) & 1u;
    sd_diag.ocr = ocr;
    sd_diag.ccs = card_ccs;

    /* 6. CMD2 (CID), CMD3 (RCA), CMD9 (CSD -> exact sector count), CMD7 (Select). */
    r = sd_cmd(SD_CMD_VAL(2u, SD_CMD_RESP_136 | SD_CMD_CRC), 0u, resp, 0u);
    if (r) return sd_fail(r, 8u);
    for (unsigned i = 0; i < 4u; ++i) sd_diag.cid[i] = resp[i];

    r = sd_cmd(SD_CMD_VAL(3u, SD_CMD_RESP_48 | SD_CMD_CRC | SD_CMD_IDX), 0u, resp, 0u);
    if (r) return sd_fail(r, 9u);
    card_rca = (resp[0] >> 16) & 0xffffu;
    sd_diag.rca = card_rca;
    if (!card_rca) return sd_fail(SD_E_GEOMETRY, 9u);

    r = sd_cmd(SD_CMD_VAL(9u, SD_CMD_RESP_136 | SD_CMD_CRC), card_rca << 16, resp, 0u);
    if (r) return sd_fail(r, 10u);
    for (unsigned i = 0; i < 4u; ++i) sd_diag.csd[i] = resp[i];
    sector_count = parse_csd_sectors(resp);
    if (sector_count <= SD_WRITE_FLOOR) return sd_fail(SD_E_GEOMETRY, 10u);

    r = sd_cmd(SD_CMD_VAL(7u, SD_CMD_RESP_48B | SD_CMD_CRC | SD_CMD_IDX),
               card_rca << 16, NULL, SD_R1_INIT_ERR_MASK);
    if (r) return sd_fail(r, 11u);

    if (!card_ccs) {
        r = sd_cmd(SD_CMD_VAL(16u, SD_CMD_RESP_48 | SD_CMD_CRC | SD_CMD_IDX),
                   SD_SECTOR, NULL, SD_R1_INIT_ERR_MASK);
        if (r) return sd_fail(r, 12u);
    }

    /* 7. Switch to 4-bit bus width (ACMD6 arg=2). */
    r = sd_acmd(card_rca, SD_CMD_VAL(6u, SD_CMD_RESP_48 | SD_CMD_CRC | SD_CMD_IDX),
                2u, NULL, SD_R1_INIT_ERR_MASK);
    if (r) return sd_fail(r, 13u);
    sdh_w(SD_REG_HOST_PWR, sdh_r(SD_REG_HOST_PWR) | 0x02u); /* 4-bit width */
    sd_barrier();
    sd_diag.bus_width = 4u;

    /* 8. Upgrade to 50 MHz High-Speed if card supports CMD6, else 25 MHz Default Speed. */
    if (sd_v2 && sd_try_high_speed()) {
        sdh_w(SD_REG_HOST_PWR, sdh_r(SD_REG_HOST_PWR) | 0x04u); /* High-Speed */
        sd_barrier();
        sd_delay_ms(1u);
        r = sd_set_clock(0u, 50000u); /* 50 MHz from 50 MHz base */
        if (r) return sd_fail(r, 14u);
        sd_diag.high_speed = 1u;
    } else {
        r = sd_set_clock(1u, 25000u); /* 25 MHz from 50 MHz base */
        if (r) return sd_fail(r, 14u);
        sd_diag.high_speed = 0u;
    }

    /* 9. Pre-enable F_SDH30 AHB DMA burst + 32-bit ADMA2 host mode. */
    sdh_w(SD_REG_V_AHB, sdh_r(SD_REG_V_AHB) | 0x0fu);
    sdh_w(SD_REG_HOST_PWR, (sdh_r(SD_REG_HOST_PWR) & ~0x18u) | 0x10u);
    sd_barrier();

    ready = 1;
    sync_diag(SD_OK);
    return SD_OK;
}

int sd_is_ready(void) { return ready && sd_card_present(); }
/* DMA is retired whenever no ADMA2 transfer is in flight (including when no card
 * is inserted or cold-init failed before any DMA was started; timeout/poll-cap
 * during an active transfer intentionally leaves io_active = 1). */
int sd_dma_retired(void) { return !io_active; }
u64 blk_sector_count(void) { return sector_count; }

static char hex_nib(u32 v) { v &= 0xfu; return (char)(v < 10u ? '0' + v : 'a' + v - 10u); }

static void put_hex_n(char *dst, u32 val, unsigned digits) {
    for (unsigned i = 0; i < digits; ++i)
        dst[i] = hex_nib(val >> ((digits - 1u - i) * 4u));
}

int sd_diag_summary(char model[40], char serial[20], char fw[8]) {
    if (ready) return 0;
    memset(model, 0, 40u);
    memset(serial, 0, 20u);
    memset(fw, 0, 8u);
    /* model[40]: "SD e=-XX s=XX c=XXXX i=XXXXXXXX" (31..32 chars) */
    int e = sd_diag.error;
    unsigned pos = 0;
    model[pos++] = 'S'; model[pos++] = 'D'; model[pos++] = ' ';
    model[pos++] = 'e'; model[pos++] = '=';
    if (e < 0) { model[pos++] = '-'; e = -e; }
    if (e >= 10) model[pos++] = (char)('0' + (e / 10) % 10);
    model[pos++] = (char)('0' + (e % 10));
    model[pos++] = ' '; model[pos++] = 's'; model[pos++] = '=';
    put_hex_n(model + pos, sd_diag.stage, 2u); pos += 2u;
    model[pos++] = ' '; model[pos++] = 'c'; model[pos++] = '=';
    put_hex_n(model + pos, sd_diag.last_cmd, 4u); pos += 4u;
    model[pos++] = ' '; model[pos++] = 'i'; model[pos++] = '=';
    put_hex_n(model + pos, sd_diag.last_int, 8u);
    /* serial[20]: "r1=XXXXXXXX a=XX" (16 chars) */
    serial[0] = 'r'; serial[1] = '1'; serial[2] = '=';
    put_hex_n(serial + 3, sd_diag.last_r1, 8u);
    serial[11] = ' '; serial[12] = 'a'; serial[13] = '=';
    put_hex_n(serial + 14, sd_diag.adma_err, 2u);
    /* fw[8]: "h=XXXX" (upper 16 bits of pre_hc2: 1.8V/UHS handoff bits) */
    fw[0] = 'h'; fw[1] = '=';
    put_hex_n(fw + 2, sd_diag.pre_hc2 >> 16, 4u);
    return 1;
}

int sd_card_info(char model[40], char serial[20], char fw[8]) {
    if (!ready) return 0;
    u32 r0 = sd_diag.cid[0], r1 = sd_diag.cid[1], r2 = sd_diag.cid[2], r3 = sd_diag.cid[3];
    /* Model: "SD <OID2> <PNM5>" */
    memset(model, 0, 40u);
    model[0] = 'S'; model[1] = 'D'; model[2] = ' ';
    char raw[7] = {
        (char)((r3 >> 8) & 0xffu), (char)(r3 & 0xffu),
        (char)((r2 >> 24) & 0xffu), (char)((r2 >> 16) & 0xffu),
        (char)((r2 >> 8) & 0xffu), (char)(r2 & 0xffu),
        (char)((r1 >> 24) & 0xffu)
    };
    unsigned pos = 3u;
    for (unsigned i = 0; i < 7u; ++i) {
        if (i == 2u) model[pos++] = ' ';
        unsigned char c = (unsigned char)raw[i];
        model[pos++] = (c >= 0x20u && c <= 0x7eu) ? (char)c : '?';
    }
    while (pos > 3u && model[pos - 1u] == ' ') model[--pos] = '\0';

    /* Serial: 8-hex 32-bit PSN. */
    memset(serial, 0, 20u);
    u32 psn = ((r1 & 0xffffu) << 16) | ((r0 >> 16) & 0xffffu);
    for (unsigned i = 0; i < 8u; ++i) serial[i] = hex_nib(psn >> (28u - 4u * i));

    /* FW: PRV BCD major.minor. */
    memset(fw, 0, 8u);
    u32 prv = (r1 >> 16) & 0xffu;
    fw[0] = hex_nib(prv >> 4);
    fw[1] = '.';
    fw[2] = hex_nib(prv);
    return 1;
}

static int sd_adma_transfer(int write, u64 lba, u32 count, const void *buffer) {
    if (!ready) return SD_E_NOT_READY;
    if (!sd_card_present()) {
        ready = 0;
        return sd_fail(SD_E_NO_CARD, 20u);
    }
    if (!buffer || !count || count > SD_MAX_SECTORS ||
        ((uintptr_t)buffer & 3u) ||
        lba >= sector_count || count > sector_count - lba ||
        (uintptr_t)buffer > UINTPTR_MAX - (u64)count * SD_SECTOR)
        return SD_E_PARAM;
    if (write && lba < SD_WRITE_FLOOR) return SD_E_PROTECTED;
    if (!card_ccs && lba > (UINT32_MAX >> 9)) return SD_E_PARAM;
    if (io_active) return SD_E_BUSY;

    u32 data_bus = 0, desc_bus = 0;
    if (cpu_to_bus(buffer, &data_bus) || cpu_to_bus(sd_adma_table, &desc_bus))
        return SD_E_PARAM;

    /* Build 8-byte ADMA2 descriptors (64 KiB max per entry, 0 = 65,536 B). */
    u32 remaining = count * SD_SECTOR;
    u32 bus = data_bus;
    unsigned idx = 0;
    while (remaining) {
        if (idx >= SD_ADMA_MAX_DESC) return SD_E_PARAM;
        u32 chunk = remaining > 65536u ? 65536u : remaining;
        remaining -= chunk;
        sd_adma_table[idx].attr = remaining ? 0x0021u : 0x0023u;
        sd_adma_table[idx].len = (uint16_t)(chunk & 0xffffu);
        sd_adma_table[idx].addr = bus;
        bus += chunk;
        ++idx;
    }

    int r = sd_wait_present_clear(SD_PRS_CMD_INH | SD_PRS_DAT_INH);
    if (r) return sd_fail(r, 21u);

    io_active = 1;
    ++sd_diag.posted;
    sd_diag.adma_err = 0;
    sd_diag.last_int = 0;
    sd_diag.last_r1 = 0;

    /* Program ADMA2 address, F_SDH30 AHB burst enable, 32-bit ADMA2 mode. */
    sd_barrier();
    sdh_w(SD_REG_ADMA_ADDR, desc_bus);
    sdh_w(SD_REG_V_AHB, sdh_r(SD_REG_V_AHB) | 0x0fu);
    sdh_w(SD_REG_HOST_PWR, (sdh_r(SD_REG_HOST_PWR) & ~0x18u) | 0x10u);
    sdh_w(SD_REG_INT_STAT, 0xffffffffu);
    sdh_w(SD_REG_BLKSIZE, (count << 16) | 0x7200u); /* 512 B block, 512 KiB boundary */
    sdh_w(SD_REG_ARG, card_ccs ? (u32)lba : (u32)(lba << 9));

    u32 cmd_val, mode;
    if (write) {
        cmd_val = SD_CMD_VAL(count > 1u ? 25u : 24u,
                             SD_CMD_RESP_48 | SD_CMD_CRC | SD_CMD_IDX | SD_CMD_DATA);
        mode = count > 1u ? (SD_TM_MULTI | SD_TM_AUTO12 | SD_TM_BLKCNT | SD_TM_DMA)
                          : SD_TM_DMA;
    } else {
        cmd_val = SD_CMD_VAL(count > 1u ? 18u : 17u,
                             SD_CMD_RESP_48 | SD_CMD_CRC | SD_CMD_IDX | SD_CMD_DATA);
        mode = count > 1u ? (SD_TM_MULTI | SD_TM_READ | SD_TM_AUTO12 | SD_TM_BLKCNT | SD_TM_DMA)
                          : (SD_TM_READ | SD_TM_DMA);
    }
    sd_diag.last_cmd = cmd_val;
    sd_barrier();
    sdh_w(SD_REG_XFER_CMD, (cmd_val << 16) | mode);
    sd_barrier();

    u32 got = 0;
    r = sd_wait_int(SD_INT_CMD_DONE, &got);
    if (!r) {
        u32 r1 = sdh_r(SD_REG_RESP0);
        sd_diag.last_r1 = r1;
        if (r1 & SD_R1_ERR_MASK) r = SD_E_STATUS;
    }
    if (!r && !(got & SD_INT_XFER_DONE)) {
        r = sd_wait_int(SD_INT_XFER_DONE, NULL);
    } else if (!r) {
        sdh_w(SD_REG_INT_STAT, SD_INT_XFER_DONE);
    }
    if (!r && write) {
        r = sd_wait_dat0_ready();
    }
    sd_barrier();

    if (r) {
        sd_recover_lines();
        /* Retire DMA only after CMD+DAT reset succeeds (not on timeout/poll-cap). */
        if (r != SD_E_TIMEOUT && r != SD_E_POLL_CAP) io_active = 0;
        if (r == SD_E_NO_CARD || r == SD_E_TIMEOUT || r == SD_E_POLL_CAP) ready = 0;
        return sd_fail(r, write ? 23u : 22u);
    }

    io_active = 0;
    ++sd_diag.completed;
    sync_diag(SD_OK);
    sd_service_usb();
    return SD_OK;
}

int blk_read(u64 lba, u32 count, void *buffer) {
    return sd_adma_transfer(0, lba, count, buffer);
}

int blk_write(u64 lba, u32 count, const void *buffer) {
    return sd_adma_transfer(1, lba, count, buffer);
}

int blk_sync(void) {
    if (!ready) return SD_E_NOT_READY;
    if (!sd_card_present()) {
        ready = 0;
        return sd_fail(SD_E_NO_CARD, 24u);
    }
    int r = sd_wait_dat0_ready();
    if (r) return sd_fail(r, 24u);
    sync_diag(SD_OK);
    return SD_OK;
}
