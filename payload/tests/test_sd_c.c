/* Native ASan+UBSan unit test suite for payload/sd_c.c (F_SDH30 SDHCI + ADMA2). */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../sd_c.h"
#include "../blk_c.h"

/* Simulated 16 MiB backing store (32,768 sectors of 512 B) + mock F_SDH30 MMIO. */
enum { MOCK_SECTORS = 1024u };
static uint8_t card_mem[MOCK_SECTORS * SD_SECTOR];

/* Host-side pointer <-> synthetic 32-bit bus address table for ADMA2 DMA mock. */
struct dma_region {
    const void *base;
    size_t len;
    u32 bus;
};
static struct dma_region dma_regions[8];
static unsigned dma_region_count;

static void dma_reset_regions(void) { dma_region_count = 0; }
static void dma_register(const void *base, size_t len, u32 bus) {
    assert(dma_region_count < 8u);
    dma_regions[dma_region_count++] = (struct dma_region){base, len, bus};
}

int sd_test_cpu_to_bus(const void *ptr, u32 *bus_out) {
    uintptr_t p = (uintptr_t)ptr;
    for (unsigned i = 0; i < dma_region_count; ++i) {
        uintptr_t b = (uintptr_t)dma_regions[i].base;
        if (p >= b && p < b + dma_regions[i].len) {
            *bus_out = dma_regions[i].bus + (u32)(p - b);
            return SD_OK;
        }
    }
    /* Allow sd_adma_table static buffer automatically via dedicated synthetic window. */
    static const void *adma_base;
    if (!adma_base) adma_base = ptr;
    if (p >= (uintptr_t)adma_base && p < (uintptr_t)adma_base + 4096u) {
        *bus_out = 0x80744000u + (u32)(p - (uintptr_t)adma_base);
        return SD_OK;
    }
    return SD_E_PARAM;
}

static uint8_t *bus_to_host(u32 bus, u32 len) {
    for (unsigned i = 0; i < dma_region_count; ++i) {
        if (bus >= dma_regions[i].bus &&
            bus + len <= dma_regions[i].bus + (u32)dma_regions[i].len) {
            return (uint8_t *)dma_regions[i].base + (bus - dma_regions[i].bus);
        }
    }
    return NULL;
}

/* Mock controller + card state. */
static struct {
    u32 exs_cd;          /* 0=present, 1=absent */
    u32 gpio_pwr;
    u32 clk_sel;
    u32 clk_gate_log[16];
    unsigned clk_gate_n;
    u32 regs[0x300 / 4];
    u64 ticks;
    int sd_v2;
    int ccs;
    int support_hs;
    int acmd41_pending;
    int app_cmd;
    int saw_cmd16;
    int saw_acmd6;
    int saw_pwr_off;
    int saw_pwr_on;
    int saw_sdh_before_clk;
    int saw_sw_reset_all;
    int saw_dll_after_reset;
    int v114_cleared_with_strobe;
    unsigned cmd0_count;
    int cmd55_omit_app_once;
    u32 cmd55_r1_or;
    int fail_cmd55_all;
    u32 last_xfer_mode;
    u32 last_cmd_idx;
    u32 cmd6_words[16];
    unsigned cmd6_pos;
    u32 inject_int_err;
    u32 inject_r1_err;
    int inject_timeout;
    int dat0_busy_polls;
    const struct sd_adma2_desc *adma_table_host;
    u32 adma_table_bus;
    u32 write_count;
} m;

static void mock_reset(int sd_v2, int ccs, int support_hs) {
    memset(&m, 0, sizeof m);
    memset(card_mem, 0, sizeof card_mem);
    m.exs_cd = 0u; /* inserted */
    m.sd_v2 = sd_v2;
    m.ccs = ccs;
    m.support_hs = support_hs;
    m.acmd41_pending = 2; /* busy for 2 tries, ready on 3rd */
    m.regs[SD_REG_PRESENT / 4] = 0x00110000u; /* CARD_INS + DAT0 high */
    /* CMD6 64-byte status: Group 1 switched = 1 when support_hs else 0. */
    m.cmd6_words[3] = support_hs ? 0x00000200u : 0u;
    m.cmd6_words[4] = support_hs ? 0x00000001u : 0u;
}

static void exec_adma(int is_write, u32 lba_arg, u32 blkcnt) {
    /* Verify F_SDH30 critical AHB burst enable + 32-bit ADMA2 host mode! */
    assert((m.regs[SD_REG_V_AHB / 4] & 0x0fu) == 0x0fu);
    assert((m.regs[SD_REG_HOST_PWR / 4] & 0x18u) == 0x10u);

    u32 lba = m.ccs ? lba_arg : (lba_arg >> 9);
    assert(lba + blkcnt <= MOCK_SECTORS);
    u32 total_bytes = blkcnt * SD_SECTOR;

    u32 desc_bus = m.regs[SD_REG_ADMA_ADDR / 4];
    assert(desc_bus == m.adma_table_bus);
    const struct sd_adma2_desc *d = m.adma_table_host;
    assert(d != NULL);

    u32 done = 0;
    for (unsigned i = 0; i < 64u; ++i) {
        uint16_t attr = d[i].attr;
        assert((attr & 0x0021u) == 0x0021u); /* TRAN | VALID */
        u32 chunk = d[i].len == 0u ? 65536u : d[i].len;
        uint8_t *host = bus_to_host(d[i].addr, chunk);
        assert(host != NULL);
        if (is_write) {
            memcpy(card_mem + lba * SD_SECTOR + done, host, chunk);
        } else {
            memcpy(host, card_mem + lba * SD_SECTOR + done, chunk);
        }
        done += chunk;
        if (attr & 0x0002u) break; /* END */
    }
    assert(done == total_bytes);
    if (is_write) {
        ++m.write_count;
        m.dat0_busy_polls = 2;
        m.regs[SD_REG_PRESENT / 4] &= ~0x00100000u; /* pull DAT0 low briefly */
    }
}

u64 sd_test_ticks(void) {
    m.ticks += 1000u;
    return m.ticks;
}
void sd_test_barrier(void) {}
void sd_test_delay_us(unsigned us) { m.ticks += (u64)us * 24u; }

u32 sd_test_read32(u64 addr) {
    if (addr == SD_EXS_CD) return m.exs_cd;
    if (addr == SD_GPIO_PWR) return m.gpio_pwr;
    if (addr < SD_BASE || addr >= SD_BASE + sizeof m.regs) return 0u;
    u32 off = (u32)(addr - SD_BASE);
    if (off == SD_REG_PRESENT) {
        if (m.dat0_busy_polls > 0) {
            if (--m.dat0_busy_polls == 0)
                m.regs[SD_REG_PRESENT / 4] |= 0x00100000u; /* release DAT0 */
        }
        return m.regs[off / 4];
    }
    if (off == SD_REG_DATA_PORT) {
        assert(m.cmd6_pos < 16u);
        return m.cmd6_words[m.cmd6_pos++];
    }
    if (off == SD_REG_INT_STAT && m.inject_timeout) {
        m.ticks += SD_TIMEOUT_TICKS;
        return 0u;
    }
    return m.regs[off / 4];
}

void sd_test_write32(u64 addr, u32 val) {
    if (addr == SD_GPIO_PWR) {
        m.gpio_pwr = val;
        if (val == 0x00100000u) m.saw_pwr_off = 1;
        if (val == 0x00100010u) m.saw_pwr_on = 1;
        return;
    }
    if (addr == SD_CLK_SEL) { m.clk_sel = val; return; }
    if (addr == SD_CLK_GATE) {
        if (m.clk_gate_n < 16u) m.clk_gate_log[m.clk_gate_n++] = val;
        return;
    }
    assert(addr >= SD_BASE && addr < SD_BASE + sizeof m.regs);
    u32 off = (u32)(addr - SD_BASE);

    if (off == SD_REG_INT_STAT) {
        m.regs[off / 4] &= ~val; /* W1C */
        return;
    }
    if (off == SD_REG_CLK_RST) {
        if (val & 0x01000000u) {
            m.saw_sw_reset_all = 1;
            /* Simulate F_SDH30 SW Reset All wiping DLL + wrapper bits. */
            m.regs[SD_REG_V_DLL1 / 4] = 0u;
            m.regs[SD_REG_V_AHB / 4] |= 0x40u;
            m.regs[SD_REG_V_CFG / 4] &= ~2u;
            m.regs[SD_REG_V_CTRL / 4] &= ~0x200u;
        }
        /* Auto-clear software reset bits [26:24] and assert Internal Clock Stable bit 1. */
        val &= ~0x07000000u;
        if (val & 1u) val |= 2u;
        m.regs[off / 4] = val;
        return;
    }
    if (m.clk_gate_n == 0u) m.saw_sdh_before_clk = 1;
    if (off == SD_REG_V_DLL1 && m.saw_sw_reset_all && val == 0x000f0101u)
        m.saw_dll_after_reset = 1;
    if (off == SD_REG_V_IO18) {
        if ((m.regs[off / 4] & 0x000c0000u) == 0x000c0000u && !(val & 0x00040000u) && (val & 0x00080000u))
            m.v114_cleared_with_strobe = 1;
    }
    if (off == SD_REG_ADMA_ADDR) {
        m.regs[off / 4] = val;
        return;
    }
    m.regs[off / 4] = val;

    if (off == SD_REG_XFER_CMD) {
        u32 mode = val & 0xffffu;
        u32 cmd = (val >> 16) & 0xffffu;
        u32 idx = (cmd >> 8) & 0x3fu;
        u32 arg = m.regs[SD_REG_ARG / 4];
        m.last_xfer_mode = mode;
        m.last_cmd_idx = idx;

        if (m.inject_timeout) {
            m.regs[SD_REG_INT_STAT / 4] = 0u;
            return;
        }
        if (m.inject_int_err) {
            m.regs[SD_REG_INT_STAT / 4] = m.inject_int_err;
            if (m.inject_int_err & (1u << 25)) m.regs[SD_REG_ADMA_ERR / 4] = 0x05u;
            m.inject_int_err = 0u;
            return;
        }

        m.regs[SD_REG_RESP0 / 4] = m.inject_r1_err ? m.inject_r1_err : 0x00000900u;
        m.inject_r1_err = 0u;
        m.regs[SD_REG_INT_STAT / 4] = 0x00000001u; /* CMD_COMPLETE */

        if (m.app_cmd) {
            m.app_cmd = 0;
            if (idx == 41u) {
                if (m.acmd41_pending > 0) {
                    --m.acmd41_pending;
                    m.regs[SD_REG_RESP0 / 4] = 0x00ff8000u; /* busy */
                } else {
                    m.regs[SD_REG_RESP0 / 4] = 0x80ff8000u | (m.ccs ? 0x40000000u : 0u);
                }
            } else if (idx == 6u) {
                assert(arg == 2u); /* 4-bit width */
                m.saw_acmd6 = 1;
            }
            return;
        }

        switch (idx) {
        case 0u:
            ++m.cmd0_count;
            break;
        case 8u:
            if (!m.sd_v2) {
                m.regs[SD_REG_INT_STAT / 4] = 0x00018000u; /* CMD timeout */
            } else {
                m.regs[SD_REG_RESP0 / 4] = arg & 0xfffu;
            }
            break;
        case 55u:
            if (m.fail_cmd55_all) {
                m.regs[SD_REG_INT_STAT / 4] = 0x00018000u; /* CMD timeout */
                break;
            }
            if (m.cmd55_omit_app_once) {
                m.cmd55_omit_app_once = 0;
                m.regs[SD_REG_RESP0 / 4] = 0x00000900u; /* APP_CMD bit 5 missing */
                break;
            }
            m.app_cmd = 1;
            m.regs[SD_REG_RESP0 / 4] = (m.regs[SD_REG_RESP0 / 4] | 0x20u) | m.cmd55_r1_or;
            break;
        case 2u: /* CID: MID=0x03, OID="SD", PNM="SC64G", PRV=0x80, PSN=0xa1b2c3d4 */
            m.regs[SD_REG_RESP3 / 4] = 0x00035344u; /* MID=03, OID="SD" */
            m.regs[SD_REG_RESP2 / 4] = 0x53433634u; /* "SC64" */
            m.regs[SD_REG_RESP1 / 4] = 0x4780a1b2u; /* 'G', PRV=8.0, PSN_hi=a1b2 */
            m.regs[SD_REG_RESP0 / 4] = 0xc3d40179u; /* PSN_lo=c3d4 */
            break;
        case 3u: /* RCA = 0xaaaa */
            m.regs[SD_REG_RESP0 / 4] = 0xaaaa0500u;
            break;
        case 9u: /* CSD */
            if (m.ccs) {
                /* CSD v2: C_SIZE = 0 -> 1024 sectors (matches MOCK_SECTORS). */
                m.regs[SD_REG_RESP3 / 4] = 0x00400e00u; /* csd_ver=1 */
                m.regs[SD_REG_RESP2 / 4] = 0x325b5900u;
                m.regs[SD_REG_RESP1 / 4] = 0x0000007fu; /* c_size=0 -> 1024 sectors */
                m.regs[SD_REG_RESP0 / 4] = 0x800a4000u;
            } else {
                /* CSD v1: read_bl_len=9, c_size=255, c_mult=0 -> 256*4 = 1024 sectors. */
                m.regs[SD_REG_RESP3 / 4] = 0x00002600u; /* csd_ver=0 */
                m.regs[SD_REG_RESP2 / 4] = 0x325f5900u; /* read_bl_len=9, c_size[11:10]=0 */
                m.regs[SD_REG_RESP1 / 4] = (255u << 22); /* c_size[9:0]=255, c_mult=0 */
                m.regs[SD_REG_RESP0 / 4] = 0u;
            }
            break;
        case 7u:
            m.regs[SD_REG_INT_STAT / 4] |= 0x00000002u; /* R1b XFER_COMPLETE */
            break;
        case 16u:
            assert(arg == 512u);
            m.saw_cmd16 = 1;
            break;
        case 6u: /* CMD6 64-byte PIO switch */
            m.cmd6_pos = 0;
            m.regs[SD_REG_INT_STAT / 4] |= 0x00000022u; /* BUF_RD_READY | XFER_COMPLETE */
            break;
        case 17u:
        case 18u: {
            u32 cnt = m.regs[SD_REG_BLKSIZE / 4] >> 16;
            assert((m.regs[SD_REG_BLKSIZE / 4] & 0xffffu) == 0x7200u);
            if (idx == 17u) assert(cnt == 1u && mode == 0x0011u);
            else            assert(cnt > 1u && mode == 0x0037u);
            exec_adma(0, arg, cnt);
            m.regs[SD_REG_INT_STAT / 4] |= 0x00000002u;
            break;
        }
        case 24u:
        case 25u: {
            u32 cnt = m.regs[SD_REG_BLKSIZE / 4] >> 16;
            assert((m.regs[SD_REG_BLKSIZE / 4] & 0xffffu) == 0x7200u);
            if (idx == 24u) assert(cnt == 1u && mode == 0x0001u);
            else            assert(cnt > 1u && mode == 0x0027u);
            exec_adma(1, arg, cnt);
            m.regs[SD_REG_INT_STAT / 4] |= 0x00000002u;
            break;
        }
        default:
            assert(!"unexpected SD command");
        }
    }
}

/* Pull in sd_c.c directly so the test can inspect sd_adma_table address cleanly. */
#include "../sd_c.c"

static void bind_adma_table(void) {
    m.adma_table_host = sd_adma_table;
    m.adma_table_bus = 0x80744000u;
    dma_register(sd_adma_table, sizeof sd_adma_table, m.adma_table_bus);
}

static void test_no_card(void) {
    mock_reset(1, 1, 1);
    dma_reset_regions();
    bind_adma_table();
    m.exs_cd = 1u; /* absent */
    assert(sd_init_after_asm() == SD_E_NO_CARD);
    assert(sd_diag.stage == 1u);
    assert(!sd_is_ready());
    assert(!sd_card_present());
    /* Failure 2 regression guard: no SD card must NOT report DMA busy to NF admission. */
    assert(sd_dma_retired());
    char mdl[40], ser[20], fw[8];
    assert(sd_diag_summary(mdl, ser, fw) == 1);
    assert(strncmp(mdl, "SD e=-4 s=01 ", 13) == 0);
    puts("PASS test_no_card");
}

static void test_uhs1_1v8_handoff_recovery(void) {
    mock_reset(1, 1, 1);
    dma_reset_regions();
    bind_adma_table();

    /* Simulate loader-3.01.bin leaving UHS-I 1.8V + SDR104 tuning active before jump. */
    m.regs[SD_REG_V_IO18 / 4] = 0x00040000u;
    m.regs[SD_REG_HOST_CTRL2 / 4] = 0x000b0000u;
    m.regs[SD_REG_V_CLK_TAP / 4] = 0x00030300u;
    m.regs[SD_REG_V_TUNE / 4] = 0x00010101u;
    m.regs[SD_REG_CAPS0 / 4] = 0x25ec32b2u;
    /* Also verify CMD55 retry on missing APP_CMD + tolerance of sticky ILLEGAL_COMMAND. */
    m.cmd55_omit_app_once = 1;
    m.cmd55_r1_or = 0x00400000u; /* sticky ILLEGAL_COMMAND from prior op */

    assert(sd_init_after_asm() == SD_OK);
    assert(!m.saw_sdh_before_clk);
    assert(m.saw_sw_reset_all && m.saw_dll_after_reset);
    assert(m.v114_cleared_with_strobe);
    assert((m.regs[SD_REG_V_IO18 / 4] & 0x000c0000u) == 0u);
    assert((m.regs[SD_REG_HOST_CTRL2 / 4] & 0x003f0000u) == 0x00100000u);
    assert((m.regs[SD_REG_V_CLK_TAP / 4] & 0x000f0f00u) == 0u);
    assert(m.regs[SD_REG_V_TUNE / 4] == 0u);
    assert((m.regs[SD_REG_V_AHB / 4] & 0x40u) == 0u);
    assert((m.regs[SD_REG_V_CFG / 4] & 2u) == 2u);
    assert((m.regs[SD_REG_V_CTRL / 4] & 0x200u) == 0x200u);
    assert(m.cmd0_count >= 2u);
    assert(sd_diag.pre_v114 == 0x00040000u);
    assert(sd_diag.pre_hc2 == 0x000b0000u);
    assert(sd_diag.caps0 == 0x25ec32b2u);
    assert(sd_is_ready() && sd_dma_retired());

    /* Verify init failure (SD_E_STATUS) still leaves sd_dma_retired() == 1 and populates summary. */
    mock_reset(1, 1, 1);
    dma_reset_regions();
    bind_adma_table();
    m.regs[SD_REG_HOST_CTRL2 / 4] = 0x000b0000u;
    m.fail_cmd55_all = 1;
    assert(sd_init_after_asm() == SD_E_STATUS);
    assert(sd_diag.stage == 7u);
    assert(!sd_is_ready());
    assert(sd_dma_retired());
    char mdl[40], ser[20], fw[8];
    assert(sd_diag_summary(mdl, ser, fw) == 1);
    assert(strcmp(mdl, "SD e=-5 s=07 c=371a i=00018000") == 0);
    assert(strcmp(fw, "h=000b") == 0);
    puts("PASS test_uhs1_1v8_handoff_recovery");
}

static void test_sdhc_hs_adma2_roundtrip(void) {
    mock_reset(1, 1, 1);
    dma_reset_regions();
    bind_adma_table();

    assert(sd_init_after_asm() == SD_OK);
    assert(sd_is_ready());
    assert(sd_dma_retired());
    assert(m.saw_pwr_off && m.saw_pwr_on);
    assert(m.clk_sel == 0x00008000u);
    assert(m.clk_gate_n == 4u && m.clk_gate_log[3] == 0x000000a8u);
    assert(m.regs[SD_REG_V_PAD / 4] == 0x01120010u);
    assert(m.regs[SD_REG_V_TIME / 4] == 0x00003200u);
    assert((m.regs[SD_REG_V_CTRL / 4] & 0x200u) == 0x200u);
    assert((m.regs[SD_REG_V_AHB / 4] & 0x0fu) == 0x0fu);
    assert((m.regs[SD_REG_HOST_PWR / 4] & 0x0f16u) == 0x0f16u); /* 3.3V+ON+ADMA2+HS+4bit */
    assert(sd_diag.clock_khz == 50000u);
    assert(sd_diag.high_speed == 1u);
    assert(sd_diag.bus_width == 4u);
    assert(sd_diag.ccs == 1u);
    assert(sd_diag.rca == 0xaaaau);
    assert(blk_sector_count() == MOCK_SECTORS);

    /* Verify CID decode. */
    char model[40], serial[20], fw[8];
    assert(sd_card_info(model, serial, fw) == 1);
    assert(strcmp(model, "SD SD SC64G") == 0);
    assert(strcmp(serial, "a1b2c3d4") == 0);
    assert(strcmp(fw, "8.0") == 0);

    /* Allocate 128 KiB aligned buffers and register synthetic DMA bus window. */
    static uint8_t tx[256 * SD_SECTOR] __attribute__((aligned(4096)));
    static uint8_t rx[256 * SD_SECTOR] __attribute__((aligned(4096)));
    dma_register(tx, sizeof tx, 0x80500000u);
    dma_register(rx, sizeof rx, 0x80600000u);
    for (size_t i = 0; i < sizeof tx; ++i) tx[i] = (uint8_t)((i * 131u + 17u) & 0xffu);

    /* 1. Write floor protection (LBA < 0x58). */
    assert(blk_write(0x57, 1, tx) == SD_E_PROTECTED);
    assert(m.write_count == 0u);

    /* 2. Single-block write + read (CMD24 / CMD17). */
    assert(blk_write(0x58, 1, tx) == SD_OK);
    assert(m.last_cmd_idx == 24u && m.last_xfer_mode == 0x0001u);
    memset(rx, 0, SD_SECTOR);
    assert(blk_read(0x58, 1, rx) == SD_OK);
    assert(m.last_cmd_idx == 17u && m.last_xfer_mode == 0x0011u);
    assert(memcmp(tx, rx, SD_SECTOR) == 0);

    /* 3. Max 256-sector (128 KiB) multi-block write + read (2 x 64 KiB ADMA2 descs!). */
    assert(blk_write(0x100, 256, tx) == SD_OK);
    assert(m.last_cmd_idx == 25u && m.last_xfer_mode == 0x0027u);
    assert(sd_adma_table[0].attr == 0x0021u && sd_adma_table[0].len == 0u);
    assert(sd_adma_table[1].attr == 0x0023u && sd_adma_table[1].len == 0u);
    memset(rx, 0, sizeof rx);
    assert(blk_read(0x100, 256, rx) == SD_OK);
    assert(m.last_cmd_idx == 18u && m.last_xfer_mode == 0x0037u);
    assert(memcmp(tx, rx, sizeof tx) == 0);

    /* 4. Non-multiple-of-64KiB multi-block (130 sectors = 66,560 B -> 65536 + 1024). */
    assert(blk_write(0x200, 130, tx) == SD_OK);
    assert(sd_adma_table[0].attr == 0x0021u && sd_adma_table[0].len == 0u);
    assert(sd_adma_table[1].attr == 0x0023u && sd_adma_table[1].len == 1024u);
    memset(rx, 0, 130 * SD_SECTOR);
    assert(blk_read(0x200, 130, rx) == SD_OK);
    assert(memcmp(tx, rx, 130 * SD_SECTOR) == 0);

    /* 5. blk_sync waits for DAT0 busy release. */
    m.dat0_busy_polls = 3;
    m.regs[SD_REG_PRESENT / 4] &= ~0x00100000u;
    assert(blk_sync() == SD_OK);
    assert(m.dat0_busy_polls == 0);

    /* 6. Parameter validation (unaligned, count=0, count>256, OOB). */
    assert(blk_read(0x58, 0, rx) == SD_E_PARAM);
    assert(blk_read(0x58, 257, rx) == SD_E_PARAM);
    assert(blk_read(0x58, 1, rx + 2) == SD_E_PARAM);
    assert(blk_read(MOCK_SECTORS, 1, rx) == SD_E_PARAM);

    puts("PASS test_sdhc_hs_adma2_roundtrip");
}

static void test_sdsc_v1_25mhz_fallback(void) {
    mock_reset(0, 0, 0); /* SD v1.0, byte addressing, no HS */
    dma_reset_regions();
    bind_adma_table();

    assert(sd_init_after_asm() == SD_OK);
    assert(sd_diag.ccs == 0u);
    assert(sd_diag.high_speed == 0u);
    assert(sd_diag.clock_khz == 25000u);
    assert(m.saw_cmd16 == 1);
    assert(blk_sector_count() == MOCK_SECTORS);

    static uint8_t buf[4 * SD_SECTOR] __attribute__((aligned(4096)));
    dma_register(buf, sizeof buf, 0x80540000u);
    memset(buf, 0x5a, sizeof buf);
    assert(blk_write(0x60, 4, buf) == SD_OK);
    assert(m.regs[SD_REG_ARG / 4] == (0x60u << 9)); /* byte addressing */
    memset(buf, 0, sizeof buf);
    assert(blk_read(0x60, 4, buf) == SD_OK);
    assert(buf[0] == 0x5a && buf[sizeof buf - 1] == 0x5a);
    puts("PASS test_sdsc_v1_25mhz_fallback");
}

static void test_errors_and_retirement(void) {
    mock_reset(1, 1, 1);
    dma_reset_regions();
    bind_adma_table();
    assert(sd_init_after_asm() == SD_OK);

    static uint8_t buf[4096] __attribute__((aligned(4096)));
    dma_register(buf, sizeof buf, 0x80580000u);

    /* ADMA error -> SD_E_ADMA, recovers lines, retires DMA, stays ready. */
    m.inject_int_err = 0x02008000u; /* ADMA_ERR | ERR_INT */
    assert(blk_read(0x58, 1, buf) == SD_E_ADMA);
    assert(sd_diag.adma_err == 0x05u);
    assert(sd_dma_retired());
    assert(sd_is_ready());

    /* R1 error -> SD_E_STATUS, recovers lines, retries succeed. */
    m.inject_r1_err = 0x80000900u; /* OUT_OF_RANGE */
    assert(blk_read(0x58, 1, buf) == SD_E_STATUS);
    assert(sd_dma_retired());
    assert(blk_read(0x58, 1, buf) == SD_OK);

    /* Card removal -> SD_E_NO_CARD, not ready. */
    m.exs_cd = 1u;
    assert(!sd_is_ready());
    assert(blk_read(0x58, 1, buf) == SD_E_NO_CARD);
    assert(blk_sync() == SD_E_NOT_READY);

    /* Re-init, then timeout -> SD_E_TIMEOUT, poisons ready & does NOT claim DMA retired! */
    m.exs_cd = 0u;
    assert(sd_init_after_asm() == SD_OK);
    m.inject_timeout = 1;
    assert(blk_read(0x58, 1, buf) == SD_E_TIMEOUT);
    assert(!sd_is_ready());
    assert(!sd_dma_retired());
    puts("PASS test_errors_and_retirement");
}

int main(void) {
    test_no_card();
    test_uhs1_1v8_handoff_recovery();
    test_sdhc_hs_adma2_roundtrip();
    test_sdsc_v1_25mhz_fallback();
    test_errors_and_retirement();
    puts("ALL test_sd_c CHECKS PASSED");
    return 0;
}
