#ifndef SAPP_SD_C_H
#define SAPP_SD_C_H
#include "model_profile.h"
#include <stddef.h>
#include <stdint.h>
typedef uint32_t u32;
typedef uint64_t u64;

/* Nikon Zf (Slot 1) / Z5II (Slot 1) / Z50II (single SD slot) F_SDH30 SDHCI 3.0 controller (verified from loader-3.01.bin, loader-1.10.bin & loader-1.03.bin). */
#define SD_BASE          UINT64_C(0x17820000)
#define SD_EXS_CD        UINT64_C(0x17a0000c) /* bit 0 active-low: 0=present, 1=absent */
#define SD_GPIO_PWR      UINT64_C(0x0d151048) /* GPIO18.4: 0x100000=OFF, 0x100010=ON */
#define SD_CLK_SEL       UINT64_C(0x0d152000)
#define SD_CLK_GATE      UINT64_C(0x0d1520a0)
#define SD_DMA_CPU_BIAS  UINT64_C(0x7c0000000) /* bus_addr = cpu_addr - 0x7c0000000 */

#define SD_PAGE          4096u
#define SD_SECTOR        512u
#define SD_MAX_SECTORS   256u                 /* 128 KiB per ADMA2 op (2 x 64 KiB descs) */
#define SD_WRITE_FLOOR   UINT64_C(0x58)       /* Preserve MBR and raw records 0x40..0x57 */

#ifdef PAYLOAD_MILESTONE_C
#define SD_TIMEOUT_TICKS ((u64)PAYLOAD_COUNTER_HZ * 10u)
#ifndef SD_POLL_CAP
#define SD_POLL_CAP      PAYLOAD_COUNTER_POLL_CAP
#endif
#else
#define SD_TIMEOUT_TICKS UINT64_C(240000000)
#ifndef SD_POLL_CAP
#define SD_POLL_CAP      0x04000000u
#endif
#endif

/* Standard SDHCI register offsets from SD_BASE. */
#define SD_REG_BLKSIZE   0x04u
#define SD_REG_ARG       0x08u
#define SD_REG_XFER_CMD  0x0cu
#define SD_REG_RESP0     0x10u
#define SD_REG_RESP1     0x14u
#define SD_REG_RESP2     0x18u
#define SD_REG_RESP3     0x1cu
#define SD_REG_DATA_PORT 0x20u
#define SD_REG_PRESENT   0x24u
#define SD_REG_HOST_PWR  0x28u
#define SD_REG_CLK_RST   0x2cu
#define SD_REG_INT_STAT  0x30u
#define SD_REG_INT_EN    0x34u
#define SD_REG_SIG_EN    0x38u
#define SD_REG_HOST_CTRL2 0x3cu /* Auto CMD / Host Control 2: bit 19=1.8V, [18:16]=UHS */
#define SD_REG_CAPS0     0x40u
#define SD_REG_ADMA_ERR  0x54u
#define SD_REG_ADMA_ADDR 0x58u

/* F_SDH30 vendor wrapper registers (verified from loader-3.01.bin). */
#define SD_REG_V_AHB     0x100u /* |= 0x0f for ADMA2 burst; &= ~0x40 on init */
#define SD_REG_V_TUNE    0x108u /* SDR104 tuning control (clear to 0 on legacy init) */
#define SD_REG_V_IO18    0x114u /* 1.8V I/O pad regulator latch: bit 19 strobe, bit 18 1.8V */
#define SD_REG_V_CTRL    0x124u /* |= 0x200 on mode-5 init */
#define SD_REG_V_DLL0    0x1e0u /* 0x10000 assert -> 0 release */
#define SD_REG_V_DLL1    0x1e4u /* 0x000f0101 default */
#define SD_REG_V_RST     0x200u /* 0 reset / 0x10000 pwr-off / 1 release */
#define SD_REG_V_CLK_TAP 0x204u /* clock tap/phase control (&= 0xfff0f0ff on legacy init) */
#define SD_REG_V_CFG     0x210u /* (& 0xfffcfcfc) | 2 */
#define SD_REG_V_PAD     0x224u /* 0x01120010 */
#define SD_REG_V_MUX     0x230u /* (& ~0xf) | 1 */
#define SD_REG_V_TIME    0x250u /* 0x3200 */

/* 8-byte 32-bit ADMA2 descriptor (loader-3.01.bin:0x40047010..709c). */
struct sd_adma2_desc {
    uint16_t attr; /* 0x0021 = TRAN|VALID; 0x0023 = TRAN|END|VALID */
    uint16_t len;  /* 1..65535 bytes; 0 encodes 65,536 bytes */
    uint32_t addr; /* 32-bit SD bus address (cpu_addr - SD_DMA_CPU_BIAS) */
};
_Static_assert(sizeof(struct sd_adma2_desc) == 8, "ADMA2 descriptor size");

enum sd_result {
    SD_OK = 0,
    SD_E_PARAM = -1,
    SD_E_BUSY = -2,
    SD_E_NOT_READY = -3,
    SD_E_NO_CARD = -4,
    SD_E_STATUS = -5,
    SD_E_ADMA = -6,
    SD_E_TIMEOUT = -7,
    SD_E_POLL_CAP = -8,
    SD_E_GEOMETRY = -9,
    SD_E_PROTECTED = -10
};

struct sd_diagnostics {
    int error;
    u32 stage;
    u32 rca;
    u32 ccs;
    u32 high_speed;
    u32 bus_width;
    u32 clock_khz;
    u32 ocr;
    u32 cid[4];
    u32 csd[4];
    u32 last_cmd;
    u32 last_int;
    u32 last_r1;
    u32 adma_err;
    u32 posted;
    u32 completed;
    u32 pre_hc2;
    u32 pre_v114;
    u32 pre_present;
    u32 post_present;
    u32 post_clk;
    u32 post_pwr;
    u32 caps0;
};

extern volatile struct sd_diagnostics sd_diag;

int sd_init_after_asm(void);
int sd_is_ready(void);
int sd_dma_retired(void);
int sd_card_present(void);
int sd_card_info(char model[40], char serial[20], char fw[8]);
int sd_diag_summary(char model[40], char serial[20], char fw[8]);

int blk_read(u64 lba, u32 count, void *buffer);
int blk_write(u64 lba, u32 count, const void *buffer);
int blk_sync(void);
u64 blk_sector_count(void);

#ifdef SD_HOST_TEST
u32 sd_test_read32(u64 addr);
void sd_test_write32(u64 addr, u32 value);
u64 sd_test_ticks(void);
void sd_test_barrier(void);
void sd_test_delay_us(unsigned us);
int sd_test_cpu_to_bus(const void *ptr, u32 *bus_out);
#endif
#endif
