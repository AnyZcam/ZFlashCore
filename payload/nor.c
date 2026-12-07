#include "whiteboard.h"
/* Reimplementation of the pinned NOR transcript, never a call into SRAM.
 * FACT anchors: transcript rows I007..012, P017..058, M059..064, E067..081.
 * INFERENCE: inherited controller/read training and exclusive ownership.
 * UNKNOWN: physical capacity/protection, elapsed timing, timeout cancellation.
 * No full init, GIC, interrupt/event, timer, or undocumented recovery writes. */
#include "nor.h"
#include "cpu_zr.h"
#include "shell.h"
#include "crc32.h"
#include "icache.h"
#if defined(PAYLOAD_SAPPATCH) && !defined(NOR_HOST_TEST)
#include "patch_job.h"
#endif
#if PAYLOAD_FLASH_FILE
#include <string.h>
#endif
#if ZR_SMP && defined(__aarch64__) && !defined(NOR_HOST_TEST) && !defined(USB_HOST_TEST)
#include "platform.h"
static volatile uint32_t *worker_cancel;
static volatile uint32_t *worker_step_done;
static int on_secondary(void) {
    uint64_t mpidr;
    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(mpidr));
    return (mpidr & 3u) != 0;
}
#if PAYLOAD_FLASH_FILE
void nor_worker_bind(volatile uint32_t *cancel, volatile uint32_t *step_done) {
    worker_cancel = cancel;
    worker_step_done = step_done;
    __asm__ volatile("dmb sy" ::: "memory");
}
#endif
static int secondary_cancelled(void) {
    volatile uint32_t *p = worker_cancel;
    if (!p) return 0;
    uint32_t v = *p;
    __asm__ volatile("dmb sy" ::: "memory");
    return v != 0;
}
static void secondary_step_done(uint32_t done) {
    volatile uint32_t *p = worker_step_done;
    if (p) *p = done;
}
#ifndef NOR_HOST_TEST
static void secondary_pause_100us(void) {
    /* Pure per-core CNTPCT_EL0 wait; never touches USB, LED, or whiteboard. */
    uint64_t start = platform_ticks();
    for (unsigned n = 0; n < 4096u; ++n) {
        if (platform_ticks() - start >= 100u * PAYLOAD_COUNTER_TICKS_US) break;
    }
}
#endif
#else
static int on_secondary(void) { return 0; }
static int secondary_cancelled(void) { return 0; }
#ifndef PAYLOAD_NOR_READONLY
static void secondary_step_done(uint32_t done) { (void)done; }
#endif
#ifndef NOR_HOST_TEST
static void secondary_pause_100us(void) {}
#endif
#endif
#ifndef NOR_HOST_TEST
#include "probe.h"
#include "usb/cdc.h"
#include "usb/usb.h"
static int nor_hw_read(uint32_t a, uint32_t *v) {
    if (!probe_ready) return 1;
    probe_reset(); return probe_load32(a,v);
}
static int nor_hw_write(uint32_t a, uint32_t v) {
    if (!probe_ready) return 1;
    /* Use only the marked abort-guarded instruction. */
    probe_reset(); return probe_store32(a,v);
}
static void nor_hw_pause(void) {
    if (on_secondary()) { secondary_pause_100us(); return; }
    shell_nor_poll();
}
static unsigned nor_hw_epoch(void) { return cdc_generation(); }
static int nor_hw_connected(void) { return cdc_connected() && !usb_diag.failure; }
#endif
/* INFERENCE policy budgets in100us spin slices, not stock time equivalents.
 * FACT stock CMD1000, EVENT5001 and STATUS5000 rely on frozen CNTPCT.
 * UNKNOWN actual device deadlines. Each slice reads at most32 poll samples. */
#ifndef NOR_CMD_SLICES
#define NOR_CMD_SLICES 100000u
#define NOR_PROGRAM_SLICES 500000u
#define NOR_ERASE_SLICES 1000000u
#define NOR_SETTLE_SLICES 20u
#endif
struct nor_diagnostics nor_diag;
static unsigned epoch, transaction_owned;
static int alive(void) { return transaction_owned || (nor_hw_connected() && epoch==nor_hw_epoch()); }
int nor_span(uint32_t off, uint32_t len) { return len && off<NOR_BOUND && len<=NOR_BOUND-off; }
#ifndef PAYLOAD_NOR_READONLY
_Static_assert(NOR_BOOT_END % NOR_UNIT == 0 && NOR_EG_END % NOR_UNIT == 0 &&
               NOR_BOUND % NOR_UNIT == 0 && NOR_BOOT_END < NOR_EG_END &&
               NOR_EG_END <= NOR_BOUND, "NOR protected region geometry");

/* Data-structure-driven per-model NOR protection table. Ordered most-specific
 * first so nor_danger_label() returns the exact sub-region label; nor_danger()
 * matches any entry covering `unit` (and fails closed above NOR_BOUND). */
static const struct nor_protected_range nor_protected_ranges[] = {
#if defined(PAYLOAD_MODEL_Z8) || defined(PAYLOAD_MODEL_ZF) || defined(PAYLOAD_MODEL_Z5II) || defined(PAYLOAD_MODEL_Z50II)
    /* Z8 / Zf / Z5II / Z50II (64 KiB units, 2048 total):
     *   0..21      R00/R01 bootloader & DRAM training save (u14..15)
     *   22..1431   R02 EG/MAIN writable window [0x0160000, 0x5980000)
     *   1432..2047 SNOR_USER calibration/identity/settings/logs tail */
    { 0u,    1u,    "firststage/bootloader" },
    { 14u,   16u,   "boot parameters" },
    { 0u,    22u,   "bootloader" },
    { 1432u, 2048u, "calibration/identity tail" },
#elif defined(PAYLOAD_MODEL_Z9)
    /* Z9 (128 KiB units, 1024 total; Micron MT35XU01G 2c:5b:1b, strap bit9=1):
     *   0..10     R00/R01 bootloader & DDR calibration SAVE (u4 @ 0x080000)
     *   11..715   R02 EG/MAIN writable window [0x0160000, 0x5980000)
     *   716..1023 SNOR_USER calibration/identity/settings/logs tail */
    { 0u,    1u,    "firststage/bootloader" },
    { 4u,    5u,    "boot parameters" },
    { 0u,    11u,   "bootloader" },
    { 716u,  1024u, "calibration/identity tail" },
#elif defined(PAYLOAD_MODEL_ZR)
    /* ZR (128 KiB units, 1024 total):
     *   0..10     R00/R01 bootloader & DRAM training save (u7)
     *   11..799   R02 EG/MAIN writable window [0x0160000, 0x6400000)
     *   800..1023 SNOR_USER calibration/identity/cloud-keys/settings tail */
    { 0u,    1u,    "firststage/bootloader" },
    { 7u,    8u,    "boot parameters" },
    { 0u,    11u,   "bootloader" },
    { 800u,  1024u, "calibration/identity tail" },
#else
    /* Z6III (128 KiB units, 1024 total):
     *   0..10     R00/R01 bootloader & DRAM training save (u7)
     *   11..715   R02 EG/MAIN writable window [0x0160000, 0x5980000)
     *   716..1023 SNOR_USER calibration/identity/cloud-keys/settings tail */
    { 0u,    1u,    "firststage/bootloader" },
    { 7u,    8u,    "boot parameters" },
    { 0u,    11u,   "bootloader" },
    { 716u,  1024u, "calibration/identity tail" },
#endif
};

static const struct nor_protected_range *nor_protected_find(uint32_t unit) {
    for (unsigned i = 0; i < sizeof nor_protected_ranges / sizeof nor_protected_ranges[0]; ++i) {
        if (unit >= nor_protected_ranges[i].first_unit &&
            unit < nor_protected_ranges[i].end_unit)
            return &nor_protected_ranges[i];
    }
    return 0;
}

int nor_danger(uint32_t unit) {
    return unit >= NOR_BOUND / NOR_UNIT || nor_protected_find(unit) != 0;
}

const char *nor_danger_label(uint32_t unit) {
    const struct nor_protected_range *r = nor_protected_find(unit);
    return r ? r->label : 0;
}
#endif
static int read_reg(unsigned off, uint32_t *v) { return nor_hw_read(NOR_CONTROL+off,v) ? NOR_BUS : NOR_OK; }
static int write_reg(unsigned off, uint32_t v) { return nor_hw_write(NOR_CONTROL+off,v) ? NOR_BUS : NOR_OK; }
static int rmw(unsigned off, uint32_t bits) {
    uint32_t v; int r=read_reg(off,&v); return r ? r : write_reg(off,v|bits);
}
static int finish(int r, int cleanup);
static int begin(void) {
    transaction_owned=shell_patch_committed();
    if (!transaction_owned) epoch=nor_hw_epoch();
    nor_diag.result=nor_diag.cleanup=nor_diag.phase=0;
    nor_diag.mismatch=nor_diag.expected=nor_diag.actual=0;
    if (!alive()) return NOR_CANCEL;
    int r=read_reg(0x90,&nor_diag.last_command);
    if (r) return finish(r,0);
    return nor_diag.last_command&2 ? finish(NOR_BUSY,0) : NOR_OK;
}
/* FACT +90.bit1 clear and MAIN +70.bit5 set are actual consuming predicates.
 * INFERENCE finite work budgets replace counter/IRQ waits. On a cancellation
 * keep polling the already posted command to a boundary; never launch the next
 * operation. UNKNOWN whether timeout cleanup cancels hardware: poison then. */
static int poll(unsigned off, unsigned mask, unsigned want, unsigned *slices) {
    while (*slices) {
        --*slices;
        for (unsigned i=0;i<32;++i) {
            uint32_t v; int r=read_reg(off,&v); if (r) return r;
            if (off==0x90) nor_diag.last_command=v; else nor_diag.last_transfer=v;
            if ((v&mask)==want) return NOR_OK;
        }
        nor_hw_pause();
    }
    return NOR_TIMEOUT;
}
static int command(uint32_t word) {
    unsigned budget=NOR_CMD_SLICES;
    int r=write_reg(0x90,word);
    return r ? r : poll(0x90,2,0,&budget);
}
static int status(uint32_t word, unsigned *budget, uint32_t *value) {
    /* FACT E073/074, E077/078: preserve BOTH launch writes, fresh R|1. */
    int r=write_reg(0x90,word);
    if (!r) r=rmw(0x90,1);
    if (!r) r=poll(0x90,2,0,budget);
    return r ? r : read_reg(0xa0,value);
}
static int finish(int r, int cleanup) {
    nor_diag.result=(uint32_t)r; nor_diag.cleanup=(uint32_t)cleanup;
    /* Operator policy: uncertainty escalates shell authorization on ALL units.
     * Preserve the first cause across later successes/failures and sessions.
     * No automatic reset/retry/unlock or controller recovery is implied. */
    if ((r || cleanup) && !nor_diag.poisoned) {
        nor_diag.poison_result=(uint32_t)r;
        nor_diag.poison_cleanup=(uint32_t)cleanup;
        nor_diag.poison_phase=nor_diag.phase;
        nor_diag.poisoned=1;
    }
    return r ? r : cleanup;
}
int nor_read(uint32_t off, void *bytes, uint32_t len) {
    if (!nor_span(off,len) || !bytes || len>512) return NOR_ARGUMENT;
    uint8_t *p=bytes;
    /* FACT array copy needs no command. INFERENCE aligned word reads plus
     * byte extraction give strict-align byte edges, inside the software bound. */
    while (len) {
        uint32_t v; int r=nor_hw_read(NOR_BASE+(off&~3u),&v);
        if (r) return finish(NOR_BUS,0);
        unsigned first=off&3, n=4-first; if (n>len) n=len;
        for (unsigned i=0;i<n;++i) p[i]=(uint8_t)(v>>(8*(first+i)));
        p+=n; off+=n; len-=n;
    }
    return NOR_OK;
}
/* Stream-only optimization: same 32-bit array loads, one guard per bounded
 * copy. No register/array stores. Mutation verification retains nor_read. */
int nor_stream_read(uint32_t off, void *bytes, uint32_t len) {
    if (!nor_span(off,len) || !bytes || len>512) return NOR_ARGUMENT;
#ifndef NOR_HOST_TEST
    if (!((off|len|(uintptr_t)bytes)&3)) {
        if (!probe_ready) return finish(NOR_BUS,0);
        probe_reset();
        return probe_copy32(NOR_BASE+off,bytes,len/4) ? finish(NOR_BUS,0) : NOR_OK;
    }
#endif
    return nor_read(off,bytes,len);
}
/* Shared by pull, range hash and whole-unit consent. Keep alignment edges and unsupported
 * CPUs on the proven copy then CRC path. Failure never publishes new CRC. */
int nor_stream_crc_read(uint32_t off, void *bytes, uint32_t len, uint32_t *crc) {
    if (!nor_span(off,len) || !bytes || !crc || len>512) return NOR_ARGUMENT;
#ifndef NOR_HOST_TEST
    if (!(off&3) && !((len|(uintptr_t)bytes)&7) && crc32_hardware()) {
        if (!probe_ready) return finish(NOR_BUS,0);
        probe_reset();
        return probe_copy_crc32(NOR_BASE+off,bytes,len/4,crc) ? finish(NOR_BUS,0) : NOR_OK;
    }
#endif
    int r=nor_stream_read(off,bytes,len);
    if (!r) *crc=crc32_update(*crc,bytes,len);
    return r;
}
static void flash_service(void) {
    if (on_secondary()) return;
#if defined(PAYLOAD_SAPPATCH) && !defined(NOR_HOST_TEST)
    patch_control_point();
#else
    nor_hw_pause();
#endif
}
static int flash_read_cancelled(void) {
    if (on_secondary()) return secondary_cancelled();
    return whiteboard_cancelled() && (!shell_patch_committed() || whiteboard_flash_cancelled());
}
int nor_flash_read(uint32_t off, void *bytes, uint32_t len) {
    if (!nor_span(off,len) || !bytes) return NOR_ARGUMENT;
    uint8_t *dst=bytes;
    uint32_t done=0;
    while (len) {
        flash_service();
        if (flash_read_cancelled()) return NOR_CANCEL;
        int rc=NOR_OK;
        uint64_t window=icache_window_open();
        do {
            uint32_t take=len>NOR_DATA_MAX ? NOR_DATA_MAX : len;
            rc=nor_stream_read(off,dst,take);
            if (rc) break;
            off+=take; dst+=take; len-=take; done+=take;
        } while ((done & 4095u) && len);
        icache_window_close(window);
        if (rc) return rc;
    }
    return NOR_OK;
}
int nor_flash_crc_read(uint32_t off, void *bytes, uint32_t len, uint32_t *crc) {
    if (!nor_span(off,len) || !bytes || !crc) return NOR_ARGUMENT;
    uint8_t *dst=bytes;
    uint32_t done=0;
    while (len) {
        flash_service();
        if (flash_read_cancelled()) return NOR_CANCEL;
        int rc=NOR_OK;
        uint64_t window=icache_window_open();
        do {
            uint32_t take=len>NOR_DATA_MAX ? NOR_DATA_MAX : len;
            rc=nor_stream_crc_read(off,dst,take,crc);
            if (rc) break;
            off+=take; dst+=take; len-=take; done+=take;
        } while ((done & 4095u) && len);
        icache_window_close(window);
        if (rc) return rc;
    }
    return NOR_OK;
}
int nor_id(uint32_t *id) {
    if (!id) return NOR_ARGUMENT;
    int r=begin(); if (r) return r;
    nor_diag.phase=1;
    r=command(0x9eb30401);
    if (!r) r=read_reg(0xa0,id);
    if (!r && !alive()) r=NOR_CANCEL;
    if (!r) *id&=0xffffff;
    return finish(r,0);
}
#ifdef PAYLOAD_NOR_RW265
#ifdef PAYLOAD_MILESTONE_N
/* Share the linker's bounded executable gaps on the space-limited N image. */
#define PROBE_SECTION(area) __attribute__((section(".nor_probe_" #area),noinline))
#else
#define PROBE_SECTION(area)
#endif
/* Cadence command layout inferred from the stock ID/status/addressed commands.
 * Only this fixed read sequence can call it. +a4 is under qualification. */
static PROBE_SECTION(c) int probe_flash_read(unsigned opcode, unsigned addr_bytes, uint32_t addr,
                                             unsigned dummy, unsigned count, uint32_t *words) {
    if (!alive()) return NOR_CANCEL;
    nor_diag.phase=opcode;
    uint32_t word=(opcode<<24) | (1u<<23) | ((count-1)<<20) | (dummy<<7) | 1u;
    int r=NOR_OK;
    if (addr_bytes) {
        r=write_reg(0x94,addr);
        word |= (1u<<19) | ((addr_bytes-1)<<16);
    } else {
        word |= 3u<<16; /* Inactive address-length field in stock 9Eh. */
    }
    if (!r) r=command(word);
    if (!r) r=read_reg(0xa0,words);
    if (!r && count==8) r=read_reg(0xa4,words+1);
    return r;
}
static PROBE_SECTION(c) uint32_t sfdp_density_offset(const struct nor_sfdp_sample *s) {
    uint32_t at=s->parameter[1]&0xffffff, dwords=s->parameter[0]>>24;
    unsigned headers_end=16+8*((s->header[1]>>16)&0xff);
    if ((s->parameter[0]&0xff)!=0 || (s->parameter[1]>>24)!=0xff || dwords<2 || (at&3) ||
        at<headers_end || at>2048-4*dwords) return 0;
    return at+4;
}
static PROBE_SECTION(stream) unsigned sfdp_matches(const struct nor_sfdp_sample *s, unsigned ddr) {
    /* A wrong frame can complete normally. FF alone cannot establish extended SPI. */
    unsigned vcr=s->vcr0&0xffff;
    return s->header[0]==s->burst[0] && s->header[1]==s->burst[1] &&
        (s->density==0x3fffffff || s->density==0x8000001e) &&
        ((s->jedec&0xffffff)==0x1b5b2c || (s->jedec&0xffffff)==0x1b68c8) &&
        (ddr ? (vcr==0xe7e7 || vcr==0xc7c7) : (vcr==0xffff || vcr==0xdfdf));
}
PROBE_SECTION(a) int nor_sfdp_probe(enum nor_probe_framing framing, struct nor_sfdp_sample *s) {
    if (!s || (unsigned)framing>NOR_PROBE_SDR4) return NOR_ARGUMENT;
    *s=(struct nor_sfdp_sample){0};
    unsigned ddr=framing==NOR_PROBE_DDR;
    unsigned width=ddr ? 4 : 3;
    int r=begin(); if (r) return r;
    /* Independent four-byte reads provide an oracle for both words of the burst. */
    for (unsigned i=0;!r && i<2;++i) r=probe_flash_read(0x5a,width,4*i,8,4,&s->header[i]);
    if (!r) r=probe_flash_read(0x5a,width,0,8,8,s->burst);
    for (unsigned i=0;!r && i<2;++i) r=probe_flash_read(0x5a,width,8+4*i,8,4,&s->parameter[i]);
    uint32_t at=(!r && s->header[0]==0x50444653) ? sfdp_density_offset(s) : 0;
    if (at) {
        r=probe_flash_read(0x5a,width,at,8,4,&s->density);
        s->density_read=!r;
    }
    if (!r) r=probe_flash_read(0x85,framing==NOR_PROBE_SDR3 ? 3 : 4,0,8,2,&s->vcr0);
    if (!r) r=probe_flash_read(0x9f,0,0,ddr ? 8 : 0,4,&s->jedec);
    if (!r && !alive()) r=NOR_CANCEL;
    if (!r) s->qualified=sfdp_matches(s,ddr);
    return finish(r,0);
}
#endif
int nor_stat(void) {
    /* While poisoned stat only snapshots controller/strap; flash status stays
     * stale. Explicit read/hash/id and authorized mutations remain callable. */
    int r=read_reg(0x90,&nor_diag.last_command);
    if (!r) r=read_reg(0x70,&nor_diag.last_transfer);
    uint32_t strap;
    if (!r && nor_hw_read(NOR_STRAP_ADDR,&strap)) r=NOR_BUS;
    if (r) return finish(r,0);
    nor_diag.geometry=0x10000+((strap<<NOR_STRAP_SHIFT)&0x10000); /* FACT B124/125 / Z50II PDR9.6. */
    if (nor_diag.poisoned) return NOR_OK;
    r=begin(); if (r) return r;
    unsigned budget=NOR_CMD_SLICES;
    r=status(0x05930400,&budget,&nor_diag.status05);
    if (!r && alive()) { budget=NOR_CMD_SLICES; r=status(0x70930400,&budget,&nor_diag.status70); }
    if (!r && !alive()) r=NOR_CANCEL;
    return finish(r,0);
}
#ifndef PAYLOAD_NOR_READONLY
static int compare(uint32_t off, const uint8_t *data, uint32_t len) {
    uint8_t bytes[512];
    while (len) {
        unsigned n=len>sizeof bytes ? sizeof bytes : len;
        int r=nor_read(off,bytes,n); if (r) return r;
        for (unsigned i=0;i<n;++i) if (bytes[i]!=(data ? data[i] : 255)) {
            nor_diag.mismatch=off+i; nor_diag.expected=data ? data[i] : 255;
            nor_diag.actual=bytes[i]; return NOR_VERIFY;
        }
        off+=n; len-=n; if (data) data+=n;
        nor_hw_pause(); if (!alive()) return NOR_CANCEL;
    }
    return NOR_OK;
}
static int subset(uint32_t off, const uint8_t *data, uint32_t len) {
    uint8_t bytes[512];
    while (len) {
        unsigned n=len>sizeof bytes ? sizeof bytes : len;
        int r=nor_read(off,bytes,n); if (r) return r;
        for (unsigned i=0;i<n;++i) if (data[i] & ~bytes[i]) {
            nor_diag.mismatch=off+i; nor_diag.expected=bytes[i]&data[i];
            nor_diag.actual=bytes[i]; return NOR_VERIFY;
        }
        off+=n; len-=n; data+=n;
        nor_hw_pause(); if (!alive()) return NOR_CANCEL;
    }
    return NOR_OK;
}
static int feed_words(uint32_t address, const uint8_t *data, unsigned n) {
    for (unsigned i=0;i<n;i+=4) {
        uint32_t word=(uint32_t)data[i]|((uint32_t)data[i+1]<<8)|
            ((uint32_t)data[i+2]<<16)|((uint32_t)data[i+3]<<24);
        if (nor_hw_write(address+i,word)) return NOR_BUS;
    }
    return NOR_OK;
}
#if PAYLOAD_FLASH_FILE
static int flash_feed_page(uint32_t address, const uint8_t *data) {
#ifdef NOR_HOST_TEST
    return feed_words(address,data,256u);
#else
    _Alignas(4) uint8_t aligned[256];
    if ((uintptr_t)data&3) { memcpy(aligned,data,sizeof aligned); data=aligned; }
    if (!probe_ready) return NOR_BUS;
    probe_reset();
    return probe_eg_feed_page(address,data) ? NOR_BUS : NOR_OK;
#endif
}
#endif
static int all_ff_span(const uint8_t *data, uint32_t len) {
    while (len && ((uintptr_t)data & 7u)) {
        if (*data++ != 0xffu) return 0;
        --len;
    }
    while (len >= 8u) {
        uint64_t w;
        __builtin_memcpy(&w, __builtin_assume_aligned(data, 8), sizeof w);
        if (w != UINT64_MAX) return 0;
        data += 8u; len -= 8u;
    }
    while (len--) if (*data++ != 0xffu) return 0;
    return 1;
}
static int flash_write_cancelled(void) {
    if (on_secondary()) return secondary_cancelled();
    return whiteboard_flash_cancelled();
}
static void nor_mark_changed(void) {
    if (!on_secondary()) whiteboard_nor_changed();
}
static void flash_step_progress(uint32_t done) {
    if (on_secondary()) { secondary_step_done(done); return; }
#if PAYLOAD_FLASH_SCRATCH_TRIAL || SAPP_WB_LEGS
    struct published_whiteboard *w = whiteboard_writer();
    if (w->flash.kind >= 1u && w->flash.kind <= 5u) w->job.step_done = done;
#if SAPP_WB_LEGS
    if (w->flash_legs.active && w->flash.kind >= 5u)
        __atomic_store_n(&w->flash_legs.eg.step_done, done, __ATOMIC_RELAXED);
#endif
#else
    (void)done;
#endif
}
static int program_span(uint32_t off, const uint8_t *data, uint32_t len, int prepared) {
    if (!data || !nor_span(off,len) || ((off|len)&3) ||
        len>(prepared ? NOR_UNIT : NOR_DATA_MAX) ||
        off/NOR_UNIT!=(off+len-1)/NOR_UNIT) return NOR_ARGUMENT;
    if (prepared && all_ff_span(data,len)) {
        if (flash_write_cancelled()) return NOR_CANCEL;
        flash_step_progress(len);
        return NOR_OK;
    }
    int r=begin(); if (r) return r;
    nor_diag.phase=2;
    /* Dev raw program authenticates the current unit for every address.
     * Programming can only clear bits. Production's ordinary program
     * path requires erased bytes. Prepared whole-unit flash/patch relies on
     * caller blank proof or full post-write verification. */
    if (!prepared) {
        r=(PAYLOAD_DEV_EXTRACT || nor_danger(off/NOR_UNIT)) ? subset(off,data,len) : compare(off,0,len);
        if (r) return r==NOR_VERIFY ? NOR_NOT_ERASED : r;
    }
    if (!alive()) return NOR_CANCEL;
    r=command(0x06000001);
    if (r) return finish(r,0); /* FACT initial WREN failure has no WRDI. */
    int setup=1;
    if (!alive()) r=NOR_CANCEL;
    if (!r) r=write_reg(0,0x010000c9);
    if (!r) r=write_reg(0x44,4);
    if (!r) r=write_reg(0x38,0x0c010005);
    if (!r) r=write_reg(0x58,0);
    if (!r) r=rmw(0x40,4);
    uint32_t original=off, total=len; const uint8_t *source=data;
    nor_diag.phase=3;
    while (!r && len) {
        if (!alive() || (prepared && flash_write_cancelled())) { r=NOR_CANCEL; break; }
        unsigned n=256-(off&255); if (n>len) n=len;
        if (prepared && all_ff_span(data,n)) {
            off+=n; data+=n; len-=n;
            flash_step_progress(off-original);
            flash_service();
            continue;
        }
        r=write_reg(0x1c,off);
        if (!r) r=write_reg(0x78,off);
        if (!r) r=write_reg(0x7c,n);
        if (!r) r=write_reg(0x80,6);
        if (!r) { nor_mark_changed(); r=write_reg(0x70,1); }
#if PAYLOAD_FLASH_FILE
        if (!r) r=(prepared && n==256u) ? flash_feed_page(NOR_BASE+off,data) : feed_words(NOR_BASE+off,data,n);
#else
        if (!r) r=feed_words(NOR_BASE+off,data,n);
#endif
        if (!r) {
            unsigned budget=NOR_PROGRAM_SLICES;
            r=poll(0x70,0x20,0x20,&budget);
            /* FACT fresh R|0x20 after completion; loader also does it after
             * its timeout. UNKNOWN abort semantics: retain error and poison. */
            int ack=rmw(0x70,0x20); if (!r) r=ack;
            if (r) { int clear=rmw(0x40,4); if (clear) nor_diag.cleanup=clear; }
        }
        off+=n; data+=n; len-=n;
        if (prepared) {
            /* Every acknowledged physical page updates progress and services EP0/cancel
             * without adding an artificial 99 us spin delay floor. */
            if (!r) flash_step_progress(off-original);
            flash_service();
        } else {
            nor_hw_pause();
        }
    }
    nor_diag.phase=4;
    int cleanup=setup ? write_reg(0,0x030000c9) : 0;
    int more=write_reg(0x58,2); if (!cleanup) cleanup=more;
    more=command(0x04000001); if (!cleanup) cleanup=more;
    if (!cleanup) cleanup=(int)nor_diag.cleanup;
    if (!r && !alive()) r=NOR_CANCEL;
    if (!r && !cleanup && !prepared) { nor_diag.phase=5; r=compare(original,source,total); }
    return finish(r,cleanup);
}
int nor_program(uint32_t off, const uint8_t *data, uint32_t len) {
    return program_span(off,data,len,0);
}
static int erase_unit(uint32_t unit, int verify_here) {
    if (unit>=NOR_BOUND/NOR_UNIT) return NOR_ARGUMENT;
    int r=begin(); if (r) return r;
    uint32_t strap;
    if (nor_hw_read(NOR_STRAP_ADDR,&strap)) return finish(NOR_BUS,0);
    nor_diag.geometry=0x10000+((strap<<NOR_STRAP_SHIFT)&0x10000);
    if (nor_diag.geometry > NOR_UNIT || (NOR_UNIT % nor_diag.geometry) != 0)
        return finish(NOR_ARGUMENT, 0);
    uint32_t first=unit*NOR_UNIT, end=first+NOR_UNIT;
    int started=0;
    for (uint32_t off=first; !r && off<end; off+=nor_diag.geometry) {
        if (!alive() || flash_write_cancelled()) { r=NOR_CANCEL; break; }
        nor_diag.phase=6; r=command(0x06000001);
        if (r) return finish(r,0); /* FACT WREN failure returns directly. */
        started=1;
        if (!alive()) { r=NOR_CANCEL; break; }
        r=command(0x50000001);
        if (!r && !alive()) r=NOR_CANCEL;
        if (!r) r=write_reg(0x94,off);
        if (!r) { nor_mark_changed(); r=command(0xdc0b0001); }
        if (r) break;
        nor_diag.phase=7;
        /* FACT FINE201 is an unconditional CNTPCT/25 delay before05.
         * INFERENCE 20x100us conservative spin slices replace it. UNKNOWN
         * exact stock wall duration/current calibration; not timer emulation. */
        for (unsigned i=0;i<NOR_SETTLE_SLICES;++i) nor_hw_pause();
        unsigned budget=NOR_ERASE_SLICES;
        do {
            r=status(0x05930400,&budget,&nor_diag.status05);
            if (r || !(nor_diag.status05&1)) break;
            /* FACT command-busy and repeated05 share one deadline. Charge
             * even immediately-ready commands so WIP cannot evade the cap. */
            nor_hw_pause();
        } while (budget);
        if (!r && (nor_diag.status05&1)) r=NOR_TIMEOUT;
        if (!r) {
            nor_diag.phase=8; budget=NOR_CMD_SLICES;
            r=status(0x70930400,&budget,&nor_diag.status70);
            if (!r && (nor_diag.status70&0x20)) r=NOR_FLASH_ERROR;
        }
        if (!r && !alive()) r=NOR_CANCEL;
    }
    nor_diag.phase=9;
    int cleanup=started ? command(0x04000001) : 0;
    if (!r && !cleanup && verify_here) { nor_diag.phase=10; r=compare(first,0,NOR_UNIT); }
    return finish(r,cleanup);
}
int nor_erase(uint32_t unit) {
    return erase_unit(unit,1);
}
int nor_flash_erase(uint32_t unit) {
    if (!shell_patch_committed() || nor_danger(unit) || unit>=NOR_BOUND/NOR_UNIT) return NOR_ARGUMENT;
    /* Callers verify blank (FS_BLANK) or full post-write digest (history_mixed). */
    return erase_unit(unit,0);
}
int nor_flash_program(uint32_t unit, const uint8_t *data, uint32_t len) {
    if (!shell_patch_committed() || nor_danger(unit) || unit>=NOR_BOUND/NOR_UNIT ||
        !data || len!=NOR_UNIT) return NOR_ARGUMENT;
    return program_span(unit*NOR_UNIT,data,len,1);
}
#endif
