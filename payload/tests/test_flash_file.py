"""End-to-end host tests for flash eg / flash li / flash both over SAP1 + FatFs."""
import binascii
import ctypes as C
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
import zlib

import test_sap1_product as sap
from test_client_update import crc as crc16_be

P = Path(__file__).resolve().parents[1]
UNIT = 128 * 1024
LPAGE = 2048
EG_BASE_UNIT = 11
EG_UNITS = 6
LI_PAGES = 16
A64_HEAD = bytes.fromhex("df4f03d5")


def mk_eg(raw):
    return A64_HEAD + raw[4:]


def mk_li(raw):
    return b"NISI" + raw[4:]


FIXTURE_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shell.h"
#include "whiteboard.h"
#include "client_card.h"
#include "client_flash_file.h"
#include "ff.h"
#include "nvme_c.h"
#include "crc32.h"
#include "nor.h"
#include "sappatch.h"
#include "patch_job.h"
#include "nand_ftl.h"
#include "nand_history.h"
#include "nf_init.h"
#include "usb/cdc.h"

static FATFS fs;
static FILE *image;
static unsigned generation, connected;
enum { PARTITION_LBA = 2048, EG_BASE = NOR_BOOT_END / NOR_UNIT, EG_SLOTS = 6, LI_SLOTS = 16 };
static uint8_t mbr[NVME_SECTOR];
static u64 sectors;
static uint8_t rx[200000];
static unsigned rd, available, out_at;
static char output[65536];
static int provision;

volatile struct nf_diagnostics nf_diag;
int probe_ready = 1;

uint8_t mock_nor[EG_SLOTS * NOR_UNIT];
uint8_t mock_li[LI_SLOTS * HISTORY_PAGE];
uint8_t mock_li_mapped[LI_SLOTS];
unsigned eg_erases, eg_programs, li_writes, li_opens, li_flushes, mutations;
unsigned shared_nor_erases, shared_nor_programs, shared_nor_reads, shared_nor_crc_reads, shared_nand_writes;
unsigned legacy_nor_erases, legacy_nor_programs, legacy_nand_writes;
unsigned li_read_faults, eg_read_faults, eg_prog_faults;
unsigned eg_nor_calls_outside_worker;
unsigned op_log[64]; /* 1=LI write, 2=EG erase */
unsigned op_log_len;
unsigned mid_write_eg_ticks;
unsigned mid_write_patch_ticks;
uint8_t mid_write_ep0_log[32][96];
unsigned mid_write_ep0_count;
unsigned corrupt_nor_on_verify, corrupt_li_on_verify;
extern unsigned patch_host_fail_smp;
extern unsigned patch_host_parallel_used;
extern unsigned patch_host_in_worker;
extern unsigned patch_host_eg_steps;
extern void patch_host_tick_nor(unsigned turns);
static uint8_t *hist_pages[HISTORY_END - HISTORY_FIRST];
static uint64_t hist_seq = 1;
static struct patch_region spy_regions[2];
unsigned use_spy_regions;

/* Also support scratch unit 885 / LPN 5000 when testing coexistence with trial. */
#if PAYLOAD_FLASH_SCRATCH_TRIAL
#include "client_flash_trial.h"
uint8_t scratch_nor[NOR_UNIT];
uint8_t scratch_li[HISTORY_PAGE];
unsigned scratch_li_mapped;
#endif

int nvme_is_ready(void) { return image != NULL; }
int nvme_dma_retired(void) { return image != NULL; }
unsigned nand_storage_blocked(void) { return 0; }
void perf_init(void) {}
void shell_storage_poll(void) {}
u64 blk_sector_count(void) { return PARTITION_LBA + sectors; }

int blk_read(u64 lba, u32 count, void *buffer) {
    if (!count || count > NVME_MAX_SECTORS || ((uintptr_t)buffer & (NVME_PAGE - 1u))) abort();
    if (lba < PARTITION_LBA) {
        unsigned prefix = PARTITION_LBA - (unsigned)lba;
        if (prefix > count) prefix = count;
        memset(buffer, 0, prefix * NVME_SECTOR);
        if (lba == 0) memcpy(buffer, mbr, sizeof mbr);
        buffer = (uint8_t *)buffer + prefix * NVME_SECTOR;
        lba += prefix;
        count -= prefix;
        if (!count) return 0;
    }
    return fseeko(image, (off_t)(lba - PARTITION_LBA) * NVME_SECTOR, SEEK_SET) ||
           fread(buffer, NVME_SECTOR, count, image) != count;
}

int blk_write(u64 lba, u32 count, const void *buffer) {
    if (!count || count > NVME_MAX_SECTORS || ((uintptr_t)buffer & (NVME_PAGE - 1u))) abort();
    if (lba < PARTITION_LBA || lba + count > blk_sector_count()) abort();
    return fseeko(image, (off_t)(lba - PARTITION_LBA) * NVME_SECTOR, SEEK_SET) ||
           fwrite(buffer, NVME_SECTOR, count, image) != count;
}

int blk_sync(void) { return fflush(image); }
int __real_shell_storage_writes_allowed(void);
int __wrap_shell_storage_writes_allowed(void) {
    return provision || __real_shell_storage_writes_allowed();
}

static uint8_t *nor_slot(uint32_t at, uint32_t n) {
    uint32_t base = EG_BASE * NOR_UNIT, size = EG_SLOTS * NOR_UNIT;
    if (at >= base && at - base <= size && n <= size - (at - base))
        return mock_nor + (at - base);
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    uint32_t unit = at / NOR_UNIT, off = at % NOR_UNIT;
    if (unit == FLASH_SCRATCH_UNIT && n <= NOR_UNIT - off) return scratch_nor + off;
#endif
    return NULL;
}

int nor_stream_read(uint32_t at, void *dst, uint32_t n) {
    if (!n || n > NOR_DATA_MAX) return NOR_ARGUMENT;
    uint8_t *p = nor_slot(at, n);
    if (!p) return NOR_BUS;
    memcpy(dst, p, n);
    if (eg_read_faults && n == FLASH_NOR_PAGE) {
        --eg_read_faults;
        ((uint8_t *)dst)[0] ^= 1;
    }
    return NOR_OK;
}

int nor_read(uint32_t at, void *dst, uint32_t n) {
    if (at == 0x1680a8u && n == 32) {
        uint64_t ptrs[4] = { 0x40168000u, 0, 0, 0x40200000u };
        memcpy(dst, ptrs, 32);
        return NOR_OK;
    }
    if (at >= 0x200000u && at < 0x208000u && n == 512) {
#ifdef PAYLOAD_MODEL_Z8
        static const uint8_t ver[] = "Engine %s - %d\0Ver.03.11.b0";
#elif defined(PAYLOAD_MODEL_Z6III)
        static const uint8_t ver[] = "Engine %s - %d\0Ver.02.00.i1";
#else
        static const uint8_t ver[] = "Engine %s - %d\0Ver.01.11.00";
#endif
        memset(dst, 0, n);
        for (unsigned i = 0; i < n; ++i) {
            unsigned j = at + i - (0x200000u + 63u * 512u - 12u);
            if (j < sizeof ver) ((uint8_t *)dst)[i] = ver[j];
        }
        return NOR_OK;
    }
    return nor_stream_read(at, dst, n);
}

int nor_stream_crc_read(uint32_t at, void *dst, uint32_t n, uint32_t *crc) {
    int r = nor_stream_read(at, dst, n);
    if (!r) *crc = crc32_update(*crc, dst, n);
    return r;
}

int nor_flash_read(uint32_t at, void *dst, uint32_t n) {
    ++shared_nor_reads;
    if ((flash_both_host_parallel_used && !flash_both_host_in_worker) ||
        (patch_host_parallel_used && !patch_host_in_worker && whiteboard_get()->job.activity != WB_ARCHIVING))
        ++eg_nor_calls_outside_worker;
    uint8_t *p = dst;
    while (n) {
        patch_control_point();
        if (whiteboard_cancelled() && (!shell_patch_committed() || whiteboard_flash_cancelled()))
            return NOR_CANCEL;
        uint32_t take = n > NOR_DATA_MAX ? NOR_DATA_MAX : n;
        int rc = nor_stream_read(at, p, take);
        if (rc) return rc;
        at += take; p += take; n -= take;
    }
    if (corrupt_nor_on_verify && whiteboard_get()->job.activity == WB_VERIFY) {
        --corrupt_nor_on_verify;
        ((uint8_t *)dst)[0] ^= 0xff;
    }
    return NOR_OK;
}

int nor_flash_crc_read(uint32_t at, void *dst, uint32_t n, uint32_t *crc) {
    ++shared_nor_crc_reads;
    uint8_t *p = dst;
    while (n) {
        patch_control_point();
        if (whiteboard_cancelled() && (!shell_patch_committed() || whiteboard_flash_cancelled()))
            return NOR_CANCEL;
        uint32_t take = n > NOR_DATA_MAX ? NOR_DATA_MAX : n;
        int rc = nor_stream_crc_read(at, p, take, crc);
        if (rc) return rc;
        at += take; p += take; n -= take;
    }
    return NOR_OK;
}

static int do_nor_erase(uint32_t unit) {
    if (unit < EG_BASE) abort(); /* Boot region must never be erased. */
    uint8_t *p = nor_slot(unit * NOR_UNIT, NOR_UNIT);
    if (!p || !shell_patch_committed()) abort();
    if (whiteboard_flash_cancelled()) return NOR_CANCEL;
    memset(p, 0xff, NOR_UNIT);
    ++eg_erases; ++mutations;
    if (op_log_len < 64) op_log[op_log_len++] = 2;
    return NOR_OK;
}

int nor_erase(uint32_t unit) {
    ++legacy_nor_erases;
    return do_nor_erase(unit);
}

int nor_program(uint32_t at, const uint8_t *src, uint32_t n) {
    ++legacy_nor_programs;
    if (at / NOR_UNIT < EG_BASE) abort();
    if (!src || !n || n > NOR_DATA_MAX || (at & 3) || (n & 3)) return NOR_ARGUMENT;
    uint8_t *p = nor_slot(at, n);
    if (!p || !shell_patch_committed()) abort();
    if (eg_prog_faults) { --eg_prog_faults; return NOR_FLASH_ERROR; }
    for (uint32_t i = 0; i < n; ++i)
        if (src[i] & ~p[i]) abort(); /* NOR can only clear 1->0 bits. */
    memcpy(p, src, n);
    ++eg_programs; ++mutations;
    return NOR_OK;
}

int nor_flash_erase(uint32_t unit) {
    ++shared_nor_erases;
    if ((flash_both_host_parallel_used && !flash_both_host_in_worker) ||
        (patch_host_parallel_used && !patch_host_in_worker))
        ++eg_nor_calls_outside_worker;
    return do_nor_erase(unit);
}

static int span_all_ff(const uint8_t *p, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i) if (p[i] != 0xff) return 0;
    return 1;
}

int nor_flash_program(uint32_t unit, const uint8_t *src, uint32_t n) {
    ++shared_nor_programs;
    if ((flash_both_host_parallel_used && !flash_both_host_in_worker) ||
        (patch_host_parallel_used && !patch_host_in_worker))
        ++eg_nor_calls_outside_worker;
    if (unit < EG_BASE) abort();
    if (!src || n != NOR_UNIT) return NOR_ARGUMENT;
    uint8_t *p = nor_slot(unit * NOR_UNIT, n);
    if (!p || !shell_patch_committed()) abort();
    if (whiteboard_flash_cancelled()) return NOR_CANCEL;
    if (eg_prog_faults) { --eg_prog_faults; return NOR_FLASH_ERROR; }
    if (!span_all_ff(src, n)) {
        for (uint32_t pos = 0; pos < n; pos += 256u) {
            if (span_all_ff(src + pos, 256u)) continue;
            for (uint32_t i = 0; i < 256u; ++i)
                if (src[pos + i] & ~p[pos + i]) abort(); /* NOR can only clear 1->0 bits. */
            memcpy(p + pos, src + pos, 256u);
        }
    }
    ++eg_programs; ++mutations;
    return NOR_OK;
}

unsigned nand_ftl_patch_open(uint32_t pages) {
    ++li_opens;
    return pages > HISTORY_END ? ND_RANGE : ND_OK;
}

unsigned nand_ftl_patch_page(uint32_t lpn, uint8_t *dst, unsigned *mapped) {
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    if (lpn == FLASH_SCRATCH_LPN) {
        *mapped = scratch_li_mapped;
        if (dst) {
            if (*mapped) memcpy(dst, scratch_li, HISTORY_PAGE);
            else memset(dst, 0, HISTORY_PAGE);
        }
        return ND_OK;
    }
#endif
    if (lpn >= LI_SLOTS) return ND_RANGE;
    *mapped = mock_li_mapped[lpn];
    if (dst) {
        if (*mapped) {
            memcpy(dst, mock_li + lpn * HISTORY_PAGE, HISTORY_PAGE);
            if (li_read_faults) { --li_read_faults; dst[HISTORY_PAGE - 1] ^= 1; }
            if (corrupt_li_on_verify && whiteboard_get()->job.activity == WB_VERIFY) {
                --corrupt_li_on_verify;
                dst[0] ^= 0xff;
            }
        } else {
            memset(dst, 0, HISTORY_PAGE);
        }
    }
    return ND_OK;
}

int nand_nisi_write(uint32_t lpn, uint32_t pages, const uint8_t *src) {
    ++legacy_nand_writes;
    if (!shell_patch_committed() || !src || pages > HISTORY_FIRST || lpn >= pages) abort();
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    if (lpn == FLASH_SCRATCH_LPN) {
        memcpy(scratch_li, src, HISTORY_PAGE);
        scratch_li_mapped = 1; ++mutations;
        return ND_OK;
    }
#endif
    if (lpn >= LI_SLOTS) return ND_RANGE;
    memcpy(mock_li + lpn * HISTORY_PAGE, src, HISTORY_PAGE);
    mock_li_mapped[lpn] = 1;
    ++li_writes; ++mutations;
    if (op_log_len < 64) op_log[op_log_len++] = 1;
    return ND_OK;
}

int nand_nisi_write_batch(uint32_t lpn, uint32_t pages, const uint8_t *src, unsigned flush) {
    ++shared_nand_writes;
    if (!shell_patch_committed() || pages > HISTORY_FIRST || lpn >= pages) abort();
    uint8_t fk = whiteboard_get()->flash.kind;
    if (fk >= 1u && fk <= 5u) {
        if (!src || flush != (lpn + 1u == pages)) abort();
    }
    if (lpn >= LI_SLOTS) return ND_RANGE;
    patch_control_point();
    if (mid_write_eg_ticks && flash_both_host_parallel_used) {
        /* Simulate CPU1 advancing EG concurrently while CPU0 is mid-NAND-write,
         * and verify an immediate EP0 view-3 fetch observes live counters without
         * blocking or waiting for CPU0 to exit nand_nisi_write_batch(). */
        flash_both_host_tick_eg(mid_write_eg_ticks);
        if (mid_write_ep0_count < 32u) {
            if (whiteboard_ep0(1u, 0xc0u, 0x53u, 1u, 3u, 96u, mid_write_ep0_log[mid_write_ep0_count]) != 96u)
                abort();
            ++mid_write_ep0_count;
        }
    }
    if (mid_write_patch_ticks && patch_host_parallel_used) {
        patch_host_tick_nor(mid_write_patch_ticks);
        if (mid_write_ep0_count < 32u) {
            if (whiteboard_ep0(1u, 0xc0u, 0x53u, 1u, 3u, 96u, mid_write_ep0_log[mid_write_ep0_count]) != 96u)
                abort();
            ++mid_write_ep0_count;
        }
    }
    mock_li_mapped[lpn] = !!src;
    if (src) memcpy(mock_li + lpn * HISTORY_PAGE, src, HISTORY_PAGE);
    else memset(mock_li + lpn * HISTORY_PAGE, 0, HISTORY_PAGE);
    ++li_writes; ++mutations;
    if (op_log_len < 64) op_log[op_log_len++] = 1;
    if (li_read_faults) { --li_read_faults; return ND_HASH; }
    if (flush) ++li_flushes;
    return ND_OK;
}

uint64_t nand_history_sequence(void) { return hist_seq; }
uint32_t nand_history_mapped(void) {
    uint32_t n = 0;
    for (unsigned i = 0; i < HISTORY_END - HISTORY_FIRST; ++i) n += hist_pages[i] != NULL;
    return n;
}
int nand_history_mount(void *u) { (void)u; return 0; }
int nand_history_read(void *u, uint32_t lpn, uint8_t *d, unsigned *m) {
    (void)u;
    if (!history_lpn(lpn)) return 1;
    uint8_t *p = hist_pages[lpn - HISTORY_FIRST];
    *m = !!p;
    if (p && d) memcpy(d, p, HISTORY_PAGE);
    return 0;
}
int nand_history_write(void *u, uint32_t lpn, const uint8_t *d) {
    (void)u;
    if (!history_lpn(lpn) || !shell_patch_committed()) return 1;
    uint8_t **p = &hist_pages[lpn - HISTORY_FIRST];
    if (d) {
        if (!*p) *p = malloc(HISTORY_PAGE);
        if (!*p) abort();
        memcpy(*p, d, HISTORY_PAGE);
    } else {
        free(*p);
        *p = NULL;
    }
    ++hist_seq;
    return 0;
}

int nand_history_write_batch(void *u, uint32_t lpn, const uint8_t *d, unsigned flush) {
    (void)flush;
    return nand_history_write(u, lpn, d);
}

const struct patch_region *__real_patch_find_region(uint32_t id, uint32_t fw);
const struct patch_region *__wrap_patch_find_region(uint32_t id, uint32_t fw) {
    if (use_spy_regions) {
        for (unsigned i = 0; i < 2; ++i)
            if (spy_regions[i].id == id)
                return &spy_regions[i];
        return NULL;
    }
    return __real_patch_find_region(id, fw);
}

void fixture_setup_spy_regions(uint32_t fw) {
    use_spy_regions = 1;
    spy_regions[0] = (struct patch_region){
        .vendor = PAYLOAD_VENDOR_NAME, .model = PAYLOAD_MODEL_NAME,
        .id = PATCH_EG, .firmware = fw,
        .base = EG_BASE * NOR_UNIT, .length = 2 * NOR_UNIT, .unit = NOR_UNIT
    };
    spy_regions[1] = (struct patch_region){
        .vendor = PAYLOAD_VENDOR_NAME, .model = PAYLOAD_MODEL_NAME,
        .id = PATCH_NISI, .firmware = fw,
        .base = 0, .length = 4 * HISTORY_PAGE, .unit = HISTORY_PAGE
    };
    patch_digest("vendor", 6, spy_regions[0].package);
    patch_digest(mock_nor, 2 * NOR_UNIT, spy_regions[0].stock);
    patch_digest("vendor", 6, spy_regions[1].package);
    patch_digest(mock_li, 4 * HISTORY_PAGE, spy_regions[1].stock);
}

void fixture_clear_spy_counts(void) {
    shared_nor_erases = shared_nor_programs = shared_nor_reads = shared_nor_crc_reads = shared_nand_writes = 0;
    legacy_nor_erases = legacy_nor_programs = legacy_nand_writes = 0;
}

unsigned cdc_connected(void) { return connected; }
unsigned cdc_generation(void) { return generation; }
unsigned cdc_read_block(void *dst, unsigned n) {
    if (n > available - rd) n = available - rd;
    memcpy(dst, rx + rd, n); rd += n; return n;
}
int cdc_read(uint8_t *b) { return cdc_read_block(b, 1); }
size_t cdc_write(const void *src, size_t n) {
    if (out_at + n >= sizeof output) abort();
    memcpy(output + out_at, src, n); out_at += n; output[out_at] = 0; return n;
}
unsigned cdc_rx_pending(void) { return available != rd; }
unsigned cdc_rx_blocked(void) { return 0; }
int cdc_tx_idle(void) { return 1; }
uint8_t *cdc_tx_reserve(void) { return NULL; }
void cdc_tx_commit(unsigned n) { (void)n; }
unsigned fixture_out_size(void) { return out_at; }
void cdc_rx_begin(unsigned n) { (void)n; }
void cdc_rx_end(void) {}
int cdc_rx_lend(struct cdc_rx_lease *lease) { (void)lease; return 0; }
int cdc_rx_release(const struct cdc_rx_lease *lease, unsigned retired) { (void)lease; (void)retired; return 0; }

void fixture_reset_media(void) {
    memset(mock_nor, 0xff, sizeof mock_nor);
    memset(mock_li, 0, sizeof mock_li);
    memset(mock_li_mapped, 0, sizeof mock_li_mapped);
    for (unsigned i = 0; i < HISTORY_END - HISTORY_FIRST; ++i) { free(hist_pages[i]); hist_pages[i] = NULL; }
    hist_seq = 1;
    use_spy_regions = 0;
    eg_erases = eg_programs = li_writes = li_opens = li_flushes = mutations = 0;
    fixture_clear_spy_counts();
    li_read_faults = eg_read_faults = eg_prog_faults = op_log_len = 0;
    eg_nor_calls_outside_worker = 0;
    flash_both_host_fail_smp = 0;
    flash_both_host_eg_steps = 0;
    flash_both_host_in_worker = 0;
    flash_both_host_ring_high = 0;
    flash_both_host_parallel_used = 0;
    patch_host_fail_smp = 0;
    patch_host_parallel_used = 0;
    patch_host_in_worker = 0;
    patch_host_eg_steps = 0;
    mid_write_eg_ticks = 0;
    mid_write_patch_ticks = 0;
    mid_write_ep0_count = 0;
    corrupt_nor_on_verify = 0;
    corrupt_li_on_verify = 0;
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    memset(scratch_nor, 0xff, sizeof scratch_nor);
    memset(scratch_li, 0, sizeof scratch_li);
    scratch_li_mapped = 0;
#endif
}

void fixture_seed_nor(unsigned unit_idx, const uint8_t *data, unsigned len) {
    if (unit_idx >= EG_SLOTS || len > NOR_UNIT) abort();
    memcpy(mock_nor + unit_idx * NOR_UNIT, data, len);
}

void fixture_seed_li(unsigned lpn, const uint8_t *data, unsigned len) {
    if (lpn >= LI_SLOTS || len != HISTORY_PAGE) abort();
    memcpy(mock_li + lpn * HISTORY_PAGE, data, len);
    mock_li_mapped[lpn] = 1;
}

void fixture_unmount(void) {
    if (image) {
        if (f_mount(NULL, "0:", 0) || fclose(image)) abort();
        image = NULL;
    }
}

int fixture_mount(const char *p) {
    fixture_unmount();
    image = fopen(p, "r+b");
    if (!image || fseeko(image, 0, SEEK_END)) return 0;
    sectors = (u64)ftello(image) / NVME_SECTOR;
    uint32_t start = PARTITION_LBA, size = (uint32_t)sectors;
    mbr[446 + 4] = 0x0c;
    memcpy(mbr + 446 + 8, &start, 4);
    memcpy(mbr + 446 + 12, &size, 4);
    mbr[510] = 0x55; mbr[511] = 0xaa;
    connected = 1; ++generation; rd = available = 0;
    int r = f_mount(&fs, "0:", 1);
    whiteboard_init(); shell_init(r); client_boot_identity(r);
    whiteboard_writer()->job.archive = WB_EMPTY;
    return r == FR_OK;
}

void fixture_link(unsigned up) { connected = up; ++generation; rd = available = 0; shell_service(); }

const char *fixture_request(const void *p, unsigned n, unsigned steps) {
    if (n > sizeof rx || rd != available) abort();
    memcpy(rx, p, n); rd = 0; available = n; out_at = 0; output[0] = 0;
    for (unsigned i = 0; i < steps; ++i) shell_service();
    return output;
}

unsigned fixture_ep0_view(unsigned view, void *out, unsigned len) {
    return whiteboard_ep0(1u, 0xc0u, 0x53u, 1u, view, len, out);
}

struct synth_file { const uint8_t *head; unsigned head_len; uint64_t size; };
static int synth_read(void *ctx, uint64_t off, void *dst, unsigned n) {
    const struct synth_file *sf = ctx;
    if (off > sf->size || n > sf->size - off) return 1;
    memset(dst, 0, n);
    if (off < sf->head_len) {
        unsigned take = sf->head_len - (unsigned)off;
        if (take > n) take = n;
        memcpy(dst, sf->head + off, take);
    }
    return 0;
}

unsigned fixture_check_synthetic(unsigned role, const uint8_t *head, unsigned head_len, uint64_t size) {
    uint8_t work[256];
    struct synth_file sf = { head, head_len, size };
    struct patch_reader r = { &sf, synth_read, size };
    struct flash_file_check_report rep;
    return (unsigned)flash_file_check((enum flash_file_source)role, &r, work, sizeof work, NULL, NULL, &rep);
}

unsigned fixture_plan_synthetic(unsigned role, uint64_t size) {
    uint8_t work[256];
    struct synth_file sf = { NULL, 0, size };
    struct patch_reader r = { &sf, synth_read, size };
    struct flash_file_plan plan;
    enum flash_file_scan_result rc = flash_file_plan_begin(&plan,
        role == FLASH_FILE_EG ? &r : NULL,
        role == FLASH_FILE_LI ? &r : NULL);
    if (rc == FLASH_FILE_MORE)
        rc = flash_file_plan_step(&plan, work, sizeof work);
    return (unsigned)rc;
}

static int host_file_read(void *ctx, uint64_t off, void *dst, unsigned n) {
    FILE *fp = ctx;
    return fseeko(fp, (off_t)off, SEEK_SET) || fread(dst, 1, n, fp) != n;
}

unsigned fixture_check_host_file(unsigned role, const char *path, uint64_t *payload_bytes,
                                 uint32_t *units, uint32_t *form, uint32_t *crc32_out) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return 8u; /* FF_CHK_IO */
    if (fseeko(fp, 0, SEEK_END)) { fclose(fp); return 8u; }
    uint64_t sz = (uint64_t)ftello(fp);
    uint8_t work[NOR_UNIT];
    struct patch_reader r = { fp, host_file_read, sz };
    struct flash_file_check_report rep;
    enum flash_file_check_status st = flash_file_check(
        (enum flash_file_source)role, &r, work, sizeof work, NULL, NULL, &rep);
    fclose(fp);
    if (payload_bytes) *payload_bytes = rep.info.payload_bytes;
    if (units) *units = rep.info.units;
    if (form) *form = (uint32_t)rep.info.form;
    if (crc32_out) *crc32_out = rep.info.payload_crc32;
    return (unsigned)st;
}

void fixture_put(const char *p, const void *data, unsigned n) {
    provision = 1; FIL f; UINT w = 0;
    if (f_open(&f, p, FA_CREATE_ALWAYS | FA_WRITE) || f_write(&f, data, n, &w) ||
        w != n || f_close(&f)) abort();
    provision = 0;
}
'''


def build_fixture(tmp_dir, with_trial=False, model="zr"):
    tag = f"{model}{'_both' if with_trial else ''}"
    src = Path(tmp_dir) / f"fixture_{tag}.c"
    lib = Path(tmp_dir) / f"flash_file_{tag}.so"
    src.write_text(FIXTURE_C)
    model_def = {"z8": "-DPAYLOAD_MODEL_Z8", "z6iii": "-DPAYLOAD_MODEL_Z6III"}.get(model, "-DPAYLOAD_MODEL_ZR")
    cmd = [
        "cc", "-fPIC", "-shared", "-O2", "-Wall", "-Wextra", "-Werror", "-std=gnu11",
        "-DUSB_HOST_TEST", "-DUSB_SHELL", model_def, "-DPAYLOAD_MILESTONE_N",
        "-DPAYLOAD_SAP1=1", "-DPAYLOAD_TEXT_SHELL=0",
        f"-DPAYLOAD_FLASH_SCRATCH_TRIAL={1 if with_trial else 0}",
        "-DPAYLOAD_FLASH_FILE=1",
        "-include", "shell_ffconf.h", "-I.", "-Ifatfs",
        str(src),
        "client_whiteboard.c", "client_shell.c", "client_card.c", "client_update.c",
        "client_protocol.c", "client_dispatch.c", "client_framed.c", "client_framed_dispatch.c",
        "client_flash_file.c", "client_flash_seq.c",
        "sappatch.c", "patch_bundle.c", "patch_job.c", "patch_regions.c",
        "history_mixed.c", "nand_history.c", "crc32.c", "sha256.c",
        "diskio.c", "fatfs/ff.c", "fatfs/ffunicode.c",
        "-Wl,--wrap=shell_storage_writes_allowed,--wrap=patch_find_region",
        "-o", str(lib),
    ]
    if with_trial:
        cmd.append("client_flash_trial.c")
    subprocess.run(cmd, cwd=P, check=True)
    dll = C.CDLL(str(lib))
    dll.fixture_request.restype = C.c_void_p
    return dll


class FlashFileTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.d = build_fixture(cls.tmp.name, with_trial=False)
        cls.d_both = build_fixture(cls.tmp.name, with_trial=True)

    def setUp(self):
        self.vol = tempfile.TemporaryDirectory()
        self.addCleanup(self.vol.cleanup)
        self.img = Path(self.vol.name) / "part.img"
        with self.img.open("wb") as f:
            f.truncate(33 * 1024 * 1024)
        subprocess.run(["mkfs.vfat", "-F", "32", str(self.img)], capture_output=True, check=True)
        self.dll = self.d
        self.assertTrue(self.dll.fixture_mount(str(self.img).encode()))
        self.dll.fixture_reset_media()
        self.id = 0
        self.nonce = 0x1122334455667788
        self.handshake()

    def tearDown(self):
        self.dll.fixture_unmount()

    def count(self, name):
        return C.c_uint.in_dll(self.dll, name)

    def wire(self, data=b"", steps=120):
        ptr = self.dll.fixture_request(data, len(data), steps)
        return C.string_at(ptr, self.dll.fixture_out_size())

    def handshake(self):
        out = sap.frames(self.wire(sap.request(1, 0, struct.pack("<BBHQ", 1, 1, 0, self.nonce))))
        self.assertEqual(out[0][:3], (128, 0, 0))
        self.epoch = out[0][3][:12]

    def send(self, op, body=b"", steps=120):
        self.id += 1
        return sap.frames(self.wire(sap.request(op, self.id, self.epoch + body), steps=steps))

    def until(self, events, kind, max_rounds=128):
        for _ in range(max_rounds):
            if any(f[:len(kind)] == kind for f in events):
                return events
            events.extend(sap.frames(self.wire()))
        self.fail(f"missing {kind!r} in {events!r}")

    def challenge(self, body):
        events = self.until(self.send(0x17, body), (130, 3))
        ch, = [f for f in events if f[:2] == (130, 3)]
        text = b"".join(f[3][12:] for f in events if f[0] == 129)
        self.assertEqual(ch[2], self.id)
        return ch[3], text

    def confirm(self, token):
        return sap.frames(self.wire(sap.request(4, self.id, token)))

    def terminal(self, events, code, max_rounds=256):
        events = self.until(events, (128,), max_rounds=max_rounds)
        self.assertEqual([e[:3] for e in events if e[0] == 128], [(128, code, self.id)])
        return b"".join(e[3][12:] for e in events if e[0] == 129)

    def put(self, name, data):
        self.dll.fixture_put(b"0:/" + name, data, len(data))

    def nor_bytes(self):
        return bytes((C.c_ubyte * (EG_UNITS * UNIT)).in_dll(self.dll, "mock_nor"))

    def li_bytes(self):
        return bytes((C.c_ubyte * (LI_PAGES * LPAGE)).in_dll(self.dll, "mock_li"))

    @staticmethod
    def decode_view3(raw):
        assert len(raw) == 96, len(raw)
        schema, kind, mode, flags, serial, ogen, oreq, act, res = struct.unpack_from("<BBBBIIHBB", raw, 0)
        def leg(off):
            vals = struct.unpack_from("<7IiiBBBB", raw, off)
            return {
                "units_done": vals[0], "units_total": vals[1], "unit": vals[2],
                "step_done": vals[3], "step_total": vals[4], "attempt": vals[5],
                "failures": vals[6], "result": vals[7], "media_error": vals[8],
                "phase": vals[9], "state": vals[10], "touched": vals[11], "reserved": vals[12],
            }
        return {
            "schema": schema, "kind": kind, "mode": mode, "flags": flags,
            "active": bool(flags & 1), "touched": bool(flags & 2), "cancel": bool(flags & 4),
            "job_serial": serial, "origin_gen": ogen, "origin_req": oreq,
            "activity": act, "result": res, "li": leg(16), "eg": leg(56),
        }

    def read_view3(self):
        buf = C.create_string_buffer(96)
        self.assertEqual(self.dll.whiteboard_encode(3, buf, 96), 96)
        return self.decode_view3(buf.raw), buf.raw

    def test_wire_validation_rejects_malformed_requests(self):
        bad_bodies = [
            b"\x04",                          # empty EG name
            b"\x05",                          # empty LI name
            b"\x04a\x00b",                    # embedded NUL
            b"\x05../bad.bin",                # invalid basename
            b"\x06",                          # truncated BOTH
            b"\x06\x00a",                     # len1 == 0
            b"\x06\x03abc",                   # 2 + len1 == n (empty name2)
            b"\x06\x05abc",                   # 2 + len1 > n
            b"\x06\x03a\x00bc",               # NUL in name1
            b"\x06\x02egli\x00",              # NUL in name2
            b"\x06\x03../li.bin",             # bad basename name1
            b"\x06\x06eg.bin../li",           # bad basename name2
        ]
        for body in bad_bodies:
            reply = self.send(0x17, body)
            self.assertEqual(reply[-1][:3], (128, 1, self.id), body)  # SAP1_BAD_ARGS
        self.assertEqual(self.count("mutations").value, 0)

    def single_pass(self, body, code=0, max_rounds=256):
        """Send a flash-file request and assert NO CHALLENGE frame (130, 3) is ever emitted."""
        events = self.until(self.send(0x17, body), (128,), max_rounds=max_rounds)
        self.assertEqual([e[:2] for e in events if e[:2] == (130, 3)], [])
        self.assertEqual([e[:3] for e in events if e[0] == 128], [(128, code, self.id)])
        return b"".join(e[3][12:] for e in events if e[0] == 129)

    def test_flash_eg_member_partial_tail_merges_live_nor(self):
        # Seed unit 11 (slot 0) and unit 12 (slot 1) with known live bytes.
        live0 = bytes([(i * 7 + 3) & 0xff for i in range(UNIT)])
        live1 = bytes([(i * 13 + 5) & 0xff for i in range(UNIT)])
        self.dll.fixture_seed_nor(0, live0, UNIT)
        self.dll.fixture_seed_nor(1, live1, UNIT)

        # EG payload: 1 full unit + 333 partial bytes, wrapped with BE16 CRC16 member trailer.
        payload = bytes([(i * 3 + 1) & 0xff for i in range(UNIT + 333)])
        member = payload + crc16_be(payload)
        self.put(b"eg_mod.bin", member)

        self.dll.fixture_clear_spy_counts()
        receipt = self.single_pass(b"\x04eg_mod.bin", 0)
        self.assertIn(b"FLASH FILE eg units=00000002", receipt)
        self.assertIn(f"bytes={len(payload):08x}".encode(), receipt)
        self.assertIn(f"src_crc32={zlib.crc32(payload):08x}".encode(), receipt)
        self.assertIn(b"form=member", receipt)
        self.assertNotIn(b"target_crc32=", receipt)
        self.assertIn(b"DONE FLASH FILE", receipt)
        self.assertIn(b"verified=00000002", receipt)
        self.assertIn(b"failures=00000000", receipt)
        self.assertEqual(self.count("shared_nor_crc_reads").value, 0)  # no live target hash pass

        nor = self.nor_bytes()
        # Unit 11 = first UNIT bytes of payload; unit 12 = 333 payload bytes + preserved live1 tail!
        self.assertEqual(nor[:UNIT], payload[:UNIT])
        self.assertEqual(nor[UNIT:UNIT + 333], payload[UNIT:])
        self.assertEqual(nor[UNIT + 333:2 * UNIT], live1[333:])
        # Untouched unit 13 stays 0xff.
        self.assertEqual(nor[2 * UNIT:3 * UNIT], b"\xff" * UNIT)
        self.assertEqual(self.count("eg_erases").value, 2)
        self.assertEqual(self.count("eg_programs").value, 2)  # 1 whole-unit session per 128 KiB unit

    def test_flash_li_raw_and_member_with_holes_and_retries(self):
        # Seed LPN 0 and LPN 2; leave LPN 1 unmapped.
        p0 = bytes([0x11]) * LPAGE
        p2 = bytes([0x33]) * LPAGE
        self.dll.fixture_seed_li(0, p0, LPAGE)
        self.dll.fixture_seed_li(2, p2, LPAGE)

        new_li = mk_li(b"".join(bytes([0xa0 + k]) * LPAGE for k in range(3)))
        self.put(b"li_mem.bin", new_li + crc16_be(new_li))

        # Inject 2 internal readback faults on LPN 0 -> must retry and succeed on 3rd attempt.
        self.count("li_read_faults").value = 2
        receipt = self.single_pass(b"\x05li_mem.bin", 0)
        self.assertIn(b"FLASH FILE li units=00000003", receipt)
        self.assertIn(b"form=member", receipt)
        self.assertNotIn(b"target_crc32=", receipt)
        self.assertIn(b"DONE FLASH FILE", receipt)
        self.assertIn(b"verified=00000003", receipt)
        self.assertIn(b"failures=00000002", receipt)
        self.assertEqual(self.count("li_writes").value, 5)  # 3 tries on LPN 0 + 1 on LPN 1 + 1 on LPN 2
        # Opens: 1 for FF_EXEC_LI entry + 2 re-opens after the 2 failed attempts (no FF_HASH_LI open!).
        self.assertEqual(self.count("li_opens").value, 3)
        self.assertEqual(self.count("li_flushes").value, 1)  # flushed once on the final page
        self.assertEqual(self.li_bytes()[:3 * LPAGE], new_li)

        # Bad LI size (not multiple of 2048 and not member) rejected in FF_SCAN with zero mutations.
        self.put(b"li_bad.bin", b"z" * (LPAGE + 5))
        before = self.count("mutations").value
        err = self.single_pass(b"\x05li_bad.bin", 4)
        self.assertIn(b"ERR FLASH FILE format", err)
        self.assertIn(b"changed_possible=00000000", err)
        self.assertEqual(self.count("mutations").value, before)

    def test_flash_both_parallel_ring_wraparound_and_partial_tail(self):
        """flash both runs LI on boot core and EG on secondary worker via the 4-slot DRAM ring,
        wrapping cleanly across 6 EG units (with a partial final unit whose live NOR tail is
        read strictly on the EG worker side) and 16 LI pages."""
        for k in range(LI_PAGES):
            self.dll.fixture_seed_li(k, bytes([(k * 9 + 1) & 0xff]) * LPAGE, LPAGE)
        live_nor = [bytes([((u * 37 + i * 5) & 0xff) for i in range(UNIT)]) for u in range(EG_UNITS)]
        for u, data in enumerate(live_nor):
            self.dll.fixture_seed_nor(u, data, UNIT)

        # 5 full EG units + 333-byte partial final unit (6 total units > 4 ring slots -> wraparound!)
        new_eg = mk_eg(bytes([((i * 11 + (i // UNIT) * 29) & 0xff) for i in range(5 * UNIT + 333)]))
        new_li = mk_li(b"".join(bytes([(0x80 + k) & 0xff]) * LPAGE for k in range(LI_PAGES)))
        self.put(b"eg6.raw", new_eg)
        self.put(b"li16.raw", new_li)

        # Test slow EG worker (eg_steps=2 -> forces ring depth to hit 4 and backpressure CPU0).
        self.dll.fixture_clear_spy_counts()
        self.count("flash_both_host_eg_steps").value = 2
        receipt = self.single_pass(b"\x06\x07eg6.rawli16.raw", 0, max_rounds=1024)
        self.assertIn(b"FLASH FILE li units=00000010", receipt)
        self.assertIn(b"eg units=00000006", receipt)
        self.assertIn(b"form=raw", receipt)
        self.assertNotIn(b"target_crc32=", receipt)
        self.assertIn(b"DONE FLASH FILE", receipt)
        self.assertIn(b"unit=00000010", receipt)        # final EG unit = 11 + 5 = 16 (0x10)
        self.assertIn(b"verified=00000016", receipt)    # 16 LI + 6 EG = 22 (0x16)
        self.assertIn(b"failures=00000000", receipt)
        self.assertEqual(self.count("flash_both_host_parallel_used").value, 1)
        self.assertEqual(self.count("flash_both_host_ring_high").value, 4)  # full 4-slot ring used
        self.assertEqual(self.count("eg_nor_calls_outside_worker").value, 0)  # zero CPU0 NOR calls!
        self.assertEqual(self.count("shared_nor_crc_reads").value, 0)
        self.assertEqual(self.count("li_opens").value, 1)
        self.assertEqual(self.count("li_flushes").value, 1)
        self.assertEqual(self.li_bytes()[:LI_PAGES * LPAGE], new_li)
        nor = self.nor_bytes()
        self.assertEqual(nor[:5 * UNIT + 333], new_eg)
        # Live tail of unit 5 preserved by EG worker's own nor_flash_read:
        self.assertEqual(nor[5 * UNIT + 333:6 * UNIT], live_nor[5][333:])

        # Verify parallel interleaving: EG erase (2) occurred before all 16 LI writes (1) finished!
        log_len = self.count("op_log_len").value
        log = list((C.c_uint * 64).in_dll(self.dll, "op_log"))[:log_len]
        self.assertEqual(log.count(1), LI_PAGES)
        self.assertEqual(log.count(2), EG_UNITS)
        self.assertLess(log.index(2), len(log) - 1 - log[::-1].index(1))

    def test_flash_both_parallel_cancel_errors_and_fallback(self):
        """Test mid-parallel cancel join, EG error stopping LI, LI error stopping EG,
        and graceful sequential fallback when secondary core release is unavailable."""
        new_eg = mk_eg(bytes([(i * 13 + 7) & 0xff for i in range(6 * UNIT)]))
        new_li = mk_li(b"".join(bytes([(0x40 + k) & 0xff]) * LPAGE for k in range(LI_PAGES)))
        self.put(b"p_eg.bin", new_eg)
        self.put(b"p_li.bin", new_li)

        # (A) User CANCEL mid-parallel: both legs stop cleanly and join before FIN.
        self.count("flash_both_host_eg_steps").value = 2
        self.send(0x17, b"\x06\x08p_eg.binp_li.bin", steps=2)
        for _ in range(128):
            if self.count("li_writes").value and self.count("eg_erases").value:
                break
            self.wire(steps=2)
        self.assertGreater(self.count("li_writes").value, 0)
        self.assertGreater(self.count("eg_erases").value, 0)
        # Sideband STATUS(3) during overlap shows BOTH legs running!
        st3 = [f for f in sap.frames(self.wire(sap.request(2, self.id, self.epoch + b"\x03"), steps=2)) if f[:2] == (130, 1)][0]
        self.assertEqual(st3[3][12], 3)
        mid = self.decode_view3(st3[3][13:])
        self.assertTrue(mid["active"])
        self.assertEqual((mid["kind"], mid["mode"]), (5, 1))
        self.assertEqual((mid["li"]["state"], mid["eg"]["state"]), (1, 1))
        self.assertGreater(mid["li"]["units_done"], 0)
        self.assertEqual((mid["li"]["units_total"], mid["eg"]["units_total"]), (LI_PAGES, EG_UNITS))
        state = [f for f in sap.frames(self.wire(sap.request(2, self.id, self.epoch + b"\x00"), steps=2)) if f[:2] == (130, 1)][0]
        serial = state[3][13:][12:16]
        ans = self.terminal(sap.frames(self.wire(sap.request(3, self.id, self.epoch + serial))), 5, max_rounds=256)
        self.assertIn(b"ERR FLASH FILE cancelled", ans)
        self.assertIn(b"changed_possible=00000001", ans)
        self.assertEqual(self.count("eg_nor_calls_outside_worker").value, 0)
        erases_after_fin = self.count("eg_erases").value
        self.wire(steps=16)  # verify worker is truly joined and produces no post-FIN mutations
        self.assertEqual(self.count("eg_erases").value, erases_after_fin)
        v3_cancel, _ = self.read_view3()
        self.assertEqual(v3_cancel["result"], 3)  # WB_CANCELLED
        self.assertEqual(v3_cancel["eg"]["state"], 4)  # SAP1_LEG_CANCELLED
        self.assertEqual(v3_cancel["eg"]["result"], 15)  # PATCH_CANCELLED
        self.assertIn(v3_cancel["li"]["state"], (2, 4))  # either finished or cancelled

        # (B) EG worker hard failure (6 prog faults) signals cancel to LI and reports media_error.
        self.dll.fixture_reset_media()
        self.count("eg_prog_faults").value = 6
        self.count("flash_both_host_eg_steps").value = 500  # 6*(1 erase+64 blank+1 prog)=396 turns -> fails after 1st LI burst (8 pages)
        err_eg = self.single_pass(b"\x06\x08p_eg.binp_li.bin", 4, max_rounds=256)
        self.assertIn(b"ERR FLASH FILE read", err_eg)
        self.assertIn(b"changed_possible=00000001", err_eg)
        self.assertIn(b"media_error=00000008", err_eg)
        self.assertEqual(self.count("li_writes").value, 8)  # LI stopped immediately after EG raised cancel!
        self.assertEqual(self.count("eg_nor_calls_outside_worker").value, 0)
        view = C.create_string_buffer(48)
        self.assertEqual(self.dll.whiteboard_encode(0, view, 48), 48)
        self.assertEqual(view.raw[20], 4)  # WB_RECOVERY
        v3_eg_err, _ = self.read_view3()
        self.assertEqual(v3_eg_err["eg"]["state"], 3)       # SAP1_LEG_ERROR
        self.assertEqual(v3_eg_err["eg"]["failures"], 6)
        self.assertEqual(v3_eg_err["eg"]["media_error"], 8) # NOR_FLASH_ERROR
        self.assertNotEqual(v3_eg_err["eg"]["result"], 0)
        self.assertEqual(v3_eg_err["li"]["state"], 4)       # SAP1_LEG_CANCELLED
        self.assertEqual(v3_eg_err["li"]["units_done"], 8)
        self.assertEqual(v3_eg_err["li"]["failures"], 0)

        # (C) LI hard failure (3 readback faults) signals cancel to EG and reports PATCH_VERIFY.
        self.dll.fixture_reset_media()
        self.count("li_read_faults").value = 3
        self.count("flash_both_host_eg_steps").value = 2
        err_li = self.single_pass(b"\x06\x08p_eg.binp_li.bin", 4, max_rounds=256)
        self.assertIn(b"ERR FLASH FILE readback", err_li)
        self.assertIn(b"changed_possible=00000001", err_li)
        self.assertLess(self.count("eg_erases").value, 6)  # EG stopped early!
        self.assertEqual(self.count("eg_nor_calls_outside_worker").value, 0)
        self.assertEqual(self.dll.whiteboard_encode(0, view, 48), 48)
        self.assertEqual(view.raw[20], 4)  # WB_RECOVERY
        v3_li_err, _ = self.read_view3()
        self.assertEqual(v3_li_err["li"]["state"], 3)       # SAP1_LEG_ERROR
        self.assertEqual(v3_li_err["li"]["failures"], 3)
        self.assertNotEqual(v3_li_err["li"]["media_error"], 0)
        self.assertNotEqual(v3_li_err["li"]["result"], 0)
        self.assertEqual(v3_li_err["eg"]["state"], 4)       # SAP1_LEG_CANCELLED
        self.assertEqual(v3_li_err["eg"]["failures"], 0)

        # (D) SMP unavailable -> graceful sequential fallback (strictly LI-before-EG).
        self.dll.fixture_reset_media()
        fb_eg = mk_eg(bytes([0x5a]) * (2 * UNIT))
        fb_li = mk_li(bytes([0xa5]) * (4 * LPAGE))
        self.put(b"fb_eg.bin", fb_eg)
        self.put(b"fb_li.bin", fb_li)
        self.count("flash_both_host_fail_smp").value = 1
        rec_fb = self.single_pass(b"\x06\x09fb_eg.binfb_li.bin", 0, max_rounds=512)
        self.assertIn(b"DONE FLASH FILE", rec_fb)
        self.assertIn(b"verified=00000006", rec_fb)
        self.assertEqual(self.count("flash_both_host_parallel_used").value, 0)
        log_len = self.count("op_log_len").value
        log = list((C.c_uint * 64).in_dll(self.dll, "op_log"))[:log_len]
        self.assertEqual(log, [1, 1, 1, 1, 2, 2])
        self.assertEqual(self.nor_bytes()[:2 * UNIT], fb_eg)
        self.assertEqual(self.li_bytes()[:4 * LPAGE], fb_li)
        v3_fb, _ = self.read_view3()
        self.assertTrue(v3_fb["active"])
        self.assertEqual(v3_fb["mode"], 2)  # SAP1_FLASH_MODE_SEQUENTIAL
        self.assertEqual((v3_fb["li"]["state"], v3_fb["li"]["units_done"], v3_fb["li"]["units_total"]), (2, 4, 4))
        self.assertEqual((v3_fb["eg"]["state"], v3_fb["eg"]["units_done"], v3_fb["eg"]["units_total"]), (2, 2, 2))
        self.assertEqual((v3_fb["li"]["result"], v3_fb["eg"]["result"]), (0, 0))

    def test_flash_both_per_leg_whiteboard_and_view3_progress(self):
        """Assert both LI and EG counters publish simultaneously via STATUS view 3 during
        parallel overlap, EG keeps advancing after LI finishes, and single-leg modes stay untouched."""
        # Verify view sizes (0..4 valid, 5 rejected) and exact SAP1 STATUS(3) wire parity.
        for v, n in ((0, 48), (1, 416), (2, 200), (3, 96), (4, 112)):
            buf = C.create_string_buffer(n)
            self.assertEqual(self.dll.whiteboard_encode(v, buf, n), n)
        self.assertEqual(self.dll.whiteboard_encode(5, C.create_string_buffer(112), 112), 0)
        self.assertEqual(self.send(2, b"\x05")[-1][:3], (128, 1, self.id))

        new_eg = mk_eg(bytes([((i * 7 + (i // UNIT) * 19) & 0xff) for i in range(5 * UNIT + 333)]))
        new_li = mk_li(b"".join(bytes([(0x30 + k) & 0xff]) * LPAGE for k in range(LI_PAGES)))
        self.put(b"prog_eg.bin", new_eg)
        self.put(b"prog_li.bin", new_li)

        # Tune EG steps per host tick so EG finishes unit 0 while LI is still mid-flight,
        # then LI finishes (16/16) while EG is still advancing through units 1..5!
        self.count("flash_both_host_eg_steps").value = 40
        events = self.send(0x17, b"\x06\x0bprog_eg.binprog_li.bin", steps=2)
        overlap_samples = []
        eg_tail_samples = []
        eg_phases_seen = set()

        for _ in range(512):
            if any(f[0] == 128 for f in events):
                break
            # Poll sideband STATUS(3) over SAP1 (2 steps: 1 to read header, 1 for payload+dispatch).
            polled = sap.frames(self.wire(sap.request(2, self.id, self.epoch + b"\x03"), steps=2))
            for f in polled:
                if f[:2] == (130, 1) and f[3][12] == 3:
                    v3 = self.decode_view3(f[3][13:])
                    if v3["active"] and v3["mode"] == 1:
                        eg_phases_seen.add(v3["eg"]["phase"])
                        if v3["li"]["state"] == 1 and v3["eg"]["state"] == 1:
                            overlap_samples.append(v3)
                        elif v3["li"]["state"] == 2 and v3["eg"]["state"] == 1:
                            eg_tail_samples.append(v3)
                else:
                    events.append(f)
            if not any(f[0] == 128 for f in events):
                events.extend(sap.frames(self.wire(steps=1)))

        self.assertEqual([e[:3] for e in events if e[0] == 128], [(128, 0, self.id)])
        # (1) Overlap window: both LI and EG published simultaneously and advancing.
        self.assertGreater(len(overlap_samples), 0)
        self.assertTrue(any(0 < s["li"]["units_done"] < LI_PAGES for s in overlap_samples))
        self.assertTrue(any(s["eg"]["step_done"] > 0 or s["eg"]["units_done"] > 0 for s in overlap_samples))
        for s in overlap_samples:
            self.assertEqual((s["li"]["units_total"], s["li"]["step_total"], s["li"]["phase"]), (LI_PAGES, LPAGE, 6))
            self.assertEqual((s["eg"]["units_total"], s["eg"]["step_total"]), (EG_UNITS, UNIT))
            self.assertGreaterEqual(s["eg"]["unit"], EG_BASE_UNIT)
        # (2) Post-LI window: LI stays 16/16 DONE while EG continues advancing to 6/6.
        self.assertGreater(len(eg_tail_samples), 0)
        eg_tail_units = [s["eg"]["units_done"] for s in eg_tail_samples]
        self.assertTrue(all(s["li"]["units_done"] == LI_PAGES and s["li"]["result"] == 0 for s in eg_tail_samples))
        self.assertLess(min(eg_tail_units), EG_UNITS)
        self.assertGreater(max(eg_tail_units), min(eg_tail_units))
        # Saw multiple EG phases (blank/program/compare/etc.).
        self.assertGreaterEqual(len(eg_phases_seen - {0}), 2)

        # (3) Final standalone STATUS(3) after FIN preserves both legs' complete final state.
        st3_fin = self.send(2, b"\x03")
        self.assertEqual(st3_fin[0][:3], (128, 0, self.id))
        self.assertEqual(st3_fin[0][3][24], 3)
        final_v3 = self.decode_view3(st3_fin[0][3][25:])
        v3_ram, v3_raw = self.read_view3()
        self.assertEqual(st3_fin[0][3][25:], v3_raw)
        self.assertEqual(final_v3, v3_ram)
        self.assertTrue(final_v3["active"])
        self.assertEqual((final_v3["kind"], final_v3["mode"], final_v3["result"]), (5, 1, 1))
        self.assertEqual(final_v3["li"]["state"], 2)
        self.assertEqual((final_v3["li"]["units_done"], final_v3["li"]["units_total"]), (LI_PAGES, LI_PAGES))
        self.assertEqual((final_v3["li"]["failures"], final_v3["li"]["result"], final_v3["li"]["media_error"]), (0, 0, 0))
        self.assertEqual(final_v3["eg"]["state"], 2)
        self.assertEqual((final_v3["eg"]["units_done"], final_v3["eg"]["units_total"]), (EG_UNITS, EG_UNITS))
        self.assertEqual((final_v3["eg"]["unit"], final_v3["eg"]["step_done"]), (EG_BASE_UNIT + EG_UNITS - 1, UNIT))
        self.assertEqual((final_v3["eg"]["failures"], final_v3["eg"]["result"], final_v3["eg"]["media_error"]), (0, 0, 0))

        # (4) Single-leg flash eg / flash li keep flash_legs.active == 0 (reporting untouched).
        self.single_pass(b"\x04prog_eg.bin", 0)
        v3_single, _ = self.read_view3()
        self.assertFalse(v3_single["active"])
        self.assertEqual(v3_single["kind"], 3)  # file_eg
        self.single_pass(b"\x05prog_li.bin", 0)
        v3_single_li, _ = self.read_view3()
        self.assertFalse(v3_single_li["active"])
        self.assertEqual(v3_single_li["kind"], 4)  # file_li

    def test_flash_both_mid_exec_live_ep0_and_sideband_fetches(self):
        """Verify concurrent mid-exec whiteboard fetches (EP0 view 3 + sideband STATUS(3)):
        - Never block behind in-flight exec or serialize on leg state.
        - EP0 reads live CPU1 EG advances immediately via lock-free atomic loads without
          waiting for CPU0 to re-enter exec_both_step().
        - Repeated mid-exec fetches within one flash both return strictly increasing
          per-leg counters for BOTH LI and EG (not a frozen snapshot)."""
        new_eg = mk_eg(bytes([((i * 17 + (i // UNIT) * 23) & 0xff) for i in range(5 * UNIT + 333)]))
        new_li = mk_li(b"".join(bytes([(0x50 + k) & 0xff]) * LPAGE for k in range(LI_PAGES)))
        self.put(b"live_eg.bin", new_eg)
        self.put(b"live_li.bin", new_li)

        # Advance EG by 12 turns right inside each nand_nisi_write_batch() call (mid-LI-burst!)
        # and capture live EP0 view-3 snapshots right inside the NAND write!
        self.count("mid_write_eg_ticks").value = 12
        self.count("flash_both_host_eg_steps").value = 10

        def ep0_view3():
            buf = C.create_string_buffer(96)
            self.assertEqual(self.dll.fixture_ep0_view(3, buf, 96), 96)
            return self.decode_view3(buf.raw)

        events = self.send(0x17, b"\x06\x0blive_eg.binlive_li.bin", steps=2)
        ep0_live_delta_verified = False
        sideband_overlap = []
        sideband_tail = []

        for _ in range(512):
            if any(f[0] == 128 for f in events):
                break
            polled = sap.frames(self.wire(sap.request(2, self.id, self.epoch + b"\x03"), steps=2))
            for f in polled:
                if f[:2] == (130, 1) and f[3][12] == 3:
                    v3 = self.decode_view3(f[3][13:])
                    if v3["active"] and v3["mode"] == 1:
                        if v3["li"]["state"] == 1 and v3["eg"]["state"] == 1:
                            sideband_overlap.append(v3)
                            if not ep0_live_delta_verified:
                                # Prove EP0 immediately observes CPU1 progress WITHOUT CPU0 stepping!
                                before = ep0_view3()
                                self.dll.flash_both_host_tick_eg(15)
                                after = ep0_view3()
                                b_eg = (before["eg"]["units_done"], before["eg"]["unit"], before["eg"]["phase"], before["eg"]["step_done"])
                                a_eg = (after["eg"]["units_done"], after["eg"]["unit"], after["eg"]["phase"], after["eg"]["step_done"])
                                self.assertGreater(a_eg, b_eg)
                                self.assertEqual(after["li"]["units_done"], before["li"]["units_done"])
                                ep0_live_delta_verified = True
                        elif v3["li"]["state"] == 2 and v3["eg"]["state"] == 1:
                            sideband_tail.append(v3)
                else:
                    events.append(f)
            if not any(f[0] == 128 for f in events):
                events.extend(sap.frames(self.wire(steps=1)))

        self.assertEqual([e[:3] for e in events if e[0] == 128], [(128, 0, self.id)])
        self.assertTrue(ep0_live_delta_verified)

        # Mid-NAND-write EP0 captures (16 captures, one per LI page inside the 8-page bursts):
        n_mid = self.count("mid_write_ep0_count").value
        self.assertEqual(n_mid, LI_PAGES)
        raw_log = (C.c_ubyte * (32 * 96)).in_dll(self.dll, "mid_write_ep0_log")
        mid_snaps = [self.decode_view3(bytes(raw_log[i * 96:(i + 1) * 96])) for i in range(n_mid)]
        li_series = [s["li"]["units_done"] for s in mid_snaps]
        eg_units_series = [s["eg"]["units_done"] for s in mid_snaps]
        eg_prog_series = [(s["eg"]["units_done"], s["eg"]["unit"], s["eg"]["phase"], s["eg"]["step_done"]) for s in mid_snaps]
        # LI strictly advances 0..15 across the 16 mid-write EP0 samples!
        self.assertEqual(li_series, list(range(LI_PAGES)))
        # EG ALSO strictly advances (both step_done/phase AND completed units_done!) during the SAME LI window!
        self.assertGreater(len(set(eg_prog_series)), 4)
        self.assertGreater(max(eg_units_series), min(eg_units_series))
        self.assertEqual(eg_units_series, sorted(eg_units_series))  # monotonic

        # Sideband STATUS(3) samples also saw BOTH legs live during overlap and EG continuing after LI finished.
        self.assertGreater(len(sideband_overlap), 0)
        self.assertGreater(len(sideband_tail), 0)
        tail_eg = [s["eg"]["units_done"] for s in sideband_tail]
        self.assertEqual(tail_eg, sorted(tail_eg))
        self.assertGreater(max(tail_eg), min(tail_eg))

    def test_disconnect_cancel_and_hard_failure(self):
        eg1 = mk_eg(bytes([0x22]) * UNIT)
        self.put(b"eg1.bin", eg1)

        # Pre-exec scan disconnect cancels with zero mutations.
        self.put(b"eg4.bin", mk_eg(bytes([0x44]) * (4 * UNIT)))
        self.send(0x17, b"\x04eg4.bin", steps=2)
        self.dll.fixture_link(0)
        self.dll.fixture_link(1)
        self.handshake()
        self.assertEqual(self.count("mutations").value, 0)

        # Mid-execution cancel stops after erase and marks changed_possible=1.
        self.put(b"eg2.bin", mk_eg(bytes([0x33]) * (2 * UNIT)))
        self.send(0x17, b"\x04eg2.bin", steps=4)
        for _ in range(64):
            if self.count("eg_erases").value:
                break
            self.wire(steps=4)
        self.assertEqual(self.count("eg_erases").value, 1)
        state = sap.frames(self.wire(sap.request(2, self.id, self.epoch + b"\x00"), steps=4))[0]
        summary = state[3][13:]
        self.assertEqual((summary[2], summary[21]), (0x17, 1))
        serial = summary[12:16]
        ans = self.terminal(sap.frames(self.wire(sap.request(3, self.id, self.epoch + serial))), 5)
        self.assertIn(b"ERR FLASH FILE cancelled", ans)
        self.assertIn(b"changed_possible=00000001", ans)
        self.assertEqual(self.count("eg_erases").value, 1)

        # Mid-exec disconnect finishes cleanly on its own once scan completed.
        self.dll.fixture_reset_media()
        self.send(0x17, b"\x04eg1.bin", steps=4)
        for _ in range(64):
            if self.count("eg_erases").value:
                break
            self.wire(steps=4)
        self.assertEqual(self.count("eg_erases").value, 1)
        self.dll.fixture_link(0)
        for _ in range(64):
            self.wire()
        self.assertEqual(self.nor_bytes()[:UNIT], eg1)
        self.dll.fixture_link(1)
        self.handshake()
        st = self.send(2, b"\x00")[0][3][25:]
        self.assertEqual((st[2], st[3], st[20]), (0x17, 0, 1))  # idle, WB_SUCCESS

        # Hard failure (3 LI readback mismatches) reports changed_possible=1 and WB_RECOVERY.
        self.dll.fixture_reset_media()
        self.put(b"li1.bin", mk_li(bytes([0x99]) * LPAGE))
        self.count("li_read_faults").value = 3
        fail = self.single_pass(b"\x05li1.bin", 4)
        self.assertIn(b"ERR FLASH FILE readback", fail)
        self.assertIn(b"changed_possible=00000001", fail)
        view = C.create_string_buffer(48)
        self.assertEqual(self.dll.whiteboard_encode(0, view, 48), 48)
        self.assertEqual(view.raw[20], 4)  # WB_RECOVERY

        # Hard EG media I/O failure (6 program faults) reports media_error=00000008 (NOR_FLASH_ERROR).
        self.dll.fixture_reset_media()
        self.count("eg_prog_faults").value = 6
        fail_eg = self.single_pass(b"\x04eg1.bin", 4)
        self.assertIn(b"ERR FLASH FILE read", fail_eg)
        self.assertIn(b"unit=0000000b", fail_eg)
        self.assertIn(b"changed_possible=00000001", fail_eg)
        self.assertIn(b"failures=00000006", fail_eg)
        self.assertIn(b"media_error=00000008", fail_eg)

    def test_coexistence_with_flash_scratch_trial_in_same_binary(self):
        # Switch to the dual-compiled DLL (PAYLOAD_FLASH_SCRATCH_TRIAL=1 + PAYLOAD_FLASH_FILE=1).
        self.dll.fixture_unmount()
        self.dll = self.d_both
        self.assertTrue(self.dll.fixture_mount(str(self.img).encode()))
        self.dll.fixture_reset_media()
        self.id = 0
        self.handshake()

        # Run single-pass flash eg (j.flash == 2) first, then confirmed flash scratch-eg (j.flash == 1).
        eg_data = mk_eg(bytes([0x66]) * UNIT)
        self.put(b"eg_co.bin", eg_data)
        r1 = self.single_pass(b"\x04eg_co.bin", 0)
        self.assertIn(b"DONE FLASH FILE", r1)
        self.assertEqual(self.nor_bytes()[:UNIT], eg_data)

        from test_flash_trial import member_package
        pkg = member_package(4, b"scratch-ok")
        self.put(b"trial.dec", pkg)
        auth = zlib.crc32(b"\xff" * UNIT)
        tok2, _ = self.challenge(b"\x02" + struct.pack("<I", auth) + b"trial.dec")
        r2 = self.terminal(self.confirm(tok2), 0)
        self.assertIn(b"DONE FLASH SCRATCH", r2)

    def test_patch_revert_and_flash_share_media_primitives(self):
        """Prove flash (single-pass), patch --check, patch --apply (confirmed), and revert
        (confirmed) all hit the exact same shared NOR/NAND primitives with zero legacy calls."""
        from test_sappatch import build_bundle, package, EG, NISI, FW

        def make_bundle(*members):
            with tempfile.TemporaryDirectory() as td:
                paths = []
                for idx, mem in enumerate(members):
                    p = Path(td) / f"m{idx}.spt"
                    p.write_bytes(mem)
                    paths.append(p)
                out = Path(td) / "mixed.zplugin"
                build_bundle(paths, out)
                return out.read_bytes()

        def spy_snapshot():
            return {
                k: self.count(k).value
                for k in (
                    "shared_nor_erases", "shared_nor_programs",
                    "shared_nor_reads", "shared_nor_crc_reads", "shared_nand_writes",
                    "legacy_nor_erases", "legacy_nor_programs", "legacy_nand_writes",
                )
            }

        # 1) flash both runs single-pass (no challenge, 0 live target CRC reads) via shared primitives.
        live_eg0 = bytes([(i * 5 + 7) & 0xff for i in range(UNIT)])
        live_li0 = bytes([0x21]) * LPAGE
        self.dll.fixture_seed_nor(0, live_eg0, UNIT)
        self.dll.fixture_seed_li(0, live_li0, LPAGE)
        new_eg = mk_eg(bytes([(i * 9 + 1) & 0xff for i in range(UNIT)]))
        new_li = mk_li(bytes([0x31]) * LPAGE)
        self.put(b"sp_eg.bin", new_eg)
        self.put(b"sp_li.bin", new_li)
        self.dll.fixture_clear_spy_counts()
        self.assertIn(b"DONE FLASH FILE", self.single_pass(b"\x06\x09sp_eg.binsp_li.bin", 0))
        s = spy_snapshot()
        self.assertEqual((s["legacy_nor_erases"], s["legacy_nor_programs"], s["legacy_nand_writes"]), (0, 0, 0))
        self.assertGreater(s["shared_nor_erases"], 0)
        self.assertGreater(s["shared_nor_programs"], 0)
        self.assertGreater(s["shared_nor_reads"], 0)
        self.assertEqual(s["shared_nor_crc_reads"], 0)  # no target hash pass under single-pass flash
        self.assertGreater(s["shared_nand_writes"], 0)

        # 2) Seed mixed EG (2 units) + NISI (4 pages, LPN 1 unmapped hole) for patch/revert.
        self.dll.fixture_reset_media()
        eg_stock = bytes([(i * 17 + 3) & 0xff for i in range(2 * UNIT)])
        self.dll.fixture_seed_nor(0, eg_stock[:UNIT], UNIT)
        self.dll.fixture_seed_nor(1, eg_stock[UNIT:], UNIT)
        li0 = bytes([0x44]) * LPAGE
        li2 = bytes([0x66]) * LPAGE
        self.dll.fixture_seed_li(0, li0, LPAGE)
        self.dll.fixture_seed_li(2, li2, LPAGE)
        li_stock = li0 + bytes(LPAGE) + li2 + bytes(LPAGE)
        self.dll.fixture_setup_spy_regions(FW)

        eg_member = package(eg_stock, [(16, b"PATCHED-EG")], EG)
        li_member = package(li_stock, [(LPAGE + 8, b"HOLE-FILL"), (2 * LPAGE + 4, b"EDIT-2")], NISI)
        self.put(b"eg_only.spt", eg_member)
        self.put(b"mixed.zplugin", make_bundle(eg_member, li_member))

        # 2a) patch --check uses shared nor_flash_crc_read (0 legacy).
        self.dll.fixture_clear_spy_counts()
        chk = self.terminal(self.send(0x14, b"eg_only.spt"), 0)
        self.assertIn(b"DONE PLUGIN CHECK", chk)
        s = spy_snapshot()
        self.assertEqual((s["legacy_nor_erases"], s["legacy_nor_programs"], s["legacy_nand_writes"]), (0, 0, 0))
        self.assertGreater(s["shared_nor_crc_reads"], 0)

        # 2b) patch --apply (mixed EG + NISI) runs direct (no CHALLENGE) using shared primitives (0 legacy).
        self.dll.fixture_clear_spy_counts()
        events = self.until(self.send(0x15, b"mixed.zplugin"), (128,))
        self.assertEqual([f for f in events if f[:2] == (130, 3)], [])
        res = self.terminal(events, 0)
        self.assertIn(b"DONE PLUGIN active", res)
        s = spy_snapshot()
        self.assertEqual((s["legacy_nor_erases"], s["legacy_nor_programs"], s["legacy_nand_writes"]), (0, 0, 0))
        self.assertEqual(s["shared_nor_erases"], 1)
        self.assertEqual(s["shared_nor_programs"], 1)
        self.assertGreater(s["shared_nor_reads"], 0)
        self.assertEqual(s["shared_nand_writes"], 2)
        self.assertEqual(self.nor_bytes()[16:26], b"PATCHED-EG")
        self.assertEqual(self.li_bytes()[LPAGE + 8:LPAGE + 17], b"HOLE-FILL")
        mapped = list((C.c_ubyte * LI_PAGES).in_dll(self.dll, "mock_li_mapped"))[:4]
        self.assertEqual(mapped, [1, 1, 1, 0])

        # 2c) revert restores EG + NISI directly (no CHALLENGE) via shared primitives only.
        self.dll.fixture_clear_spy_counts()
        events = self.until(self.send(0x16, b""), (128,))
        self.assertEqual([f for f in events if f[:2] == (130, 3)], [])
        rev = self.terminal(events, 0)
        self.assertIn(b"DONE PLUGIN REVERT stock", rev)
        s = spy_snapshot()
        self.assertEqual((s["legacy_nor_erases"], s["legacy_nor_programs"], s["legacy_nand_writes"]), (0, 0, 0))
        self.assertEqual(s["shared_nor_erases"], 1)
        self.assertEqual(s["shared_nor_programs"], 1)
        self.assertGreater(s["shared_nor_reads"], 0)
        self.assertEqual(s["shared_nand_writes"], 2)
        self.assertEqual(self.nor_bytes()[:2 * UNIT], eg_stock)
        self.assertEqual(self.li_bytes()[:4 * LPAGE], li_stock)
        mapped = list((C.c_ubyte * LI_PAGES).in_dll(self.dll, "mock_li_mapped"))[:4]
        self.assertEqual(mapped, [1, 0, 1, 0])

    def test_flash_check_valid_invalid_and_readonly_invariants(self):
        """Test flash --check (subops 7/8/9) across valid/invalid LI & EG bins,
        encrypted package magic, oversize, LI-in-EG-slot, trailer mismatch,
        and strict read-only + zero whiteboard-job mutation invariants."""
        enc_magic = bytes.fromhex(
            "420601f57f69308eab4d2a4ea3f486e2"
            "56d93c6d8f165c968e99e4d20a029fb3"
        )
        # Valid raw LI (NISI magic at 0, version at 0x14, multiple of 2048 B) and member LI (+BE16 trailer).
        li_raw = bytearray(3 * LPAGE)
        li_raw[0:4] = b"NISI"
        li_raw[0x14:0x1a] = b"0200i0"
        li_raw = bytes(li_raw)
        li_mem = li_raw + crc16_be(li_raw)
        li_bad_trailer = li_raw + bytes([crc16_be(li_raw)[0] ^ 0xff, crc16_be(li_raw)[1]])

        # Valid raw EG (real AArch64 first word 0xd5034fdf + trailing Ver.02.00.i0\0) and member EG (+BE16 trailer).
        eg_raw = bytearray(UNIT + 333)
        eg_raw[0:4] = bytes.fromhex("df4f03d5")  # msr daifset, #0xf
        eg_raw[-13:] = b"Ver.02.00.i0\x00"
        eg_raw = bytes(eg_raw)
        eg_mem = eg_raw + crc16_be(eg_raw)
        eg_bad_trailer = eg_raw + bytes([crc16_be(eg_raw)[0] ^ 0x01, crc16_be(eg_raw)[1]])

        # Encrypted full updater package (32-byte magic), empty, bad headers.
        enc_pkg = enc_magic + bytes(4096)
        eg_zero_hdr = bytes(UNIT)
        eg_ff_hdr = b"\xff" * UNIT
        li_no_nisi = b"\xdf\x4f\x03\xd5" + bytes(LPAGE - 4)
        li_bad_size = b"NISI" + bytes(LPAGE + 5 - 4)

        for name, data in (
            (b"li_raw.bin", li_raw),
            (b"li_mem.bin", li_mem),
            (b"li_bad_tr.bin", li_bad_trailer),
            (b"eg_raw.bin", eg_raw),
            (b"eg_mem.bin", eg_mem),
            (b"eg_bad_tr.bin", eg_bad_trailer),
            (b"Z_R_0200.bin", enc_pkg),
            (b"empty.bin", b""),
            (b"eg_zero.bin", eg_zero_hdr),
            (b"eg_ff.bin", eg_ff_hdr),
            (b"li_nonisi.bin", li_no_nisi),
            (b"li_badsz.bin", li_bad_size),
        ):
            self.put(name, data)

        def snapshot_whiteboard():
            out = []
            for v, n in ((0, 48), (1, 416), (2, 200), (3, 96)):
                buf = C.create_string_buffer(n)
                self.assertEqual(self.dll.whiteboard_encode(v, buf, n), n)
                out.append(buf.raw)
            return tuple(out)

        def check_cmd(body, want_code):
            wb_before = snapshot_whiteboard()
            self.dll.fixture_clear_spy_counts()
            mut_before = self.count("mutations").value
            opens_before = self.count("li_opens").value
            events = self.until(self.send(0x17, body), (128,))
            # Never emits a challenge; synchronous reply with zero whiteboard mutation!
            self.assertEqual([e[:2] for e in events if e[:2] == (130, 3)], [])
            fin, = [e for e in events if e[0] == 128]
            self.assertEqual(fin[:3], (128, want_code, self.id))
            # FIN job_serial must be 0 (never entered whiteboard job machinery).
            fin_job = struct.unpack_from("<I", fin[3], 20)[0]
            self.assertEqual(fin_job, 0)
            self.assertEqual(snapshot_whiteboard(), wb_before)
            self.assertEqual(self.count("mutations").value, mut_before)
            self.assertEqual(self.count("li_opens").value, opens_before)
            self.assertEqual(self.count("shared_nor_reads").value, 0)
            self.assertEqual(self.count("shared_nor_erases").value, 0)
            self.assertEqual(self.count("shared_nor_programs").value, 0)
            self.assertEqual(self.count("shared_nand_writes").value, 0)
            return b"".join(e[3][12:] for e in events if e[0] == 129).decode()

        # 1) Valid LI (raw & member) and valid EG (raw & member).
        txt = check_cmd(b"\x08li_raw.bin", 0)
        self.assertIn(f"check li_raw.bin valid form=raw bytes={len(li_raw)} units=3 trailer=none crc32={zlib.crc32(li_raw):08x}", txt)
        txt = check_cmd(b"\x08li_mem.bin", 0)
        self.assertIn(f"check li_mem.bin valid form=member bytes={len(li_raw)} units=3 trailer=ok crc32={zlib.crc32(li_raw):08x}", txt)
        txt = check_cmd(b"\x07eg_raw.bin", 0)
        self.assertIn(f"check eg_raw.bin valid form=raw bytes={len(eg_raw)} units=2 trailer=none crc32={zlib.crc32(eg_raw):08x}", txt)
        txt = check_cmd(b"\x07eg_mem.bin", 0)
        self.assertIn(f"check eg_mem.bin valid form=member bytes={len(eg_raw)} units=2 trailer=ok crc32={zlib.crc32(eg_raw):08x}", txt)

        # 2) Valid `both` checks both files in one reply.
        txt = check_cmd(b"\x09\x0aeg_mem.binli_mem.bin", 0)
        self.assertIn("check eg_mem.bin valid form=member", txt)
        self.assertIn("check li_mem.bin valid form=member", txt)

        # 3) Encrypted-package 32-byte magic rejection (both EG and LI slots).
        self.assertIn("check Z_R_0200.bin invalid encrypted package", check_cmd(b"\x07Z_R_0200.bin", 4))
        self.assertIn("check Z_R_0200.bin invalid encrypted package", check_cmd(b"\x08Z_R_0200.bin", 4))

        # 4) LI-in-EG-slot rejection (NISI magic passed to EG).
        self.assertIn("check li_raw.bin invalid li in eg slot", check_cmd(b"\x07li_raw.bin", 4))

        # 5) Bad headers, empty, missing, bad LI size.
        self.assertIn("check eg_zero.bin invalid bad header", check_cmd(b"\x07eg_zero.bin", 4))
        self.assertIn("check eg_ff.bin invalid bad header", check_cmd(b"\x07eg_ff.bin", 4))
        self.assertIn("check li_nonisi.bin invalid bad header", check_cmd(b"\x08li_nonisi.bin", 4))
        self.assertIn("check empty.bin invalid empty", check_cmd(b"\x07empty.bin", 4))
        self.assertIn("check missing.bin invalid open", check_cmd(b"\x07missing.bin", 4))
        self.assertIn("check li_badsz.bin invalid size", check_cmd(b"\x08li_badsz.bin", 4))

        # 6) Corrupted BE16 member trailer (both LI and EG).
        self.assertIn("check li_bad_tr.bin invalid trailer", check_cmd(b"\x08li_bad_tr.bin", 4))
        self.assertIn("check eg_bad_tr.bin invalid trailer", check_cmd(b"\x07eg_bad_tr.bin", 4))

        # 7) Mixed `both` (1 invalid + 1 valid) still checks and reports BOTH files!
        txt = check_cmd(b"\x09\x0cZ_R_0200.binli_mem.bin", 4)
        self.assertIn("check Z_R_0200.bin invalid encrypted package", txt)
        self.assertIn("check li_mem.bin valid form=member", txt)

        # 8) Oversize rejection (>= 128 MiB bound & region limit) via direct flash_file_check().
        fn = self.dll.fixture_check_synthetic
        fn.argtypes = [C.c_uint, C.c_char_p, C.c_uint, C.c_uint64]
        fn.restype = C.c_uint
        a64_head = bytes.fromhex("df4f03d5") + bytes(28)
        nisi_head = b"NISI" + bytes(28)
        # FF_CHK_OVERSIZE == 2, FF_CHK_ENCRYPTED_PKG == 3
        self.assertEqual(fn(1, a64_head, 32, 128 * 1024 * 1024), 2)          # exact 128 MiB EG -> oversize
        self.assertEqual(fn(0, nisi_head, 32, 128 * 1024 * 1024), 2)         # exact 128 MiB LI -> oversize
        self.assertEqual(fn(1, enc_magic, 32, 150 * 1024 * 1024), 2)         # 150 MiB encrypted -> oversize
        self.assertEqual(fn(1, enc_magic, 32, 125 * 1024 * 1024), 3)         # 125 MiB (<128 MiB) encrypted -> encrypted package!
        zr_eg_cap = 0x06400000 - (11 * UNIT)                                 # ZR R02 cap = 0x62a0000 (103,415,808 B, 789 units)
        self.assertEqual(fn(1, a64_head, 32, zr_eg_cap + 3), 2)              # exceeds ZR R02 EG limit+2 -> oversize
        pfn = self.dll.fixture_plan_synthetic
        pfn.argtypes = [C.c_uint, C.c_uint64]
        pfn.restype = C.c_uint
        self.assertEqual(pfn(1, zr_eg_cap + 3), 3)                           # FLASH_FILE_SIZE (zero writes)
        self.assertEqual(pfn(1, zr_eg_cap), 0)                               # exact ZR R02 cap -> FLASH_FILE_MORE

        # 9) Malformed wire arguments for subops 7/8/9 rejected with SAP1_BAD_ARGS (1).
        for bad in (b"\x07", b"\x08", b"\x07../x.bin", b"\x09", b"\x09\x00a", b"\x09\x03abc", b"\x09\x05abc"):
            reply = self.send(0x17, bad)
            self.assertEqual(reply[-1][:3], (128, 1, self.id), bad)

    def test_patch_apply_and_revert_three_phase_parallel_and_live_view3(self):
        """End-to-end SAP1 + FatFs + EP0 test of Directives 2-5 on mixed EG + NISI:
        explicit metadata gate, parallel NOR+NAND apply & revert, live mid-exec EP0 view-3
        counters on BOTH legs simultaneously, and post-write verification fault reporting."""
        from test_sappatch import build_bundle, package, EG, NISI, FW

        def make_bundle(*members):
            with tempfile.TemporaryDirectory() as td:
                paths = []
                for idx, mem in enumerate(members):
                    p = Path(td) / f"m{idx}.spt"
                    p.write_bytes(mem)
                    paths.append(p)
                out = Path(td) / "mixed.zplugin"
                build_bundle(paths, out)
                return out.read_bytes()

        self.dll.fixture_reset_media()
        eg_stock = bytes([(i * 19 + 5) & 0xff for i in range(2 * UNIT)])
        self.dll.fixture_seed_nor(0, eg_stock[:UNIT], UNIT)
        self.dll.fixture_seed_nor(1, eg_stock[UNIT:], UNIT)
        li_pages = [bytes([0x30 + k]) * LPAGE for k in range(4)]
        for k in range(4):
            self.dll.fixture_seed_li(k, li_pages[k], LPAGE)
        li_stock = b"".join(li_pages)
        self.dll.fixture_setup_spy_regions(FW)

        eg_member = package(eg_stock, [(8, b"EG-UNIT0"), (UNIT + 16, b"EG-UNIT1")], EG)
        li_member = package(li_stock, [(k * LPAGE + 4, f"LI-{k}".encode()) for k in range(4)], NISI)
        self.put(b"p3_ok.zplugin", make_bundle(eg_member, li_member))

        # (A) Explicit metadata gate rejects wrong vendor or wrong model
        # before any target read or write. A different declared firmware is
        # accepted and verified against the region's pinned bytes.
        for fname, bad_blob in (
            (b"p3_badven.spt", package(eg_stock, [(8, b"EG-UNIT0")], EG, vendor="Canon")),
            (b"p3_badmod.spt", package(eg_stock, [(8, b"EG-UNIT0")], EG, model="Z6III")),
        ):
            self.put(fname, bad_blob)
            self.dll.fixture_clear_spy_counts()
            err_meta = self.terminal(self.send(0x15, fname), 4)
            self.assertIn(b"PLUGIN metadata=fail error=target", err_meta)
            self.assertEqual(self.count("shared_nor_reads").value, 0)
            self.assertEqual(self.count("shared_nor_crc_reads").value, 0)
            self.assertEqual(self.count("mutations").value, 0)

        self.put(b"p3_altfw.spt", package(eg_stock, [(8, b"EG-UNIT0")], EG, fw=0x0001000B))
        self.dll.fixture_clear_spy_counts()
        fw_meta = self.terminal(self.send(0x14, b"p3_altfw.spt"), 0)
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="ZR" firmware=0001000b', fw_meta)
        self.assertIn(b"DONE PLUGIN CHECK", fw_meta)
        self.assertEqual(self.count("mutations").value, 0)

        # (B) Parallel Apply: capture live mid-exec EP0 view-3 snapshots during concurrent writes!
        self.dll.fixture_clear_spy_counts()
        self.count("op_log_len").value = 0
        self.count("eg_nor_calls_outside_worker").value = 0
        self.count("patch_host_parallel_used").value = 0
        self.count("patch_host_eg_steps").value = 1
        self.count("mid_write_patch_ticks").value = 2
        self.count("mid_write_ep0_count").value = 0

        events = self.until(self.send(0x15, b"p3_ok.zplugin"), (128,))
        self.assertEqual([f for f in events if f[:2] == (130, 3)], [])
        res = self.terminal(events, 0)
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="ZR" firmware=0001000a members=00000002', res)
        self.assertNotIn(b"target_crc32=", res)
        self.assertIn(b"DONE PLUGIN active", res)
        self.assertEqual(res.count(b"PLUGIN verify_unit "), 6)  # 2 EG + 4 NISI
        self.assertEqual(res.count(b"status=ok"), 6)
        self.assertEqual(self.count("patch_host_parallel_used").value, 1)
        self.assertEqual(self.count("eg_nor_calls_outside_worker").value, 0)

        # Mid-exec EP0 snapshots prove BOTH legs observed live without blocking!
        ep0_n = self.count("mid_write_ep0_count").value
        self.assertGreaterEqual(ep0_n, 4)
        buf = (C.c_ubyte * (32 * 96)).in_dll(self.dll, "mid_write_ep0_log")
        snaps = [self.decode_view3(bytes(buf[i * 96:(i + 1) * 96])) for i in range(ep0_n)]
        for s in snaps:
            self.assertTrue(s["active"])
            self.assertEqual((s["kind"], s["mode"]), (6, 1))  # patch_apply, parallel
            self.assertEqual((s["li"]["units_total"], s["eg"]["units_total"]), (4, 2))
        self.assertGreater(snaps[-1]["li"]["units_done"], snaps[0]["li"]["units_done"])
        self.assertGreater(
            (snaps[-1]["eg"]["units_done"], snaps[-1]["eg"]["step_done"]),
            (snaps[0]["eg"]["units_done"], snaps[0]["eg"]["step_done"]),
        )
        v3_done, _ = self.read_view3()
        self.assertEqual((v3_done["kind"], v3_done["li"]["state"], v3_done["eg"]["state"]), (6, 2, 2))
        self.assertEqual((v3_done["li"]["phase"], v3_done["eg"]["phase"]), (11, 11))  # SAP1_PHASE_VERIFY

        # (C) Parallel Revert with live mid-exec EP0 view-3 fetches!
        self.count("eg_nor_calls_outside_worker").value = 0
        self.count("patch_host_parallel_used").value = 0
        self.count("patch_host_eg_steps").value = 1
        self.count("mid_write_patch_ticks").value = 2
        self.count("mid_write_ep0_count").value = 0
        events = self.until(self.send(0x16, b""), (128,))
        self.assertEqual([f for f in events if f[:2] == (130, 3)], [])
        rev = self.terminal(events, 0)
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="ZR" firmware=0001000a members=00000002', rev)
        self.assertNotIn(b"target_crc32=", rev)
        self.assertIn(b"DONE PLUGIN REVERT stock", rev)
        self.assertEqual(rev.count(b"PLUGIN verify_unit "), 6)
        self.assertEqual(rev.count(b"status=ok"), 6)
        self.assertEqual(self.count("patch_host_parallel_used").value, 1)
        self.assertEqual(self.count("eg_nor_calls_outside_worker").value, 0)
        ep0_rn = self.count("mid_write_ep0_count").value
        self.assertGreaterEqual(ep0_rn, 4)
        rsnaps = [self.decode_view3(bytes(buf[i * 96:(i + 1) * 96])) for i in range(ep0_rn)]
        self.assertEqual((rsnaps[0]["kind"], rsnaps[0]["mode"]), (7, 1))  # patch_revert, parallel
        self.assertGreater(rsnaps[-1]["li"]["units_done"], rsnaps[0]["li"]["units_done"])
        self.assertEqual(self.nor_bytes()[:2 * UNIT], eg_stock)
        self.assertEqual(self.li_bytes()[:4 * LPAGE], li_stock)

        # (D) Post-write verification catches injected NOR + LI corruption, names failing units,
        # and refuses to publish HIST_ACTIVE!
        self.count("mid_write_patch_ticks").value = 0
        self.count("corrupt_nor_on_verify").value = 1
        self.count("corrupt_li_on_verify").value = 1
        events = self.until(self.send(0x15, b"p3_ok.zplugin"), (128,))
        self.assertEqual([f for f in events if f[:2] == (130, 3)], [])
        fail_txt = self.terminal(events, 4)
        self.assertIn(b"PLUGIN verify_unit region=00000001 unit=00000000 status=fail", fail_txt)
        self.assertIn(b"PLUGIN verify_unit region=00000002 unit=00000000 status=fail", fail_txt)
        self.assertIn(b"ERR PLUGIN readback failed_units=", fail_txt)
        self.assertIn(b"00000001/00000000", fail_txt)
        self.assertIn(b"00000002/00000000", fail_txt)
        self.assertIn(b"failed_total=00000002", fail_txt)
        # Archive stays in PREPARED (not ACTIVE), so revert cleanly recovers stock!
        events = self.until(self.send(0x16, b""), (128,))
        self.assertEqual([f for f in events if f[:2] == (130, 3)], [])
        self.assertIn(b"DONE PLUGIN REVERT stock", self.terminal(events, 0))
        self.assertEqual(self.nor_bytes()[:2 * UNIT], eg_stock)
        self.assertEqual(self.li_bytes()[:4 * LPAGE], li_stock)


class Z8FlashFileTest(unittest.TestCase):
    """Z8 64 KiB NOR (base unit 22, units 0..21 protected) + GigaDevice NISI tests."""

    UNIT_Z8 = 64 * 1024
    EG_BASE_Z8 = 22
    FW_Z8 = 0x0003000B

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.d = build_fixture(cls.tmp.name, with_trial=False, model="z8")

    def setUp(self):
        self.vol = tempfile.TemporaryDirectory()
        self.addCleanup(self.vol.cleanup)
        self.img = Path(self.vol.name) / "part.img"
        with self.img.open("wb") as f:
            f.truncate(33 * 1024 * 1024)
        subprocess.run(["mkfs.vfat", "-F", "32", str(self.img)], capture_output=True, check=True)
        self.dll = self.d
        self.assertTrue(self.dll.fixture_mount(str(self.img).encode()))
        self.dll.fixture_reset_media()
        self.id = 0
        self.nonce = 0x2233445566778899
        out = sap.frames(self.wire(sap.request(1, 0, struct.pack("<BBHQ", 1, 1, 0, self.nonce))))
        self.assertEqual(out[0][:3], (128, 0, 0))
        self.epoch = out[0][3][:12]

    def tearDown(self):
        self.dll.fixture_unmount()

    def count(self, name):
        return C.c_uint.in_dll(self.dll, name)

    def wire(self, data=b"", steps=120):
        ptr = self.dll.fixture_request(data, len(data), steps)
        return C.string_at(ptr, self.dll.fixture_out_size())

    def send(self, op, body=b"", steps=120):
        self.id += 1
        return sap.frames(self.wire(sap.request(op, self.id, self.epoch + body), steps=steps))

    def until(self, events, kind, max_rounds=256):
        for _ in range(max_rounds):
            if any(f[:len(kind)] == kind for f in events):
                return events
            events.extend(sap.frames(self.wire()))
        self.fail(f"missing {kind!r} in {events!r}")

    def terminal(self, events, code, max_rounds=256):
        events = self.until(events, (128,), max_rounds=max_rounds)
        self.assertEqual([e[:3] for e in events if e[0] == 128], [(128, code, self.id)])
        return b"".join(e[3][12:] for e in events if e[0] == 129)

    def single_pass(self, body, code=0, max_rounds=512):
        events = self.until(self.send(0x17, body), (128,), max_rounds=max_rounds)
        self.assertEqual([e[:2] for e in events if e[:2] == (130, 3)], [])
        self.assertEqual([e[:3] for e in events if e[0] == 128], [(128, code, self.id)])
        return b"".join(e[3][12:] for e in events if e[0] == 129)

    def put(self, name, data):
        self.dll.fixture_put(b"0:/" + name, data, len(data))

    def nor_bytes(self):
        return bytes((C.c_ubyte * (EG_UNITS * self.UNIT_Z8)).in_dll(self.dll, "mock_nor"))

    def li_bytes(self):
        return bytes((C.c_ubyte * (LI_PAGES * LPAGE)).in_dll(self.dll, "mock_li"))

    def read_view3(self):
        buf = C.create_string_buffer(96)
        self.assertEqual(self.dll.whiteboard_encode(3, buf, 96), 96)
        return FlashFileTest.decode_view3(buf.raw)

    def test_z8_flash_eg_64k_member_and_partial_tail(self):
        u = self.UNIT_Z8
        live0 = bytes([(i * 7 + 3) & 0xff for i in range(u)])
        live1 = bytes([(i * 13 + 5) & 0xff for i in range(u)])
        self.dll.fixture_seed_nor(0, live0, u)  # Z8 unit 22
        self.dll.fixture_seed_nor(1, live1, u)  # Z8 unit 23

        payload = bytes([(i * 3 + 1) & 0xff for i in range(u + 333)])
        self.put(b"eg2070.bi", payload + crc16_be(payload))

        self.dll.fixture_clear_spy_counts()
        receipt = self.single_pass(b"\x04eg2070.bi", 0)
        self.assertIn(b"FLASH FILE eg units=00000002", receipt)
        self.assertIn(f"bytes={len(payload):08x}".encode(), receipt)
        self.assertIn(f"src_crc32={zlib.crc32(payload):08x}".encode(), receipt)
        self.assertIn(b"form=member", receipt)
        self.assertIn(b"DONE FLASH FILE", receipt)
        self.assertIn(b"unit=00000017", receipt)  # final Z8 unit = 22 + 1 = 23 (0x17)
        self.assertIn(b"verified=00000002", receipt)
        self.assertEqual(self.count("eg_erases").value, 2)
        self.assertEqual(self.count("eg_programs").value, 2)

        nor = self.nor_bytes()
        self.assertEqual(nor[:u], payload[:u])
        self.assertEqual(nor[u:u + 333], payload[u:])
        self.assertEqual(nor[u + 333:2 * u], live1[333:])
        self.assertEqual(nor[2 * u:3 * u], b"\xff" * u)

    def test_z8_flash_both_sequential_64k_view3(self):
        """Exercise Z8's sequential LI-then-EG `flash both` path at 64 KiB units (units 22..24)."""
        u = self.UNIT_Z8
        live2 = bytes([(i * 11 + 9) & 0xff for i in range(u)])
        self.dll.fixture_seed_nor(2, live2, u)  # Z8 unit 24

        new_eg = mk_eg(bytes([(i * 5 + 1) & 0xff for i in range(2 * u + 333)]))
        new_li = mk_li(b"".join(bytes([(0x60 + k) & 0xff]) * LPAGE for k in range(6)))
        self.put(b"z8_eg.bi", new_eg + crc16_be(new_eg))
        self.put(b"z8_li.bi", new_li + crc16_be(new_li))

        self.count("flash_both_host_fail_smp").value = 1
        rec = self.single_pass(b"\x06\x08z8_eg.biz8_li.bi", 0, max_rounds=512)
        self.assertIn(b"FLASH FILE li units=00000006", rec)
        self.assertIn(b"eg units=00000003", rec)
        self.assertIn(b"DONE FLASH FILE", rec)
        self.assertIn(b"unit=00000018", rec)       # final Z8 unit = 22 + 2 = 24 (0x18)
        self.assertIn(b"verified=00000009", rec)   # 6 LI + 3 EG
        self.assertEqual(self.count("flash_both_host_parallel_used").value, 0)

        log_len = self.count("op_log_len").value
        log = list((C.c_uint * 64).in_dll(self.dll, "op_log"))[:log_len]
        self.assertEqual(log, [1] * 6 + [2] * 3)   # strictly LI-before-EG

        nor = self.nor_bytes()
        self.assertEqual(nor[:2 * u + 333], new_eg)
        self.assertEqual(nor[2 * u + 333:3 * u], live2[333:])
        self.assertEqual(self.li_bytes()[:6 * LPAGE], new_li)

        v3 = self.read_view3()
        self.assertTrue(v3["active"])
        self.assertEqual((v3["kind"], v3["mode"], v3["result"]), (5, 2, 1))  # SEQUENTIAL
        self.assertEqual((v3["li"]["state"], v3["li"]["units_done"], v3["li"]["units_total"], v3["li"]["step_total"]),
                         (2, 6, 6, LPAGE))
        self.assertEqual((v3["eg"]["state"], v3["eg"]["units_done"], v3["eg"]["units_total"],
                          v3["eg"]["unit"], v3["eg"]["step_done"], v3["eg"]["step_total"]),
                         (2, 3, 3, 24, u, u))

    def test_z8_flash_check_and_real_c311_components(self):
        u = self.UNIT_Z8
        eg_raw = bytearray(u + 333)
        eg_raw[0:4] = bytes.fromhex("df4f03d5")
        eg_raw[-13:] = b"Ver.03.11.b0\x00"
        eg_raw = bytes(eg_raw)
        eg_mem = eg_raw + crc16_be(eg_raw)
        eg_bad = eg_raw + bytes([crc16_be(eg_raw)[0] ^ 1, crc16_be(eg_raw)[1]])

        li_raw = bytearray(3 * LPAGE)
        li_raw[0:4] = b"NISI"
        li_raw = bytes(li_raw)
        li_mem = li_raw + crc16_be(li_raw)

        for name, data in (
            (b"eg_z8.bi", eg_mem),
            (b"eg_z8_bad.bi", eg_bad),
            (b"li_z8.bi", li_mem),
        ):
            self.put(name, data)

        # Valid Z8 check both (subop 9), 64 KiB unit count = 2.
        events = self.until(self.send(0x17, b"\x09\x08eg_z8.bili_z8.bi"), (128,))
        self.assertEqual([e[:3] for e in events if e[0] == 128], [(128, 0, self.id)])
        txt = b"".join(e[3][12:] for e in events if e[0] == 129).decode()
        self.assertIn(f"check eg_z8.bi valid form=member bytes={len(eg_raw)} units=2 trailer=ok", txt)
        self.assertIn(f"check li_z8.bi valid form=member bytes={len(li_raw)} units=3 trailer=ok", txt)
        self.assertEqual(self.count("mutations").value, 0)

        # Corrupted trailer & LI-in-EG rejected.
        self.assertIn(b"invalid trailer", self.terminal(self.send(0x17, b"\x07eg_z8_bad.bi"), 4))
        self.assertIn(b"invalid li in eg slot", self.terminal(self.send(0x17, b"\x07li_z8.bi"), 4))

        # Oversize boundary at Z8 R02 cap (NOR_EG_END - NOR_BOOT_END = 0x5820000 = 92,405,760 B).
        # Also regression-test the 99,051,085 B Z8_311.DEC size that overran into u1432..u1533.
        fn = self.dll.fixture_check_synthetic
        fn.argtypes = [C.c_uint, C.c_char_p, C.c_uint, C.c_uint64]
        fn.restype = C.c_uint
        pfn = self.dll.fixture_plan_synthetic
        pfn.argtypes = [C.c_uint, C.c_uint64]
        pfn.restype = C.c_uint
        a64_head = bytes.fromhex("df4f03d5") + bytes(28)
        z8_eg_cap = 0x05980000 - (self.EG_BASE_Z8 * u)  # 0x5820000 = 92,405,760 B (1,410 units)
        self.assertEqual(fn(1, a64_head, 32, z8_eg_cap + 3), 2)   # FF_CHK_OVERSIZE
        self.assertEqual(fn(1, a64_head, 32, 99051085), 2)        # 99 MB DEC -> FF_CHK_OVERSIZE
        self.assertEqual(pfn(1, z8_eg_cap + 3), 3)                # FLASH_FILE_SIZE (zero writes)
        self.assertEqual(pfn(1, 99051085), 3)                     # 99 MB DEC -> FLASH_FILE_SIZE (zero writes)
        self.assertEqual(pfn(1, z8_eg_cap), 0)                    # exact Z8 R02 cap -> FLASH_FILE_MORE

        # Optional: verify against real extracted Z8 C3.11 components if present on lab host.
        lab_dir = Path(os.environ.get("SAPP_LAB_ANALYSIS", Path(__file__).resolve().parents[2] / "analysis"))
        comp_dir = lab_dir / "z8-20261103" / "components"
        eg_real = comp_dir / "eg2070_0311b0.bi"
        li_real = comp_dir / "li2070_0311b0.bi"
        if eg_real.exists() and li_real.exists():
            hf = self.dll.fixture_check_host_file
            hf.argtypes = [C.c_uint, C.c_char_p, C.POINTER(C.c_uint64),
                           C.POINTER(C.c_uint32), C.POINTER(C.c_uint32), C.POINTER(C.c_uint32)]
            hf.restype = C.c_uint
            pb, un, fm, crc_out = C.c_uint64(), C.c_uint32(), C.c_uint32(), C.c_uint32()
            self.assertEqual(hf(1, str(eg_real).encode(), C.byref(pb), C.byref(un), C.byref(fm), C.byref(crc_out)), 0)
            self.assertEqual((pb.value, un.value, fm.value), (0x4e0495d, 1249, 1))
            self.assertEqual(hf(0, str(li_real).encode(), C.byref(pb), C.byref(un), C.byref(fm), C.byref(crc_out)), 0)
            self.assertEqual((pb.value, un.value, fm.value), (0xf17000, 7726, 1))

    def test_z8_patch_apply_history_revert_and_zr_rejection(self):
        """Exercise Z8 64 KiB + NISI SAPLUGIN apply/history/revert and Gate 0 cross-model rejection."""
        from test_sappatch import build_bundle, package, EG, NISI, FW as ZR_FW

        def make_bundle(*members):
            with tempfile.TemporaryDirectory() as td:
                paths = []
                for idx, mem in enumerate(members):
                    p = Path(td) / f"m{idx}.spt"
                    p.write_bytes(mem)
                    paths.append(p)
                out = Path(td) / "z8.zplugin"
                build_bundle(paths, out)
                return out.read_bytes()

        u = self.UNIT_Z8
        eg_stock = bytes([(i * 19 + 5) & 0xff for i in range(2 * u)])
        self.dll.fixture_seed_nor(0, eg_stock[:u], u)  # Z8 unit 22
        self.dll.fixture_seed_nor(1, eg_stock[u:], u)  # Z8 unit 23
        li0 = bytes([0x41]) * LPAGE
        li2 = bytes([0x63]) * LPAGE
        self.dll.fixture_seed_li(0, li0, LPAGE)
        self.dll.fixture_seed_li(2, li2, LPAGE)
        li_stock = li0 + bytes(LPAGE) + li2 + bytes(LPAGE)
        self.dll.fixture_setup_spy_regions(self.FW_Z8)

        # Gate 0 rejects cross-vendor/cross-model plugins; a different declared
        # firmware is accepted and verified against the region's pinned bytes.
        for fname, blob in (
            (b"zr_wrong.spt", package(eg_stock, [(8, b"NOPE")], EG, model="ZR", fw=ZR_FW)),
            (b"bad_vend.spt", package(eg_stock, [(8, b"NOPE")], EG, vendor="Canon", model="Z8", fw=self.FW_Z8)),
        ):
            self.put(fname, blob)
            self.dll.fixture_clear_spy_counts()
            err = self.terminal(self.send(0x15, fname), 4)
            self.assertIn(b"PLUGIN metadata=fail error=target", err)
            self.assertEqual(self.count("shared_nor_reads").value, 0)
            self.assertEqual(self.count("mutations").value, 0)

        self.put(b"z8_altfw.spt", package(eg_stock, [(8, b"NOPE")], EG, model="Z8", fw=self.FW_Z8 + 1))
        self.dll.fixture_clear_spy_counts()
        fw_ok = self.terminal(self.send(0x14, b"z8_altfw.spt"), 0)
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="Z8"', fw_ok)
        self.assertIn(b"DONE PLUGIN CHECK", fw_ok)
        self.assertEqual(self.count("mutations").value, 0)

        eg_mem = package(eg_stock, [(16, b"Z8-PATCH-U22"), (u + 24, b"Z8-PATCH-U23")],
                         EG, model="Z8", fw=self.FW_Z8)
        li_mem = package(li_stock, [(LPAGE + 8, b"Z8-HOLE-FILL"), (2 * LPAGE + 4, b"Z8-LI2")],
                         NISI, model="Z8", fw=self.FW_Z8)
        self.put(b"z8_ok.zplugin", make_bundle(eg_mem, li_mem))

        # Sequential apply (matching Z8 AArch64 runtime).
        self.count("patch_host_fail_smp").value = 1
        chk = self.terminal(self.send(0x14, b"z8_ok.zplugin"), 0)
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="Z8" firmware=0003000b', chk)
        self.assertIn(b"DONE PLUGIN CHECK", chk)

        res = self.terminal(self.send(0x15, b"z8_ok.zplugin"), 0)
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="Z8" firmware=0003000b members=00000002', res)
        self.assertIn(b"DONE PLUGIN active", res)
        self.assertEqual(self.count("patch_host_parallel_used").value, 0)
        self.assertEqual(self.nor_bytes()[16:28], b"Z8-PATCH-U22")
        self.assertEqual(self.nor_bytes()[u + 24:u + 36], b"Z8-PATCH-U23")
        self.assertEqual(self.li_bytes()[LPAGE + 8:LPAGE + 20], b"Z8-HOLE-FILL")

        hist = self.terminal(self.send(0x18), 0)
        self.assertIn(b"HISTORY state=present", hist)
        self.assertIn(b'vendor="Nikon" model="Z8" firmware=0003000b', hist)
        self.assertIn(b"phase=ACTIVE", hist)
        self.assertIn(b"revertable=yes", hist)

        rev = self.terminal(self.send(0x16), 0)
        self.assertIn(b"DONE PLUGIN REVERT stock", rev)
        self.assertEqual(self.nor_bytes()[:2 * u], eg_stock)
        self.assertEqual(self.li_bytes()[:4 * LPAGE], li_stock)
        mapped = list((C.c_ubyte * LI_PAGES).in_dll(self.dll, "mock_li_mapped"))[:4]
        self.assertEqual(mapped, [1, 0, 1, 0])


class Z6IIIFlashFileTest(unittest.TestCase):
    """Z6III 128 KiB NOR (base unit 11, boot 0..10 + tail 716..1023 protected) + Micron NISI tests."""

    UNIT_Z6 = 128 * 1024
    EG_BASE_Z6 = 11
    FW_Z6 = 0x00020000

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.d = build_fixture(cls.tmp.name, with_trial=False, model="z6iii")

    def setUp(self):
        self.vol = tempfile.TemporaryDirectory()
        self.addCleanup(self.vol.cleanup)
        self.img = Path(self.vol.name) / "part.img"
        with self.img.open("wb") as f:
            f.truncate(33 * 1024 * 1024)
        subprocess.run(["mkfs.vfat", "-F", "32", str(self.img)], capture_output=True, check=True)
        self.dll = self.d
        self.assertTrue(self.dll.fixture_mount(str(self.img).encode()))
        self.dll.fixture_reset_media()
        self.id = 0
        self.nonce = 0x33445566778899AA
        out = sap.frames(self.wire(sap.request(1, 0, struct.pack("<BBHQ", 1, 1, 0, self.nonce))))
        self.assertEqual(out[0][:3], (128, 0, 0))
        self.epoch = out[0][3][:12]

    def tearDown(self):
        self.dll.fixture_unmount()

    def count(self, name):
        return C.c_uint.in_dll(self.dll, name)

    def wire(self, data=b"", steps=120):
        ptr = self.dll.fixture_request(data, len(data), steps)
        return C.string_at(ptr, self.dll.fixture_out_size())

    def send(self, op, body=b"", steps=120):
        self.id += 1
        return sap.frames(self.wire(sap.request(op, self.id, self.epoch + body), steps=steps))

    def until(self, events, kind, max_rounds=256):
        for _ in range(max_rounds):
            if any(f[:len(kind)] == kind for f in events):
                return events
            events.extend(sap.frames(self.wire()))
        self.fail(f"missing {kind!r} in {events!r}")

    def terminal(self, events, code, max_rounds=256):
        events = self.until(events, (128,), max_rounds=max_rounds)
        self.assertEqual([e[:3] for e in events if e[0] == 128], [(128, code, self.id)])
        return b"".join(e[3][12:] for e in events if e[0] == 129)

    def single_pass(self, body, code=0, max_rounds=512):
        events = self.until(self.send(0x17, body), (128,), max_rounds=max_rounds)
        self.assertEqual([e[:2] for e in events if e[:2] == (130, 3)], [])
        self.assertEqual([e[:3] for e in events if e[0] == 128], [(128, code, self.id)])
        return b"".join(e[3][12:] for e in events if e[0] == 129)

    def put(self, name, data):
        self.dll.fixture_put(b"0:/" + name, data, len(data))

    def nor_bytes(self):
        return bytes((C.c_ubyte * (EG_UNITS * self.UNIT_Z6)).in_dll(self.dll, "mock_nor"))

    def li_bytes(self):
        return bytes((C.c_ubyte * (LI_PAGES * LPAGE)).in_dll(self.dll, "mock_li"))

    def read_view3(self):
        buf = C.create_string_buffer(96)
        self.assertEqual(self.dll.whiteboard_encode(3, buf, 96), 96)
        return FlashFileTest.decode_view3(buf.raw)

    def test_z6iii_flash_both_parallel_and_sequential_128k(self):
        u = self.UNIT_Z6
        live2 = bytes([(i * 11 + 9) & 0xff for i in range(u)])
        self.dll.fixture_seed_nor(2, live2, u)  # Z6III unit 13
        new_eg = mk_eg(bytes([(i * 5 + 1) & 0xff for i in range(2 * u + 444)]))
        new_li = mk_li(b"".join(bytes([(0x60 + k) & 0xff]) * LPAGE for k in range(6)))
        self.put(b"z6_eg.bi", new_eg + crc16_be(new_eg))
        self.put(b"z6_li.bi", new_li + crc16_be(new_li))

        # Parallel mode
        self.count("flash_both_host_fail_smp").value = 0
        rec = self.single_pass(b"\x06\x08z6_eg.biz6_li.bi", 0, max_rounds=512)
        self.assertIn(b"DONE FLASH FILE", rec)
        self.assertIn(b"unit=0000000d", rec)  # Z6III final unit = 11 + 2 = 13 (0x0d)
        self.assertEqual(self.count("flash_both_host_parallel_used").value, 1)
        self.assertEqual(self.nor_bytes()[:2 * u + 444], new_eg)
        self.assertEqual(self.nor_bytes()[2 * u + 444:3 * u], live2[444:])
        self.assertEqual(self.li_bytes()[:6 * LPAGE], new_li)
        v3 = self.read_view3()
        self.assertEqual((v3["kind"], v3["mode"], v3["result"]), (5, 1, 1))
        self.assertEqual((v3["eg"]["unit"], v3["eg"]["step_total"]), (13, u))

        # Sequential fallback
        self.dll.fixture_reset_media()
        self.dll.fixture_seed_nor(2, live2, u)
        self.count("flash_both_host_fail_smp").value = 1
        rec2 = self.single_pass(b"\x06\x08z6_eg.biz6_li.bi", 0, max_rounds=512)
        self.assertIn(b"DONE FLASH FILE", rec2)
        self.assertEqual(self.count("flash_both_host_parallel_used").value, 0)
        v3s = self.read_view3()
        self.assertEqual((v3s["kind"], v3s["mode"], v3s["result"]), (5, 2, 1))

    def test_z6iii_flash_check_oversize_and_real_c200_c201_components(self):
        u = self.UNIT_Z6
        fn = self.dll.fixture_check_synthetic
        fn.argtypes = [C.c_uint, C.c_char_p, C.c_uint, C.c_uint64]
        fn.restype = C.c_uint
        pfn = self.dll.fixture_plan_synthetic
        pfn.argtypes = [C.c_uint, C.c_uint64]
        pfn.restype = C.c_uint
        a64_head = bytes.fromhex("df4f03d5") + bytes(28)
        z6_eg_cap = 0x05980000 - (self.EG_BASE_Z6 * u)  # 0x5820000 = 92,405,760 B (705 units)
        self.assertEqual(fn(1, a64_head, 32, z6_eg_cap + 3), 2)   # FF_CHK_OVERSIZE
        self.assertEqual(pfn(1, z6_eg_cap + 3), 3)                # FLASH_FILE_SIZE (zero writes)
        self.assertEqual(pfn(1, z6_eg_cap), 0)                    # exact Z6III R02 cap -> MORE

        # Verify UPDATE_Z6III package verification (flash verify subop 1).
        from test_client_update import package as make_update_pkg
        self.put(b"Z6_3_200.DEC", make_update_pkg(model=2, wrapped=True))
        vtxt = self.terminal(self.send(0x17, b"\x01Z6_3_200.DEC"), 0)
        self.assertIn(b"PLAN EG eg2010_0200i1.bi", vtxt)
        self.assertIn(b"DONE FLASH VERIFY members=5", vtxt)

        # Optional: verify against REAL Z6III C2.00 EG and C2.01 LI if present on lab host.
        lab_dir = Path(os.environ.get("SAPP_LAB_ANALYSIS", Path(__file__).resolve().parents[2] / "analysis"))
        eg_real = lab_dir / "z6iii-20261103" / "firmware" / "components-200" / "eg2010_0200i1.bi"
        li_real = lab_dir / "z6iii-20261103" / "firmware" / "components-201" / "li2010_0201i0.bi"
        if eg_real.exists() and li_real.exists():
            hf = self.dll.fixture_check_host_file
            hf.argtypes = [C.c_uint, C.c_char_p, C.POINTER(C.c_uint64),
                           C.POINTER(C.c_uint32), C.POINTER(C.c_uint32), C.POINTER(C.c_uint32)]
            hf.restype = C.c_uint
            pb, un, fm, crc_out = C.c_uint64(), C.c_uint32(), C.c_uint32(), C.c_uint32()
            self.assertEqual(hf(1, str(eg_real).encode(), C.byref(pb), C.byref(un), C.byref(fm), C.byref(crc_out)), 0)
            self.assertEqual((pb.value, un.value, fm.value, crc_out.value), (0x54B719D, 678, 1, 0x904ED9E1))
            self.assertEqual(hf(0, str(li_real).encode(), C.byref(pb), C.byref(un), C.byref(fm), C.byref(crc_out)), 0)
            self.assertEqual((pb.value, un.value, fm.value), (0x1A1F000, 13374, 1))

    def test_z6iii_patch_apply_history_revert_and_cross_model_rejection(self):
        from test_sappatch import build_bundle, package, EG, NISI, FW as ZR_FW

        def make_bundle(*members):
            with tempfile.TemporaryDirectory() as td:
                paths = []
                for idx, mem in enumerate(members):
                    p = Path(td) / f"m{idx}.spt"
                    p.write_bytes(mem)
                    paths.append(p)
                out = Path(td) / "z6iii.zplugin"
                build_bundle(paths, out)
                return out.read_bytes()

        u = self.UNIT_Z6
        eg_stock = bytes([(i * 19 + 5) & 0xff for i in range(2 * u)])
        self.dll.fixture_seed_nor(0, eg_stock[:u], u)
        self.dll.fixture_seed_nor(1, eg_stock[u:], u)
        li0 = bytes([0x41]) * LPAGE
        li2 = bytes([0x63]) * LPAGE
        self.dll.fixture_seed_li(0, li0, LPAGE)
        self.dll.fixture_seed_li(2, li2, LPAGE)
        li_stock = li0 + bytes(LPAGE) + li2 + bytes(LPAGE)
        self.dll.fixture_setup_spy_regions(self.FW_Z6)

        for fname, blob in (
            (b"zr_wrong.spt", package(eg_stock, [(8, b"NOPE")], EG, model="ZR", fw=ZR_FW)),
            (b"z8_wrong.spt", package(eg_stock, [(8, b"NOPE")], EG, model="Z8", fw=0x0003000B)),
        ):
            self.put(fname, blob)
            self.dll.fixture_clear_spy_counts()
            err = self.terminal(self.send(0x15, fname), 4)
            self.assertIn(b"PLUGIN metadata=fail error=target", err)
            self.assertEqual(self.count("shared_nor_reads").value, 0)
            self.assertEqual(self.count("mutations").value, 0)

        self.put(b"z6_altfw.spt", package(eg_stock, [(8, b"NOPE")], EG, model="Z6III", fw=self.FW_Z6 + 1))
        self.dll.fixture_clear_spy_counts()
        fw_ok = self.terminal(self.send(0x14, b"z6_altfw.spt"), 0)
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="Z6III"', fw_ok)
        self.assertIn(b"DONE PLUGIN CHECK", fw_ok)
        self.assertEqual(self.count("mutations").value, 0)

        eg_mem = package(eg_stock, [(16, b"Z6-PATCH-U11"), (u + 24, b"Z6-PATCH-U12")],
                         EG, model="Z6III", fw=self.FW_Z6)
        li_mem = package(li_stock, [(LPAGE + 8, b"Z6-HOLE-FILL"), (2 * LPAGE + 4, b"Z6-LI2")],
                         NISI, model="Z6III", fw=self.FW_Z6)
        self.put(b"z6_ok.zplugin", make_bundle(eg_mem, li_mem))

        chk = self.terminal(self.send(0x14, b"z6_ok.zplugin"), 0)
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="Z6III" firmware=00020000', chk)
        self.assertIn(b"DONE PLUGIN CHECK", chk)

        res = self.terminal(self.send(0x15, b"z6_ok.zplugin"), 0)
        self.assertIn(b'PLUGIN metadata=ok vendor="Nikon" model="Z6III" firmware=00020000 members=00000002', res)
        self.assertIn(b"DONE PLUGIN active", res)
        self.assertEqual(self.nor_bytes()[16:28], b"Z6-PATCH-U11")
        self.assertEqual(self.nor_bytes()[u + 24:u + 36], b"Z6-PATCH-U12")
        self.assertEqual(self.li_bytes()[LPAGE + 8:LPAGE + 20], b"Z6-HOLE-FILL")

        hist = self.terminal(self.send(0x18), 0)
        self.assertIn(b'vendor="Nikon" model="Z6III" firmware=00020000', hist)
        self.assertIn(b"phase=ACTIVE", hist)
        self.assertIn(b"revertable=yes", hist)

        rev = self.terminal(self.send(0x16), 0)
        self.assertIn(b"DONE PLUGIN REVERT stock", rev)
        self.assertEqual(self.nor_bytes()[:2 * u], eg_stock)
        self.assertEqual(self.li_bytes()[:4 * LPAGE], li_stock)
        mapped = list((C.c_ubyte * LI_PAGES).in_dll(self.dll, "mock_li_mapped"))[:4]
        self.assertEqual(mapped, [1, 0, 1, 0])

    def test_z6iii_flash_wipes_history_and_history_purge(self):
        """Directive 1 & 2: history purge discards SAPHIST2 without NOR writes;
        flash eg/li/both wipes occupied history down to WB_EMPTY."""
        from test_sappatch import package, EG
        u = self.UNIT_Z6
        eg_stock = bytes([(i * 13 + 7) & 0xff for i in range(2 * u)])
        li_stock = b"NISI" + bytes(LPAGE - 4) + bytes([0x33]) * LPAGE
        self.dll.fixture_seed_nor(0, eg_stock[:u], u)
        self.dll.fixture_seed_nor(1, eg_stock[u:], u)
        self.dll.fixture_seed_li(0, li_stock[:LPAGE], LPAGE)
        self.dll.fixture_seed_li(1, li_stock[LPAGE:], LPAGE)
        self.dll.fixture_setup_spy_regions(self.FW_Z6)

        patch_blob = package(eg_stock, [(32, b"Z6-HIST-WIPE")], EG, model="Z6III", fw=self.FW_Z6)
        self.put(b"wipe.spt", patch_blob)
        eg_new = bytes([(i * 29 + 3) & 0xff for i in range(u)])
        li_new = b"NISI" + bytes([0x5a]) * (2 * LPAGE - 4)
        self.put(b"eg_new.bi", eg_new)
        self.put(b"li_new.bi", li_new)

        # 1) Apply plugin, then verify history purge (0x18 subop 1) clears NAND history without touching NOR.
        self.assertIn(b"DONE PLUGIN active", self.terminal(self.send(0x15, b"wipe.spt"), 0))
        self.assertIn(b"HISTORY state=present", self.terminal(self.send(0x18), 0))
        muts_before = self.count("mutations").value
        purged = self.terminal(self.send(0x18, b"\x01"), 0)
        self.assertIn(b"HISTORY state=empty purged=1", purged)
        self.assertEqual(self.count("mutations").value, muts_before)
        self.assertEqual(self.nor_bytes()[32:44], b"Z6-HIST-WIPE")
        self.assertIn(b"HISTORY state=empty", self.terminal(self.send(0x18), 0))
        self.assertEqual(self.dll.nand_history_mapped(), 0)

        # 2) Default flash EG / LI / BOTH validate inputs, emit stage milestones,
        #    and wipe an occupied SAPHIST2 archive down to WB_EMPTY;
        #    flash --force (subops 10/11/12) skips BOTH verify AND history purge!
        raw_bad_eg = bytes([0x22]) * u        # invalid AArch64 first word (op0=1 < 4)
        raw_bad_li = bytes([0xaa]) * (2 * LPAGE)  # missing "NISI" magic
        self.put(b"raw_eg.bi", raw_bad_eg)
        self.put(b"raw_li.bi", raw_bad_li)

        # (2a) Default flash rejects invalid inputs with ZERO writes and preserves history!
        self.dll.fixture_seed_nor(0, eg_stock[:u], u)
        self.dll.fixture_seed_nor(1, eg_stock[u:], u)
        self.assertIn(b"DONE PLUGIN active", self.terminal(self.send(0x15, b"wipe.spt"), 0))
        mapped_before = self.dll.nand_history_mapped()
        self.assertGreater(mapped_before, 0)
        muts_before = self.count("mutations").value

        enc_magic = bytes([
            0x42, 0x06, 0x01, 0xf5, 0x7f, 0x69, 0x30, 0x8e,
            0xab, 0x4d, 0x2a, 0x4e, 0xa3, 0xf4, 0x86, 0xe2,
            0x56, 0xd9, 0x3c, 0x6d, 0x8f, 0x16, 0x5c, 0x96,
            0x8e, 0x99, 0xe4, 0xd2, 0x0a, 0x02, 0x9f, 0xb3,
        ]) + bytes(4064)
        bad_ver_eg = bytearray(u)
        bad_ver_eg[0:4] = A64_HEAD
        bad_ver_eg[-15:-2] = b"Ver.02.00.i1\x00"
        bad_ver_eg[-2:] = b"\xde\xad"
        self.put(b"enc.bi", enc_magic)
        self.put(b"empty.bi", b"")
        self.put(b"badver.bi", bytes(bad_ver_eg))
        self.put(b"misli.bi", b"NISI" + bytes(LPAGE + 5 - 4))

        for body, want_err in (
            (b"\x04empty.bi", b"check empty.bi invalid empty"),
            (b"\x04enc.bi", b"check enc.bi invalid encrypted package"),
            (b"\x04li_new.bi", b"check li_new.bi invalid li in eg slot"),
            (b"\x04raw_eg.bi", b"check raw_eg.bi invalid bad header"),
            (b"\x04badver.bi", b"check badver.bi invalid trailer"),
            (b"\x04missing.bi", b"check missing.bi invalid open"),
            (b"\x05raw_li.bi", b"check raw_li.bi invalid bad header"),
            (b"\x05misli.bi", b"check misli.bi invalid size"),
            (b"\x06\x09raw_eg.biraw_li.bi", b"check raw_eg.bi invalid bad header"),
        ):
            out = self.single_pass(body, code=4)
            self.assertIn(want_err, out)
            self.assertIn(b"changed_possible=00000000", out)
            self.assertNotIn(b"FLASH FILE eg", out)
            self.assertNotIn(b"FLASH FILE li", out)
            self.assertNotIn(b"DONE FLASH FILE", out)
            self.assertNotIn(b"stage=purge", out)
        self.assertEqual(self.count("mutations").value, muts_before)
        self.assertEqual(self.dll.nand_history_mapped(), mapped_before)
        self.assertIn(b"HISTORY state=present", self.terminal(self.send(0x18), 0))

        # (2b) flash --force (subops 10/11/12) skips verify AND skips history purge!
        for label, body in (
            ("force-eg", bytes([10]) + b"raw_eg.bi"),
            ("force-li", bytes([11]) + b"raw_li.bi"),
            ("force-both", bytes([12, len(b"raw_eg.bi")]) + b"raw_eg.bi" + b"raw_li.bi"),
        ):
            out = self.single_pass(body, code=0)
            self.assertNotIn(b"check ", out, label)
            self.assertNotIn(b"stage=verify", out, label)
            self.assertNotIn(b"stage=purge", out, label)
            self.assertNotIn(b"FLASH history_purged=", out, label)
            self.assertIn(b"FLASH stage=flash status=done", out, label)
            self.assertIn(b"DONE FLASH FILE", out, label)
            buf3 = C.create_string_buffer(96)
            self.assertEqual(self.dll.whiteboard_encode(3, buf3, 96), 96)
            self.assertTrue(buf3.raw[3] & 0x08, f"{label}: View 3 force flag bit 3 not set")
            self.assertEqual(self.dll.nand_history_mapped(), mapped_before, label)
            self.assertIn(b"HISTORY state=present", self.terminal(self.send(0x18), 0), label)

        self.assertEqual(self.nor_bytes()[:u], raw_bad_eg)
        self.assertEqual(self.li_bytes()[:2 * LPAGE], raw_bad_li)

        # (2c) Malformed --force wire requests (subops 10/11/12) rejected with SAP1_BAD_ARGS.
        for bad in (b"\x0a", b"\x0b", b"\x0c", b"\x0c\x00a", b"\x0c\x03abc", b"\x0a../x"):
            reply = self.send(0x17, bad)
            self.assertEqual(reply[-1][:3], (128, 1, self.id), bad)

        # Clear the history preserved by --force before testing default flash wipe in (2d).
        self.assertIn(b"HISTORY state=empty purged=1", self.terminal(self.send(0x18, b"\x01"), 0))

        # (2d) Default flash EG / LI / BOTH emit full 3-stage progress and wipe occupied history to WB_EMPTY.
        for label, body in (
            ("eg", bytes([4]) + b"eg_new.bi"),
            ("li", bytes([5]) + b"li_new.bi"),
            ("both", bytes([6, len(b"eg_new.bi")]) + b"eg_new.bi" + b"li_new.bi"),
        ):
            self.dll.fixture_seed_nor(0, eg_stock[:u], u)
            self.dll.fixture_seed_nor(1, eg_stock[u:], u)
            self.assertIn(b"DONE PLUGIN active", self.terminal(self.send(0x15, b"wipe.spt"), 0), label)
            self.assertGreater(self.dll.nand_history_mapped(), 0, label)
            out = self.single_pass(body, code=0)
            self.assertIn(b" valid form=raw", out, label)
            self.assertIn(b"FLASH stage=flash status=done", out, label)
            self.assertIn(b"FLASH stage=purge status=start", out, label)
            self.assertIn(b"FLASH stage=purge status=done discarded=", out, label)
            self.assertIn(b"FLASH history_purged=", out, label)
            # Ordering: verify -> flash done -> purge start -> purge done -> DONE FLASH FILE
            self.assertLess(out.index(b" valid form=raw"), out.index(b"FLASH stage=flash status=done"), label)
            self.assertLess(out.index(b"FLASH stage=flash status=done"), out.index(b"FLASH stage=purge status=start"), label)
            self.assertLess(out.index(b"FLASH stage=purge status=start"), out.index(b"FLASH stage=purge status=done"), label)
            self.assertLess(out.index(b"FLASH stage=purge status=done"), out.index(b"DONE FLASH FILE"), label)
            self.assertEqual(self.dll.nand_history_mapped(), 0, label)
            self.assertIn(b"HISTORY state=empty", self.terminal(self.send(0x18), 0), label)
            buf3 = C.create_string_buffer(96)
            self.assertEqual(self.dll.whiteboard_encode(3, buf3, 96), 96)
            self.assertFalse(buf3.raw[3] & 0x08, f"{label}: View 3 force flag bit 3 should be 0")

        # (2e) Default flash when history is ALREADY empty still emits purge start -> done (discarded=0).
        out_empty = self.single_pass(bytes([4]) + b"eg_new.bi", code=0)
        self.assertIn(b"FLASH stage=purge status=start", out_empty)
        self.assertIn(b"FLASH stage=purge status=done discarded=00000000", out_empty)
        self.assertNotIn(b"FLASH history_purged=", out_empty)

        # (2f) Default flash mid-write failure does NOT purge revert history!
        self.dll.fixture_seed_nor(0, eg_stock[:u], u)
        self.dll.fixture_seed_nor(1, eg_stock[u:], u)
        self.assertIn(b"DONE PLUGIN active", self.terminal(self.send(0x15, b"wipe.spt"), 0))
        mapped_mid = self.dll.nand_history_mapped()
        self.assertGreater(mapped_mid, 0)
        self.count("eg_prog_faults").value = 6
        out_fail = self.single_pass(bytes([4]) + b"eg_new.bi", code=4)
        self.assertIn(b"FLASH stage=flash status=error detail=", out_fail)
        self.assertNotIn(b"stage=purge", out_fail)
        self.assertEqual(self.dll.nand_history_mapped(), mapped_mid)
        self.assertIn(b"HISTORY state=present", self.terminal(self.send(0x18), 0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
