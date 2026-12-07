/* RAM-backed card/NOR/logical-page adapter for the actual patch job. */
#include "sappatch.h"
#include "patch_job.h"
#include "whiteboard.h"
extern void patch_fixture_power_loss(void);
#include "nand_history.h"
#include "history_mixed.h"
#include "nor.h"
#include "crc32.h"
#include "ff.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#define FW 0x1000au
#define SLOT 890u
#define EG 0x160000u
/* Synthetic second NOR region inside ZR's writable EG window (u15) for multi-region fixture tests. */
#define TEST_NOR_AUX UINT32_C(0x80000001)
#define SCRATCH (15u * NOR_UNIT)
static uint8_t flash_eg[2 * NOR_UNIT], scratch[NOR_UNIT], slot[NOR_UNIT], nand[4 * 2048];
static uint8_t mapping[4];
uint8_t nor_upload_buffer[NOR_UNIT];
unsigned writes, erases, card_opens, logical_writes;
unsigned shared_nor_erases, shared_nor_programs, shared_nor_reads, shared_nor_crc_reads, shared_nand_writes;
unsigned legacy_nor_erases, legacy_nor_programs, legacy_nand_writes;
unsigned write_phase_unit_hashes, corrupt_nor_verify, corrupt_nand_verify;
extern unsigned patch_host_fail_smp, patch_host_parallel_used, patch_host_in_worker, patch_host_eg_steps;
void __real_patch_digest(const void *data, unsigned n, uint8_t out[32]);
void __wrap_patch_digest(const void *data, unsigned n, uint8_t out[32]) {
    if (n >= HISTORY_PAGE && whiteboard_get()->job.activity == WB_TARGET)
        ++write_phase_unit_hashes;
    __real_patch_digest(data, n, out);
}
unsigned storage_polls, session_queries, card_bytes, flash_reads, eg_bytes, scratch_bytes, slot_bytes;
unsigned page_reads, target_ops, stale_ops, disconnect_at_read, disconnect_at_target_op, use_catalog;
unsigned scan_polls, confirmed_scan_polls, query_during_scan;
unsigned cancel_at_write, cancel_at_target, cancel_event, cancel_pending, cancel_requests, status_probes;
unsigned history_reads, history_mounts, query_after_cancel;
static struct patch_region regions[3];
static const uint8_t *file_data;
static unsigned file_length, epoch, connected;
static char output[2048], input[40];
static unsigned input_pos;
static uint8_t hist_mapped[HISTORY_END-HISTORY_FIRST], hist_pages[HISTORY_END-HISTORY_FIRST][HISTORY_PAGE];
static uint64_t seq;
unsigned fail_after_erase, history_writes, history_batch_writes, cut_history, cut_nisi, cut_cleanup, corrupt_archive, missing_nand;

int client_card_raw_owned(void) { return 0; }
void client_card_read_reset(void) {}
int client_card_read_at(void *file, uint64_t offset, void *dst, unsigned bytes) {
    FIL *f = file;
    if (offset > f->obj.objsize || bytes > f->obj.objsize - offset) return 1;
    if (f->fptr != offset && f_lseek(f, offset) != FR_OK) return 1;
    UINT got = 0;
    return f_read(f, dst, bytes, &got) != FR_OK || got != bytes;
}
FRESULT client_card_path(const char *name,char out[CLIENT_NAME_MAX+4],int patch_only) {
    (void)patch_only;
    return snprintf(out,CLIENT_NAME_MAX+4,"0:/%s",name)>0 ? FR_OK : FR_INVALID_NAME;
}
int shell_observe_identity(const char *s) { (void)s; return 0; }
void shell_out(const char *s) {
    if (strlen(output) + strlen(s) < sizeof output)
        strcat(output, s);
    else
        abort();
}
void shell_hex8(uint32_t x) {
    char b[9];
    snprintf(b, sizeof b, "%08x", x);
    shell_out(b);
}
int shell_hash8(const char *s, uint32_t *v) {
    if (strlen(s) != 8 || strspn(s, "0123456789abcdefABCDEF") != 8)
        return 0;
    *v = (uint32_t)strtoul(s, 0, 16);
    return 1;
}
unsigned cdc_generation(void) {
    ++session_queries;
    return epoch;
}
unsigned cdc_connected(void) {
    ++session_queries;
    return connected;
}
void fixture_connection(unsigned up) { connected = up; ++epoch; }
int cdc_read(uint8_t *p) {
    if (!input[input_pos])
        return 0;
    *p = input[input_pos++];
    return 1;
}
void shell_storage_poll(void) { ++storage_polls; }
void shell_patch_scan_service(unsigned announce) {
    ++scan_polls;
    if (cancel_pending) {
        cancel_pending=0; ++cancel_requests;
        unsigned serial=whiteboard_get()->job.job_serial;
        if (!whiteboard_cancel(serial) || !whiteboard_cancel(serial) || whiteboard_cancel(serial+1)) abort();
        query_after_cancel=1;
    }
    if (query_after_cancel) {
        uint8_t a[416]; unsigned before=history_reads+history_mounts+flash_reads+page_reads+card_bytes;
        if (whiteboard_encode(0,a,sizeof a)!=48 || whiteboard_encode(1,a,sizeof a)!=416 ||
            whiteboard_encode(2,a,sizeof a)!=200 ||
            before!=history_reads+history_mounts+flash_reads+page_reads+card_bytes) abort();
        ++status_probes;
    }
    if (patch_job_confirmed()) ++confirmed_scan_polls;
    if (!connected) return;
    if (query_during_scan) {
        query_during_scan=0;
        patch_job_query(0,0);
    } else if (announce) patch_job_scan_progress();
}
FRESULT f_open(FIL *f, const TCHAR *path, BYTE mode) {
    if (mode != FA_READ || !path || !file_data)
        abort();
    memset(f, 0, sizeof *f);
    f->obj.objsize = file_length;
    ++card_opens;
    return FR_OK;
}
FRESULT f_lseek(FIL *f, FSIZE_t off) {
    if (off > file_length)
        return FR_INT_ERR;
    f->fptr = off;
    return FR_OK;
}
FRESULT f_read(FIL *f, void *dst, UINT n, UINT *got) {
    if (n > file_length - f->fptr)
        return FR_INT_ERR;
    memcpy(dst, file_data + f->fptr, n);
    card_bytes += n;
    *got = n;
    f->fptr += n;
    return FR_OK;
}
FRESULT f_close(FIL *f) {
    (void)f;
    --card_opens;
    return FR_OK;
}
static uint8_t *address(uint32_t at, unsigned n) {
    struct span {
        uint32_t at, n;
        uint8_t *v;
    };
    const struct span spans[] = {{EG, sizeof flash_eg, flash_eg},
                                 {SCRATCH, sizeof scratch, scratch},
                                 {SLOT * NOR_UNIT, sizeof slot, slot}};
    for (unsigned i = 0; i < 3; ++i)
        if (at >= spans[i].at && at - spans[i].at <= spans[i].n &&
            n <= spans[i].n - (at - spans[i].at))
            return spans[i].v + (at - spans[i].at);
    return 0;
}
int nor_stream_read(uint32_t at, void *dst, uint32_t n) {
    uint8_t *p = address(at, n);
    if (!p || n > 512)
        return NOR_ARGUMENT;
    if (at >= SLOT * NOR_UNIT) slot_bytes += n;
    else if (at >= SCRATCH) scratch_bytes += n;
    else eg_bytes += n;
    if (++flash_reads == disconnect_at_read) fixture_connection(0);
    memcpy(dst, p, n);
    return NOR_OK;
}
int nor_stream_crc_read(uint32_t at, void *dst, uint32_t n, uint32_t *crc) {
    int rc = nor_stream_read(at, dst, n);
    if (!rc) *crc = crc32_update(*crc, dst, n);
    return rc;
}
int nor_flash_read(uint32_t at, void *dst, uint32_t n) {
    ++shared_nor_reads;
    uint8_t *p = dst;
    while (n) {
        patch_control_point();
        if (whiteboard_cancelled() && (!patch_job_confirmed() || whiteboard_flash_cancelled()))
            return NOR_CANCEL;
        unsigned take = n > NOR_DATA_MAX ? NOR_DATA_MAX : n;
        int rc = nor_stream_read(at, p, take);
        if (rc) return rc;
        at += take; p += take; n -= take;
    }
    if (corrupt_nor_verify && whiteboard_get()->job.activity == WB_VERIFY) {
        --corrupt_nor_verify;
        ((uint8_t *)dst)[0] ^= 0xff;
    }
    return NOR_OK;
}
int nor_flash_crc_read(uint32_t at, void *dst, uint32_t n, uint32_t *crc) {
    ++shared_nor_crc_reads;
    uint8_t *p = dst;
    while (n) {
        patch_control_point();
        if (whiteboard_cancelled() && (!patch_job_confirmed() || whiteboard_flash_cancelled()))
            return NOR_CANCEL;
        unsigned take = n > NOR_DATA_MAX ? NOR_DATA_MAX : n;
        int rc = nor_stream_crc_read(at, p, take, crc);
        if (rc) return rc;
        at += take; p += take; n -= take;
    }
    return NOR_OK;
}
static int do_nor_program(uint32_t at, const uint8_t *src, uint32_t n) {
    uint8_t *p = address(at, n);
    if (!p || !n || n > 512 || ((at | n) & 3))
        abort();
    if (!patch_job_confirmed()) { ++stale_ops; return NOR_CANCEL; }
    for (unsigned i = 0; i < n; ++i)
        if (p[i] != 255)
            return NOR_NOT_ERASED;
    ++writes;
    memcpy(p, src, n);
    if (at < SLOT * NOR_UNIT && ++target_ops == disconnect_at_target_op) fixture_connection(0);
    if (cancel_at_target && target_ops==cancel_at_target) cancel_pending=1;
    return NOR_OK;
}
int nor_program(uint32_t at, const uint8_t *src, uint32_t n) {
    ++legacy_nor_programs;
    return do_nor_program(at, src, n);
}
static int do_nor_erase(uint32_t unit) {
    uint8_t *p = address(unit * NOR_UNIT, NOR_UNIT);
    if (!p)
        abort();
    if (!patch_job_confirmed()) { ++stale_ops; return NOR_CANCEL; }
    ++erases;
    memset(p, 255, NOR_UNIT);
    if (unit != SLOT && ++target_ops == disconnect_at_target_op) fixture_connection(0);
    if (cancel_at_target && target_ops==cancel_at_target) cancel_pending=1;
    if (unit != SLOT && fail_after_erase) { fail_after_erase=0; patch_control_point(); return NOR_BUS; }
    return NOR_OK;
}
int nor_erase(uint32_t unit) {
    ++legacy_nor_erases;
    return do_nor_erase(unit);
}
static int span_all_ff(const uint8_t *p, unsigned n) {
    for (unsigned i = 0; i < n; ++i) if (p[i] != 0xff) return 0;
    return 1;
}
int nor_flash_erase(uint32_t unit) {
    ++shared_nor_erases;
    return do_nor_erase(unit);
}
int nor_flash_program(uint32_t unit, const uint8_t *src, uint32_t n) {
    ++shared_nor_programs;
    if (!src || n != NOR_UNIT) abort();
    if (!patch_job_confirmed()) { ++stale_ops; return NOR_CANCEL; }
    for (unsigned pos = 0; pos < n; pos += 256u) {
        if (!span_all_ff(src + pos, 256u)) {
            int rc = do_nor_program(unit * NOR_UNIT + pos, src + pos, 256u);
            if (rc) return rc;
        }
        patch_control_point();
    }
    return NOR_OK;
}
unsigned nand_ftl_patch_open(uint32_t pages) {
    return pages > 4 && pages != HISTORY_END;
}
unsigned nand_ftl_patch_page(uint32_t lpn, uint8_t *dst, unsigned *mapped) {
    if (lpn >= 4)
        return 1;
    ++page_reads;
    *mapped = mapping[lpn];
    memcpy(dst, nand + 2048 * lpn, 2048);
    if (corrupt_nand_verify && whiteboard_get()->job.activity == WB_VERIFY) {
        --corrupt_nand_verify;
        dst[0] ^= 0xff;
    }
    return 0;
}
static int do_nand_nisi_write(uint32_t lpn, uint32_t pages, const uint8_t *data) {
    if (!patch_job_confirmed() || lpn>=pages || lpn>=4) return 1;
    ++logical_writes;
    if (cut_nisi) {
        cut_nisi=0; memset(nand+2048*lpn,0xa5,2048); mapping[lpn]=1; return 1;
    }
    mapping[lpn]=!!data;
    if (data) memcpy(nand+2048*lpn,data,2048);
    else memset(nand+2048*lpn,0,2048);
    return 0;
}
int nand_nisi_write(uint32_t lpn,uint32_t pages,const uint8_t *data) {
    ++legacy_nand_writes;
    return do_nand_nisi_write(lpn, pages, data);
}
int nand_nisi_write_batch(uint32_t lpn,uint32_t pages,const uint8_t *data,unsigned flush) {
    (void)flush;
    ++shared_nand_writes;
    return do_nand_nisi_write(lpn, pages, data);
}
int nand_history_mount(void *unused) { (void)unused; ++history_mounts; return missing_nand; }
uint64_t nand_history_sequence(void) { return seq; }
int nand_history_read(void *unused, uint32_t lpn, uint8_t *dst, unsigned *mapped) {
    (void)unused;
    if (!history_lpn(lpn)) return 1;
    ++history_reads;
    unsigned i=lpn-HISTORY_FIRST;
    *mapped=hist_mapped[i];
    if (dst && *mapped) memcpy(dst,hist_pages[i],HISTORY_PAGE);
    return 0;
}
int nand_history_write(void *unused, uint32_t lpn, const uint8_t *data) {
    (void)unused;
    if (!history_lpn(lpn) || !patch_job_confirmed()) return 1;
    unsigned i=lpn-HISTORY_FIRST;
    hist_mapped[i]=!!data;
    if (data) memcpy(hist_pages[i],data,HISTORY_PAGE);
    ++history_writes; ++seq;
    int root=(lpn==HISTORY_FIRST || lpn==HISTORY_END-1);
    struct mixed_root r;
    if (data && root) memcpy(&r,data,sizeof r);
    if ((cancel_at_write && history_writes==cancel_at_write) ||
        (cancel_event==1 && data && lpn==HISTORY_FIRST && r.inflight!=HISTORY_NONE) ||
        (cancel_event==2 && !data && !root) ||
        (cancel_event==3 && !data && lpn==HISTORY_END-1)) {
        cancel_event=0;
        cancel_pending=1; patch_control_point();
    }
    if (corrupt_archive && i==1 && data) { hist_pages[i][0]^=1; corrupt_archive=0; }
    if (cut_cleanup && !data) { cut_cleanup=0; return 1; }
    return history_writes==cut_history;
}
int nand_history_write_batch(void *unused, uint32_t lpn, const uint8_t *data, unsigned flush) {
    if (!flush) ++history_batch_writes;
    return nand_history_write(unused, lpn, data);
}
uint32_t nand_history_mapped(void) {
    unsigned n=0; for (unsigned i=0; i<sizeof hist_mapped; ++i) n+=hist_mapped[i];
    return n;
}
const struct patch_region *__real_patch_find_region(uint32_t id, uint32_t fw);
const struct patch_region *__wrap_patch_find_region(uint32_t id, uint32_t fw) {
    if (use_catalog) return __real_patch_find_region(id, fw);
    for (unsigned i = 0; i < 3; ++i)
        if (regions[i].id == id && regions[i].firmware == fw)
            return &regions[i];
    return 0;
}
unsigned hist_occupied(void) { return nand_history_mapped(); }
void fixture_reset(void) {
    patch_fixture_power_loss(); whiteboard_init(); whiteboard_mount(WB_READY,0,1);
    fixture_connection(1);
    storage_polls = session_queries = card_bytes = flash_reads = 0;
    eg_bytes = scratch_bytes = slot_bytes = page_reads = target_ops = stale_ops = 0;
    disconnect_at_read = disconnect_at_target_op = use_catalog = 0;
    scan_polls = confirmed_scan_polls = query_during_scan = 0;
    memset(slot, 255, sizeof slot);
    memset(scratch, 255, sizeof scratch);
    for (unsigned i = 0; i < sizeof flash_eg; ++i)
        flash_eg[i] = (uint8_t)(i * 17 + 3);
    memset(nand, 0, sizeof nand);
    memset(mapping, 0, sizeof mapping);
    mapping[0] = mapping[2] = 1;
    writes = erases = card_opens = logical_writes = history_writes = history_batch_writes = fail_after_erase = 0;
    shared_nor_erases = shared_nor_programs = shared_nor_reads = shared_nor_crc_reads = shared_nand_writes = 0;
    legacy_nor_erases = legacy_nor_programs = legacy_nand_writes = 0;
    write_phase_unit_hashes = corrupt_nor_verify = corrupt_nand_verify = 0;
    patch_host_fail_smp = patch_host_parallel_used = patch_host_in_worker = patch_host_eg_steps = 0;
    cut_nisi=cut_history=cut_cleanup=corrupt_archive=missing_nand=0;
    cancel_at_write=cancel_at_target=cancel_event=cancel_pending=cancel_requests=status_probes=query_after_cancel=0;
    history_reads=history_mounts=0;
    seq=123; memset(hist_mapped,0,sizeof hist_mapped);
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t ids[] = {PATCH_EG, TEST_NOR_AUX, PATCH_NISI}, bases[] = {EG, SCRATCH, 0};
        const uint8_t *data[] = {flash_eg, scratch, nand};
        uint32_t lengths[] = {sizeof flash_eg - 73, sizeof scratch, sizeof nand};
        regions[i] = (struct patch_region){.vendor = PAYLOAD_VENDOR_NAME,
                                           .model = PAYLOAD_MODEL_NAME,
                                           .id = ids[i],
                                           .firmware = FW,
                                           .base = bases[i],
                                           .length = lengths[i],
                                           .unit = i == 2 ? 2048 : NOR_UNIT};
        patch_digest("vendor", 6, regions[i].package);
        patch_digest(data[i], lengths[i], regions[i].stock);
    }
}
void fixture_start(const uint8_t *data, unsigned n, unsigned is_nand, unsigned check,
                   unsigned revert) {
    file_data = data;
    file_length = n;
    input[0] = 0;
    input_pos = 0;
    output[0] = 0;
    patch_job_start("0:/TEST.SPT", is_nand, check, revert, 0);
}
const char *fixture_step(void) {
    output[0] = 0;
    char ftl[400];
    unsigned n = patch_job_step(ftl, sizeof ftl);
    if (n) {
        ftl[n] = 0;
        shell_out(ftl);
    }
    return output;
}
void fixture_answer(const char *token) {
    snprintf(input, sizeof input, "%s\n", token);
    input_pos = 0;
}
void fixture_boot(void) {
    patch_fixture_power_loss(); card_opens=0; ++epoch;
    whiteboard_init(); whiteboard_mount(WB_READY,0,1); patch_job_discover();
}
const char *fixture_take_output(void) {
    static char saved[sizeof output];
    memcpy(saved,output,sizeof saved); output[0]=0;
    return saved;
}
unsigned fixture_root(unsigned slot,void *out) {
    unsigned i=slot ? HISTORY_END-HISTORY_FIRST-1 : 0;
    if (!hist_mapped[i]) return 0;
    memcpy(out,hist_pages[i],HISTORY_PAGE); return 1;
}
void fixture_conflict(unsigned how) {
    struct mixed_root r;
    if (!hist_mapped[0]) abort();
    memcpy(&r,hist_pages[0],sizeof r);
    if (how==0) r.id.transaction[0]^=1;
    else if(how==1) r.generation+=4;
    else if(how==2) r.applied_utc^=1;
    else if(how==3) { ++r.generation; r.phase=HIST_INTENT; r.done=0; r.last=HISTORY_NONE; r.applied_generation=0; }
    else r.done=r.id.units+1;
    patch_digest(&r,offsetof(struct mixed_root,digest),r.digest);
    memcpy(hist_pages[0],&r,sizeof r);
}
void fixture_set_history(unsigned index,const uint8_t *data) {
    if (index>=sizeof hist_mapped) abort();
    hist_mapped[index]=data!=NULL;
    if (data) memcpy(hist_pages[index],data,HISTORY_PAGE);
}

uint8_t *fixture_bytes(unsigned which) {
    return which == 0   ? flash_eg
           : which == 1 ? scratch
           : which == 2 ? nand
           : which == 3 ? slot
                        : mapping;
}
