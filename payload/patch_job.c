#include "whiteboard.h"
#include "client_framed.h"
/* Both card cursors are read-only. The device profile owns the target extents
 * and the NAND archive owns transaction identity. */
#include "sappatch.h"
#include "patch_bundle.h"
#include "client_card.h"
#if PAYLOAD_FLASH_SCRATCH_TRIAL
#include "client_dispatch.h"
#include "client_flash_trial.h"
#endif
#if PAYLOAD_FLASH_FILE
#include "client_flash_file.h"
#endif
#include "patch_job.h"
#include "cpu_zr.h"
#include "nor.h"
#include "shell.h"
#include "crc32.h"
#include "icache.h"
#include "perf.h"
#if defined(PAYLOAD_MILESTONE_C) && !defined(USB_HOST_TEST)
#include "platform.h"
#endif
#include "usb/cdc.h"
#include "usb/usb.h"
#include <string.h>
#ifdef PAYLOAD_SAPPATCH
#ifdef PAYLOAD_MILESTONE_N
#include "nand_ftl.h"
#include "nand_history.h"
#include "history_mixed.h"
#endif
#define FIRST_NONE UINT32_MAX
#define PATCH_FAIL_CAP 8u
#if defined(PAYLOAD_MILESTONE_N) && \
    ((ZR_SMP && PAYLOAD_FLASH_FILE && defined(__aarch64__) && !defined(USB_HOST_TEST)) || defined(USB_HOST_TEST))
#define PATCH_SMP_RING 1
#else
#define PATCH_SMP_RING 0
#endif
enum phase {
    OFF, METADATA, VALIDATE, CHECK_UNITS, PRECHECK,
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    WAIT_TOKEN,
#endif
    BEGIN_TX, WRITE_PHASE, VERIFY_PHASE, FINALIZE, REPORT_HISTORY, PURGE_HISTORY
};
#ifdef PAYLOAD_MILESTONE_N
enum nor_write_state { NW_IDLE = 0, NW_READING = 1, NW_WRITING = 2 };
struct patch_leg_walk {
    unsigned member, active, done;
    struct patch_cursor cursor;
    uint32_t record_pos;
    uint32_t preimage_crc;
    uint32_t units_done, current_unit, step_done;
};
#endif
struct patch_workspace {
    enum phase phase;
    FIL card[2];
    struct patch_reader container;
    struct patch_bundle bundle;
    unsigned member, unified, bundle_opened;
    enum patch_scope scope;
    char basename[256];
    unsigned opened, nand, check, revert, skip_lf, generation;
    const char *scan_source;
    uint64_t scan_end, scan_size;
    const struct patch_region *region;
    struct patch_header h;
    struct patch_reader file;
    struct patch_cursor cursor;
    uint32_t preimage_crc;
    uint32_t record_pos;
    uint32_t current, last_verified;
    uint32_t confirmed, cached_page, unit_index;
    unsigned mapped, occupied, interrupted;
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    uint32_t token;
    unsigned age, line_len;
    char line[24];
#endif
#ifdef PAYLOAD_MILESTONE_N
    uint32_t nor_units, nand_units;
    uint32_t nisi_first, nisi_end, nisi_member;
    uint32_t nor_ord, nand_ord, nor_done, nand_done;
    uint32_t nor_cur_unit, nand_cur_unit, nor_step_done, nand_step_done;
    uint32_t nor_failures, nand_failures;
    uint32_t torn_restored_ord;
    uint64_t stock_skip[16];
    uint8_t pass_started, parallel_active, nor_done_flag, nand_done_flag;
    uint8_t nor_wstate, nor_touched, nand_touched, nor_marked;
    uint8_t nor_phase, nand_phase, torn_needs_scratch;
    uint8_t slot_fifo[4], fifo_head, fifo_tail;
    int32_t nor_result, nand_result, nor_media_error, nand_media_error;
    struct mixed_entry nor_cur_entry;
    struct patch_leg_walk nor_walk, nand_walk;
    uint32_t nor_feed_member, nor_feed_pos, nor_feed_done;
    struct patch_cursor nor_feed_cursor;
    uint32_t verify_fail_count;
    struct { uint32_t region, unit; } verify_failed[PATCH_FAIL_CAP];
    uint8_t page[2048] __attribute__((aligned(8)));
    uint8_t page2[2048] __attribute__((aligned(8)));
#if PAYLOAD_FLASH_SCRATCH_TRIAL || PAYLOAD_FLASH_FILE
    unsigned flash;
    union {
        struct mixed_store mixed;
#if PAYLOAD_FLASH_SCRATCH_TRIAL
        struct flash_trial trial;
#endif
#if PAYLOAD_FLASH_FILE
        struct flash_file ff;
#endif
    };
#else
    struct mixed_store mixed;
#endif
#endif
};
_Static_assert(sizeof(struct patch_workspace) <= USB_SHELL_WORK_SIZE,
               "patch workspace exceeds shell buffer");
#ifdef USB_HOST_TEST
static struct patch_workspace j;
#else
/* The shell owns this area exclusively while PATCH_JOB is active. */
extern uint8_t __usb_dma_start[];
#define j (*(struct patch_workspace *)(void *)(__usb_dma_start + USB_SHELL_WORK_OFF))
#endif
static unsigned job_active;
#ifdef USB_HOST_TEST
void patch_fixture_power_loss(void) { job_active=0; }
#endif
void patch_control_point(void) {
    static unsigned servicing;
#if defined(PAYLOAD_MILESTONE_C) && !defined(USB_HOST_TEST)
    static uint64_t control_ticks;
#endif
    unsigned activity=whiteboard_get()->job.activity;
    if (activity==WB_IDLE || activity==WB_ATTACH) {
#if defined(PAYLOAD_MILESTONE_C) && !defined(USB_HOST_TEST)
        control_ticks=0;
#endif
        return;
    }
    if (servicing) return;
#if defined(PAYLOAD_MILESTONE_C) && !defined(USB_HOST_TEST)
    /* Active scan/plan/verify and committed write phases execute locally
     * without per-op USB round trips: check cancel flags immediately, and
     * service USB/LED/status at most once per 4 ms hardware-counter interval
     * (250 Hz, independent of USB SOF). */
    if (activity!=WB_CONSENT) {
        uint64_t now=platform_console_ticks();
        if (control_ticks && (uint64_t)(now-control_ticks)<4u*PAYLOAD_COUNTER_TICKS_MS) {
            if (whiteboard_cancelled()) whiteboard_writer()->job.activity=WB_STOPPING;
            return;
        }
        control_ticks=now ? now : 1u;
    }
#endif
    servicing=1;
    uint32_t begin=verify_start();
    shell_storage_poll();
    if (!client_card_raw_owned()) shell_patch_scan_service(0);
    if (whiteboard_cancelled()) whiteboard_writer()->job.activity=WB_STOPPING;
    verify_elapsed(PF_META,begin,0);
    servicing=0;
}

extern uint8_t nor_upload_buffer[NOR_UNIT];

static int session(void) {
    return cdc_connected() && cdc_generation() == j.generation;
}
/* Give the terminal one bounded turn per erase unit during long scans.
 * Single-unit targets return to the job loop directly. Only an unconfirmed
 * plan depends on its session. Positions are within the current source. */
static int scan_batch(const char *source, uint64_t offset, unsigned n, uint64_t size) {
    if (offset>=size) return PATCH_OK;
    uint64_t end = offset + n;
    if (end > size) end = size;
    struct patch_whiteboard *w=&whiteboard_writer()->job;
    if (w->activity==WB_PLAN || w->activity==WB_RECHECK || w->activity==WB_VERIFY) {
        w->step_done=end>UINT32_MAX ? UINT32_MAX : (uint32_t)end;
        w->step_total=size>UINT32_MAX ? UINT32_MAX : (uint32_t)size;
    }
    if (offset / NOR_UNIT == end / NOR_UNIT && end != size) {
        patch_control_point();
        if (!j.confirmed && whiteboard_cancelled()) { j.interrupted=1; return PATCH_CANCELLED; }
        return PATCH_OK;
    }
    shell_storage_poll();
    if (!j.check && !j.confirmed && !session()) return PATCH_IO;
    j.scan_source = source;
    j.scan_end = end;
    j.scan_size = size;
    shell_patch_scan_service(offset < NOR_UNIT || offset / (1u<<20) != end / (1u<<20) || end == size);
    j.scan_source = NULL;
    if (!j.confirmed && whiteboard_cancelled()) { j.interrupted=1; return PATCH_CANCELLED; }
    return PATCH_OK;
}
static uint32_t crc32_fast(uint32_t crc, const void *data, unsigned n) {
    uint64_t window = icache_window_open();
    crc = crc32_update(crc, data, n);
    icache_window_close(window);
    return crc;
}
#ifdef PAYLOAD_MILESTONE_N
static int array_read(void *base, uint64_t offset, void *dst, unsigned n) {
    uint32_t first = (uint32_t)(uintptr_t)base;
    if (offset > NOR_BOUND - first || n > NOR_BOUND - first - offset)
        return 1;
    if (!n) return 0;
    int rc = nor_flash_read(first + (uint32_t)offset, dst, n);
    if (rc == NOR_CANCEL) j.interrupted = 1;
    return rc != NOR_OK;
}
#endif
static int card_read(void *unused, uint64_t offset, void *dst, unsigned n) {
    (void)unused;
    if (client_card_read_at(&j.card[0], offset, dst, n)) {
        if (whiteboard_cancelled()) j.interrupted = 1;
        return 1;
    }
    return scan_batch("file", offset, n, j.container.size) != PATCH_OK;
}
#ifdef PAYLOAD_MILESTONE_N
static int logical_read(void *unused, uint64_t offset, void *dst, unsigned n) {
    (void)unused;
    uint8_t *p = dst;
    while (n) {
        uint32_t lpn = (uint32_t)(offset / 2048), pos = (uint32_t)(offset % 2048);
        if (lpn != j.cached_page) {
            if (nand_ftl_patch_page(lpn, j.page, &j.mapped))
                return 1;
            j.cached_page = lpn;
        }
        unsigned take = 2048 - pos;
        if (take > n)
            take = n;
        memcpy(p, j.page + pos, take);
        p += take;
        offset += take;
        n -= take;
    }
    return 0;
}
static int member_target_read(void *context, uint64_t offset, void *dst, unsigned n) {
    const struct patch_region *r = context;
    int e;
    if (r->id == PATCH_NISI) e = logical_read(NULL, offset, dst, n);
    else e = array_read((void *)(uintptr_t)r->base, offset, dst, n);
    return e ? e : scan_batch(r->id == PATCH_NISI ? "nisi" : "nor", offset, n, r->length);
}
#endif
static void field(const char *name, uint32_t v) {
    shell_out(name);
    shell_hex8(v);
}
void patch_job_scan_progress(void) {
    if (!j.scan_source) return;
    shell_out("PLUGIN scan="); shell_out(j.scan_source);
    shell_out(" bytes_done="); shell_hex8(j.scan_end >> 32); shell_hex8((uint32_t)j.scan_end);
    shell_out(" bytes_total="); shell_hex8(j.scan_size >> 32); shell_hex8((uint32_t)j.scan_size);
    field(" confirmed=",j.confirmed);
    shell_out("\r\n");
}
static void print_digest(const uint8_t digest[32]) {
    for (unsigned i = 0; i < 32; i += 4) {
        const uint8_t *p = digest + i;
        shell_hex8((uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]);
    }
}
#ifdef PAYLOAD_MILESTONE_N
#if PATCH_SMP_RING
#define PATCH_RING_SLOTS 4u
#define PATCH_NOR_SLICE  32768u
enum patch_ring_op {
    PR_OP_NONE = 0,
    PR_OP_READ_CRC = 1,
    PR_OP_READ_RAW = 2,
    PR_OP_WRITE = 3,
    PR_OP_VERIFY_SHA = 4
};
enum patch_slot_state { PS_FREE = 0, PS_PENDING = 1, PS_DONE = 2 };
struct patch_nor_slot {
    volatile uint32_t state;
    uint32_t op, phys_unit, region, rel_unit, ordinal;
    uint32_t crc32, verify_ok;
    int32_t rc, media_error;
    uint8_t expected_sha[32];
};
struct patch_nor_ring {
    /* Cache line 0: setup + producer control (written by CPU0). */
    uint8_t *buf;
    uint32_t total_units;
    uint32_t phase_id;
    volatile uint32_t stop;
    volatile uint32_t cancel;
    uint8_t pad0[40];
    /* Cache line 1: consumer progress & status (written ONLY by CPU1). */
    volatile uint32_t units_done;
    volatile uint32_t current_unit;
    volatile uint32_t phase;
    volatile uint32_t step_done;
    volatile uint32_t failures;
    volatile uint32_t touched;
    volatile int32_t result;
    volatile int32_t media_error;
    volatile uint32_t done;
    uint8_t pad1[28];
    /* Slots: 64-byte aligned for clean cross-core ownership. */
    _Alignas(64) struct patch_nor_slot slots[PATCH_RING_SLOTS];
};
struct patch_nor_worker {
    uint8_t active;
    uint8_t slot_idx;
    uint8_t step;
    uint32_t offset;
    uint32_t crc;
};
#if !PAYLOAD_FLASH_FILE
static _Alignas(4096) uint8_t patch_nor_ring_buf[PATCH_RING_SLOTS * NOR_UNIT];
#endif
static _Alignas(64) struct patch_nor_ring patch_ring_state;
#ifdef USB_HOST_TEST
unsigned patch_host_fail_smp;
unsigned patch_host_parallel_used;
unsigned patch_host_in_worker;
unsigned patch_host_eg_steps;
unsigned patch_host_write_unit_hashes;
static struct patch_nor_worker host_nor_worker;
#endif
static inline void p_smp_rmb(void) {
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
    __asm__ volatile("dmb sy" ::: "memory");
#else
    __asm__ volatile("" ::: "memory");
#endif
}
static inline void p_smp_wmb(void) {
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
    __asm__ volatile("dmb sy" ::: "memory");
#else
    __asm__ volatile("" ::: "memory");
#endif
}
static inline void p_smp_sev(void) {
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
    __asm__ volatile("dsb sy\n\tsev" ::: "memory");
#else
    __asm__ volatile("" ::: "memory");
#endif
}
static int p_ring_cancelled(const struct patch_nor_ring *ring) {
    uint32_t c = __atomic_load_n(&ring->cancel, __ATOMIC_ACQUIRE);
    return c != 0;
}
static void p_slot_complete(struct patch_nor_ring *ring, struct patch_nor_worker *wk,
                            struct patch_nor_slot *sl, int32_t rc, int32_t media_err) {
    sl->rc = rc;
    sl->media_error = media_err;
    if (rc != PATCH_OK && rc != PATCH_CANCELLED) {
        if (ring->result == PATCH_OK) ring->result = rc;
        if (media_err) ring->media_error = media_err;
    }
    p_smp_wmb();
    __atomic_store_n(&sl->state, PS_DONE, __ATOMIC_RELEASE);
    wk->active = 0;
    p_smp_sev();
}
/* Advance the secondary NOR worker by one slice/primitive turn.
 * Returns 1 while worker remains alive, 0 once ring->done is published. */
static int patch_nor_worker_poll(struct patch_nor_ring *ring, struct patch_nor_worker *wk) {
    if (!wk->active) {
        unsigned found = PATCH_RING_SLOTS;
        for (unsigned i = 0; i < PATCH_RING_SLOTS; ++i) {
            if (__atomic_load_n(&ring->slots[i].state, __ATOMIC_ACQUIRE) == PS_PENDING) {
                found = i;
                break;
            }
        }
        if (found == PATCH_RING_SLOTS) {
            if (__atomic_load_n(&ring->stop, __ATOMIC_ACQUIRE) || p_ring_cancelled(ring)) {
                if (p_ring_cancelled(ring) && ring->result == PATCH_OK)
                    ring->result = PATCH_CANCELLED;
                p_smp_wmb();
                __atomic_store_n(&ring->done, 1u, __ATOMIC_RELEASE);
                p_smp_sev();
                return 0;
            }
            return 1;
        }
        wk->active = 1u;
        wk->slot_idx = (uint8_t)found;
        wk->step = 0;
        wk->offset = 0;
        wk->crc = UINT32_MAX;
        struct patch_nor_slot *sl = &ring->slots[found];
        __atomic_store_n(&ring->current_unit, sl->phys_unit, __ATOMIC_RELAXED);
        __atomic_store_n(&ring->step_done, 0u, __ATOMIC_RELAXED);
    }

    struct patch_nor_slot *sl = &ring->slots[wk->slot_idx];
    uint8_t *slot_buf = ring->buf + (size_t)wk->slot_idx * NOR_UNIT;
    if (sl->op != PR_OP_WRITE && p_ring_cancelled(ring)) {
        p_slot_complete(ring, wk, sl, PATCH_CANCELLED, 0);
        return 1;
    }
    if (sl->op == PR_OP_WRITE && wk->step == 0 && p_ring_cancelled(ring)) {
        /* Unit-boundary cancellation: never start a new NOR erase once cancelled. */
        p_slot_complete(ring, wk, sl, PATCH_CANCELLED, 0);
        return 1;
    }

    switch (sl->op) {
    case PR_OP_READ_CRC: {
        __atomic_store_n(&ring->phase, SAP1_PHASE_PRECHECK, __ATOMIC_RELAXED);
        uint32_t take = NOR_UNIT - wk->offset;
        if (take > PATCH_NOR_SLICE) take = PATCH_NOR_SLICE;
        int rc = nor_flash_crc_read(sl->phys_unit * NOR_UNIT + wk->offset,
                                    slot_buf + wk->offset, take, &wk->crc);
        if (rc == NOR_CANCEL || p_ring_cancelled(ring)) {
            p_slot_complete(ring, wk, sl, PATCH_CANCELLED, 0);
            return 1;
        }
        if (rc) {
            __atomic_store_n(&ring->failures, ring->failures + 1u, __ATOMIC_RELAXED);
            p_slot_complete(ring, wk, sl, PATCH_IO, rc);
            return 1;
        }
        wk->offset += take;
        __atomic_store_n(&ring->step_done, wk->offset, __ATOMIC_RELAXED);
        if (wk->offset >= NOR_UNIT) {
            sl->crc32 = wk->crc ^ UINT32_MAX;
            __atomic_store_n(&ring->units_done, ring->units_done + 1u, __ATOMIC_RELAXED);
            p_slot_complete(ring, wk, sl, PATCH_OK, 0);
        }
        return 1;
    }
    case PR_OP_READ_RAW: {
        /* Phase 2 raw stock read for overlay: ZERO CRC, ZERO SHA-256! */
        __atomic_store_n(&ring->phase, SAP1_PHASE_WRITE, __ATOMIC_RELAXED);
        uint32_t take = NOR_UNIT - wk->offset;
        if (take > PATCH_NOR_SLICE) take = PATCH_NOR_SLICE;
        int rc = nor_flash_read(sl->phys_unit * NOR_UNIT + wk->offset,
                                slot_buf + wk->offset, take);
        if (rc == NOR_CANCEL || p_ring_cancelled(ring)) {
            p_slot_complete(ring, wk, sl, PATCH_CANCELLED, 0);
            return 1;
        }
        if (rc) {
            __atomic_store_n(&ring->failures, ring->failures + 1u, __ATOMIC_RELAXED);
            p_slot_complete(ring, wk, sl, PATCH_IO, rc);
            return 1;
        }
        wk->offset += take;
        __atomic_store_n(&ring->step_done, wk->offset, __ATOMIC_RELAXED);
        if (wk->offset >= NOR_UNIT) {
            p_slot_complete(ring, wk, sl, PATCH_OK, 0);
        }
        return 1;
    }
    case PR_OP_WRITE: {
        /* Phase 2 erase + whole-unit program: ZERO unit-level hash checks! */
        if (wk->step == 0) {
            __atomic_store_n(&ring->touched, 1u, __ATOMIC_RELAXED);
            __atomic_store_n(&ring->phase, SAP1_PHASE_ERASE, __ATOMIC_RELAXED);
            __atomic_store_n(&ring->step_done, 0u, __ATOMIC_RELAXED);
            p_smp_wmb();
            int rc = nor_flash_erase(sl->phys_unit);
            if (rc) {
                __atomic_store_n(&ring->failures, ring->failures + 1u, __ATOMIC_RELAXED);
                p_slot_complete(ring, wk, sl, rc == NOR_CANCEL ? PATCH_CANCELLED : PATCH_IO, rc);
                return 1;
            }
            wk->step = 1u;
            return 1;
        }
        __atomic_store_n(&ring->phase, SAP1_PHASE_PROGRAM, __ATOMIC_RELAXED);
        __atomic_store_n(&ring->step_done, 0u, __ATOMIC_RELAXED);
        int rc = nor_flash_program(sl->phys_unit, slot_buf, NOR_UNIT);
        if (rc) {
            __atomic_store_n(&ring->failures, ring->failures + 1u, __ATOMIC_RELAXED);
            p_slot_complete(ring, wk, sl, rc == NOR_CANCEL ? PATCH_CANCELLED : PATCH_IO, rc);
            return 1;
        }
        __atomic_store_n(&ring->step_done, NOR_UNIT, __ATOMIC_RELAXED);
        __atomic_store_n(&ring->units_done, ring->units_done + 1u, __ATOMIC_RELAXED);
        p_slot_complete(ring, wk, sl, PATCH_OK, 0);
        return 1;
    }
    case PR_OP_VERIFY_SHA: {
        __atomic_store_n(&ring->phase, SAP1_PHASE_VERIFY, __ATOMIC_RELAXED);
        if (wk->offset < NOR_UNIT) {
            uint32_t take = NOR_UNIT - wk->offset;
            if (take > PATCH_NOR_SLICE) take = PATCH_NOR_SLICE;
            int rc = nor_flash_read(sl->phys_unit * NOR_UNIT + wk->offset,
                                    slot_buf + wk->offset, take);
            if (rc == NOR_CANCEL || p_ring_cancelled(ring)) {
                p_slot_complete(ring, wk, sl, PATCH_CANCELLED, 0);
                return 1;
            }
            if (rc) {
                sl->verify_ok = 0;
                __atomic_store_n(&ring->failures, ring->failures + 1u, __ATOMIC_RELAXED);
                p_slot_complete(ring, wk, sl, PATCH_IO, rc);
                return 1;
            }
            wk->offset += take;
            __atomic_store_n(&ring->step_done, wk->offset, __ATOMIC_RELAXED);
            return 1;
        }
        uint8_t actual[32];
        patch_digest(slot_buf, NOR_UNIT, actual);
        int ok = !memcmp(actual, sl->expected_sha, 32);
        sl->verify_ok = ok ? 1u : 0u;
        if (!ok) __atomic_store_n(&ring->failures, ring->failures + 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&ring->units_done, ring->units_done + 1u, __ATOMIC_RELAXED);
        p_slot_complete(ring, wk, sl, ok ? PATCH_OK : PATCH_VERIFY, 0);
        return 1;
    }
    default:
        p_slot_complete(ring, wk, sl, PATCH_STATE, 0);
        return 1;
    }
}
#if ZR_SMP && PAYLOAD_FLASH_FILE && defined(__aarch64__) && !defined(USB_HOST_TEST)
static void patch_nor_worker_entry(void *arg) {
    struct patch_nor_ring *ring = arg;
    struct patch_nor_worker wk;
    memset(&wk, 0, sizeof wk);
    while (patch_nor_worker_poll(ring, &wk)) {
        if (!wk.active && !__atomic_load_n(&ring->stop, __ATOMIC_ACQUIRE) && !p_ring_cancelled(ring)) {
            int any = 0;
            for (unsigned i = 0; i < PATCH_RING_SLOTS; ++i)
                if (__atomic_load_n(&ring->slots[i].state, __ATOMIC_ACQUIRE) == PS_PENDING) { any = 1; break; }
            if (!any) __asm__ volatile("wfe" ::: "memory");
        }
    }
}
#elif defined(USB_HOST_TEST)
static void patch_host_step_nor(struct patch_nor_ring *ring) {
    if (__atomic_load_n(&ring->done, __ATOMIC_ACQUIRE)) return;
    unsigned turns = patch_host_eg_steps ? patch_host_eg_steps : 8u;
    patch_host_in_worker = 1u;
    while (turns-- && !__atomic_load_n(&ring->done, __ATOMIC_ACQUIRE))
        (void)patch_nor_worker_poll(ring, &host_nor_worker);
    patch_host_in_worker = 0;
}
void patch_host_tick_nor(unsigned turns) {
    struct patch_nor_ring *ring = &patch_ring_state;
    if (!j.parallel_active || __atomic_load_n(&ring->done, __ATOMIC_ACQUIRE)) return;
    patch_host_in_worker = 1u;
    while (turns-- && !__atomic_load_n(&ring->done, __ATOMIC_ACQUIRE))
        (void)patch_nor_worker_poll(ring, &host_nor_worker);
    patch_host_in_worker = 0;
}
#endif
#if ZR_SMP && PAYLOAD_FLASH_FILE && defined(__aarch64__) && !defined(USB_HOST_TEST)
static int patch_nor_worker_joined(const struct patch_nor_ring *ring) {
    if (!__atomic_load_n(&ring->done, __ATOMIC_ACQUIRE)) return 0;
    return cpu_core1_idle();
}
#endif
#endif /* PATCH_SMP_RING */

static void sync_patch_legs(void) {
#if SAPP_WB_LEGS
    if (!job_active || j.check == PATCH_STATUS) return;
#if PAYLOAD_FLASH_SCRATCH_TRIAL || PAYLOAD_FLASH_FILE
    if (j.flash) return;
#endif
    struct published_whiteboard *w = whiteboard_writer();
    if (!w->flash_legs.active) return;

    uint32_t eg_done = j.nor_done, eg_cur = j.nor_cur_unit, eg_step = j.nor_step_done;
    uint32_t eg_fail = j.nor_failures, eg_touch = j.nor_touched;
    uint8_t eg_phase = j.nor_phase;
    int32_t eg_rc = j.nor_result, eg_merr = j.nor_media_error;
#if PATCH_SMP_RING
    if (j.parallel_active) {
        const struct patch_nor_ring *ring = &patch_ring_state;
        eg_done = __atomic_load_n(&ring->units_done, __ATOMIC_RELAXED);
        eg_cur = __atomic_load_n(&ring->current_unit, __ATOMIC_RELAXED);
        eg_step = __atomic_load_n(&ring->step_done, __ATOMIC_RELAXED);
        eg_fail = __atomic_load_n(&ring->failures, __ATOMIC_RELAXED);
        eg_touch = __atomic_load_n(&ring->touched, __ATOMIC_RELAXED);
        uint32_t rp = __atomic_load_n(&ring->phase, __ATOMIC_RELAXED);
        if (rp) eg_phase = (uint8_t)rp;
        int32_t rrc = __atomic_load_n(&ring->result, __ATOMIC_RELAXED);
        if (rrc) eg_rc = rrc;
        int32_t rm = __atomic_load_n(&ring->media_error, __ATOMIC_RELAXED);
        if (rm) eg_merr = rm;
        if (eg_touch && !j.nor_marked) {
            j.nor_marked = 1u;
            whiteboard_nor_changed();
        }
    }
#endif
    if (j.nand_touched || eg_touch) __atomic_store_n(&w->flash.touched, 1u, __ATOMIC_RELAXED);
    if (j.phase == PRECHECK || j.phase == VERIFY_PHASE) {
        w->job.done = eg_done + j.nand_done;
        w->job.total = j.nor_units + j.nand_units;
    }

    struct flash_leg_progress *li = &w->flash_legs.li;
    struct flash_leg_progress *eg = &w->flash_legs.eg;

    uint8_t li_state = SAP1_LEG_IDLE;
    if (j.nand_units) {
        if (j.nand_result == PATCH_CANCELLED) li_state = SAP1_LEG_CANCELLED;
        else if (j.nand_result != PATCH_OK) li_state = SAP1_LEG_ERROR;
        else if (j.nand_done_flag) li_state = SAP1_LEG_DONE;
        else li_state = SAP1_LEG_RUNNING;
    } else if (j.phase != METADATA && j.phase != VALIDATE) {
        li_state = SAP1_LEG_DONE;
    }
    __atomic_store_n(&li->units_done, j.nand_done, __ATOMIC_RELAXED);
    __atomic_store_n(&li->units_total, j.nand_units, __ATOMIC_RELAXED);
    __atomic_store_n(&li->unit, j.nand_cur_unit, __ATOMIC_RELAXED);
    __atomic_store_n(&li->step_done, j.nand_step_done, __ATOMIC_RELAXED);
    __atomic_store_n(&li->step_total, HISTORY_PAGE, __ATOMIC_RELAXED);
    __atomic_store_n(&li->attempt, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&li->failures, j.nand_failures, __ATOMIC_RELAXED);
    __atomic_store_n(&li->result, j.nand_result, __ATOMIC_RELAXED);
    __atomic_store_n(&li->media_error, j.nand_media_error, __ATOMIC_RELAXED);
    __atomic_store_n(&li->phase, j.nand_phase, __ATOMIC_RELAXED);
    __atomic_store_n(&li->touched, j.nand_touched ? 1u : 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&li->state, li_state, __ATOMIC_RELAXED);

    uint8_t eg_state = SAP1_LEG_IDLE;
    if (j.nor_units) {
        if (eg_rc == PATCH_CANCELLED) eg_state = SAP1_LEG_CANCELLED;
        else if (eg_rc != PATCH_OK) eg_state = SAP1_LEG_ERROR;
        else if (j.nor_done_flag) eg_state = SAP1_LEG_DONE;
        else eg_state = SAP1_LEG_RUNNING;
    } else if (j.phase != METADATA && j.phase != VALIDATE) {
        eg_state = SAP1_LEG_DONE;
    }
    __atomic_store_n(&eg->units_done, eg_done, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->units_total, j.nor_units, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->unit, eg_cur, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->step_done, eg_step, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->step_total, NOR_UNIT, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->attempt, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->failures, eg_fail, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->result, eg_rc, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->media_error, eg_merr, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->phase, eg_phase, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->touched, eg_touch ? 1u : 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->state, eg_state, __ATOMIC_RELAXED);
#endif
}

static void patch_parallel_abort_join(void) {
#if PATCH_SMP_RING
    if (!j.parallel_active) return;
    struct patch_nor_ring *ring = &patch_ring_state;
    __atomic_store_n(&ring->cancel, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&ring->stop, 1u, __ATOMIC_RELEASE);
    p_smp_sev();
#if ZR_SMP && PAYLOAD_FLASH_FILE && defined(__aarch64__) && !defined(USB_HOST_TEST)
    while (!patch_nor_worker_joined(ring))
        patch_control_point();
    nor_worker_bind(NULL, NULL);
#elif defined(USB_HOST_TEST)
    while (!__atomic_load_n(&ring->done, __ATOMIC_ACQUIRE))
        patch_host_step_nor(ring);
#endif
    j.parallel_active = 0;
#endif
#if SAPP_WB_LEGS
    whiteboard_set_flash_hook(NULL);
#endif
    sync_patch_legs();
}

static void patch_parallel_stop_join(void) {
#if PATCH_SMP_RING
    if (!j.parallel_active) return;
    struct patch_nor_ring *ring = &patch_ring_state;
    __atomic_store_n(&ring->stop, 1u, __ATOMIC_RELEASE);
    p_smp_sev();
#if ZR_SMP && PAYLOAD_FLASH_FILE && defined(__aarch64__) && !defined(USB_HOST_TEST)
    while (!patch_nor_worker_joined(ring))
        patch_control_point();
    nor_worker_bind(NULL, NULL);
#elif defined(USB_HOST_TEST)
    while (!__atomic_load_n(&ring->done, __ATOMIC_ACQUIRE))
        patch_host_step_nor(ring);
#endif
    j.parallel_active = 0;
#endif
#if SAPP_WB_LEGS
    whiteboard_set_flash_hook(NULL);
#endif
    sync_patch_legs();
}

static int patch_parallel_start(uint32_t phase_id, int bind_cancel) {
    (void)phase_id; (void)bind_cancel;
#if PATCH_SMP_RING
    if (!j.nor_units || !j.nand_units) return 0;
    struct patch_nor_ring *ring = &patch_ring_state;
    memset(ring, 0, sizeof *ring);
#if PAYLOAD_FLASH_FILE
    ring->buf = flash_eg_ring_buf;
#else
    ring->buf = patch_nor_ring_buf;
#endif
    ring->total_units = j.nor_units;
    ring->phase_id = phase_id;
    ring->phase = phase_id;
    int launched = 0;
#if ZR_SMP && PAYLOAD_FLASH_FILE && defined(__aarch64__) && !defined(USB_HOST_TEST)
    nor_worker_bind(bind_cancel ? &ring->cancel : NULL, &ring->step_done);
    if (cpu_dispatch_core1(patch_nor_worker_entry, ring) == 0) {
        launched = 1;
    } else {
        nor_worker_bind(NULL, NULL);
    }
#elif defined(USB_HOST_TEST)
    memset(&host_nor_worker, 0, sizeof host_nor_worker);
    if (!patch_host_fail_smp) {
        launched = 1;
        patch_host_parallel_used = 1u;
    }
#endif
    if (launched) {
        j.parallel_active = 1u;
#if SAPP_WB_LEGS
        whiteboard_writer()->flash_legs.mode = SAP1_FLASH_MODE_PARALLEL;
        whiteboard_set_flash_hook(sync_patch_legs);
#endif
        return 1;
    }
#endif /* PATCH_SMP_RING */
#if SAPP_WB_LEGS
    whiteboard_writer()->flash_legs.mode = SAP1_FLASH_MODE_SEQUENTIAL;
#endif
    return 0;
}

static void patch_finalize_legs(int e) {
#if SAPP_WB_LEGS
    struct published_whiteboard *w = whiteboard_writer();
    if (!w->flash_legs.active) return;
    sync_patch_legs();
    struct flash_leg_progress *legs[2] = { &w->flash_legs.li, &w->flash_legs.eg };
    for (unsigned k = 0; k < 2; ++k) {
        uint8_t st = legs[k]->state;
        if (st == SAP1_LEG_DONE || st == SAP1_LEG_ERROR || st == SAP1_LEG_CANCELLED) continue;
        if (e == PATCH_OK) {
            legs[k]->state = SAP1_LEG_DONE;
            legs[k]->result = PATCH_OK;
        } else if (e == PATCH_CANCELLED || st == SAP1_LEG_IDLE) {
            legs[k]->state = SAP1_LEG_CANCELLED;
            legs[k]->result = PATCH_CANCELLED;
        } else {
            legs[k]->state = SAP1_LEG_ERROR;
            legs[k]->result = e;
        }
    }
#else
    (void)e;
#endif
}
#endif /* PAYLOAD_MILESTONE_N */

static void finish(int e) {
#ifdef PAYLOAD_MILESTONE_N
#if PAYLOAD_FLASH_SCRATCH_TRIAL || PAYLOAD_FLASH_FILE
    if (!j.flash)
#endif
    {
        patch_parallel_abort_join();
        patch_finalize_legs(e);
    }
#endif
    while (j.opened)
        if (f_close(&j.card[--j.opened]) != FR_OK && !e)
            e = PATCH_IO;
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    if (j.flash==1) {
        if (e) {
            shell_out("ERR FLASH SCRATCH ");
            if (PAYLOAD_DEV_EXTRACT && e==PATCH_CONFIRM &&
                (j.trial.phase==FT_PREIMAGE || j.trial.phase==FT_RECHECK)) {
                shell_out("live target CRC mismatch");
                field(" target=",whiteboard_get()->flash.unit);
                field(" bytes=",j.trial.pos);
                field(" supplied_crc32=",j.trial.required_crc);
                field(" live_crc32=",~j.trial.target_crc);
                field(" recheck=",j.trial.phase==FT_RECHECK);
            } else shell_out(patch_error_name(e));
            field(" changed_possible=",whiteboard_get()->flash.touched);
        } else shell_out("DONE FLASH SCRATCH");
        const struct published_whiteboard *w=whiteboard_get();
        field(" attempt=",w->flash.attempt); field(" failures=",w->flash.failures);
        field(" verified=",w->flash.verified);
        if (j.trial.seq.media_error && e) field(" media_error=",(uint32_t)j.trial.seq.media_error);
        shell_out("\r\n");
        unsigned result=e==PATCH_CANCELLED ? WB_CANCELLED : !e ? WB_SUCCESS :
                        whiteboard_get()->flash.touched ? WB_RECOVERY : WB_ERROR;
        whiteboard_end(result,e); job_active=0; j.phase=OFF;
        return;
    }
#endif
#if PAYLOAD_FLASH_FILE
    if (j.flash==2) {
        flash_file_abort_join(&j.ff);
        flash_file_finalize_legs(&j.ff,e);
        const struct published_whiteboard *w=whiteboard_get();
        if (e) {
            int check_emitted = !j.ff.force && j.ff.phase==FF_SCAN &&
                ((j.ff.check_ready[FLASH_FILE_EG]==2 && j.ff.check_status[FLASH_FILE_EG]!=FF_CHK_VALID) ||
                 (j.ff.check_ready[FLASH_FILE_LI]==2 && j.ff.check_status[FLASH_FILE_LI]!=FF_CHK_VALID));
            if (!check_emitted) {
                const char *stage = j.ff.phase==FF_PURGE ? "purge"
                                  : (!j.ff.force && j.ff.phase==FF_SCAN) ? "verify"
                                  : "flash";
                shell_out("FLASH stage=");
                shell_out(stage);
                shell_out(" status=error detail=");
                shell_out(patch_error_name(e));
                shell_out("\r\n");
            }
            shell_out("ERR FLASH FILE ");
            shell_out(patch_error_name(e));
            field(" changed_possible=",w->flash.touched);
        } else shell_out("DONE FLASH FILE");
        field(" unit=",w->flash.unit); field(" verified=",w->flash.verified);
        field(" failures=",w->flash.failures);
        if (j.ff.seq.media_error && e) field(" media_error=",(uint32_t)j.ff.seq.media_error);
        shell_out("\r\n");
        unsigned result=e==PATCH_CANCELLED ? WB_CANCELLED : !e ? WB_SUCCESS :
                        w->flash.touched ? WB_RECOVERY : WB_ERROR;
        whiteboard_end(result,e); job_active=0; j.phase=OFF;
        return;
    }
#endif
    if (e) {
        shell_out("ERR PLUGIN ");
        shell_out(patch_error_name(e));
#ifdef PAYLOAD_MILESTONE_N
        if (j.verify_fail_count) {
            shell_out(" failed_units=");
            unsigned show = j.verify_fail_count < PATCH_FAIL_CAP ? j.verify_fail_count : PATCH_FAIL_CAP;
            for (unsigned k = 0; k < show; ++k) {
                if (k) shell_out(",");
                shell_hex8(j.verify_failed[k].region);
                shell_out("/");
                shell_hex8(j.verify_failed[k].unit);
            }
            field(" failed_total=", j.verify_fail_count);
        }
#endif
        if (j.last_verified != FIRST_NONE)
            field(" last_verified=0x", j.last_verified);
        if (j.current != FIRST_NONE)
            field(" current_uncertain=0x", j.current);
    } else
        shell_out(j.check == PATCH_STATUS ? "DONE PLUGIN STATUS"
                  : j.check      ? "DONE PLUGIN CHECK"
                  : j.revert   ? "DONE PLUGIN REVERT stock"
                  : !j.h.count && !j.occupied ? "DONE PLUGIN no changes"
                               : "DONE PLUGIN active");
    shell_out("\r\n");
    int uncertain=j.current!=FIRST_NONE;
#ifdef PAYLOAD_MILESTONE_N
    if (j.confirmed && j.mixed.uncertain) {
        uncertain=1;
        if (whiteboard_get()->job.archive==WB_EMPTY) whiteboard_writer()->job.archive=WB_UNSEEN;
    }
#endif
    whiteboard_end(e==PATCH_CANCELLED ? WB_CANCELLED : e ? (uncertain ? WB_RECOVERY : WB_ERROR) : WB_SUCCESS,e);
    job_active = 0;
    j.phase = OFF;
}
void patch_job_cancel(void) {
    if (!job_active) return;
    if (j.confirmed) return; /* A transport teardown has no authority over a confirmed job. */
#ifdef PAYLOAD_MILESTONE_N
#if PAYLOAD_FLASH_SCRATCH_TRIAL || PAYLOAD_FLASH_FILE
    if (!j.flash)
#endif
        patch_parallel_abort_join();
#endif
    whiteboard_end(WB_CANCELLED,PATCH_CANCELLED);
    while (j.opened)
        (void)f_close(&j.card[--j.opened]);
    j.opened = 0;
    job_active = 0;
    j.phase = OFF;
}
unsigned patch_job_active(void) {
    return job_active;
}
unsigned patch_job_read_only(void) {
    return j.check != PATCH_INSTALL;
}
unsigned patch_job_waiting(void) {
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    return job_active && j.flash==1 && j.phase==WAIT_TOKEN;
#else
    return 0;
#endif
}
int patch_job_challenge(uint32_t *value) {
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    if (!patch_job_waiting()) return 0;
    *value=j.token; return 1;
#else
    (void)value;
    return 0;
#endif
}
void patch_job_confirm_value(uint32_t value) {
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    if (!patch_job_waiting()) return;
    if (value!=j.token) { finish(PATCH_CONFIRM); return; }
    j.confirmed=1;
#ifdef PAYLOAD_MILESTONE_N
    j.pass_started=0;
#endif
    j.phase=BEGIN_TX;
#else
    (void)value;
#endif
}
unsigned patch_job_confirmed(void) { return job_active && j.confirmed; }
void patch_job_tick(unsigned us) {
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    if (job_active && j.flash==1 && j.phase == WAIT_TOKEN)
        j.age = us > UINT32_MAX - j.age ? UINT32_MAX : j.age + us;
#else
    (void)us;
#endif
}
static void start_job(const char *path, enum patch_scope scope, unsigned check, unsigned revert,
                      unsigned skip_lf, int resolve_name) {
    if (check==PATCH_STATUS) { patch_job_query(revert,0); return; }
    if (job_active) { shell_out("ERR busy\r\n"); return; }
#ifdef PAYLOAD_MILESTONE_N
    if (check==PATCH_INSTALL && whiteboard_mount_unavailable()) {
        shell_out("ERR PLUGIN FTL unavailable"); field(" mount=",whiteboard_get()->info.mount);
        field(" reason=",whiteboard_get()->info.mount_reason); shell_out("\r\n"); return;
    }
#endif
    whiteboard_begin(revert ? 0x16 : check ? 0x14 : 0x15,cdc_generation());
    memset(&j, 0, sizeof j);
    job_active=1;
    j.cached_page = j.last_verified = j.current = FIRST_NONE;
#ifdef PAYLOAD_MILESTONE_N
    j.torn_restored_ord = FIRST_NONE;
#endif
    if (check==PATCH_INSTALL && scope==PATCH_SINGLE_NOR) scope=PATCH_BUNDLE_NOR;
    if (check==PATCH_INSTALL && scope==PATCH_SINGLE_NAND) { finish(PATCH_UNAVAILABLE); return; }
    j.scope = scope;
    j.unified = scope >= PATCH_BUNDLE;
    j.nand = scope == PATCH_SINGLE_NAND;
    j.check = check;
    j.revert = revert;
    j.skip_lf = skip_lf;
    if (!check && !revert && (!SAPP_HISTORY_MUTATION || j.nand)) {
        j.phase = METADATA;
        return;
    }
    if (path && j.unified) {
        const char *n=path; for (const char *p=path;*p;++p) if (*p=='/') n=p+1;
        unsigned len=0; while (len<sizeof j.basename-1 && n[len]) { j.basename[len]=n[len]; ++len; }
        if (n[len]) { finish(PATCH_FORMAT); return; }
    }
    j.generation = cdc_generation();
    char resolved[CLIENT_NAME_MAX+4];
    if (resolve_name) {
        if (client_card_path(j.basename,resolved,1)!=FR_OK || whiteboard_cancelled()) {
            if (whiteboard_cancelled()) finish(PATCH_CANCELLED);
            else { shell_out("ERR plugin_file\r\n"); whiteboard_end(WB_ERROR,PATCH_IO); job_active=0; }
            return;
        }
        path=resolved;
        /* client_card_path returns a bounded canonical "0:/" basename. */
        unsigned i=0;
        do { j.basename[i]=resolved[3+i]; } while (j.basename[i++]);
    }
    if (!revert && check != PATCH_STATUS) {
        /* 2-slot LRU file_window keeps alternating table and literal streams resident. */
        if (f_open(&j.card[0], path, FA_READ) != FR_OK) {
            finish(PATCH_IO);
            return;
        }
        j.opened = 1;
        client_card_read_reset();
        j.container = j.file = (struct patch_reader){0, card_read, f_size(&j.card[0])};
    }
    j.phase = METADATA;
}
void patch_job_start(const char *path,enum patch_scope scope,unsigned check,unsigned revert,unsigned skip_lf) {
    start_job(path,scope,check,revert,skip_lf,0);
}
void patch_job_start_named(const char *name,unsigned check,unsigned skip_lf) {
    start_job(name,PATCH_BUNDLE,check,0,skip_lf,1);
}
#if PAYLOAD_FLASH_SCRATCH_TRIAL
unsigned patch_job_start_flash(const char *name,unsigned li,uint32_t target_crc,unsigned skip_lf) {
    if (!client_package_basename(name)) return SAP1_BAD_ARGS;
    if (job_active || client_card_active()) return SAP1_BUSY;
    char path[CLIENT_NAME_MAX+4]="0:/";
    unsigned i=0;
    do { path[3+i]=name[i]; } while (name[i++]);
    whiteboard_begin(SAP1_OP_FLASH,cdc_generation());
    memset(&j,0,sizeof j); job_active=j.flash=1;
    j.skip_lf=skip_lf; j.generation=cdc_generation(); j.phase=VALIDATE;
    j.token=j.trial.required_crc=target_crc; j.trial.role=li ? UPDATE_LI : UPDATE_EG;
    struct published_whiteboard *w=whiteboard_writer();
    w->flash.kind=li ? 2 : 1;
    w->flash.unit=li ? FLASH_SCRATCH_LPN : FLASH_SCRATCH_UNIT;
#if !PAYLOAD_DEV_EXTRACT
    /* The scratch map was identified on C1.11. A stale boot identity can be
     * re-read for this job without changing the INFO/STATUS contract. */
    const char *fw=w->info.fw;
    char sampled[16]={0};
    if (!(w->info.known&1) || (w->info.stale&1)) { client_firmware(sampled); fw=sampled; }
    if (memcmp(fw,"Ver.01.11.00",sizeof "Ver.01.11.00") || patch_history_occupied()) {
        finish(PATCH_TARGET); return SAP1_UNAVAILABLE;
    }
#endif
    w->job.done=0; w->job.total=1;
    if (whiteboard_cancelled() || !session()) { finish(PATCH_CANCELLED); return SAP1_CANCELLED; }
    if (f_open(&j.card[0],path,FA_READ)!=FR_OK) { finish(PATCH_IO); return SAP1_ENGINE_ERROR; }
    j.opened=1;
    client_card_read_reset();
    j.container=(struct patch_reader){&j.card[0],client_card_read_at,f_size(&j.card[0])};
    return SAP1_OK;
}
#endif
#if PAYLOAD_FLASH_FILE
static void print_dec(uint64_t v) {
    char buf[21], *p=buf+sizeof buf-1;
    *p=0;
    do { *--p=(char)('0'+v%10u); v/=10u; } while (v);
    shell_out(p);
}
static void emit_flash_check_line(const char *name, enum flash_file_check_status st,
                                  const struct flash_file_info *info) {
    shell_out("check "); shell_out(name);
    if (st==FF_CHK_VALID && info) {
        shell_out(" valid form=");
        shell_out(info->form==FLASH_FILE_MEMBER ? "member" : "raw");
        shell_out(" bytes="); print_dec(info->payload_bytes);
        shell_out(" units="); print_dec(info->units);
        shell_out(info->form==FLASH_FILE_MEMBER ? " trailer=ok" : " trailer=none");
        field(" crc32=",info->payload_crc32);
        shell_out("\r\n");
    } else {
        shell_out(" invalid ");
        shell_out(flash_file_check_reason(st));
        shell_out("\r\n");
    }
}
static void flush_flash_check_reports(struct flash_file *f) {
    if (f->force) return;
    static const enum flash_file_source order[FLASH_FILE_SOURCES] = { FLASH_FILE_EG, FLASH_FILE_LI };
    for (unsigned k = 0; k < FLASH_FILE_SOURCES; ++k) {
        enum flash_file_source role = order[k];
        if (f->check_ready[role] == 1) {
            f->check_ready[role] = 2;
            emit_flash_check_line(f->names[role],
                (enum flash_file_check_status)f->check_status[role],
                &f->plan.info[role]);
        }
    }
}
static void announce_flash_verify_start(struct flash_file *f, enum flash_file_source role) {
    if (f->force || f->verify_started[role] || !f->names[role][0]) return;
    f->verify_started[role] = 1;
    shell_out("FLASH stage=verify input=");
    shell_out(f->names[role]);
    shell_out(" status=start\r\n");
}
unsigned patch_job_start_flash_file(unsigned which,const char *name,const char *name2,unsigned force,unsigned skip_lf) {
    if (which<FF_WHICH_EG || which>FF_WHICH_BOTH || !name || !client_package_basename(name))
        return SAP1_BAD_ARGS;
    if (which==FF_WHICH_BOTH && (!name2 || !client_package_basename(name2)))
        return SAP1_BAD_ARGS;
    if (job_active || client_card_active()) return SAP1_BUSY;
    char path[CLIENT_NAME_MAX+4]="0:/";
    unsigned i=0;
    do { path[3+i]=name[i]; } while (name[i++]);
    whiteboard_begin(SAP1_OP_FLASH,cdc_generation());
    memset(&j,0,sizeof j); job_active=1; j.flash=2;
    j.skip_lf=skip_lf; j.generation=cdc_generation(); j.phase=VALIDATE;
    j.ff.which=(uint8_t)which; j.ff.phase=FF_SCAN; j.ff.force=(uint8_t)(force != 0);
    if (which & FF_WHICH_EG) {
        unsigned k=0;
        do { j.ff.names[FLASH_FILE_EG][k]=name[k]; } while (name[k++]);
    }
    if (which & FF_WHICH_LI) {
        const char *ln = which==FF_WHICH_BOTH ? name2 : name;
        unsigned k=0;
        do { j.ff.names[FLASH_FILE_LI][k]=ln[k]; } while (ln[k++]);
    }
    struct published_whiteboard *w=whiteboard_writer();
    w->flash.kind=(uint8_t)(2u+which);
    w->flash.flags=force ? SAP1_FLASH_FLAG_FORCE : 0u;
    w->job.done=0; w->job.total=0;
    if (whiteboard_cancelled() || !session()) { finish(PATCH_CANCELLED); return SAP1_CANCELLED; }
    if (f_open(&j.card[0],path,FA_READ)!=FR_OK) {
        if (!force) {
            enum flash_file_source r0 = (which & FF_WHICH_EG) ? FLASH_FILE_EG : FLASH_FILE_LI;
            shell_out("check "); shell_out(name); shell_out(" invalid open\r\n");
            j.ff.check_status[r0] = FF_CHK_IO;
            j.ff.check_ready[r0] = 2;
        }
        finish(PATCH_IO); return SAP1_ENGINE_ERROR;
    }
    j.opened=1;
    if (which==FF_WHICH_BOTH) {
        i=0;
        do { path[3+i]=name2[i]; } while (name2[i++]);
        if (f_open(&j.card[1],path,FA_READ)!=FR_OK) {
            if (!force) {
                shell_out("check "); shell_out(name2); shell_out(" invalid open\r\n");
                j.ff.check_status[FLASH_FILE_LI] = FF_CHK_IO;
                j.ff.check_ready[FLASH_FILE_LI] = 2;
            }
            finish(PATCH_IO); return SAP1_ENGINE_ERROR;
        }
        j.opened=2;
    }
    client_card_read_reset();
    j.container=(struct patch_reader){&j.card[0],client_card_read_at,f_size(&j.card[0])};
    if (which==FF_WHICH_BOTH)
        j.file=(struct patch_reader){&j.card[1],client_card_read_at,f_size(&j.card[1])};
    return SAP1_OK;
}
static int check_flash_poll(void *ctx) {
    uint32_t gen=*(const uint32_t *)ctx;
    shell_storage_poll();
    return !cdc_connected() || cdc_generation()!=gen;
}
static int check_one_flash_file(enum flash_file_source role,const char *name) {
    char path[CLIENT_NAME_MAX+4]="0:/";
    unsigned i=0;
    do { path[3+i]=name[i]; } while (name[i++]);
    if (f_open(&j.card[0],path,FA_READ)!=FR_OK) {
        shell_out("check "); shell_out(name); shell_out(" invalid open\r\n");
        return 0;
    }
    client_card_read_reset();
    struct patch_reader file={&j.card[0],client_card_read_at,f_size(&j.card[0])};
    uint32_t gen=cdc_generation();
    struct flash_file_check_report rep;
    enum flash_file_check_status st=flash_file_check(role,&file,nor_upload_buffer,NOR_UNIT,
                                                     check_flash_poll,&gen,&rep);
    if (f_close(&j.card[0])!=FR_OK && st==FF_CHK_VALID) st=FF_CHK_IO;
    emit_flash_check_line(name,st,&rep.info);
    return st==FF_CHK_VALID;
}
unsigned patch_job_check_flash_file(unsigned which,const char *name,const char *name2) {
    if (which<FF_WHICH_EG || which>FF_WHICH_BOTH || !name || !client_package_basename(name))
        return SAP1_BAD_ARGS;
    if (which==FF_WHICH_BOTH && (!name2 || !client_package_basename(name2)))
        return SAP1_BAD_ARGS;
    if (job_active || client_card_active()) return SAP1_BUSY;
    int all_ok=1;
    if (which&FF_WHICH_EG) {
        if (!check_one_flash_file(FLASH_FILE_EG,name)) all_ok=0;
    }
    if (which&FF_WHICH_LI) {
        const char *li_name=which==FF_WHICH_BOTH ? name2 : name;
        if (!check_one_flash_file(FLASH_FILE_LI,li_name)) all_ok=0;
    }
    return all_ok ? SAP1_OK : SAP1_ENGINE_ERROR;
}
#endif
static void emit_metadata_verdict(int e, const char *vendor, const char *model,
                                  uint32_t firmware, uint32_t members) {
    if (e) {
        shell_out("PLUGIN metadata=fail error=");
        shell_out(patch_error_name(e));
        shell_out("\r\n");
    } else {
        shell_out("PLUGIN metadata=ok vendor=\"");
        shell_out(vendor ? vendor : "");
        shell_out("\" model=\"");
        shell_out(model ? model : "");
        shell_out("\"");
        field(" firmware=", firmware);
        field(" members=", members);
        shell_out("\r\n");
    }
}
static int check_metadata_gate(void) {
#if SAPP_WB_LEGS
    struct published_whiteboard *w = whiteboard_writer();
    w->flash.kind = SAP1_KIND_PATCH_CHECK;
    w->flash_legs.active = 1u;
    w->flash_legs.mode = SAP1_FLASH_MODE_SEQUENTIAL;
    j.nor_phase = j.nand_phase = SAP1_PHASE_METADATA;
    sync_patch_legs();
#endif
    int e;
    const char *vendor = NULL, *model = NULL;
    uint32_t firmware = 0, members = 1;
    if (j.unified) {
        e = patch_bundle_metadata_check(&j.bundle, &j.container);
        if (!e) {
            vendor = j.bundle.members[0].header.vendor;
            model = j.bundle.members[0].header.model;
            firmware = j.bundle.members[0].header.firmware;
            members = j.bundle.count;
        }
    } else {
        if (j.file.size < sizeof j.h || j.file.read(j.file.context, 0, &j.h, sizeof j.h))
            e = PATCH_FORMAT;
        else {
            e = patch_header_metadata_check(&j.h, j.file.size, patch_device_identity());
            if (!e) {
                vendor = j.h.vendor;
                model = j.h.model;
                firmware = j.h.firmware;
                members = 1;
            }
        }
    }
    emit_metadata_verdict(e, vendor, model, firmware, members);
    if (e) return e;
    j.phase = VALIDATE;
    return PATCH_OK;
}
static int setup_region(void) {
    if (j.unified) {
        if (!j.bundle_opened) {
            int e=patch_bundle_verify_body(&j.bundle,&j.container,0);
            if (e) return e;
            j.bundle_opened=1;
        }
        struct patch_member *m=&j.bundle.members[j.member];
        j.file=m->file;
        j.h=m->header;
        j.region=m->region;
        j.nand=m->header.region==PATCH_NISI;
        j.cached_page=FIRST_NONE;
    }
    if (!j.unified) {
        if (j.file.size < sizeof j.h || j.file.read(j.file.context, 0, &j.h, sizeof j.h))
            return PATCH_FORMAT;
        j.region = patch_find_region(j.h.region, j.h.firmware);
        int header_error = patch_header_layout_check(&j.h, j.region);
        if (header_error)
            return header_error;
        if ((j.h.region == PATCH_NISI) != j.nand)
            return PATCH_TARGET;
    }
#ifdef PAYLOAD_MILESTONE_N
    if (j.nand) {
        if (nand_ftl_patch_open(j.region->length / 2048))
            return PATCH_IO;
    }
#else
    if (j.nand)
        return PATCH_UNAVAILABLE;
#endif
    return PATCH_OK;
}
static int check_next_record(void) {
    j.record_pos = 0;
    j.preimage_crc = UINT32_MAX;
    return patch_record_next(&j.file, &j.h, &j.cursor);
}
/* Validate live preimages (CRC32) and overlay literals for one erase unit.
 * Patch file body integrity is already guaranteed by the SHA-256 body digest.
 * Wholly in-unit records run in 64-record batches under one I-cache window. */
static int check_overlay(uint64_t at, uint8_t *buf, unsigned n) {
    enum { REC_BATCH = 64, LIT_BATCH = 1024 };
    struct patch_record recs[REC_BATCH];
    uint8_t litbuf[LIT_BATCH];
    while (j.cursor.record.length) {
        const struct patch_record *r = &j.cursor.record;
        uint64_t next = j.region->base + r->offset + j.record_pos;
        if (next >= at + n)
            break;
        if (next < at)
            return PATCH_ORDER;
        if (!j.record_pos && next + r->length <= at + n) {
            recs[0] = *r;
            unsigned extra = j.h.count - j.cursor.index;
            if (extra > REC_BATCH - 1u) extra = REC_BATCH - 1u;
            if (extra && j.file.read(j.file.context,
                                     j.h.table + (uint64_t)j.cursor.index * sizeof(struct patch_record),
                                     &recs[1], extra * (unsigned)sizeof(struct patch_record)))
                return PATCH_IO;
            unsigned k = 1u;
            uint64_t end_v = j.cursor.end, data_v = j.cursor.data;
            int next_validated = 0;
            while (k <= extra) {
                const struct patch_record *q = &recs[k];
                if (q->region != j.h.region || !q->length || q->offset < end_v ||
                    q->offset > j.h.region_bytes || q->length > j.h.region_bytes - q->offset ||
                    q->data != data_v || q->length > j.file.size - data_v)
                    return PATCH_ORDER;
                if (j.region->base + q->offset + q->length > at + n) {
                    next_validated = 1;
                    break;
                }
                end_v = q->offset + q->length;
                data_v = q->data + q->length;
                ++k;
            }
            /* Pure-RAM hardware CRC32 preimage batch under one I-cache window. */
            uint64_t win = icache_window_open();
            int bad = 0;
            for (unsigned u = 0; u < k; ++u) {
                unsigned off = (unsigned)(j.region->base + recs[u].offset - at);
                uint32_t got = crc32_update(UINT32_MAX, buf + off, recs[u].length) ^ UINT32_MAX;
                if (got != recs[u].original_crc32) { bad = 1; break; }
            }
            icache_window_close(win);
            if (bad) return PATCH_PREIMAGE;
            /* Batched literal overlay into unit buffer for expected_unit_sha256. */
            for (unsigned u = 0; u < k; ) {
                unsigned len = recs[u].length;
                if (len > sizeof litbuf) {
                    unsigned off = (unsigned)(j.region->base + recs[u].offset - at);
                    if (j.file.read(j.file.context, recs[u].data, buf + off, len))
                        return PATCH_IO;
                    ++u;
                    continue;
                }
                unsigned end_u = u, span = 0;
                while (end_u < k && recs[end_u].length <= sizeof litbuf - span) {
                    span += recs[end_u].length;
                    ++end_u;
                }
                if (j.file.read(j.file.context, recs[u].data, litbuf, span))
                    return PATCH_IO;
                unsigned loff = 0;
                for (unsigned m = u; m < end_u; ++m) {
                    unsigned off = (unsigned)(j.region->base + recs[m].offset - at);
                    memcpy(buf + off, litbuf + loff, recs[m].length);
                    loff += recs[m].length;
                }
                u = end_u;
            }
            j.cursor.index += k - 1u;
            j.cursor.end = end_v;
            j.cursor.data = data_v;
            if (next_validated) {
                j.cursor.record = recs[k];
                j.cursor.index += 1u;
                j.cursor.end = recs[k].offset + recs[k].length;
                j.cursor.data = recs[k].data + recs[k].length;
                j.record_pos = 0;
                j.preimage_crc = UINT32_MAX;
            } else {
                int e = check_next_record();
                if (e) return e;
            }
            continue;
        }
        unsigned off = (unsigned)(next - at), take = n - off;
        if (take > r->length - j.record_pos)
            take = r->length - j.record_pos;
        j.preimage_crc = crc32_fast(j.preimage_crc, buf + off, take);
        if (j.file.read(j.file.context, r->data + j.record_pos, buf + off, take))
            return PATCH_IO;
        j.record_pos += take;
        if (j.record_pos == r->length) {
            if ((j.preimage_crc ^ UINT32_MAX) != r->original_crc32)
                return PATCH_PREIMAGE;
            int e = check_next_record();
            if (e)
                return e;
        }
    }
    return PATCH_OK;
}
static int finish_check(void) {
    shell_out("PLUGIN declared_region_sha256=");
    print_digest(j.h.result);
    shell_out("\r\n");
    if (j.unified && j.member+1 < j.bundle.count) {
        ++j.member;
        memset(&j.cursor,0,sizeof j.cursor);
        j.phase=VALIDATE;
    } else finish(PATCH_OK);
    return PATCH_OK;
}
static int check_unit_step(void) {
    uint32_t base = j.region->base, size = j.region->unit;
    const struct patch_record *r = &j.cursor.record;
    if (!r->length)
        return finish_check();
    uint32_t u = (base + (uint32_t)r->offset + j.record_pos) / size;
    uint32_t start = u * size;
    uint8_t *buf = nor_upload_buffer;
    uint32_t crc = UINT32_MAX;
#ifdef PAYLOAD_MILESTONE_N
    if (j.nand) {
        buf = j.page;
        if (logical_read(0, (uint64_t)u * 2048u, buf, 2048u))
            return PATCH_IO;
        crc = crc32_fast(crc, buf, 2048u);
    } else
#endif
    {
        if (size > sizeof nor_upload_buffer)
            return PATCH_TARGET;
        int rc = nor_flash_crc_read(start, buf, size, &crc);
        if (rc) {
            if (rc == NOR_CANCEL) j.interrupted = 1;
            return PATCH_IO;
        }
    }
    int e = check_overlay(start, buf, size);
    if (e)
        return e;
    uint8_t hash[32];
    patch_digest(buf, size, hash);
    field(j.nand ? "PLUGIN lpn=0x" : "PLUGIN unit=0x", u);
    field(" current_crc32=", crc ^ UINT32_MAX);
    shell_out(" expected_unit_sha256=");
    print_digest(hash);
    shell_out("\r\n");
    return PATCH_OK;
}
#ifdef PAYLOAD_MILESTONE_N
static int write_archive_page_batch(void *ctx,uint32_t lpn,const uint8_t *page,unsigned flush) {
    int rc=nand_history_write_batch(ctx,lpn,page,flush);
    struct patch_whiteboard *w=&whiteboard_writer()->job;
    if (!rc && (w->activity==WB_ARCHIVING || w->activity==WB_CLEANUP)) ++w->step_done;
    return rc;
}
static int write_archive_page(void *ctx,uint32_t lpn,const uint8_t *page) {
    return write_archive_page_batch(ctx,lpn,page,1u);
}
static const struct history_io history_io = {
    NULL, nand_history_read, write_archive_page, nand_history_mount, SAPP_HISTORY_MUTATION,
    write_archive_page_batch
};

int patch_history_occupied(void) { return whiteboard_get()->job.archive!=WB_EMPTY; }
#if PAYLOAD_FLASH_SCRATCH_TRIAL
static int confirm_step(void) {
    if (j.age >= SHELL_XFER_IDLE_US) return PATCH_CONFIRM;
    if (!PAYLOAD_TEXT_SHELL || sap1_link()) return PATCH_OK;
    uint8_t c;
    while (cdc_read(&c)) {
        if (c==1 && PAYLOAD_TEXT_SHELL) { sap1_text_fault(); return PATCH_CONFIRM; }
        if (c == '\n' && j.skip_lf) { j.skip_lf = 0; continue; }
        j.skip_lf = c == '\r';
        if (c == '\r' || c == '\n') {
            uint32_t value;
            j.line[j.line_len] = 0;
            if (sap1_upgrade(j.line,j.skip_lf) || patch_job_observe_line(j.line)) { j.line_len=0; return PATCH_OK; }
            if (!shell_hash8(j.line, &value) || value != j.token) return PATCH_CONFIRM;
            patch_job_confirm_value(value);
            return PATCH_OK;
        }
        if (j.line_len+1 < sizeof j.line) j.line[j.line_len++] = c ? (char)c : '?';
    }
    return PATCH_OK;
}
#endif
static int read_target(const struct patch_region *r,uint32_t index,uint8_t *data,unsigned *mapped) {
    if (!r || index>(r->length-1)/r->unit) return PATCH_TARGET;
    if (r->id==PATCH_NISI) {
        if (nand_ftl_patch_page(index,data,mapped)) return PATCH_IO;
        return scan_batch("nisi", (uint64_t)index*r->unit, r->unit, r->length);
    }
    *mapped=1;
    return member_target_read((void *)r,(uint64_t)r->unit*index,data,r->unit);
}
static int write_target(const struct patch_region *r,uint32_t index,const uint8_t *data,unsigned mapped) {
    if (!SAPP_HISTORY_MUTATION || !j.confirmed || index>(r->length-1)/r->unit) return PATCH_UNAVAILABLE;
    if (r->id==PATCH_NISI) {
        if (!SAPP_NISI_MUTATION || r->base || r->unit!=HISTORY_PAGE) return PATCH_UNAVAILABLE;
        j.current=index;
        return nand_nisi_write_batch(index,r->length/r->unit,mapped ? data : NULL,0) ? PATCH_IO : PATCH_OK;
    }
    uint32_t u=r->base/NOR_UNIT+index;
    if (!mapped || r->unit!=NOR_UNIT || r->base%NOR_UNIT ||
        u<NOR_BOOT_END/NOR_UNIT || u>=NOR_EG_END/NOR_UNIT)
        return PATCH_TARGET;
    j.current=u;
    if (nor_flash_erase(u)) return PATCH_IO;
    return nor_flash_program(u,data,NOR_UNIT) ? PATCH_IO : PATCH_OK;
}
/* Publish only verified root data. A freshly planned root never reaches this path. */
static void archive_state(unsigned state,unsigned version) {
    struct patch_whiteboard *w=&whiteboard_writer()->job;
    w->archive=state; w->root_version=version; w->verified_copies=0;
    w->root_generation=w->applied_generation=w->applied_utc=0;
    w->done=0; w->total=state==WB_EMPTY ? 0 : UINT32_MAX;
    w->in_flight.unit=w->last_verified.unit=HISTORY_NONE;
    w->in_flight.region=w->last_verified.region=0;
    w->durable_phase=w->durable_direction=w->member_count=0;
    w->model=w->firmware=w->file_version=0;
    memset(w->transaction,0,sizeof w->transaction); memset(w->forward_sha256,0,sizeof w->forward_sha256);
    memset(w->name,0,sizeof w->name); memset(w->member,0,sizeof w->member);
}
static void publish_root(const struct mixed_store *s) {
    if (!s->copies) {
        /* Root retirement is durable. The final occupancy proof is still due. */
        whiteboard_writer()->job.archive=WB_UNSEEN;
        whiteboard_writer()->job.verified_copies=0;
        return;
    }
    const struct mixed_root *r=&s->root;
    struct patch_whiteboard *w=&whiteboard_writer()->job;
    w->archive=s->copies==2 ? WB_PRESENT : WB_DEGRADED; w->verified_copies=s->copies;
    w->root_version=r->version; w->root_generation=r->generation; w->applied_generation=r->applied_generation;
    w->applied_utc=r->applied_utc; w->durable_phase=r->phase; w->durable_direction=r->revert;
    w->done=r->done; w->total=r->id.units; w->file_version=r->id.format;
    if (w->activity==WB_TARGET) { w->step_done=r->done; w->step_total=r->id.units; }
    w->last_verified.region=r->last_tag.region; w->last_verified.unit=r->last==HISTORY_NONE ? HISTORY_NONE : r->last_tag.unit;
    w->in_flight.region=r->pending_tag.region; w->in_flight.unit=r->inflight==HISTORY_NONE ? HISTORY_NONE : r->pending_tag.unit;
    w->model=r->id.model; w->firmware=r->id.firmware; w->member_count=r->id.members;
    memcpy(w->name,r->id.name,sizeof w->name); memcpy(w->transaction,r->id.transaction,sizeof w->transaction);
    memcpy(w->forward_sha256,r->id.forward,sizeof w->forward_sha256);
    for(unsigned i=0;i<PATCH_MAX_MEMBERS;++i) { w->member[i].region=r->members[i].region; w->member[i].units=r->members[i].units; }
}
static int stop_worker(void) {
    patch_control_point();
    return whiteboard_cancelled() || (!j.check && !j.confirmed && !session());
}
static void mixed_backend(void) {
    j.mixed.io=(struct mixed_io){history_io,nand_history_mapped,read_target,write_target};
    j.mixed.published=publish_root; j.mixed.stop=stop_worker;
}
static int discover_archive(void) {
    struct mixed_store *s=&j.mixed;
    if (nand_ftl_patch_open(HISTORY_END)) return PATCH_IO;
    mixed_backend();
    int e=mixed_open(s);
    if (e) { archive_state(WB_ORPHAN,0); return e; }
    if (s->legacy_copies) {
        archive_state(WB_LEGACY,s->legacy.version);
        struct patch_whiteboard *w=&whiteboard_writer()->job;
        w->durable_phase=s->legacy.phase; w->root_generation=s->legacy.generation;
        w->verified_copies=s->legacy_copies; w->durable_direction=s->legacy.phase>=HIST_REVERTING;
        return PATCH_OK;
    }
    if (s->copies) publish_root(s);
    else {
        uint32_t mapped=nand_history_mapped();
        if (whiteboard_cancelled()) return PATCH_CANCELLED;
        archive_state(mapped ? WB_ORPHAN : WB_EMPTY,0);
        if (mapped==UINT32_MAX) return PATCH_IO;
    }
    return PATCH_OK;
}
void patch_job_discover(void) {
    const struct published_whiteboard *w=whiteboard_get();
    if (job_active || w->info.mount!=WB_READY || w->job.archive!=WB_UNSEEN ||
        (!w->job.operation && w->job.result==WB_CANCELLED)) return;
    memset(&j,0,sizeof j); job_active=1; j.check=PATCH_STATUS;
    whiteboard_begin(0,cdc_generation()); whiteboard_writer()->job.activity=WB_DISCOVERY;
    int e=discover_archive();
    if (e && e!=PATCH_CANCELLED && w->job.archive==WB_UNSEEN) archive_state(WB_ORPHAN,0);
    whiteboard_end(e==PATCH_CANCELLED ? WB_CANCELLED : e ? WB_ERROR : WB_SUCCESS,e);
    job_active=0;
}
static void select_member(unsigned i) {
    const struct patch_member *m=&j.bundle.members[i];
    j.member=i; j.h=m->header; j.file=m->file; j.region=m->region;
    j.nand=j.h.region==PATCH_NISI; j.cached_page=FIRST_NONE;
}
static const struct patch_member *member_for_region(uint32_t region) {
    for (unsigned i=0; i<j.bundle.count; ++i)
        if (j.bundle.members[i].header.region == region)
            return &j.bundle.members[i];
    return NULL;
}
static int bundle_revert_supported(const struct mixed_root *root) {
    if (!SAPP_HISTORY_MUTATION) return 0;
    for (unsigned i=0;i<root->id.members;++i)
        if (root->members[i].region==PATCH_NISI && !SAPP_NISI_MUTATION) return 0;
    return 1;
}
static void count_leg_units(const struct mixed_root *r) {
    j.nor_units = j.nand_units = 0;
    j.nisi_first = j.nisi_end = r->id.units;
    j.nisi_member = FIRST_NONE;
    uint32_t ord = 0;
    for (unsigned i = 0; i < r->id.members; ++i) {
        if (r->members[i].region == PATCH_NISI) {
            j.nisi_first = ord;
            j.nisi_end = ord + r->members[i].units;
            j.nand_units += r->members[i].units;
        } else {
            j.nor_units += r->members[i].units;
        }
        ord += r->members[i].units;
    }
    if (!j.revert) {
        for (unsigned i = 0; i < j.bundle.count; ++i)
            if (j.bundle.members[i].header.region == PATCH_NISI)
                j.nisi_member = i;
    }
}
static uint32_t next_nor_ordinal(uint32_t ord) {
    uint32_t total = j.mixed.root.id.units;
    while (ord < total && ord >= j.nisi_first && ord < j.nisi_end) ++ord;
    return ord;
}
static void record_verify_fail(uint32_t region, uint32_t unit) {
    if (j.verify_fail_count < PATCH_FAIL_CAP) {
        j.verify_failed[j.verify_fail_count].region = region;
        j.verify_failed[j.verify_fail_count].unit = unit;
    }
    ++j.verify_fail_count;
}
static void emit_verify_unit(uint32_t region, uint32_t unit, int ok) {
    field("PLUGIN verify_unit region=", region);
    field(" unit=", unit);
    shell_out(ok ? " status=ok\r\n" : " status=fail\r\n");
}
static void emit_torn_unit(uint32_t region, uint32_t unit, uint32_t ordinal) {
    field("PLUGIN torn_unit region=", region);
    field(" unit=", unit);
    field(" ordinal=", ordinal);
    shell_out(" scratch=ok\r\n");
}
static void emit_scratch_restore(uint32_t region, uint32_t unit, uint32_t ordinal) {
    field("PLUGIN scratch_restore region=", region);
    field(" unit=", unit);
    field(" ordinal=", ordinal);
    shell_out(" status=ok\r\n");
}
static void stock_skip_mark(uint32_t ord) {
    if (ord < 1024u) j.stock_skip[ord >> 6] |= 1ull << (ord & 63u);
}
static int stock_skip_is(uint32_t ord) {
    return ord < 1024u && ((j.stock_skip[ord >> 6] >> (ord & 63u)) & 1ull) != 0;
}
static int region_geometry_ok(const struct patch_region *r) {
    if (!r) return 0;
    if (r->id == PATCH_NISI)
        return !r->base && r->unit == HISTORY_PAGE &&
               !(r->length % HISTORY_PAGE) && r->length / HISTORY_PAGE <= HISTORY_FIRST;
    return r->unit == NOR_UNIT && !(r->base % NOR_UNIT) &&
           r->base >= NOR_BOOT_END && r->base <= NOR_EG_END &&
           r->length <= NOR_EG_END - r->base;
}
static int unified_metadata_gate(void) {
    struct mixed_store *s = &j.mixed;
    int e;
    if (!SAPP_HISTORY_MUTATION) return PATCH_UNAVAILABLE;
    if ((e = discover_archive())) return e;
    unsigned archive = whiteboard_get()->job.archive;
    j.occupied = s->copies != 0;
    if (archive == WB_LEGACY || archive == WB_ORPHAN || (j.revert ? !j.occupied : j.occupied))
        return PATCH_STATE;
#if SAPP_WB_LEGS
    {
        struct published_whiteboard *w = whiteboard_writer();
        w->flash.kind = j.revert ? SAP1_KIND_PATCH_REVERT : SAP1_KIND_PATCH_APPLY;
        w->flash_legs.active = 1u;
        w->flash_legs.mode = SAP1_FLASH_MODE_SEQUENTIAL;
        j.nor_phase = j.nand_phase = SAP1_PHASE_METADATA;
        sync_patch_legs();
    }
#endif
    const char *vendor = NULL, *model = NULL;
    uint32_t firmware = 0, members = 0;
    if (j.revert) {
        if (!mixed_metadata_valid(&s->root)) e = PATCH_TARGET;
        else {
            e = PATCH_OK;
            vendor = s->root.id.vendor;
            model = s->root.id.model_name;
            firmware = s->root.id.firmware;
            members = s->root.id.members;
        }
    } else {
        e = patch_bundle_metadata_check(&j.bundle, &j.container);
        if (!e) {
            vendor = j.bundle.members[0].header.vendor;
            model = j.bundle.members[0].header.model;
            firmware = j.bundle.members[0].header.firmware;
            members = j.bundle.count;
        }
    }
    emit_metadata_verdict(e, vendor, model, firmware, members);
    if (e) return e;
    if (j.revert) {
        whiteboard_writer()->job.done = 0;
        whiteboard_writer()->job.total = s->root.id.units;
    }
    j.phase = VALIDATE;
    return PATCH_OK;
}
static int unified_validate(void) {
    struct mixed_store *s = &j.mixed;
    int e;
    if (j.revert) {
        if (!bundle_revert_supported(&s->root)) return PATCH_UNAVAILABLE;
        for (unsigned i = 0; i < s->root.id.members; ++i) {
            const struct patch_region *r = patch_find_region(s->root.members[i].region, s->root.id.firmware);
            if (!region_geometry_ok(r)) return PATCH_TARGET;
        }
        if (s->root.phase != HIST_INTENT && s->root.phase != HIST_CLEANUP) {
            if ((e = mixed_verify_archive(s))) return e;
            count_leg_units(&s->root);
        } else {
            j.nor_units = j.nand_units = 0;
            j.nisi_first = j.nisi_end = 0;
        }
    } else {
        if ((e = patch_bundle_verify_body(&j.bundle, &j.container, 1))) return e;
        for (unsigned i = 0; i < j.bundle.count; ++i) {
            select_member(i);
            if ((j.scope == PATCH_BUNDLE_NOR && j.nand) ||
                (j.scope == PATCH_BUNDLE_NAND && !j.nand)) return PATCH_TARGET;
            if (j.nand && !SAPP_NISI_MUTATION) return PATCH_UNAVAILABLE;
            if (!region_geometry_ok(j.region)) return PATCH_TARGET;
        }
        if ((e = mixed_plan(s, &j.bundle, &j.container, j.basename, nand_history_sequence()))) return e;
        if (!s->root.id.units) {
            j.h.count = 0;
            finish(PATCH_OK);
            return PATCH_OK;
        }
        count_leg_units(&s->root);
    }
    whiteboard_writer()->job.total = j.nor_units + j.nand_units;
    whiteboard_writer()->job.done = 0;
    j.pass_started = 0;
    j.phase = PRECHECK;
    sync_patch_legs();
    return PATCH_OK;
}
/* Independent per-leg record walker for apply Phase 1 (Pre-write validation). */
static int walk_advance_member(struct patch_leg_walk *w, int want_nand) {
    while (w->member < j.bundle.count) {
        const struct patch_member *m = &j.bundle.members[w->member];
        int is_nand = m->header.region == PATCH_NISI;
        if (is_nand == want_nand) {
            memset(&w->cursor, 0, sizeof w->cursor);
            w->record_pos = 0;
            w->preimage_crc = UINT32_MAX;
            int e = patch_record_next(&m->file, &m->header, &w->cursor);
            if (e) return e;
            if (w->cursor.record.length) {
                w->active = 1u;
                return PATCH_OK;
            }
        }
        ++w->member;
    }
    w->active = 0;
    w->done = 1u;
    return PATCH_OK;
}
static int walk_next_record(struct patch_leg_walk *w, int want_nand) {
    const struct patch_member *m = &j.bundle.members[w->member];
    w->record_pos = 0;
    w->preimage_crc = UINT32_MAX;
    int e = patch_record_next(&m->file, &m->header, &w->cursor);
    if (e) return e;
    if (w->cursor.record.length) return PATCH_OK;
    ++w->member;
    return walk_advance_member(w, want_nand);
}
static int walk_check_preimage_unit(struct patch_leg_walk *w, int want_nand,
                                    const struct patch_region *r, uint64_t at,
                                    const uint8_t *buf, unsigned n) {
    enum { REC_BATCH = 64 };
    struct patch_record recs[REC_BATCH];
    while (w->active && !w->done && j.bundle.members[w->member].region == r) {
        const struct patch_member *m = &j.bundle.members[w->member];
        const struct patch_record *rec = &w->cursor.record;
        if (!rec->length) break;
        uint64_t next = r->base + rec->offset + w->record_pos;
        if (next >= at + n) break;
        if (next < at) return PATCH_ORDER;
        if (!w->record_pos && next + rec->length <= at + n) {
            recs[0] = *rec;
            unsigned extra = m->header.count - w->cursor.index;
            if (extra > REC_BATCH - 1u) extra = REC_BATCH - 1u;
            if (extra && m->file.read(m->file.context,
                                      m->header.table + (uint64_t)w->cursor.index * sizeof(struct patch_record),
                                      &recs[1], extra * (unsigned)sizeof(struct patch_record)))
                return PATCH_IO;
            unsigned k = 1u;
            uint64_t end_v = w->cursor.end, data_v = w->cursor.data;
            int next_loaded = 0;
            while (k <= extra) {
                const struct patch_record *q = &recs[k];
                if (r->base + q->offset + q->length > at + n) {
                    next_loaded = 1;
                    break;
                }
                end_v = q->offset + q->length;
                data_v = q->data + q->length;
                ++k;
            }
            uint64_t win = icache_window_open();
            int bad = 0;
            for (unsigned u = 0; u < k; ++u) {
                unsigned off = (unsigned)(r->base + recs[u].offset - at);
                uint32_t got = crc32_update(UINT32_MAX, buf + off, recs[u].length) ^ UINT32_MAX;
                if (got != recs[u].original_crc32) { bad = 1; break; }
            }
            icache_window_close(win);
            if (bad) return PATCH_PREIMAGE;
            w->cursor.index += k - 1u;
            w->cursor.end = end_v;
            w->cursor.data = data_v;
            if (next_loaded) {
                w->cursor.record = recs[k];
                w->cursor.index += 1u;
                w->cursor.end = recs[k].offset + recs[k].length;
                w->cursor.data = recs[k].data + recs[k].length;
                w->record_pos = 0;
                w->preimage_crc = UINT32_MAX;
            } else {
                int e = walk_next_record(w, want_nand);
                if (e) return e;
            }
            continue;
        }
        unsigned off = (unsigned)(next - at), take = n - off;
        if (take > rec->length - w->record_pos) take = rec->length - w->record_pos;
        w->preimage_crc = crc32_fast(w->preimage_crc, buf + off, take);
        w->record_pos += take;
        if (w->record_pos == rec->length) {
            if ((w->preimage_crc ^ UINT32_MAX) != rec->original_crc32)
                return PATCH_PREIMAGE;
            int e = walk_next_record(w, want_nand);
            if (e) return e;
        }
    }
    return PATCH_OK;
}
#if PATCH_SMP_RING
static int nor_feed_init(void) {
    j.nor_feed_member = 0;
    j.nor_feed_pos = 0;
    j.nor_feed_done = 0;
    memset(&j.nor_feed_cursor, 0, sizeof j.nor_feed_cursor);
    while (j.nor_feed_member < j.bundle.count) {
        const struct patch_member *m = &j.bundle.members[j.nor_feed_member];
        if (m->header.region != PATCH_NISI) {
            int e = patch_record_next(&m->file, &m->header, &j.nor_feed_cursor);
            if (e) return e;
            if (j.nor_feed_cursor.record.length) return PATCH_OK;
        }
        ++j.nor_feed_member;
    }
    j.nor_feed_done = 1u;
    return PATCH_OK;
}
static int nor_feed_next_unit(uint32_t *region_out, uint32_t *rel_out, uint32_t *phys_out) {
    if (j.nor_feed_done) return 0;
    const struct patch_member *m = &j.bundle.members[j.nor_feed_member];
    const struct patch_region *r = m->region;
    uint32_t abs_u = (r->base + (uint32_t)j.nor_feed_cursor.record.offset + j.nor_feed_pos) / r->unit;
    *region_out = r->id;
    *rel_out = abs_u - r->base / r->unit;
    *phys_out = abs_u;
    uint64_t hi = (uint64_t)(abs_u + 1u) * r->unit;
    for (;;) {
        const struct patch_record *rec = &j.nor_feed_cursor.record;
        uint64_t next = r->base + rec->offset + j.nor_feed_pos;
        if (next >= hi) break;
        uint64_t rec_end = r->base + rec->offset + rec->length;
        if (rec_end > hi) {
            j.nor_feed_pos = (uint32_t)(hi - (r->base + rec->offset));
            break;
        }
        j.nor_feed_pos = 0;
        if (patch_record_next(&m->file, &m->header, &j.nor_feed_cursor)) return -1;
        if (!j.nor_feed_cursor.record.length) {
            ++j.nor_feed_member;
            while (j.nor_feed_member < j.bundle.count) {
                const struct patch_member *nm = &j.bundle.members[j.nor_feed_member];
                if (nm->header.region != PATCH_NISI) {
                    memset(&j.nor_feed_cursor, 0, sizeof j.nor_feed_cursor);
                    if (patch_record_next(&nm->file, &nm->header, &j.nor_feed_cursor)) return -1;
                    if (j.nor_feed_cursor.record.length) return 1;
                }
                ++j.nor_feed_member;
            }
            j.nor_feed_done = 1u;
            break;
        }
    }
    return 1;
}
#endif
static int precheck_finish(void) {
    patch_parallel_stop_join();
    j.confirmed = 1;
    shell_out(j.revert ? "PLUGIN plan=revert\r\n" : "PLUGIN plan=apply\r\n");
    j.pass_started = 0;
    j.phase = BEGIN_TX;
    return PATCH_OK;
}
static int precheck_one_nand(void) {
    struct mixed_store *s = &j.mixed;
    if (j.nand_done_flag) return PATCH_OK;
    if (j.revert) {
        if (j.nand_ord >= j.nisi_end) { j.nand_done_flag = 1u; return PATCH_OK; }
        struct mixed_entry d;
        int e = mixed_entry_at(s, j.nand_ord, &d);
        if (e) return e;
        const struct patch_region *r = patch_find_region(d.region, s->root.id.firmware);
        if (!r) return PATCH_TARGET;
        unsigned mapped = 0, already = 0;
        j.nand_cur_unit = d.unit;
        j.nand_step_done = 0;
        if (nand_ftl_patch_page(d.unit, j.page, &mapped)) return PATCH_IO;
        uint32_t crc = crc32_fast(UINT32_MAX, j.page, HISTORY_PAGE) ^ UINT32_MAX;
        if ((e = mixed_check_restore_unit(s, j.nand_ord, &d, r, j.page, mapped, &already)))
            return e;
        if (already == 1u) stock_skip_mark(j.nand_ord);
        else if (already == 2u) j.torn_needs_scratch = 1u;
        field("PLUGIN region=", d.region); field(" unit=", d.unit); field(" current_crc32=", crc);
        shell_out("\r\n");
        if (already == 2u) emit_torn_unit(d.region, d.unit, j.nand_ord);
        ++j.nand_ord;
        ++j.nand_done;
        j.nand_step_done = HISTORY_PAGE;
        if (j.nand_ord >= j.nisi_end) j.nand_done_flag = 1u;
        return PATCH_OK;
    }
    if (j.nand_walk.done || !j.nand_walk.active) { j.nand_done_flag = 1u; return PATCH_OK; }
    const struct patch_member *m = &j.bundle.members[j.nand_walk.member];
    const struct patch_region *r = m->region;
    uint32_t lpn = (uint32_t)(r->base + j.nand_walk.cursor.record.offset + j.nand_walk.record_pos) / HISTORY_PAGE;
    unsigned mapped = 0;
    j.nand_cur_unit = lpn;
    j.nand_step_done = 0;
    if (nand_ftl_patch_page(lpn, j.page, &mapped)) return PATCH_IO;
    int e = walk_check_preimage_unit(&j.nand_walk, 1, r, (uint64_t)lpn * HISTORY_PAGE, j.page, HISTORY_PAGE);
    if (e) return e;
    uint32_t crc = crc32_fast(UINT32_MAX, j.page, HISTORY_PAGE) ^ UINT32_MAX;
    field("PLUGIN region=", r->id); field(" unit=", lpn); field(" current_crc32=", crc);
    shell_out("\r\n");
    ++j.nand_done;
    j.nand_step_done = HISTORY_PAGE;
    if (j.nand_walk.done) j.nand_done_flag = 1u;
    return PATCH_OK;
}
static int precheck_one_nor_seq(void) {
    struct mixed_store *s = &j.mixed;
    if (j.nor_done_flag) return PATCH_OK;
    if (j.revert) {
        j.nor_ord = next_nor_ordinal(j.nor_ord);
        if (j.nor_ord >= s->root.id.units) { j.nor_done_flag = 1u; return PATCH_OK; }
        struct mixed_entry d;
        int e = mixed_entry_at(s, j.nor_ord, &d);
        if (e) return e;
        const struct patch_region *r = patch_find_region(d.region, s->root.id.firmware);
        if (!r) return PATCH_TARGET;
        uint32_t phys_u = r->base / NOR_UNIT + d.unit;
        j.nor_cur_unit = phys_u;
        j.nor_step_done = 0;
        uint32_t crc = UINT32_MAX;
        int rc = nor_flash_crc_read(phys_u * NOR_UNIT, nor_upload_buffer, NOR_UNIT, &crc);
        if (rc) { if (rc == NOR_CANCEL) j.interrupted = 1; return PATCH_IO; }
        crc ^= UINT32_MAX;
        unsigned already = 0;
        if ((e = mixed_check_restore_unit(s, j.nor_ord, &d, r, nor_upload_buffer, 1u, &already)))
            return e;
        if (already == 1u) stock_skip_mark(j.nor_ord);
        else if (already == 2u) j.torn_needs_scratch = 1u;
        field("PLUGIN region=", d.region); field(" unit=", d.unit); field(" current_crc32=", crc);
        shell_out("\r\n");
        if (already == 2u) emit_torn_unit(d.region, d.unit, j.nor_ord);
        j.nor_ord = next_nor_ordinal(j.nor_ord + 1u);
        ++j.nor_done;
        j.nor_step_done = NOR_UNIT;
        if (j.nor_ord >= s->root.id.units) j.nor_done_flag = 1u;
        return PATCH_OK;
    }
    if (j.nor_walk.done || !j.nor_walk.active) { j.nor_done_flag = 1u; return PATCH_OK; }
    const struct patch_member *m = &j.bundle.members[j.nor_walk.member];
    const struct patch_region *r = m->region;
    uint32_t abs_u = (r->base + (uint32_t)j.nor_walk.cursor.record.offset + j.nor_walk.record_pos) / r->unit;
    uint32_t rel_u = abs_u - r->base / r->unit;
    j.nor_cur_unit = abs_u;
    j.nor_step_done = 0;
    uint32_t crc = UINT32_MAX;
    int rc = nor_flash_crc_read(abs_u * NOR_UNIT, nor_upload_buffer, NOR_UNIT, &crc);
    if (rc) { if (rc == NOR_CANCEL) j.interrupted = 1; return PATCH_IO; }
    crc ^= UINT32_MAX;
    int e = walk_check_preimage_unit(&j.nor_walk, 0, r, (uint64_t)abs_u * NOR_UNIT, nor_upload_buffer, NOR_UNIT);
    if (e) return e;
    field("PLUGIN region=", r->id); field(" unit=", rel_u); field(" current_crc32=", crc);
    shell_out("\r\n");
    ++j.nor_done;
    j.nor_step_done = NOR_UNIT;
    if (j.nor_walk.done) j.nor_done_flag = 1u;
    return PATCH_OK;
}
static int unified_precheck_step(void) {
    if (!j.pass_started) {
        j.pass_started = 1u;
        j.nor_done = j.nand_done = 0;
        j.nor_done_flag = !j.nor_units;
        j.nand_done_flag = !j.nand_units;
        j.nor_result = j.nand_result = PATCH_OK;
        j.nor_phase = j.nand_phase = SAP1_PHASE_PRECHECK;
        j.nor_step_done = j.nand_step_done = 0;
        j.fifo_head = j.fifo_tail = 0;
        j.torn_needs_scratch = 0;
        memset(j.stock_skip, 0, sizeof j.stock_skip);
        if (!j.nor_units && !j.nand_units) return precheck_finish();
        if (j.revert) {
            j.nor_ord = next_nor_ordinal(0);
            j.nand_ord = j.nisi_first;
        } else {
            memset(&j.nor_walk, 0, sizeof j.nor_walk);
            memset(&j.nand_walk, 0, sizeof j.nand_walk);
            int e;
            if ((e = walk_advance_member(&j.nor_walk, 0)) ||
                (e = walk_advance_member(&j.nand_walk, 1))) return e;
#if PATCH_SMP_RING
            if (j.nor_units && j.nand_units) {
                if ((e = nor_feed_init())) return e;
            }
#endif
        }
        (void)patch_parallel_start(SAP1_PHASE_PRECHECK, 1);
        sync_patch_legs();
    }

    if (whiteboard_cancelled()) {
        j.nor_result = j.nand_result = PATCH_CANCELLED;
        patch_parallel_abort_join();
        return PATCH_CANCELLED;
    }

#if PATCH_SMP_RING
    if (j.parallel_active) {
        struct mixed_store *s = &j.mixed;
        struct patch_nor_ring *ring = &patch_ring_state;
        /* 1. Feed up to 4 NOR units into the ring for CPU1 to read+CRC. */
        while ((uint8_t)(j.fifo_head - j.fifo_tail) < PATCH_RING_SLOTS) {
            uint32_t reg = 0, rel = 0, phys = 0, ord = 0;
            if (j.revert) {
                j.nor_ord = next_nor_ordinal(j.nor_ord);
                if (j.nor_ord >= s->root.id.units) break;
                struct mixed_entry d;
                int e = mixed_entry_at(s, j.nor_ord, &d);
                if (e) { j.nor_result = e; patch_parallel_abort_join(); return e; }
                const struct patch_region *r = patch_find_region(d.region, s->root.id.firmware);
                if (!r) { j.nor_result = PATCH_TARGET; patch_parallel_abort_join(); return PATCH_TARGET; }
                reg = d.region; rel = d.unit; phys = r->base / NOR_UNIT + d.unit; ord = j.nor_ord;
                j.nor_ord = next_nor_ordinal(j.nor_ord + 1u);
            } else {
                if (j.nor_feed_done) break;
                int f = nor_feed_next_unit(&reg, &rel, &phys);
                if (f < 0) { j.nor_result = PATCH_IO; patch_parallel_abort_join(); return PATCH_IO; }
                if (!f) break;
            }
            unsigned sidx = j.fifo_head & 3u;
            struct patch_nor_slot *sl = &ring->slots[sidx];
            sl->op = PR_OP_READ_CRC;
            sl->phys_unit = phys;
            sl->region = reg;
            sl->rel_unit = rel;
            sl->ordinal = ord;
            sl->rc = PATCH_OK;
            p_smp_wmb();
            __atomic_store_n(&sl->state, PS_PENDING, __ATOMIC_RELEASE);
            j.slot_fifo[sidx] = (uint8_t)sidx;
            ++j.fifo_head;
            p_smp_sev();
        }
        /* 2. Run a burst of NAND/NISI target pages on CPU0 concurrently. */
        for (unsigned burst = 0; burst < 4u && !j.nand_done_flag; ++burst) {
            if (whiteboard_cancelled()) {
                j.nand_result = PATCH_CANCELLED;
                patch_parallel_abort_join();
                return PATCH_CANCELLED;
            }
            int e = precheck_one_nand();
            if (e) {
                j.nand_result = e;
                patch_parallel_abort_join();
                return e;
            }
            patch_control_point();
        }
#ifdef USB_HOST_TEST
        patch_host_step_nor(ring);
#endif
        /* 3. Drain completed NOR slots in exact FIFO order and check preimage/restore. */
        while (j.fifo_tail != j.fifo_head) {
            unsigned sidx = j.slot_fifo[j.fifo_tail & 3u];
            struct patch_nor_slot *sl = &ring->slots[sidx];
            if (__atomic_load_n(&sl->state, __ATOMIC_ACQUIRE) != PS_DONE) break;
            if (sl->rc != PATCH_OK) {
                int e = sl->rc;
                j.nor_result = e;
                patch_parallel_abort_join();
                return e;
            }
            uint8_t *slot_buf = ring->buf + (size_t)sidx * NOR_UNIT;
            int e;
            unsigned already = 0;
            if (j.revert) {
                struct mixed_entry d;
                if ((e = mixed_entry_at(s, sl->ordinal, &d))) {
                    j.nor_result = e; patch_parallel_abort_join(); return e;
                }
                const struct patch_region *r = patch_find_region(d.region, s->root.id.firmware);
                e = mixed_check_restore_unit(s, sl->ordinal, &d, r, slot_buf, 1u, &already);
                if (!e) {
                    if (already == 1u) stock_skip_mark(sl->ordinal);
                    else if (already == 2u) j.torn_needs_scratch = 1u;
                }
            } else {
                const struct patch_region *r = j.bundle.members[j.nor_walk.member].region;
                e = walk_check_preimage_unit(&j.nor_walk, 0, r, (uint64_t)sl->phys_unit * NOR_UNIT,
                                             slot_buf, NOR_UNIT);
            }
            if (e) {
                j.nor_result = e;
                patch_parallel_abort_join();
                return e;
            }
            field("PLUGIN region=", sl->region); field(" unit=", sl->rel_unit);
            field(" current_crc32=", sl->crc32); shell_out("\r\n");
            if (j.revert && already == 2u) emit_torn_unit(sl->region, sl->rel_unit, sl->ordinal);
            __atomic_store_n(&sl->state, PS_FREE, __ATOMIC_RELEASE);
            ++j.fifo_tail;
            ++j.nor_done;
        }
        int nor_fed_all = j.revert ? (next_nor_ordinal(j.nor_ord) >= s->root.id.units) : j.nor_feed_done;
        if (nor_fed_all && j.fifo_tail == j.fifo_head) j.nor_done_flag = 1u;
        sync_patch_legs();
        if (j.nor_done_flag && j.nand_done_flag)
            return precheck_finish();
        return PATCH_OK;
    }
#endif
    /* Sequential fallback or single-media leg. */
    if (!j.nor_done_flag) {
        int e = precheck_one_nor_seq();
        if (e) { j.nor_result = e; return e; }
    } else if (!j.nand_done_flag) {
        for (unsigned burst = 0; burst < 4u && !j.nand_done_flag; ++burst) {
            int e = precheck_one_nand();
            if (e) { j.nand_result = e; return e; }
        }
    }
    sync_patch_legs();
    if (j.nor_done_flag && j.nand_done_flag)
        return precheck_finish();
    return PATCH_OK;
}

static int unified_begin(void) {
    struct mixed_store *s = &j.mixed;
    int e;
    if (!SAPP_HISTORY_MUTATION || !j.confirmed) return PATCH_UNAVAILABLE;
    if (!j.revert) {
        j.occupied = 1;
        if ((e = mixed_stage(s, &j.bundle, nor_upload_buffer))) return e;
        j.pass_started = 0;
        j.phase = WRITE_PHASE;
        return PATCH_OK;
    }
    if (!s->copies || s->root.phase == HIST_CLEANUP || s->root.phase == HIST_INTENT) {
        if (s->copies && (e = mixed_restore_enter_reverting(s))) return e;
        j.phase = FINALIZE;
        return PATCH_OK;
    }
    /* Resolve any torn inflight unit from SCRATCH BEFORE entering HIST_REVERTING
     * (no unit-level hash check here: Phase 1 verified SCRATCH, Phase 3 verifies readback). */
    j.torn_restored_ord = FIRST_NONE;
    if (s->root.inflight != HISTORY_NONE && j.torn_needs_scratch) {
        uint32_t idx = s->root.inflight;
        struct mixed_entry d;
        if ((e = mixed_entry_at(s, idx, &d))) return e;
        const struct patch_region *r = patch_find_region(d.region, s->root.id.firmware);
        if (!r) return PATCH_TARGET;
        if ((e = mixed_scratch_read(s, nor_upload_buffer, r->unit))) return e;
        if (whiteboard_cancelled()) return PATCH_CANCELLED;
        if (r->id == PATCH_NISI) {
            if (!SAPP_NISI_MUTATION) return PATCH_UNAVAILABLE;
            j.current = d.unit;
            j.nand_touched = 1u;
            whiteboard_writer()->flash.touched = 1u;
            if (nand_nisi_write_batch(d.unit, r->length / r->unit, d.mapping ? nor_upload_buffer : NULL, 1u))
                return PATCH_IO;
        } else {
            uint32_t phys_u = r->base / NOR_UNIT + d.unit;
            j.current = phys_u;
            j.nor_touched = 1u;
            whiteboard_writer()->flash.touched = 1u;
            whiteboard_nor_changed();
            if (nor_flash_erase(phys_u)) return PATCH_IO;
            if (nor_flash_program(phys_u, nor_upload_buffer, NOR_UNIT)) return PATCH_IO;
        }
        j.current = FIRST_NONE;
        j.torn_restored_ord = idx;
        emit_scratch_restore(d.region, d.unit, idx);
    }
    if ((e = mixed_restore_enter_reverting(s))) return e;
    j.pass_started = 0;
    j.phase = WRITE_PHASE;
    return PATCH_OK;
}

/* Phase 2: Write one NAND/NISI target page with ZERO unit-level hash checks.
 * Preserves original stock bytes in j.page2 so a simulated torn write (cut_nisi)
 * can arm SCRATCH cleanly after joining CPU1. */
static int write_one_nand(struct mixed_entry *failed_entry_out, int *failed_out) {
    struct mixed_store *s = &j.mixed;
    *failed_out = 0;
    if (j.nand_done_flag) return PATCH_OK;
    if (j.nand_ord >= j.nisi_end) { j.nand_done_flag = 1u; return PATCH_OK; }
    if (j.revert && (j.nand_ord == j.torn_restored_ord || stock_skip_is(j.nand_ord))) {
        ++j.nand_ord;
        ++j.nand_done;
        whiteboard_writer()->job.done = j.nor_done + j.nand_done;
        if (j.nand_ord >= j.nisi_end) j.nand_done_flag = 1u;
        return PATCH_OK;
    }
    struct mixed_entry d;
    int e = mixed_entry_at(s, j.nand_ord, &d);
    if (e) return e;
    const struct patch_region *r = patch_find_region(d.region, s->root.id.firmware);
    if (!r || !SAPP_NISI_MUTATION) return !r ? PATCH_TARGET : PATCH_UNAVAILABLE;
    uint32_t pages = r->length / HISTORY_PAGE;
    unsigned flush = 1u;
    for (uint32_t k = j.nand_ord + 1u; k < j.nisi_end; ++k) {
        if (!j.revert || (k != j.torn_restored_ord && !stock_skip_is(k))) { flush = 0u; break; }
    }
    j.nand_cur_unit = d.unit;
    j.nand_step_done = 0;
    j.nand_phase = SAP1_PHASE_LWRITE;
    const uint8_t *write_buf = NULL;
    if (j.revert) {
        if (d.mapping) {
            unsigned mapped = 0;
            if (nand_ftl_patch_page(d.unit, j.page2, &mapped)) return PATCH_IO;
            memcpy(j.page, j.page2, HISTORY_PAGE);
            if ((e = mixed_overlay_inverse(s, &d, j.page, HISTORY_PAGE))) return e;
            memcpy(j.page2, j.page, HISTORY_PAGE); /* Stock image for SCRATCH if write fails */
            write_buf = j.page;
        } else {
            memset(j.page2, 0, HISTORY_PAGE);
            write_buf = NULL;
        }
    } else {
        const struct patch_member *m = member_for_region(PATCH_NISI);
        if (!m) return PATCH_TARGET;
        unsigned mapped = 0;
        if (nand_ftl_patch_page(d.unit, j.page2, &mapped)) return PATCH_IO;
        memcpy(j.page, j.page2, HISTORY_PAGE);
        if ((e = mixed_overlay_forward(m, &d, j.page))) return e;
        write_buf = j.page;
    }
    j.nand_touched = 1u;
    whiteboard_writer()->flash.touched = 1u;
    int rc = nand_nisi_write_batch(d.unit, pages, write_buf, flush);
    if (rc) {
        *failed_entry_out = d;
        *failed_out = 1;
        j.nand_failures++;
        j.nand_media_error = rc;
        return PATCH_IO;
    }
    ++j.nand_ord;
    ++j.nand_done;
    j.nand_step_done = HISTORY_PAGE;
    whiteboard_writer()->job.done = j.nor_done + j.nand_done;
    if (j.nand_ord >= j.nisi_end) j.nand_done_flag = 1u;
    return PATCH_OK;
}

/* Phase 2: Sequential NOR unit write — ZERO unit-level hash checks! */
static int write_one_nor_seq(void) {
    struct mixed_store *s = &j.mixed;
    j.nor_ord = next_nor_ordinal(j.nor_ord);
    if (j.nor_ord >= s->root.id.units) { j.nor_done_flag = 1u; return PATCH_OK; }
    if (j.revert && (j.nor_ord == j.torn_restored_ord || stock_skip_is(j.nor_ord))) {
        j.nor_ord = next_nor_ordinal(j.nor_ord + 1u);
        ++j.nor_done;
        whiteboard_writer()->job.done = j.nor_done + j.nand_done;
        if (j.nor_ord >= s->root.id.units) j.nor_done_flag = 1u;
        return PATCH_OK;
    }
    struct mixed_entry d;
    int e = mixed_entry_at(s, j.nor_ord, &d);
    if (e) return e;
    const struct patch_region *r = patch_find_region(d.region, s->root.id.firmware);
    if (!r) return PATCH_TARGET;
    uint32_t phys_u = r->base / NOR_UNIT + d.unit;
    j.nor_cur_unit = phys_u;
    j.nor_phase = SAP1_PHASE_WRITE;
    j.nor_step_done = 0;
    sync_patch_legs();
    /* Raw read of live unit for overlay (NO CRC, NO SHA-256). */
    int rc = nor_flash_read(phys_u * NOR_UNIT, nor_upload_buffer, NOR_UNIT);
    if (rc) { if (rc == NOR_CANCEL) j.interrupted = 1; return PATCH_IO; }
    if (j.revert) {
        if ((e = mixed_overlay_inverse(s, &d, nor_upload_buffer, NOR_UNIT))) return e;
        if ((e = mixed_arm_nohash(s, j.nor_ord, nor_upload_buffer, NOR_UNIT, d.stock))) return e;
    } else {
        if ((e = mixed_arm_nohash(s, j.nor_ord, nor_upload_buffer, NOR_UNIT, d.stock))) return e;
        const struct patch_member *m = member_for_region(d.region);
        if (!m) return PATCH_TARGET;
        if ((e = mixed_overlay_forward(m, &d, nor_upload_buffer))) return e;
    }
    if (whiteboard_cancelled()) return PATCH_CANCELLED;
    j.current = phys_u;
    j.nor_touched = 1u;
    whiteboard_writer()->flash.touched = 1u;
    j.nor_phase = SAP1_PHASE_ERASE;
    j.nor_step_done = 0;
    sync_patch_legs();
    if ((rc = nor_flash_erase(phys_u))) {
        j.nor_failures++; j.nor_media_error = rc;
        return PATCH_IO;
    }
    j.nor_phase = SAP1_PHASE_PROGRAM;
    j.nor_step_done = 0;
    sync_patch_legs();
    if ((rc = nor_flash_program(phys_u, nor_upload_buffer, NOR_UNIT))) {
        j.nor_failures++; j.nor_media_error = rc;
        return PATCH_IO;
    }
    j.current = FIRST_NONE;
    j.last_verified = d.unit;
    j.nor_step_done = NOR_UNIT;
    if (whiteboard_cancelled()) {
        if ((e = mixed_commit_unit(s, j.nor_ord, d.region, d.unit, 1))) return e;
        return PATCH_CANCELLED;
    }
    ++j.nor_done;
    uint32_t prog = j.nor_done + j.nand_done;
    s->root.last_tag.region = d.region;
    s->root.last_tag.unit = d.unit;
    s->root.last = j.nor_ord;
    if (prog > s->root.done && prog <= s->root.id.units) s->root.done = prog;
    j.nor_ord = next_nor_ordinal(j.nor_ord + 1u);
    whiteboard_writer()->job.done = prog;
    if (j.nor_ord >= s->root.id.units) j.nor_done_flag = 1u;
    return PATCH_OK;
}

static int unified_write_step(void) {
    struct mixed_store *s = &j.mixed;
    if (!j.pass_started) {
        j.pass_started = 1u;
        j.nor_done = j.nand_done = 0;
        j.nor_ord = next_nor_ordinal(0);
        j.nand_ord = j.nisi_first;
        j.nor_done_flag = !j.nor_units;
        j.nand_done_flag = !j.nand_units;
        j.nor_wstate = NW_IDLE;
        j.nor_result = j.nand_result = PATCH_OK;
        j.nor_media_error = j.nand_media_error = 0;
        j.nor_phase = SAP1_PHASE_WRITE;
        j.nand_phase = SAP1_PHASE_LWRITE;
        j.nor_step_done = j.nand_step_done = 0;
        /* bind_cancel = 0: unit-boundary cancellation on NOR write. */
        (void)patch_parallel_start(SAP1_PHASE_WRITE, 0);
        sync_patch_legs();
    }

#if PATCH_SMP_RING
    if (j.parallel_active) {
        struct patch_nor_ring *ring = &patch_ring_state;
        struct patch_nor_slot *sl = &ring->slots[0];
        uint8_t *slot_buf = ring->buf;
        int cancelled = whiteboard_cancelled();
        if (cancelled) __atomic_store_n(&ring->cancel, 1u, __ATOMIC_RELEASE);

        /* 1. Advance NOR leg state machine (slot 0 -> CPU1). */
        if (!j.nor_done_flag && !cancelled) {
            if (j.nor_wstate == NW_IDLE) {
                j.nor_ord = next_nor_ordinal(j.nor_ord);
                while (j.revert && j.nor_ord < s->root.id.units &&
                       (j.nor_ord == j.torn_restored_ord || stock_skip_is(j.nor_ord))) {
                    j.nor_ord = next_nor_ordinal(j.nor_ord + 1u);
                    ++j.nor_done;
                    whiteboard_writer()->job.done = j.nor_done + j.nand_done;
                }
                if (j.nor_ord >= s->root.id.units) {
                    j.nor_done_flag = 1u;
                } else {
                    int e = mixed_entry_at(s, j.nor_ord, &j.nor_cur_entry);
                    if (e) { j.nor_result = e; patch_parallel_abort_join(); return e; }
                    const struct patch_region *r = patch_find_region(j.nor_cur_entry.region, s->root.id.firmware);
                    if (!r) { j.nor_result = PATCH_TARGET; patch_parallel_abort_join(); return PATCH_TARGET; }
                    sl->op = PR_OP_READ_RAW;
                    sl->phys_unit = r->base / NOR_UNIT + j.nor_cur_entry.unit;
                    sl->region = j.nor_cur_entry.region;
                    sl->rel_unit = j.nor_cur_entry.unit;
                    sl->ordinal = j.nor_ord;
                    sl->rc = PATCH_OK;
                    p_smp_wmb();
                    __atomic_store_n(&sl->state, PS_PENDING, __ATOMIC_RELEASE);
                    p_smp_sev();
                    j.nor_wstate = NW_READING;
                }
            }
        }
        /* 2. Run NAND/NISI writes concurrently on CPU0 while CPU1 reads/erases/programs NOR! */
        if (!j.nand_done_flag && !cancelled) {
            for (unsigned burst = 0; burst < 4u && !j.nand_done_flag; ++burst) {
                if (whiteboard_cancelled()) { cancelled = 1; break; }
                struct mixed_entry failed_d;
                int nisi_failed = 0;
                int e = write_one_nand(&failed_d, &nisi_failed);
                if (e) {
                    j.nand_result = e;
                    /* Wait for CPU1's in-flight NOR unit to finish cleanly before arming SCRATCH. */
                    __atomic_store_n(&ring->cancel, 1u, __ATOMIC_RELEASE);
                    patch_parallel_stop_join();
                    if (j.nor_wstate == NW_WRITING && sl->state == PS_DONE && sl->rc == PATCH_OK) {
                        j.current = FIRST_NONE;
                        (void)mixed_commit_unit(s, j.nor_ord, j.nor_cur_entry.region, j.nor_cur_entry.unit, 1);
                        ++j.nor_done;
                        j.nor_wstate = NW_IDLE;
                    }
                    if (nisi_failed) {
                        /* Arm SCRATCH with original stock NISI page so reboot+revert recovers cleanly. */
                        (void)mixed_arm_nohash(s, j.nand_ord, j.page2, HISTORY_PAGE, failed_d.stock);
                        j.current = failed_d.unit;
                    }
                    return e;
                }
                patch_control_point();
            }
        }
#ifdef USB_HOST_TEST
        patch_host_step_nor(ring);
#endif
        /* 3. Check NOR slot 0 completion from CPU1. */
        if (j.nor_wstate != NW_IDLE && __atomic_load_n(&sl->state, __ATOMIC_ACQUIRE) == PS_DONE) {
            int sl_rc = sl->rc;
            __atomic_store_n(&sl->state, PS_FREE, __ATOMIC_RELEASE);
            if (j.nor_wstate == NW_READING) {
                if (sl_rc != PATCH_OK) {
                    j.nor_result = sl_rc;
                    patch_parallel_abort_join();
                    return sl_rc;
                }
                int e;
                if (j.revert) {
                    e = mixed_overlay_inverse(s, &j.nor_cur_entry, slot_buf, NOR_UNIT);
                    if (!e) e = mixed_arm_nohash(s, j.nor_ord, slot_buf, NOR_UNIT, j.nor_cur_entry.stock);
                } else {
                    e = mixed_arm_nohash(s, j.nor_ord, slot_buf, NOR_UNIT, j.nor_cur_entry.stock);
                    if (!e) {
                        const struct patch_member *m = member_for_region(j.nor_cur_entry.region);
                        e = m ? mixed_overlay_forward(m, &j.nor_cur_entry, slot_buf) : PATCH_TARGET;
                    }
                }
                if (e) { j.nor_result = e; patch_parallel_abort_join(); return e; }
                if (whiteboard_cancelled()) {
                    j.nor_result = PATCH_CANCELLED;
                    patch_parallel_abort_join();
                    return PATCH_CANCELLED;
                }
                j.current = sl->phys_unit;
                j.nor_touched = 1u;
                whiteboard_writer()->flash.touched = 1u;
                sl->op = PR_OP_WRITE;
                sl->rc = PATCH_OK;
                p_smp_wmb();
                __atomic_store_n(&sl->state, PS_PENDING, __ATOMIC_RELEASE);
                p_smp_sev();
                j.nor_wstate = NW_WRITING;
            } else if (j.nor_wstate == NW_WRITING) {
                j.nor_wstate = NW_IDLE;
                if (sl_rc != PATCH_OK) {
                    j.nor_result = sl_rc;
                    patch_parallel_abort_join();
                    return sl_rc;
                }
                j.current = FIRST_NONE;
                j.last_verified = j.nor_cur_entry.unit;
                ++j.nor_done;
                uint32_t prog = j.nor_done + j.nand_done;
                if (whiteboard_cancelled()) {
                    int e = mixed_commit_unit(s, j.nor_ord, j.nor_cur_entry.region, j.nor_cur_entry.unit, 1);
                    if (e) { j.nor_result = e; patch_parallel_abort_join(); return e; }
                } else {
                    s->root.last_tag.region = j.nor_cur_entry.region;
                    s->root.last_tag.unit = j.nor_cur_entry.unit;
                    s->root.last = j.nor_ord;
                    if (prog > s->root.done && prog <= s->root.id.units) s->root.done = prog;
                }
                j.nor_ord = next_nor_ordinal(j.nor_ord + 1u);
                whiteboard_writer()->job.done = prog;
                if (j.nor_ord >= s->root.id.units) j.nor_done_flag = 1u;
            }
        }
        if (whiteboard_cancelled() && j.nor_wstate == NW_IDLE) {
            j.nor_result = j.nand_result = PATCH_CANCELLED;
            patch_parallel_abort_join();
            return PATCH_CANCELLED;
        }
        sync_patch_legs();
        if (j.nor_done_flag && j.nand_done_flag && j.nor_wstate == NW_IDLE) {
            patch_parallel_stop_join();
            j.pass_started = 0;
            j.phase = VERIFY_PHASE;
        }
        return PATCH_OK;
    }
#endif
    /* Sequential fallback or single-media leg. */
    if (whiteboard_cancelled()) {
        j.nor_result = j.nand_result = PATCH_CANCELLED;
        return PATCH_CANCELLED;
    }
    if (!j.nor_done_flag) {
        int e = write_one_nor_seq();
        if (e) { j.nor_result = e; return e; }
    } else if (!j.nand_done_flag) {
        for (unsigned burst = 0; burst < 4u && !j.nand_done_flag; ++burst) {
            if (whiteboard_cancelled()) { j.nand_result = PATCH_CANCELLED; return PATCH_CANCELLED; }
            struct mixed_entry failed_d;
            int nisi_failed = 0;
            int e = write_one_nand(&failed_d, &nisi_failed);
            if (e) {
                j.nand_result = e;
                if (nisi_failed) {
                    (void)mixed_arm_nohash(s, j.nand_ord, j.page2, HISTORY_PAGE, failed_d.stock);
                    j.current = failed_d.unit;
                }
                return e;
            }
        }
    }
    sync_patch_legs();
    if (j.nor_done_flag && j.nand_done_flag) {
        j.pass_started = 0;
        j.phase = VERIFY_PHASE;
    }
    return PATCH_OK;
}

/* Phase 3: Grouped Post-Write Verification Pass (parallel NOR + NAND). */
static int verify_one_nand(void) {
    struct mixed_store *s = &j.mixed;
    if (j.nand_done_flag) return PATCH_OK;
    if (j.nand_ord >= j.nisi_end) { j.nand_done_flag = 1u; return PATCH_OK; }
    struct mixed_entry d;
    int e = mixed_entry_at(s, j.nand_ord, &d);
    if (e) return e;
    unsigned mapped = 0;
    j.nand_cur_unit = d.unit;
    j.nand_step_done = 0;
    int read_err = nand_ftl_patch_page(d.unit, j.page, &mapped) != 0;
    uint8_t actual[32];
    if (!read_err) patch_digest(j.page, HISTORY_PAGE, actual);
    unsigned want_mapped = j.revert ? d.mapping : 1u;
    const uint8_t *want_sha = j.revert ? d.stock : d.result;
    int ok = !read_err && mapped == want_mapped && !memcmp(actual, want_sha, 32);
    emit_verify_unit(PATCH_NISI, d.unit, ok);
    if (!ok) {
        record_verify_fail(PATCH_NISI, d.unit);
        ++j.nand_failures;
    } else {
        j.last_verified = d.unit;
    }
    ++j.nand_ord;
    ++j.nand_done;
    j.nand_step_done = HISTORY_PAGE;
    if (j.nand_ord >= j.nisi_end) j.nand_done_flag = 1u;
    return PATCH_OK;
}

static int verify_one_nor_seq(void) {
    struct mixed_store *s = &j.mixed;
    j.nor_ord = next_nor_ordinal(j.nor_ord);
    if (j.nor_ord >= s->root.id.units) { j.nor_done_flag = 1u; return PATCH_OK; }
    struct mixed_entry d;
    int e = mixed_entry_at(s, j.nor_ord, &d);
    if (e) return e;
    const struct patch_region *r = patch_find_region(d.region, s->root.id.firmware);
    if (!r) return PATCH_TARGET;
    uint32_t phys_u = r->base / NOR_UNIT + d.unit;
    j.nor_cur_unit = phys_u;
    j.nor_step_done = 0;
    int rc = nor_flash_read(phys_u * NOR_UNIT, nor_upload_buffer, NOR_UNIT);
    if (rc == NOR_CANCEL) { j.interrupted = 1; return PATCH_CANCELLED; }
    uint8_t actual[32];
    if (!rc) patch_digest(nor_upload_buffer, NOR_UNIT, actual);
    const uint8_t *want_sha = j.revert ? d.stock : d.result;
    int ok = !rc && !memcmp(actual, want_sha, 32);
    emit_verify_unit(d.region, d.unit, ok);
    if (!ok) {
        record_verify_fail(d.region, d.unit);
        ++j.nor_failures;
    } else {
        j.last_verified = d.unit;
    }
    j.nor_ord = next_nor_ordinal(j.nor_ord + 1u);
    ++j.nor_done;
    j.nor_step_done = NOR_UNIT;
    if (j.nor_ord >= s->root.id.units) j.nor_done_flag = 1u;
    return PATCH_OK;
}

static int verify_finish(void) {
    struct mixed_store *s = &j.mixed;
    patch_parallel_stop_join();
    if (j.verify_fail_count) return PATCH_VERIFY;
    int e = j.revert ? mixed_finalize_revert(s) : mixed_finalize_apply(s);
    if (e) return e;
    j.phase = FINALIZE;
    return PATCH_OK;
}

static int unified_verify_step(void) {
    if (!j.pass_started) {
        j.pass_started = 1u;
        j.nor_done = j.nand_done = 0;
        j.nor_ord = next_nor_ordinal(0);
        j.nand_ord = j.nisi_first;
        j.nor_done_flag = !j.nor_units;
        j.nand_done_flag = !j.nand_units;
        j.nor_phase = j.nand_phase = SAP1_PHASE_VERIFY;
        j.nor_step_done = j.nand_step_done = 0;
        j.fifo_head = j.fifo_tail = 0;
        j.torn_needs_scratch = 0;
        j.verify_fail_count = 0;
        (void)patch_parallel_start(SAP1_PHASE_VERIFY, 1);
        sync_patch_legs();
    }
    if (whiteboard_cancelled()) {
        j.nor_result = j.nand_result = PATCH_CANCELLED;
        patch_parallel_abort_join();
        return PATCH_CANCELLED;
    }
#if PATCH_SMP_RING
    if (j.parallel_active) {
        struct mixed_store *s = &j.mixed;
        struct patch_nor_ring *ring = &patch_ring_state;
        while ((uint8_t)(j.fifo_head - j.fifo_tail) < PATCH_RING_SLOTS) {
            j.nor_ord = next_nor_ordinal(j.nor_ord);
            if (j.nor_ord >= s->root.id.units) break;
            struct mixed_entry d;
            int e = mixed_entry_at(s, j.nor_ord, &d);
            if (e) { j.nor_result = e; patch_parallel_abort_join(); return e; }
            const struct patch_region *r = patch_find_region(d.region, s->root.id.firmware);
            if (!r) { j.nor_result = PATCH_TARGET; patch_parallel_abort_join(); return PATCH_TARGET; }
            unsigned sidx = j.fifo_head & 3u;
            struct patch_nor_slot *sl = &ring->slots[sidx];
            sl->op = PR_OP_VERIFY_SHA;
            sl->phys_unit = r->base / NOR_UNIT + d.unit;
            sl->region = d.region;
            sl->rel_unit = d.unit;
            sl->ordinal = j.nor_ord;
            sl->rc = PATCH_OK;
            sl->verify_ok = 0;
            memcpy(sl->expected_sha, j.revert ? d.stock : d.result, 32);
            p_smp_wmb();
            __atomic_store_n(&sl->state, PS_PENDING, __ATOMIC_RELEASE);
            j.slot_fifo[sidx] = (uint8_t)sidx;
            ++j.fifo_head;
            j.nor_ord = next_nor_ordinal(j.nor_ord + 1u);
            p_smp_sev();
        }
        for (unsigned burst = 0; burst < 4u && !j.nand_done_flag; ++burst) {
            if (whiteboard_cancelled()) {
                j.nand_result = PATCH_CANCELLED;
                patch_parallel_abort_join();
                return PATCH_CANCELLED;
            }
            int e = verify_one_nand();
            if (e) { j.nand_result = e; patch_parallel_abort_join(); return e; }
            patch_control_point();
        }
#ifdef USB_HOST_TEST
        patch_host_step_nor(ring);
#endif
        while (j.fifo_tail != j.fifo_head) {
            unsigned sidx = j.slot_fifo[j.fifo_tail & 3u];
            struct patch_nor_slot *sl = &ring->slots[sidx];
            if (__atomic_load_n(&sl->state, __ATOMIC_ACQUIRE) != PS_DONE) break;
            if (sl->rc == PATCH_CANCELLED) {
                j.nor_result = PATCH_CANCELLED;
                patch_parallel_abort_join();
                return PATCH_CANCELLED;
            }
            int ok = (sl->rc == PATCH_OK && sl->verify_ok);
            emit_verify_unit(sl->region, sl->rel_unit, ok);
            if (!ok) {
                record_verify_fail(sl->region, sl->rel_unit);
                ++j.nor_failures;
            } else {
                j.last_verified = sl->rel_unit;
            }
            __atomic_store_n(&sl->state, PS_FREE, __ATOMIC_RELEASE);
            ++j.fifo_tail;
            ++j.nor_done;
        }
        if (next_nor_ordinal(j.nor_ord) >= s->root.id.units && j.fifo_tail == j.fifo_head)
            j.nor_done_flag = 1u;
        sync_patch_legs();
        if (j.nor_done_flag && j.nand_done_flag)
            return verify_finish();
        return PATCH_OK;
    }
#endif
    if (!j.nor_done_flag) {
        int e = verify_one_nor_seq();
        if (e) { j.nor_result = e; return e; }
    } else if (!j.nand_done_flag) {
        for (unsigned burst = 0; burst < 4u && !j.nand_done_flag; ++burst) {
            int e = verify_one_nand();
            if (e) { j.nand_result = e; return e; }
        }
    }
    sync_patch_legs();
    if (j.nor_done_flag && j.nand_done_flag)
        return verify_finish();
    return PATCH_OK;
}
static int unified_finish(void) {
    struct mixed_store *s=&j.mixed;
    if (j.revert) {
        int e=s->copies ? mixed_cleanup(s) : PATCH_OK;
        if (e) return e;
        s->uncertain=1;
        uint32_t mapped=nand_history_mapped();
        if (mapped==UINT32_MAX) return PATCH_IO;
        if (mapped) { archive_state(WB_ORPHAN,0); return PATCH_STATE; }
        s->uncertain=0;
        archive_state(WB_EMPTY,0);
        /* Empty describes the archive. Keep the just-completed job's progress. */
        struct patch_whiteboard *w=&whiteboard_writer()->job;
        w->done=s->root.done; w->total=s->root.id.units;
        if (s->root.last!=HISTORY_NONE) {
            w->last_verified.region=s->root.last_tag.region;
            w->last_verified.unit=s->root.last_tag.unit;
        }
    }
    finish(PATCH_OK); return PATCH_OK;
}

#if PAYLOAD_SAP1 || PAYLOAD_FLASH_FILE
static int history_purge_all(uint32_t *discarded_out) {
    if (!SAPP_HISTORY_MUTATION) return PATCH_UNAVAILABLE;
    if (nand_ftl_patch_open(HISTORY_END)) return PATCH_IO;
    uint32_t total = 0, last_nonroot = UINT32_MAX;
    unsigned root_a = 0, root_b = 0;
    for (uint32_t lpn = HISTORY_FIRST; lpn < HISTORY_END; ++lpn) {
        if (!(lpn & 511u)) {
            patch_control_point();
            if (whiteboard_cancelled()) return PATCH_CANCELLED;
        }
        unsigned mapped = 0;
        if (nand_history_read(NULL, lpn, NULL, &mapped)) return PATCH_IO;
        if (!mapped) continue;
        ++total;
        if (lpn == HISTORY_FIRST) root_a = 1u;
        else if (lpn == HISTORY_END - 1u) root_b = 1u;
        else last_nonroot = lpn;
    }
    if (discarded_out) *discarded_out = total;
    struct patch_whiteboard *wb = &whiteboard_writer()->job;
    wb->step_done = 0;
    wb->step_total = total;
    if (!total) {
        archive_state(WB_EMPTY, 0);
        return PATCH_OK;
    }
    unsigned did_defer = 0;
    if (last_nonroot != UINT32_MAX) {
        for (uint32_t lpn = HISTORY_FIRST + 1u; lpn <= last_nonroot; ++lpn) {
            if (!(lpn & 511u)) patch_control_point();
            if (whiteboard_cancelled()) {
                if (did_defer) (void)nand_history_mount(NULL);
                return PATCH_CANCELLED;
            }
            unsigned mapped = 0;
            if (nand_history_read(NULL, lpn, NULL, &mapped)) {
                if (did_defer) (void)nand_history_mount(NULL);
                return PATCH_IO;
            }
            if (!mapped) continue;
            unsigned flush = (lpn == last_nonroot) ? 1u : 0u;
            if (nand_history_write_batch(NULL, lpn, NULL, flush)) {
                if (did_defer) (void)nand_history_mount(NULL);
                return PATCH_IO;
            }
            ++wb->step_done;
            did_defer = !flush;
        }
    }
    if (whiteboard_cancelled()) return PATCH_CANCELLED;
    if (root_b) {
        if (nand_history_write(NULL, HISTORY_END - 1u, NULL)) return PATCH_IO;
        ++wb->step_done;
    }
    if (root_a) {
        if (nand_history_write(NULL, HISTORY_FIRST, NULL)) return PATCH_IO;
        ++wb->step_done;
    }
    uint32_t rem = nand_history_mapped();
    if (rem == UINT32_MAX) return PATCH_IO;
    if (rem) { archive_state(WB_ORPHAN, 0); return PATCH_STATE; }
    archive_state(WB_EMPTY, 0);
    return PATCH_OK;
}
#endif
#endif

void patch_job_progress(void) { patch_job_query(whiteboard_get()->job.durable_direction,0); }

static const char *const archive_names[]={"unknown","none","present","degraded","legacy","orphaned"};
static const char *const phases[]={"unknown","INTENT","PREPARED","ACTIVE","REVERTING","CLEANUP"};
#if PAYLOAD_SAP1
unsigned patch_job_start_history(void) {
#ifdef PAYLOAD_MILESTONE_N
    if (!whiteboard_mount_unavailable()) {
        memset(&j,0,sizeof j);
        j.check=PATCH_STATUS;
        j.phase=REPORT_HISTORY;
        j.member=j.current=j.last_verified=FIRST_NONE;
        job_active=1;
        whiteboard_begin(SAP1_OP_HISTORY,cdc_generation());
        whiteboard_writer()->job.activity=WB_DISCOVERY;
        return SAP1_ASYNC;
    }
#endif
    shell_out("HISTORY state=unavailable revertable=no\r\n");
    return SAP1_UNAVAILABLE;
}
unsigned patch_job_start_history_purge(void) {
#ifdef PAYLOAD_MILESTONE_N
    if (SAPP_HISTORY_MUTATION && !whiteboard_mount_unavailable()) {
        memset(&j,0,sizeof j);
        j.check=PATCH_INSTALL;
        j.confirmed=1;
        j.phase=PURGE_HISTORY;
        j.member=j.current=j.last_verified=FIRST_NONE;
        job_active=1;
        whiteboard_begin(SAP1_OP_HISTORY,cdc_generation());
        whiteboard_writer()->job.activity=WB_CLEANUP;
        return SAP1_ASYNC;
    }
#endif
    shell_out("HISTORY state=unavailable\r\n");
    return SAP1_UNAVAILABLE;
}
#endif
#if PAYLOAD_SAP1 && defined(PAYLOAD_MILESTONE_N)
static void history_tag(const char *label,unsigned ordinal,unsigned region,unsigned unit) {
    shell_out(label);
    if (ordinal==HISTORY_NONE) shell_out("none");
    else { shell_hex8(region); shell_out("/"); shell_hex8(unit); }
}
/* Read the two published roots once. Emit one row per worker turn so status,
 * cancellation and short CDC writes use the normal foreground schedule. */
static void history_step(void) {
    const struct mixed_root *r=&j.mixed.root;
    int e=PATCH_OK;
    if (j.member==FIRST_NONE) {
        e=discover_archive();
        unsigned state=whiteboard_get()->job.archive;
        shell_out("HISTORY state=");
        if (e || state==WB_ORPHAN) {
            if (!e) e=PATCH_STATE;
            shell_out(e==PATCH_STATE ? "orphaned" : "unavailable");
            shell_out(" revertable=no\r\n");
        } else if (state==WB_EMPTY) {
            shell_out("empty entry_count=00000000 last_tag=none pending_tag=none revertable=no\r\n");
        } else if (state==WB_LEGACY) {
            shell_out("legacy"); field(" history_version=",j.mixed.legacy.version);
            shell_out(" revertable=no\r\n");
        } else {
            shell_out(archive_names[state]); shell_out(" name=\""); shell_out(r->id.name); shell_out("\"");
            shell_out(" vendor=\""); shell_out(r->id.vendor); shell_out("\"");
            shell_out(" model=\""); shell_out(r->id.model_name); shell_out("\"");
            field(" firmware=",r->id.firmware); field(" format=",r->id.format);
            field(" members=",r->id.members); field(" entry_count=",r->id.units);
            shell_out(" phase="); shell_out(phases[r->phase]);
            history_tag(" last_tag=",r->last,r->last_tag.region,r->last_tag.unit);
            history_tag(" pending_tag=",r->inflight,r->pending_tag.region,r->pending_tag.unit);
            shell_out(bundle_revert_supported(r) ? " revertable=yes\r\n" : " revertable=no\r\n");
            j.member=0;
            return;
        }
    } else {
        const struct mixed_manifest *m=&r->members[j.member];
        unsigned first=j.unit_index, end=first+m->units;
        /* In PREPARED, done is also the ordinal of the one possible torn
         * unit. In REVERTING, ordinals below done are already restored. */
        unsigned touched=r->done+(r->inflight!=HISTORY_NONE);
        int outstanding=r->phase==HIST_ACTIVE ||
            (r->phase==HIST_REVERTING && r->done<end) ||
            (r->phase==HIST_PREPARED && (first<touched || (r->inflight!=HISTORY_NONE && r->inflight>=first && r->inflight<end)));
        field("MEMBER index=",j.member); field(" region=",m->region); field(" units=",m->units);
        shell_out(" stock_sha256="); print_digest(m->stock);
        shell_out(" result_sha256="); print_digest(m->result);
        shell_out(m->units && outstanding && bundle_revert_supported(r) ? " revertable=yes\r\n" : " revertable=no\r\n");
        j.unit_index=end;
        if (++j.member<r->id.members) return;
    }
    whiteboard_end(e==PATCH_CANCELLED ? WB_CANCELLED : e ? WB_ERROR : WB_SUCCESS,e);
    j.phase=OFF;
    job_active=0;
}
static void history_purge_step(void) {
    uint32_t discarded=0;
    int e=history_purge_all(&discarded);
    if (!e) {
        shell_out("HISTORY state=empty purged=1");
        field(" discarded=",discarded);
        shell_out("\r\n");
    } else {
        shell_out("ERR HISTORY purge error=");
        shell_out(patch_error_name(e));
        shell_out("\r\n");
    }
    whiteboard_end(e==PATCH_CANCELLED ? WB_CANCELLED : e ? WB_ERROR : WB_SUCCESS,e);
    j.phase=OFF;
    job_active=0;
}
#endif
void flash_job_query(void) {
    const struct patch_whiteboard *b=&whiteboard_get()->job;
    if (b->operation!=SAP1_OP_FLASH) { shell_out("STATUS flash=idle\r\n"); return; }
    shell_out("STATUS flash=");
#if PAYLOAD_FLASH_SCRATCH_TRIAL || PAYLOAD_FLASH_FILE
    const struct published_whiteboard *w=whiteboard_get();
    if (w->flash.kind) {
        static const char *const phases[]={"preimage","erase","scan","blank","program","compare","lwrite","lread"};
        const char *state=b->activity==WB_CONSENT ? "consent" : b->activity==WB_RECHECK ? "recheck" :
                          b->activity==WB_STOPPING ? "stopping" :
                          b->activity==WB_VERIFY && !w->flash.phase ? "package_verify" :
                          b->activity ? (w->flash.phase<8 ? phases[w->flash.phase] : "unknown") : b->result==WB_SUCCESS ? "complete" :
                          b->result==WB_CANCELLED ? "cancelled" : "failed";
        shell_out(state);
        shell_out(w->flash.kind==2 ? " scratch=LI" : w->flash.kind==1 ? " scratch=EG" :
                  w->flash.kind==3 ? " file=EG" : w->flash.kind==4 ? " file=LI" : " file=BOTH");
        field(" target=",w->flash.unit); field(" attempt=",w->flash.attempt);
        field(" failures=",w->flash.failures); field(" verified=",w->flash.verified);
        field(" changed_possible=",w->flash.touched);
#if PAYLOAD_FLASH_FILE
        if (w->flash.kind==5 && w->flash_legs.active) {
            field(" li_done=",w->flash_legs.li.units_done);
            field(" li_total=",w->flash_legs.li.units_total);
            field(" li_failures=",w->flash_legs.li.failures);
            field(" eg_done=",w->flash_legs.eg.units_done);
            field(" eg_total=",w->flash_legs.eg.units_total);
            field(" eg_failures=",w->flash_legs.eg.failures);
        }
#endif
    } else
#endif
    shell_out(b->activity ? "verifying" : b->result==WB_SUCCESS ? "verified" :
              b->result==WB_CANCELLED ? "cancelled" : "failed");
    field(" job=",b->job_serial); field(" bytes_done=",b->step_done);
    field(" bytes_total=",b->step_total); field(" error=",(uint32_t)b->error);
    shell_out("\r\n");
}
void patch_job_query(unsigned revert,unsigned metadata) {
    const struct published_whiteboard *w=whiteboard_get();
    const struct patch_whiteboard *b=&w->job;
    if (!revert && !metadata && b->operation==SAP1_OP_FLASH) { flash_job_query(); return; }
    const char *phase=phases[b->durable_phase<=5 ? b->durable_phase : 0];
    if (metadata) {
        shell_out("HISTORY history="); shell_out(archive_names[b->archive<=5 ? b->archive : 0]);
        if (b->archive==WB_PRESENT || b->archive==WB_DEGRADED || b->archive==WB_LEGACY) {
            shell_out(" name=\""); shell_out(b->name[0]?b->name:"unknown"); shell_out("\" sha256=");
            if(b->name[0]) print_digest(b->forward_sha256); else shell_out("unknown");
            field(" history_version=",b->root_version); field(" file_version=",b->file_version);
            field(" model=",b->model); field(" firmware=",b->firmware);
            shell_out(" applied_generation=");
            if (b->applied_generation) { shell_hex8(b->applied_generation>>32); shell_hex8(b->applied_generation); }
            else shell_out("unknown");
            shell_out(" applied_utc=");
            if (b->applied_utc) { shell_hex8(b->applied_utc>>32); shell_hex8(b->applied_utc); }
            else shell_out("unknown");
            field(" verified_copies=",b->verified_copies);
            shell_out(" generation="); shell_hex8(b->root_generation>>32); shell_hex8(b->root_generation);
            if (b->member_count) {
                unsigned nor=0,nand=0;
                for(unsigned i=0;i<b->member_count;++i) {
                    if (b->member[i].region==PATCH_NISI) nand+=b->member[i].units;
                    else nor+=b->member[i].units;
                }
                field(" nor_units=",nor); field(" nand_lpns=",nand);
            }
            shell_out(" phase="); shell_out(phase);
        }
        shell_out("\r\n");
        for(unsigned k=0;k<b->member_count;k++) {
            field("HISTORY region=",b->member[k].region); field(" units=",b->member[k].units); shell_out("\r\n");
        }
        return;
    }
    if(b->activity==WB_CONSENT) phase="awaiting_confirm";
    else if(!b->durable_phase) phase=b->activity ? "validating" : b->archive==WB_ORPHAN ? "orphaned" : b->archive==WB_EMPTY ? (revert && b->operation==0x16 && b->result==WB_SUCCESS ? "completed" : "stock") : "unknown";
    shell_out(revert ? "STATUS operation=revert phase=" : "STATUS operation=plugin phase="); shell_out(phase);
    field(" job=",b->job_serial);field(" activity=",b->activity);field(" units_done=",b->done);
    if(b->total==UINT32_MAX) shell_out(" units_total=unknown"); else field(" units_total=",b->total);
    shell_out(" last_verified=");
    if(b->last_verified.unit==UINT32_MAX) shell_out("none");
    else {shell_hex8(b->last_verified.region);shell_out("/");shell_hex8(b->last_verified.unit);}
    shell_out(" in_flight=");
    if(b->in_flight.unit==UINT32_MAX) shell_out("none");
    else {shell_hex8(b->in_flight.region);shell_out("/");shell_hex8(b->in_flight.unit);}
    shell_out(" result="); shell_out(b->result==WB_RECOVERY ? "recovery_required" :
        b->result==WB_ERROR ? patch_error_name(b->error) : !b->activity && b->durable_phase && b->durable_direction!=revert ? "opposite_direction" : b->result==WB_SUCCESS ? "ok" : b->result==WB_CANCELLED ? "cancelled" :
        b->activity ? "pending" : "unknown");
    field(" mount=",w->info.mount); field(" mount_reason=",w->info.mount_reason);
    shell_out("\r\n");
}
static int line_equal(const char *a,const char *b) {
    while (*a && *a==*b) { ++a; ++b; }
    return *a==*b;
}
int patch_job_observe_line(const char *line) {
    if (line_equal(line,"cancel")) {
        shell_out(whiteboard_cancel(whiteboard_get()->job.job_serial) ? "CANCEL requested\r\n" : "ERR idle\r\n");
    } else if (shell_observe_identity(line)) return 1;
    else if (line_equal(line,"flash --status")) flash_job_query();
    else if (line_equal(line,"patch --status")) patch_job_query(0,0);
#if PAYLOAD_DEV_EXTRACT
    else if (line_equal(line,"nor patch-status")) patch_job_query(0,0);
#endif
    else if (line_equal(line,"revert --status")) patch_job_query(1,0);
    else if (line_equal(line,"revert --ls")) patch_job_query(1,1);
    else return 0;
    return 1;
}
unsigned patch_job_step(char *out, unsigned cap) {
    (void)out; (void)cap;
    int e = PATCH_OK;
    if (!job_active) return 0;
    int keep_parallel = 0;
#if PAYLOAD_FLASH_FILE
    if (j.flash==2 && j.ff.parallel_active) keep_parallel = 1;
#endif
#ifdef PAYLOAD_MILESTONE_N
    if (j.parallel_active) keep_parallel = 1;
#endif
    /* Never tear down while a secondary-core parallel worker is still live;
     * let the active step signal cancellation and join CPU1 cleanly first. */
    if (whiteboard_cancelled() && !keep_parallel) {
        if (j.phase==FINALIZE && !j.revert && whiteboard_get()->job.durable_phase==3)
            finish(PATCH_OK);
        else finish(PATCH_CANCELLED);
        return 0;
    }
    struct patch_whiteboard *w=&whiteboard_writer()->job;
#if PAYLOAD_SAP1 && defined(PAYLOAD_MILESTONE_N)
    if (j.phase==REPORT_HISTORY) { history_step(); return 0; }
    if (j.phase==PURGE_HISTORY) { history_purge_step(); return 0; }
#endif
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    if (j.flash==1) {
        if (!j.confirmed && !session()) e=PATCH_CANCELLED;
        else if (j.phase==WAIT_TOKEN) e=confirm_step();
        else {
            struct flash_trial *t=&j.trial;
            patch_control_point();
            if (whiteboard_cancelled() || (!j.confirmed && !session())) e=PATCH_CANCELLED;
            else {
                unsigned cap=sizeof j.page;
                uint8_t *work=j.page;
                if (t->phase==FT_VERIFY_FILE)
                    work=client_card_scan_buffer((uint64_t)t->package.origin+t->package.position,&cap);
                e=flash_trial_step(t,&j.container,nor_upload_buffer,work,cap);
            }
            if (!e && t->phase==FT_PREIMAGE && j.opened) {
                e=f_close(&j.card[--j.opened])==FR_OK ? PATCH_OK : PATCH_IO;
            }
            if (!e && t->phase==FT_CONSENT && !j.confirmed) {
                w->activity=WB_CONSENT; j.phase=WAIT_TOKEN;
                shell_out(t->role==UPDATE_LI ? "FLASH SCRATCH LI" : "FLASH SCRATCH EG");
                field(" target=",whiteboard_get()->flash.unit);
                field(" bytes=",t->package.member[t->role].bytes); field(" body_crc32=",t->stage_crc^UINT32_MAX);
                field(" target_crc32=",j.token); shell_out("\r\n");
                if (!sap1_link()) shell_out("type the target hash again to confirm:\r\n");
            }
            if (!e && t->phase==FT_DONE) { finish(PATCH_OK); return 0; }
        }
        if (e) finish(e);
        return 0;
    }
#endif
#if PAYLOAD_FLASH_FILE
    if (j.flash==2) {
        if (!j.confirmed && !session()) e=PATCH_CANCELLED;
        else if (j.ff.phase==FF_PURGE) {
            patch_control_point();
            if (whiteboard_cancelled()) e=PATCH_CANCELLED;
            else {
                uint32_t saved_done=w->done, saved_total=w->total, discarded=0;
                w->activity=WB_CLEANUP;
                w->step_done=0;
                w->step_total=0;
#ifdef PAYLOAD_MILESTONE_N
                if (SAPP_HISTORY_MUTATION && !whiteboard_mount_unavailable() && patch_history_occupied())
                    e=history_purge_all(&discarded);
#endif
                w->done=saved_done;
                w->total=saved_total;
                if (!e) {
                    shell_out("FLASH stage=purge status=done");
                    field(" discarded=",discarded);
                    shell_out("\r\n");
                    if (discarded) {
                        field("FLASH history_purged=",discarded);
                        shell_out("\r\n");
                    }
                    finish(PATCH_OK); return 0;
                }
            }
        } else {
            struct flash_file *f=&j.ff;
            patch_control_point();
            if ((!f->parallel_active && whiteboard_cancelled()) || (!j.confirmed && !session())) e=PATCH_CANCELLED;
            else {
                const struct patch_reader *eg=(f->which&FF_WHICH_EG) ? &j.container : NULL;
                const struct patch_reader *li=f->which==FF_WHICH_BOTH ? &j.file
                                            : (f->which&FF_WHICH_LI) ? &j.container : NULL;
                unsigned cap=sizeof j.page;
                uint8_t *work=j.page;
                if (f->phase==FF_SCAN) { work=nor_upload_buffer; cap=NOR_UNIT; }
                e=flash_file_step(f,eg,li,nor_upload_buffer,work,cap);
                if (!f->force) {
                    flush_flash_check_reports(f);
                    if (!e && f->plan_started && f->phase==FF_SCAN)
                        announce_flash_verify_start(f, f->plan.current);
                }
            }
            if (!e && !j.confirmed && (f->phase==FF_EXEC_LI || f->phase==FF_EXEC_EG || f->phase==FF_EXEC_BOTH)) {
                j.confirmed=1;
                shell_out("FLASH FILE");
                if (f->which&FF_WHICH_LI) {
                    const struct flash_file_info *info=&f->plan.info[FLASH_FILE_LI];
                    shell_out(" li");
                    field(" units=",info->units);
                    field(" bytes=",(uint32_t)info->payload_bytes);
                    field(" src_crc32=",info->payload_crc32);
                    shell_out(info->form==FLASH_FILE_MEMBER ? " form=member" : " form=raw");
                }
                if (f->which&FF_WHICH_EG) {
                    const struct flash_file_info *info=&f->plan.info[FLASH_FILE_EG];
                    shell_out(" eg");
                    field(" units=",info->units);
                    field(" bytes=",(uint32_t)info->payload_bytes);
                    field(" src_crc32=",info->payload_crc32);
                    shell_out(info->form==FLASH_FILE_MEMBER ? " form=member" : " form=raw");
                }
                shell_out("\r\n");
            }
            if (!e && f->phase==FF_DONE) {
                shell_out("FLASH stage=flash status=done");
                field(" verified=",w->done);
                field(" failures=",whiteboard_get()->flash.failures);
                shell_out("\r\n");
                if (f->force) {
                    finish(PATCH_OK); return 0;
                }
                f->phase=FF_PURGE;
                w->activity=WB_CLEANUP;
                w->step_done=0;
                w->step_total=0;
                shell_out("FLASH stage=purge status=start\r\n");
                return 0;
            }
        }
        if (e) finish(e);
        return 0;
    }
#endif
    unsigned activity=j.phase==BEGIN_TX ? WB_ARCHIVING :
        j.phase==WRITE_PHASE ? WB_TARGET : j.phase==VERIFY_PHASE ? WB_VERIFY :
        j.phase==FINALIZE ? (j.revert ? WB_CLEANUP : WB_VERIFY) : WB_PLAN;
    if (activity!=w->activity) {
        w->activity=activity;
        w->step_done=activity==WB_TARGET ? w->done : 0;
        w->step_total=activity==WB_TARGET ? w->total : UINT32_MAX;
    }
    if (!j.check && !j.revert && (!SAPP_HISTORY_MUTATION || (!j.unified && j.nand))) e = PATCH_UNAVAILABLE;
    else if (!j.check && !j.confirmed && !session()) e = PATCH_IO;
    else switch (j.phase) {
    case METADATA:
        if (j.check == PATCH_CHECK_RANGES || j.check == PATCH_CHECK_FULL) {
            e = check_metadata_gate();
        } else {
#ifdef PAYLOAD_MILESTONE_N
            e = unified_metadata_gate();
#else
            e = PATCH_UNAVAILABLE;
#endif
        }
        break;
    case VALIDATE:
        if (j.check == PATCH_CHECK_RANGES || j.check == PATCH_CHECK_FULL) {
            if ((e = setup_region()) || (!j.unified && (e = patch_body_check(&j.file, &j.h))) || (e = check_next_record())) break;
            j.phase = CHECK_UNITS;
        } else {
#ifdef PAYLOAD_MILESTONE_N
            e = unified_validate();
#else
            e = PATCH_UNAVAILABLE;
#endif
        }
        break;
    case CHECK_UNITS: e = check_unit_step(); break;
#ifdef PAYLOAD_MILESTONE_N
    case PRECHECK: e = unified_precheck_step(); break;
    case BEGIN_TX: e = unified_begin(); break;
    case WRITE_PHASE: e = unified_write_step(); break;
    case VERIFY_PHASE: e = unified_verify_step(); break;
    case FINALIZE: e = unified_finish(); break;
#endif
    default: e = PATCH_STATE; break;
    }
    if(e) finish(j.interrupted && e==PATCH_IO ? PATCH_CANCELLED : e);
    return 0;
}
#endif
