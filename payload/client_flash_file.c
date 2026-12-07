#include "client_flash_file.h"
#if PAYLOAD_FLASH_FILE
#include "client_update.h"
#include "cpu_zr.h"
#include "crc32.h"
#include "icache.h"
#include "nand_ftl.h"
#include "nand_history.h"
#include "nor.h"
#include "patch_job.h"
#include "sap1_registry.h"
#include "whiteboard.h"
#include <string.h>

static uint64_t source_limit(enum flash_file_source role) {
    return role == FLASH_FILE_LI ? (uint64_t)HISTORY_FIRST * HISTORY_PAGE
                                 : NOR_EG_END - NOR_BOOT_END;
}

enum flash_file_scan_result flash_file_plan_begin(struct flash_file_plan *plan,
    const struct patch_reader *eg, const struct patch_reader *li) {
    memset(plan, 0, sizeof *plan);
    plan->files[FLASH_FILE_LI] = li;
    plan->files[FLASH_FILE_EG] = eg;
    plan->current = li ? FLASH_FILE_LI : FLASH_FILE_EG;
    plan->crc32 = UINT32_MAX;
    if ((!li && !eg) || (li && !li->read) || (eg && !eg->read))
        plan->result = FLASH_FILE_BAD_ARGUMENT;
    return plan->result;
}

enum flash_file_scan_result flash_file_plan_step(struct flash_file_plan *plan,
    uint8_t *buffer, unsigned capacity) {
    if (plan->result != FLASH_FILE_MORE)
        return plan->result;
    if (!buffer || !capacity)
        return plan->result = FLASH_FILE_BAD_ARGUMENT;

    enum flash_file_source role = plan->current;
    const struct patch_reader *file = plan->files[role];
    uint64_t size = file->size;
    uint64_t limit = source_limit(role);
    if (!size || size > limit + 2)
        return plan->result = FLASH_FILE_SIZE;

    uint64_t remaining = size - plan->position;
    unsigned count = remaining < capacity ? (unsigned)remaining : capacity;
    if (file->read(file->context, plan->position, buffer, count))
        return plan->result = FLASH_FILE_IO;

    /* Hold the last two bytes apart until their role is known, even when each
     * arrives in a different call. Each source byte is read exactly once. */
    uint64_t prefix = size >= 2 ? size - 2 : size;
    uint64_t left = plan->position < prefix ? prefix - plan->position : 0;
    unsigned data_bytes = left < count ? (unsigned)left : count;
    if (data_bytes) {
        uint64_t window = icache_window_open();
        plan->crc16 = update_crc16(plan->crc16, buffer, data_bytes);
        plan->crc32 = crc32_update(plan->crc32, buffer, data_bytes);
        icache_window_close(window);
    }
    if (data_bytes < count) {
        unsigned offset = (unsigned)(plan->position + data_bytes - prefix);
        memcpy(plan->trailer + offset, buffer + data_bytes, count - data_bytes);
    }
    plan->position += count;
    if (plan->position < size)
        return FLASH_FILE_MORE;

    uint16_t stored = (uint16_t)((uint16_t)plan->trailer[0] << 8 | plan->trailer[1]);
    int member = size >= 2 && stored == plan->crc16;
    uint64_t bytes = member ? prefix : size;
    if (!bytes || bytes > limit || (role == FLASH_FILE_LI && bytes % HISTORY_PAGE))
        return plan->result = FLASH_FILE_SIZE;
    if (!member && size >= 2)
        plan->crc32 = crc32_update(plan->crc32, plan->trailer, 2);

    unsigned unit = role == FLASH_FILE_LI ? HISTORY_PAGE : NOR_UNIT;
    plan->info[role] = (struct flash_file_info){
        .payload_bytes = bytes,
        .payload_crc32 = plan->crc32 ^ UINT32_MAX,
        .units = (uint32_t)((bytes + unit - 1) / unit),
        .form = member ? FLASH_FILE_MEMBER : FLASH_FILE_RAW
    };
    if (role == FLASH_FILE_LI && plan->files[FLASH_FILE_EG]) {
        plan->current = FLASH_FILE_EG;
        plan->position = 0;
        plan->crc16 = 0;
        plan->crc32 = UINT32_MAX;
        return FLASH_FILE_MORE;
    }
    return plan->result = FLASH_FILE_DONE;
}

static const uint8_t encrypted_pkg_magic[32] = {
    0x42, 0x06, 0x01, 0xf5, 0x7f, 0x69, 0x30, 0x8e,
    0xab, 0x4d, 0x2a, 0x4e, 0xa3, 0xf4, 0x86, 0xe2,
    0x56, 0xd9, 0x3c, 0x6d, 0x8f, 0x16, 0x5c, 0x96,
    0x8e, 0x99, 0xe4, 0xd2, 0x0a, 0x02, 0x9f, 0xb3
};

/* Detect a Nikon EG version terminator ("Ver.<ascii>\0") sitting immediately
 * before a 2-byte trailer (i.e. NUL at tail[n-3]), which distinguishes a
 * corrupted member trailer from a raw EG binary. */
static int eg_has_ver_before_trailer(const uint8_t *tail, unsigned n) {
    if (n < 7u || tail[n - 3u] != 0u) return 0;
    unsigned end = n - 3u;
    for (unsigned pos = end - 1u; pos >= 4u; --pos) {
        if (tail[pos - 4u] == 'V' && tail[pos - 3u] == 'e' &&
            tail[pos - 2u] == 'r' && tail[pos - 1u] == '.') {
            if (pos >= end) return 0;
            for (unsigned k = pos; k < end; ++k) {
                if (tail[k] < 0x20u || tail[k] > 0x7eu) return 0;
            }
            return 1;
        }
        if (tail[pos] < 0x20u || tail[pos] > 0x7eu) break;
    }
    return 0;
}

const char *flash_file_check_reason(enum flash_file_check_status status) {
    switch (status) {
    case FF_CHK_VALID:         return "valid";
    case FF_CHK_EMPTY:         return "empty";
    case FF_CHK_OVERSIZE:      return "oversize";
    case FF_CHK_ENCRYPTED_PKG: return "encrypted package";
    case FF_CHK_LI_IN_EG:      return "li in eg slot";
    case FF_CHK_BAD_HEADER:    return "bad header";
    case FF_CHK_SIZE:          return "size";
    case FF_CHK_TRAILER:       return "trailer";
    default:                   return "io";
    }
}

enum flash_file_check_status flash_file_check_head(enum flash_file_source role,
    const struct patch_reader *file) {
    if (!file || !file->read || (role != FLASH_FILE_LI && role != FLASH_FILE_EG))
        return FF_CHK_IO;

    uint64_t size = file->size;
    /* 1. Empty or >= 128 MiB oversize bound. */
    if (!size) return FF_CHK_EMPTY;
    if (size >= (UINT64_C(128) << 20)) return FF_CHK_OVERSIZE;

    /* 2. Inspect first up to 32 bytes for encrypted-package magic before full scan. */
    uint8_t head[32];
    unsigned head_len = size < sizeof head ? (unsigned)size : (unsigned)sizeof head;
    if (file->read(file->context, 0, head, head_len))
        return FF_CHK_IO;
    if (head_len == sizeof encrypted_pkg_magic &&
        !memcmp(head, encrypted_pkg_magic, sizeof encrypted_pkg_magic))
        return FF_CHK_ENCRYPTED_PKG;

    /* 3. Per-leg header signature check. */
    if (head_len < 4u) return FF_CHK_BAD_HEADER;
    int is_nisi = !memcmp(head, "NISI", 4u);
    if (role == FLASH_FILE_LI) {
        if (!is_nisi) return FF_CHK_BAD_HEADER;
    } else {
        if (is_nisi) return FF_CHK_LI_IN_EG;
        uint32_t insn = (uint32_t)head[0] | ((uint32_t)head[1] << 8) |
                        ((uint32_t)head[2] << 16) | ((uint32_t)head[3] << 24);
        /* AArch64 encoding space (ARM ARM C4.1): op0=(insn>>25)&0xf is
         * unallocated for 0..3 (except SVE 2), and 0xffffffff is erased NOR.
         * Loose check rejects zero/erased/ELF/ZIP/SAPLUGIN without false negatives. */
        if (!insn || insn == UINT32_MAX || (((insn >> 25) & 0xfu) < 4u))
            return FF_CHK_BAD_HEADER;
    }

    /* Region size & LI alignment pre-check before reading the full file. */
    uint64_t limit = source_limit(role);
    if (size > limit + 2u) return FF_CHK_OVERSIZE;
    if (role == FLASH_FILE_LI &&
        (size % HISTORY_PAGE != 0u && !(size > 2u && size % HISTORY_PAGE == 2u)))
        return FF_CHK_SIZE;
    return FF_CHK_VALID;
}

static enum flash_file_check_status flash_file_classify_size_err(
    enum flash_file_source role, uint64_t size) {
    uint64_t limit = source_limit(role);
    if ((role == FLASH_FILE_LI && size > 2u && size % HISTORY_PAGE == 2u) ||
        (role == FLASH_FILE_EG && size > limit && size <= limit + 2u))
        return FF_CHK_TRAILER;
    return FF_CHK_SIZE;
}

enum flash_file_check_status flash_file_check_tail(enum flash_file_source role,
    const struct patch_reader *file, const struct flash_file_info *info) {
    if (!file || !file->read || !info) return FF_CHK_IO;
    uint64_t size = file->size;
    if (role == FLASH_FILE_EG && info->form == FLASH_FILE_RAW && size >= 8u) {
        uint8_t tail[32];
        unsigned tail_n = size < sizeof tail ? (unsigned)size : (unsigned)sizeof tail;
        if (file->read(file->context, size - tail_n, tail, tail_n))
            return FF_CHK_IO;
        if (eg_has_ver_before_trailer(tail, tail_n))
            return FF_CHK_TRAILER;
    }
    return FF_CHK_VALID;
}

enum flash_file_check_status flash_file_check(enum flash_file_source role,
    const struct patch_reader *file, uint8_t *work, unsigned capacity,
    int (*poll)(void *), void *poll_ctx, struct flash_file_check_report *out) {
    if (!out) return FF_CHK_IO;
    memset(out, 0, sizeof *out);
    if (!file || !file->read || !work || capacity < 64u ||
        (role != FLASH_FILE_LI && role != FLASH_FILE_EG))
        return out->status = FF_CHK_IO;

    enum flash_file_check_status st = flash_file_check_head(role, file);
    if (st != FF_CHK_VALID) return out->status = st;

    /* Reuse flash_file_plan_step() chunked reader for BE16 member trailer check. */
    struct flash_file_plan plan;
    enum flash_file_scan_result r = flash_file_plan_begin(&plan,
        role == FLASH_FILE_EG ? file : NULL,
        role == FLASH_FILE_LI ? file : NULL);
    while (r == FLASH_FILE_MORE) {
        if (poll && poll(poll_ctx)) return out->status = FF_CHK_IO;
        r = flash_file_plan_step(&plan, work, capacity);
    }
    if (r == FLASH_FILE_IO) return out->status = FF_CHK_IO;
    if (r == FLASH_FILE_SIZE)
        return out->status = flash_file_classify_size_err(role, file->size);
    if (r != FLASH_FILE_DONE) return out->status = FF_CHK_IO;

    out->info = plan.info[role];
    return out->status = flash_file_check_tail(role, file, &out->info);
}

enum {
    FF_EG_BASE_UNIT = NOR_BOOT_END / NOR_UNIT,
    FF_EG_END_UNIT  = NOR_EG_END / NOR_UNIT
};
_Static_assert(NOR_UNIT == FLASH_GROUP_BYTES && NAND_FTL_LPAGE_BYTES == FLASH_LPAGE &&
               NOR_BOOT_END % NOR_UNIT == 0 && NOR_EG_END % NOR_UNIT == 0 &&
               NOR_BOOT_END < NOR_EG_END && NOR_EG_END <= NOR_BOUND, "flash file geometry");

static int ff_eg_erase(void *ctx, uint32_t g) {
    const struct flash_file *f = ctx;
    uint32_t u = FF_EG_BASE_UNIT + f->unit + g;
    if (g || u < FF_EG_BASE_UNIT || u >= FF_EG_END_UNIT) return NOR_ARGUMENT;
    return nor_flash_erase(u);
}

static int ff_eg_read(void *ctx, uint32_t g, uint32_t off, uint8_t *p, uint32_t n) {
    const struct flash_file *f = ctx;
    uint32_t u = FF_EG_BASE_UNIT + f->unit + g;
    if (g || u < FF_EG_BASE_UNIT || u >= FF_EG_END_UNIT || off >= NOR_UNIT || n > NOR_UNIT - off)
        return NOR_ARGUMENT;
    return nor_flash_read(u * NOR_UNIT + off, p, n);
}

#if FF_SMP_RING
/* Shared DRAM unit ring for parallel `flash both`:
 * - CPU0 (boot core) owns all NVMe/FatFs card reads (both LI pages and EG
 *   unit prefetch into ring slots), the entire LI leg, whiteboard, and USB.
 * - CPU1 (secondary core) owns the EG NOR media leg (partial-tail NOR read,
 *   erase, blank check, program, compare) with zero NVMe/USB/whiteboard access. */
enum {
    FF_RING_SLOTS = 4u,
    FF_RING_MASK  = FF_RING_SLOTS - 1u
};
_Static_assert((FF_RING_SLOTS & FF_RING_MASK) == 0, "power-of-two ring");

struct flash_eg_slot {
    uint32_t unit;
    uint32_t payload_len;
};

struct flash_eg_ring {
    /* Cache line 0: constant metadata + producer-owned indices (written by CPU0). */
    uint8_t *buf;
    uint32_t total_units;
    volatile uint32_t head;
    volatile uint32_t eof;
    struct flash_eg_slot meta[FF_RING_SLOTS];
    uint8_t pad0[64u - 20u - sizeof(struct flash_eg_slot) * FF_RING_SLOTS];

    /* Cache line 1: shared monotonic cancellation flag (0 -> 1 by either core). */
    volatile uint32_t cancel;
    uint8_t pad1[60];

    /* Cache line 2: consumer-owned progress and result (written ONLY by CPU1). */
    volatile uint32_t tail;
    volatile uint32_t current_unit;
    volatile uint32_t phase;
    volatile uint32_t attempt;
    volatile uint32_t step_done;
    volatile uint32_t verified;
    volatile uint32_t failures;
    volatile uint32_t touched;
    volatile int32_t result;
    volatile int32_t media_error;
    volatile uint32_t done;
    uint8_t pad2[20];
};
_Static_assert(sizeof(struct flash_eg_ring) == 192u, "ring control cache-line layout");

struct flash_eg_worker {
    uint8_t active;
    uint8_t tail_needed;
    uint32_t unit;
    uint32_t payload_len;
    uint8_t *slot_buf;
    uint32_t verified;
    uint32_t failures;
    struct flash_sequence seq;
    uint8_t scratch[FLASH_LPAGE] __attribute__((aligned(8)));
};

#if defined(__aarch64__) && !defined(USB_HOST_TEST)
_Alignas(4096) uint8_t flash_eg_ring_buf[FF_RING_SLOTS * NOR_UNIT]
    __attribute__((section(".flash_eg_ring")));
#else
_Alignas(4096) uint8_t flash_eg_ring_buf[FF_RING_SLOTS * NOR_UNIT];
#endif
static _Alignas(64) struct flash_eg_ring flash_eg_ring_state;

#ifdef USB_HOST_TEST
unsigned flash_both_host_fail_smp;
unsigned flash_both_host_eg_steps;
unsigned flash_both_host_in_worker;
unsigned flash_both_host_ring_high;
unsigned flash_both_host_parallel_used;
static struct flash_eg_worker host_eg_worker;
#endif

static inline void smp_rmb(void) {
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
    __asm__ volatile("dmb sy" ::: "memory");
#else
    __asm__ volatile("" ::: "memory");
#endif
}

static inline void smp_wmb(void) {
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
    __asm__ volatile("dmb sy" ::: "memory");
#else
    __asm__ volatile("" ::: "memory");
#endif
}

static inline void smp_sev(void) {
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
    __asm__ volatile("dsb sy\n\tsev" ::: "memory");
#else
    __asm__ volatile("" ::: "memory");
#endif
}

static int ring_cancelled(const struct flash_eg_ring *ring) {
    uint32_t c = ring->cancel;
    smp_rmb();
    return c != 0;
}

static int ff_worker_eg_erase(void *ctx, uint32_t g) {
    const struct flash_eg_worker *wk = ctx;
    uint32_t u = wk->unit + g;
    if (g || u < FF_EG_BASE_UNIT || u >= FF_EG_END_UNIT) return NOR_ARGUMENT;
    return nor_flash_erase(u);
}

static int ff_worker_eg_read(void *ctx, uint32_t g, uint32_t off, uint8_t *p, uint32_t n) {
    const struct flash_eg_worker *wk = ctx;
    uint32_t u = wk->unit + g;
    if (g || u < FF_EG_BASE_UNIT || u >= FF_EG_END_UNIT || off >= NOR_UNIT || n > NOR_UNIT - off)
        return NOR_ARGUMENT;
    return nor_flash_read(u * NOR_UNIT + off, p, n);
}

static int worker_finish(struct flash_eg_ring *ring, int32_t rc, int32_t media_err) {
    ring->media_error = media_err;
    ring->result = rc;
    if (rc != PATCH_OK && rc != PATCH_CANCELLED)
        ring->cancel = 1u;
    smp_wmb();
    ring->done = 1u;
    smp_sev();
    return 0;
}

/* Advance the EG worker by one unit-phase turn. Returns 1 while more work
 * remains (or waiting for ring input), 0 once ring->done is published. */
static int flash_eg_worker_poll(struct flash_eg_ring *ring, struct flash_eg_worker *wk) {
    if (ring_cancelled(ring))
        return worker_finish(ring, PATCH_CANCELLED, 0);

    if (!wk->active) {
        uint32_t head = ring->head;
        uint32_t eof = ring->eof;
        smp_rmb();
        if (ring->tail == head) {
            if (eof) return worker_finish(ring, PATCH_OK, 0);
            return 1;
        }
        uint32_t idx = ring->tail & FF_RING_MASK;
        wk->unit = ring->meta[idx].unit;
        wk->payload_len = ring->meta[idx].payload_len;
        wk->slot_buf = ring->buf + (size_t)idx * NOR_UNIT;
        wk->tail_needed = wk->payload_len < NOR_UNIT ? 1u : 0u;
        wk->active = 1u;
        ring->current_unit = wk->unit;
        ring->attempt = 1u;
        ring->phase = wk->tail_needed ? (uint32_t)(1u + FS_SCAN) : (uint32_t)(1u + FS_ERASE);
        ring->step_done = 0;
        if (!wk->tail_needed) {
            if (flash_eg_begin(&wk->seq, 1u, wk->slot_buf, NOR_UNIT) != FS_MORE)
                return worker_finish(ring, PATCH_TARGET, 0);
        }
    }

    if (wk->tail_needed) {
        /* Read the live NOR tail strictly on the EG worker core so CPU0 never
         * touches NOR concurrently. Align up to 4 bytes so the bulk uses
         * probe_copy32 under an I-cache window. */
        uint32_t pos = wk->payload_len;
        if (pos & 3u) {
            uint32_t pre = 4u - (pos & 3u);
            if (pre > NOR_UNIT - pos) pre = NOR_UNIT - pos;
            int rc = nor_flash_read(wk->unit * NOR_UNIT + pos, wk->slot_buf + pos, pre);
            if (rc == NOR_CANCEL || ring_cancelled(ring))
                return worker_finish(ring, PATCH_CANCELLED, 0);
            if (rc) return worker_finish(ring, PATCH_IO, rc);
            pos += pre;
        }
        if (pos < NOR_UNIT) {
            int rc = nor_flash_read(wk->unit * NOR_UNIT + pos, wk->slot_buf + pos, NOR_UNIT - pos);
            if (rc == NOR_CANCEL || ring_cancelled(ring))
                return worker_finish(ring, PATCH_CANCELLED, 0);
            if (rc) return worker_finish(ring, PATCH_IO, rc);
        }
        wk->tail_needed = 0;
        if (flash_eg_begin(&wk->seq, 1u, wk->slot_buf, NOR_UNIT) != FS_MORE)
            return worker_finish(ring, PATCH_TARGET, 0);
        return 1;
    }

    struct flash_sequence *s = &wk->seq;
    enum flash_phase phase = s->phase;
    int writing = phase == FS_ERASE || phase == FS_PROGRAM;
    ring->current_unit = wk->unit;
    ring->phase = (uint32_t)(1u + phase);
    ring->attempt = s->attempt;
    ring->step_done = s->offset;
    if (ring_cancelled(ring))
        return worker_finish(ring, PATCH_CANCELLED, 0);
    if (writing) {
        ring->touched = 1u;
        smp_wmb();
    }

    enum flash_result r = FS_MORE;
    if (phase == FS_PROGRAM) {
        int rc = (wk->unit < FF_EG_BASE_UNIT || wk->unit >= FF_EG_END_UNIT)
            ? NOR_ARGUMENT
            : nor_flash_program(wk->unit, wk->slot_buf, NOR_UNIT);
        if (rc == NOR_CANCEL || ring_cancelled(ring))
            return worker_finish(ring, PATCH_CANCELLED, 0);
        if (!rc) {
            s->phase = FS_COMPARE;
            s->offset = 0;
            ring->step_done = NOR_UNIT;
        } else {
            s->media_error = rc;
            ++s->failures;
            ring->failures = wk->failures + s->failures;
            if (s->attempt < 6u) {
                ++s->attempt;
                s->verified = 0;
                s->phase = FS_ERASE;
                s->index = 0;
                s->offset = 0;
            } else {
                r = FS_IO;
            }
        }
    } else {
        struct flash_media media = { wk, ff_worker_eg_erase, NULL, ff_worker_eg_read };
        unsigned steps = (phase == FS_BLANK || phase == FS_SCAN || phase == FS_COMPARE)
                         ? FLASH_LPAGE / FLASH_NOR_PAGE : 1u;
        do {
            r = flash_sequence_step(s, &media, wk->scratch);
        } while (--steps && r == FS_MORE && s->phase == phase && !ring_cancelled(ring));
        if (s->media_error == NOR_CANCEL || ring_cancelled(ring))
            return worker_finish(ring, PATCH_CANCELLED, 0);
        ring->failures = wk->failures + s->failures;
        ring->step_done = s->offset;
    }

    if (r == FS_DONE) {
        wk->failures += s->failures;
        ++wk->verified;
        ring->failures = wk->failures;
        ring->verified = wk->verified;
        ring->step_done = NOR_UNIT;
        wk->active = 0;
        smp_wmb();
        ring->tail = ring->tail + 1u;
        smp_sev();
        return 1;
    }
    if (ring_cancelled(ring))
        return worker_finish(ring, PATCH_CANCELLED, 0);
    if (r == FS_MORE) return 1;
    return worker_finish(ring, r == FS_MISMATCH ? PATCH_VERIFY : PATCH_IO, s->media_error);
}

#if ZR_SMP && defined(__aarch64__) && !defined(USB_HOST_TEST)
static void flash_eg_worker_entry(void *arg) {
    struct flash_eg_ring *ring = arg;
    struct flash_eg_worker wk;
    memset(&wk, 0, sizeof wk);
    while (flash_eg_worker_poll(ring, &wk)) {
        if (!wk.active) {
            uint32_t head = ring->head;
            uint32_t eof = ring->eof;
            smp_rmb();
            if (ring->tail == head && !eof && !ring_cancelled(ring))
                __asm__ volatile("wfe" ::: "memory");
        }
    }
}
#elif defined(USB_HOST_TEST)
static void flash_both_host_step(struct flash_eg_ring *ring) {
    if (ring->done) return;
    unsigned turns = flash_both_host_eg_steps ? flash_both_host_eg_steps : 16u;
    flash_both_host_in_worker = 1u;
    while (turns-- && !ring->done)
        (void)flash_eg_worker_poll(ring, &host_eg_worker);
    flash_both_host_in_worker = 0;
}

void flash_both_host_tick_eg(unsigned turns) {
    struct flash_eg_ring *ring = &flash_eg_ring_state;
    if (ring->done) return;
    flash_both_host_in_worker = 1u;
    while (turns-- && !ring->done)
        (void)flash_eg_worker_poll(ring, &host_eg_worker);
    flash_both_host_in_worker = 0;
}
#endif

static int eg_worker_joined(const struct flash_eg_ring *ring) {
    uint32_t done = __atomic_load_n(&ring->done, __ATOMIC_ACQUIRE);
    if (!done) return 0;
#if ZR_SMP && defined(__aarch64__) && !defined(USB_HOST_TEST)
    return cpu_core1_idle();
#else
    return 1;
#endif
}

static struct flash_file *active_parallel_file;
static void sync_both_whiteboard(struct flash_file *f, const struct flash_eg_ring *ring);

static void sync_active_both_hook(void) {
    struct flash_file *f = active_parallel_file;
    if (f && f->parallel_active)
        sync_both_whiteboard(f, &flash_eg_ring_state);
}

void flash_file_abort_join(struct flash_file *f) {
    if (!f || !f->parallel_active) return;
    struct flash_eg_ring *ring = &flash_eg_ring_state;
    ring->cancel = 1u;
    ring->eof = 1u;
    smp_sev();
#if ZR_SMP && defined(__aarch64__) && !defined(USB_HOST_TEST)
    while (!eg_worker_joined(ring))
        patch_control_point();
    nor_worker_bind(NULL, NULL);
#elif defined(USB_HOST_TEST)
    while (!ring->done)
        flash_both_host_step(ring);
#endif
    whiteboard_set_flash_hook(NULL);
    active_parallel_file = NULL;
    f->parallel_active = 0;
    sync_both_whiteboard(f, ring);
}
#else
void flash_file_abort_join(struct flash_file *f) {
    (void)f;
}
#endif

static void finalize_one_leg(struct flash_leg_progress *leg, int result) {
    if (leg->state == SAP1_LEG_DONE || leg->state == SAP1_LEG_ERROR || leg->state == SAP1_LEG_CANCELLED)
        return;
    if (result == PATCH_OK) {
        leg->state = SAP1_LEG_DONE;
        leg->result = PATCH_OK;
    } else if (result == PATCH_CANCELLED || leg->state == SAP1_LEG_IDLE) {
        leg->state = SAP1_LEG_CANCELLED;
        leg->result = PATCH_CANCELLED;
    } else {
        leg->state = SAP1_LEG_ERROR;
        leg->result = result;
    }
}

void flash_file_finalize_legs(struct flash_file *f, int result) {
    struct published_whiteboard *w = whiteboard_writer();
    if (!f || f->which != FF_WHICH_BOTH || !w->flash_legs.active)
        return;
    finalize_one_leg(&w->flash_legs.li, result);
    finalize_one_leg(&w->flash_legs.eg, result);
}

static int scan_step(struct flash_file *f, const struct patch_reader *eg,
                     const struct patch_reader *li, uint8_t *work, unsigned capacity) {
    if (!f->force && !f->check_head_done) {
        f->check_head_done = 1;
        int failed = 0, io_fail = 0;
        if (eg) {
            enum flash_file_check_status st = flash_file_check_head(FLASH_FILE_EG, eg);
            f->check_status[FLASH_FILE_EG] = (uint8_t)st;
            if (st != FF_CHK_VALID) {
                f->check_ready[FLASH_FILE_EG] = 1;
                failed = 1;
                if (st == FF_CHK_IO) io_fail = 1;
            }
        }
        if (li) {
            enum flash_file_check_status st = flash_file_check_head(FLASH_FILE_LI, li);
            f->check_status[FLASH_FILE_LI] = (uint8_t)st;
            if (st != FF_CHK_VALID) {
                f->check_ready[FLASH_FILE_LI] = 1;
                failed = 1;
                if (st == FF_CHK_IO) io_fail = 1;
            }
        }
        if (failed)
            return io_fail ? (whiteboard_cancelled() ? PATCH_CANCELLED : PATCH_IO) : PATCH_FORMAT;
    }
    if (!f->plan_started) {
        f->plan_started = 1;
        if (flash_file_plan_begin(&f->plan, eg, li) != FLASH_FILE_MORE)
            return PATCH_FORMAT;
    }
    enum flash_file_source cur = f->plan.current;
    const struct patch_reader *file = f->plan.files[cur];
    enum flash_file_scan_result r = flash_file_plan_step(&f->plan, work, capacity);
    struct published_whiteboard *w = whiteboard_writer();
    w->job.activity = WB_PLAN;
    if (r == FLASH_FILE_MORE) {
        if (!f->force && f->plan.current != cur) {
            enum flash_file_check_status st = flash_file_check_tail(cur, file, &f->plan.info[cur]);
            f->check_status[cur] = (uint8_t)st;
            f->check_ready[cur] = 1;
            if (st != FF_CHK_VALID)
                return st == FF_CHK_IO ? (whiteboard_cancelled() ? PATCH_CANCELLED : PATCH_IO) : PATCH_FORMAT;
        }
        const struct patch_reader *active = f->plan.files[f->plan.current];
        w->job.step_done = f->plan.position > UINT32_MAX ? UINT32_MAX : (uint32_t)f->plan.position;
        w->job.step_total = active && active->size <= UINT32_MAX ? (uint32_t)active->size : UINT32_MAX;
        return PATCH_OK;
    }
    if (r == FLASH_FILE_DONE) {
        if (!f->force) {
            enum flash_file_check_status st = flash_file_check_tail(cur, file, &f->plan.info[cur]);
            f->check_status[cur] = (uint8_t)st;
            f->check_ready[cur] = 1;
            if (st != FF_CHK_VALID)
                return st == FF_CHK_IO ? (whiteboard_cancelled() ? PATCH_CANCELLED : PATCH_IO) : PATCH_FORMAT;
        }
        w->job.step_done = file && file->size <= UINT32_MAX ? (uint32_t)file->size : UINT32_MAX;
        w->job.step_total = w->job.step_done;
        uint32_t total = 0;
        if (f->which & FF_WHICH_LI) total += f->plan.info[FLASH_FILE_LI].units;
        if (f->which & FF_WHICH_EG) total += f->plan.info[FLASH_FILE_EG].units;
        w->job.total = total;
        if (f->which == FF_WHICH_BOTH) {
            memset(&w->flash_legs, 0, sizeof w->flash_legs);
            w->flash_legs.active = 1u;
            w->flash_legs.li.units_total = f->plan.info[FLASH_FILE_LI].units;
            w->flash_legs.li.step_total = FLASH_LPAGE;
            w->flash_legs.li.phase = (uint8_t)(1u + FS_LWRITE);
            w->flash_legs.li.attempt = 1u;
            w->flash_legs.li.state = SAP1_LEG_IDLE;
            w->flash_legs.eg.units_total = f->plan.info[FLASH_FILE_EG].units;
            w->flash_legs.eg.unit = FF_EG_BASE_UNIT;
            w->flash_legs.eg.step_total = NOR_UNIT;
            w->flash_legs.eg.attempt = 1u;
            w->flash_legs.eg.state = SAP1_LEG_IDLE;
        }
        f->pos = 0;
        f->unit = 0;
        f->seq_active = 0;
        f->li_opened = 0;
        f->li_buf_count = 0;
        f->parallel_active = 0;
        f->phase = (f->which == FF_WHICH_BOTH) ? FF_EXEC_BOTH
                 : (f->which & FF_WHICH_LI) ? FF_EXEC_LI : FF_EXEC_EG;
        return PATCH_OK;
    }
    if (r == FLASH_FILE_IO) {
        if (whiteboard_cancelled()) return PATCH_CANCELLED;
        if (!f->force) {
            f->check_status[cur] = FF_CHK_IO;
            f->check_ready[cur] = 1;
        }
        return PATCH_IO;
    }
    if (!f->force) {
        f->check_status[cur] = (uint8_t)flash_file_classify_size_err(cur, file ? file->size : 0);
        f->check_ready[cur] = 1;
    }
    return PATCH_FORMAT;
}

static int exec_li_step(struct flash_file *f, const struct patch_reader *li,
                        uint8_t *stage, uint8_t *work, unsigned capacity) {
    (void)work;
    if (!li || !stage || capacity < FLASH_LPAGE) return PATCH_STATE;
    const struct flash_file_info *info = &f->plan.info[FLASH_FILE_LI];
    uint32_t pages = info->units;
    if (pages > HISTORY_FIRST) return PATCH_TARGET;
    struct flash_sequence *s = &f->seq;
    struct published_whiteboard *w = whiteboard_writer();
    /* Write up to 8 pages per background worker turn while prefetching up to
     * 64 contiguous pages (128 KiB = NOR_UNIT) directly into stage so NVMe
     * transfers run in large aligned commands without per-page copies. */
    for (unsigned burst = 0; burst < 8u; ++burst) {
        if (!f->seq_active) {
            if (f->unit >= pages) {
                f->phase = (f->which & FF_WHICH_EG) ? FF_EXEC_EG : FF_DONE;
                f->unit = 0; f->pos = 0; f->li_buf_count = 0;
                return PATCH_OK;
            }
            if (whiteboard_cancelled()) return PATCH_CANCELLED;
            if (!f->li_buf_count || f->unit < f->li_buf_base ||
                f->unit >= f->li_buf_base + f->li_buf_count) {
                uint32_t batch = pages - f->unit;
                if (batch > NOR_UNIT / FLASH_LPAGE) batch = NOR_UNIT / FLASH_LPAGE;
                f->li_buf_count = 0;
                if (li->read(li->context, (uint64_t)f->unit * FLASH_LPAGE,
                             stage, batch * FLASH_LPAGE))
                    return whiteboard_cancelled() ? PATCH_CANCELLED : PATCH_IO;
                f->li_buf_base = f->unit;
                f->li_buf_count = batch;
            }
            *s = (struct flash_sequence){ .phase = FS_LWRITE, .base = f->unit, .units = 1 };
            f->seq_active = 1;
        }
        w->flash.unit = f->unit;
        w->flash.phase = (uint8_t)(1u + FS_LWRITE);
        w->flash.attempt = s->failures + 1u;
        w->job.activity = WB_TARGET;
        w->job.step_done = 0;
        w->job.step_total = FLASH_LPAGE;
        if (f->which == FF_WHICH_BOTH) {
            struct flash_leg_progress *leg = &w->flash_legs.li;
            leg->units_done = f->li_verified;
            leg->units_total = pages;
            leg->unit = f->unit;
            leg->step_done = 0;
            leg->step_total = FLASH_LPAGE;
            leg->phase = (uint8_t)(1u + FS_LWRITE);
            leg->attempt = s->failures + 1u;
            leg->failures = f->li_failures + s->failures;
            leg->state = SAP1_LEG_RUNNING;
        }
        if (whiteboard_cancelled()) return PATCH_CANCELLED;
        if (!f->li_opened) {
            unsigned orc = nand_ftl_patch_open(pages);
            if (whiteboard_cancelled()) return PATCH_CANCELLED;
            if (orc) {
                s->media_error = (int)orc;
                ++s->failures;
                w->flash.failures = f->failures_total + s->failures;
                if (f->which == FF_WHICH_BOTH) {
                    w->flash_legs.li.failures = f->li_failures + s->failures;
                    w->flash_legs.li.media_error = (int32_t)orc;
                    if (s->failures >= 3u) {
                        w->flash_legs.li.state = SAP1_LEG_ERROR;
                        w->flash_legs.li.result = PATCH_IO;
                    }
                }
                return s->failures < 3u ? PATCH_OK : PATCH_IO;
            }
            f->li_opened = 1;
        }
        w->flash.touched = 1;
        if (f->which == FF_WHICH_BOTH) w->flash_legs.li.touched = 1;
        const uint8_t *page_data = stage + (size_t)(f->unit - f->li_buf_base) * FLASH_LPAGE;
        /* nand_nisi_write_batch already verifies every programmed physical page via
         * readback + full 2072-byte memcmp (NP_VALID + metadata LPN) inside
         * exec_one_step, so a duplicate FS_LREAD pass is unnecessary. */
        int rc = nand_nisi_write_batch(f->unit, pages, page_data, f->unit + 1u == pages);
        if (whiteboard_cancelled()) return PATCH_CANCELLED;
        if (rc) {
            f->li_opened = 0;
            s->media_error = rc;
            ++s->failures;
            w->flash.failures = f->failures_total + s->failures;
            int out_rc = rc == ND_HASH ? PATCH_VERIFY : PATCH_IO;
            if (f->which == FF_WHICH_BOTH) {
                w->flash_legs.li.failures = f->li_failures + s->failures;
                w->flash_legs.li.media_error = rc;
                if (s->failures >= 3u) {
                    w->flash_legs.li.state = SAP1_LEG_ERROR;
                    w->flash_legs.li.result = out_rc;
                }
            }
            if (s->failures < 3u) return PATCH_OK;
            return out_rc;
        }
        f->failures_total += s->failures;
        ++f->verified_total;
        if (f->which == FF_WHICH_BOTH) {
            f->li_failures += s->failures;
            ++f->li_verified;
            struct flash_leg_progress *leg = &w->flash_legs.li;
            leg->units_done = f->li_verified;
            leg->failures = f->li_failures;
            leg->step_done = FLASH_LPAGE;
            leg->media_error = 0;
        }
        w->flash.failures = f->failures_total;
        w->flash.verified = f->verified_total;
        w->job.done = f->verified_total;
        w->job.step_done = FLASH_LPAGE;
        f->seq_active = 0;
        ++f->unit;
        if (f->unit == pages) {
            if (f->which == FF_WHICH_BOTH) {
                w->flash_legs.li.state = SAP1_LEG_DONE;
                w->flash_legs.li.result = PATCH_OK;
                w->flash_legs.eg.state = SAP1_LEG_RUNNING;
            }
            f->phase = (f->which & FF_WHICH_EG) ? FF_EXEC_EG : FF_DONE;
            f->unit = 0; f->pos = 0; f->li_buf_count = 0;
            return PATCH_OK;
        }
    }
    return PATCH_OK;
}

static int exec_eg_step(struct flash_file *f, const struct patch_reader *eg,
                        uint8_t *stage, uint8_t *work, unsigned capacity) {
    if (!eg || !stage || !work || capacity < FLASH_LPAGE) return PATCH_STATE;
    const struct flash_file_info *info = &f->plan.info[FLASH_FILE_EG];
    if (!f->seq_active) {
        if (f->unit >= info->units) {
            f->phase = FF_DONE;
            return PATCH_OK;
        }
        if (whiteboard_cancelled()) return PATCH_CANCELLED;
        uint64_t off = (uint64_t)f->unit * NOR_UNIT;
        uint64_t rem = info->payload_bytes - off;
        uint32_t n = rem < NOR_UNIT ? (uint32_t)rem : NOR_UNIT;
        if (n < NOR_UNIT) {
            int rc = nor_flash_read((FF_EG_BASE_UNIT + f->unit) * NOR_UNIT, stage, NOR_UNIT);
            if (rc == NOR_CANCEL || whiteboard_cancelled()) return PATCH_CANCELLED;
            if (rc) return PATCH_IO;
        }
        if (eg->read(eg->context, off, stage, n))
            return whiteboard_cancelled() ? PATCH_CANCELLED : PATCH_IO;
        if (flash_eg_begin(&f->seq, 1, stage, NOR_UNIT) != FS_MORE)
            return PATCH_TARGET;
        f->seq_active = 1;
    }
    struct flash_sequence *s = &f->seq;
    struct published_whiteboard *w = whiteboard_writer();
    enum flash_phase phase = s->phase;
    int writing = phase == FS_ERASE || phase == FS_PROGRAM;
    w->flash.unit = FF_EG_BASE_UNIT + f->unit;
    w->flash.phase = (uint8_t)(1u + phase);
    w->flash.attempt = s->attempt;
    w->job.activity = writing ? WB_TARGET : WB_VERIFY;
    w->job.step_done = s->offset;
    w->job.step_total = NOR_UNIT;
    if (f->which == FF_WHICH_BOTH) {
        struct flash_leg_progress *leg = &w->flash_legs.eg;
        leg->units_done = f->verified_total - f->li_verified;
        leg->units_total = info->units;
        leg->unit = FF_EG_BASE_UNIT + f->unit;
        leg->step_done = s->offset;
        leg->step_total = NOR_UNIT;
        leg->phase = (uint8_t)(1u + phase);
        leg->attempt = s->attempt;
        leg->failures = (f->failures_total - f->li_failures) + s->failures;
        leg->state = SAP1_LEG_RUNNING;
    }
    if (whiteboard_cancelled()) return PATCH_CANCELLED;
    if (writing) {
        w->flash.touched = 1;
        if (f->which == FF_WHICH_BOTH) w->flash_legs.eg.touched = 1;
    }
    enum flash_result r = FS_MORE;
    if (phase == FS_PROGRAM) {
        /* Whole-unit NOR session: FS_BLANK just proved all NOR_UNIT erased and
         * FS_COMPARE verifies every byte after programming. */
        uint32_t u = FF_EG_BASE_UNIT + f->unit;
        int rc = (u < FF_EG_BASE_UNIT || u >= FF_EG_END_UNIT)
            ? NOR_ARGUMENT
            : nor_flash_program(u, stage, NOR_UNIT);
        if (rc == NOR_CANCEL || whiteboard_cancelled()) return PATCH_CANCELLED;
        if (!rc) {
            s->phase = FS_COMPARE;
            s->offset = 0;
            w->job.step_done = NOR_UNIT;
        } else {
            s->media_error = rc;
            ++s->failures;
            if (s->attempt < 6u) {
                ++s->attempt;
                s->verified = 0;
                s->phase = FS_ERASE;
                s->index = 0;
                s->offset = 0;
            } else {
                r = FS_IO;
            }
        }
    } else {
        struct flash_media media = { f, ff_eg_erase, NULL, ff_eg_read };
        /* Batch read-only verification turns to 2 KiB per foreground step,
         * matching the qualified EGUNIT1 cadence. */
        unsigned steps = (phase == FS_BLANK || phase == FS_SCAN || phase == FS_COMPARE)
                         ? FLASH_LPAGE / FLASH_NOR_PAGE : 1u;
        do {
            r = flash_sequence_step(s, &media, work);
        } while (--steps && r == FS_MORE && s->phase == phase && !whiteboard_cancelled());
    }
    w->flash.failures = f->failures_total + s->failures;
    w->flash.verified = f->verified_total + s->verified;
    w->job.done = w->flash.verified;
    if (f->which == FF_WHICH_BOTH) {
        struct flash_leg_progress *leg = &w->flash_legs.eg;
        leg->units_done = (f->verified_total - f->li_verified) + s->verified;
        leg->failures = (f->failures_total - f->li_failures) + s->failures;
        leg->step_done = (r == FS_DONE || (phase == FS_PROGRAM && s->phase == FS_COMPARE)) ? NOR_UNIT : s->offset;
        leg->media_error = s->media_error;
    }
    if (r == FS_DONE) {
        f->failures_total += s->failures;
        ++f->verified_total;
        f->seq_active = 0;
        ++f->unit;
        w->job.step_done = NOR_UNIT;
        if (f->which == FF_WHICH_BOTH) {
            w->flash_legs.eg.media_error = 0;
            if (f->unit == info->units) {
                w->flash_legs.eg.state = SAP1_LEG_DONE;
                w->flash_legs.eg.result = PATCH_OK;
            }
        }
        if (f->unit == info->units) f->phase = FF_DONE;
        return PATCH_OK;
    }
    if (whiteboard_cancelled()) return PATCH_CANCELLED;
    if (r == FS_MORE) return PATCH_OK;
    int out_rc = r == FS_MISMATCH ? PATCH_VERIFY : PATCH_IO;
    if (f->which == FF_WHICH_BOTH) {
        w->flash_legs.eg.state = SAP1_LEG_ERROR;
        w->flash_legs.eg.result = out_rc;
        w->flash_legs.eg.media_error = s->media_error;
    }
    return out_rc;
}

#if FF_SMP_RING
static void sync_both_whiteboard(struct flash_file *f, const struct flash_eg_ring *ring) {
    /* Lock-free atomic snapshot of CPU1's cache line 2 + CPU0's LI counters.
     * Safe to invoke from whiteboard_encode() during EP0 or sideband STATUS
     * polling while FF_EXEC_BOTH is actively running on both cores. */
    uint32_t eg_done = __atomic_load_n(&ring->done, __ATOMIC_ACQUIRE);
    uint32_t eg_ver = __atomic_load_n(&ring->verified, __ATOMIC_RELAXED);
    uint32_t eg_fail = __atomic_load_n(&ring->failures, __ATOMIC_RELAXED);
    uint32_t eg_touch = __atomic_load_n(&ring->touched, __ATOMIC_RELAXED);
    uint32_t eg_unit = __atomic_load_n(&ring->current_unit, __ATOMIC_RELAXED);
    uint32_t eg_phase = __atomic_load_n(&ring->phase, __ATOMIC_RELAXED);
    uint32_t eg_attempt = __atomic_load_n(&ring->attempt, __ATOMIC_RELAXED);
    uint32_t eg_step = __atomic_load_n(&ring->step_done, __ATOMIC_RELAXED);
    int32_t eg_rc = __atomic_load_n(&ring->result, __ATOMIC_RELAXED);
    int32_t eg_merr = __atomic_load_n(&ring->media_error, __ATOMIC_RELAXED);
    struct published_whiteboard *w = whiteboard_writer();
    if (eg_touch && !f->eg_nor_marked) {
        f->eg_nor_marked = 1;
        whiteboard_nor_changed();
    }
    if (f->li_touched || eg_touch) w->flash.touched = 1;
    uint32_t li_inflight_fail = f->seq_active ? f->seq.failures : 0;
    uint32_t ver_total = f->li_verified + eg_ver;
    uint32_t fail_total = f->li_failures + eg_fail;
    f->verified_total = ver_total;
    f->failures_total = fail_total;
    __atomic_store_n(&w->flash.verified, ver_total, __ATOMIC_RELAXED);
    __atomic_store_n(&w->flash.failures, fail_total + li_inflight_fail, __ATOMIC_RELAXED);
    __atomic_store_n(&w->job.done, ver_total, __ATOMIC_RELAXED);

    const struct flash_file_info *li_info = &f->plan.info[FLASH_FILE_LI];
    const struct flash_file_info *eg_info = &f->plan.info[FLASH_FILE_EG];
    struct flash_leg_progress *li = &w->flash_legs.li;
    struct flash_leg_progress *eg = &w->flash_legs.eg;

    __atomic_store_n(&w->flash_legs.active, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&w->flash_legs.mode, SAP1_FLASH_MODE_PARALLEL, __ATOMIC_RELAXED);

    uint32_t li_cur = f->unit < li_info->units ? f->unit : (li_info->units ? li_info->units - 1u : 0u);
    int32_t li_res = f->li_result;
    uint8_t li_state;
    if (!f->li_done) {
        li_state = SAP1_LEG_RUNNING;
    } else if (li_res == PATCH_OK && f->li_verified == li_info->units) {
        li_state = SAP1_LEG_DONE;
    } else if (li_res == PATCH_CANCELLED || (li_res == PATCH_OK && ring_cancelled(ring))) {
        li_state = SAP1_LEG_CANCELLED;
        if (li_res == PATCH_OK) li_res = PATCH_CANCELLED;
    } else {
        li_state = SAP1_LEG_ERROR;
    }
    __atomic_store_n(&li->units_done, f->li_verified, __ATOMIC_RELAXED);
    __atomic_store_n(&li->units_total, li_info->units, __ATOMIC_RELAXED);
    __atomic_store_n(&li->unit, li_cur, __ATOMIC_RELAXED);
    __atomic_store_n(&li->step_done, f->li_step_done, __ATOMIC_RELAXED);
    __atomic_store_n(&li->step_total, FLASH_LPAGE, __ATOMIC_RELAXED);
    __atomic_store_n(&li->phase, (uint8_t)(1u + FS_LWRITE), __ATOMIC_RELAXED);
    __atomic_store_n(&li->attempt, f->seq_active ? (f->seq.failures + 1u) : 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&li->failures, f->li_failures + li_inflight_fail, __ATOMIC_RELAXED);
    __atomic_store_n(&li->touched, f->li_touched ? 1u : 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&li->result, li_res, __ATOMIC_RELAXED);
    __atomic_store_n(&li->media_error, f->li_media_error, __ATOMIC_RELAXED);
    __atomic_store_n(&li->state, li_state, __ATOMIC_RELAXED);

    uint32_t eg_cur = eg_unit ? eg_unit : FF_EG_BASE_UNIT;
    uint32_t eg_sd = eg_step;
    uint8_t eg_state;
    if (!eg_done) {
        eg_state = SAP1_LEG_RUNNING;
    } else if (eg_rc == PATCH_OK) {
        eg_state = SAP1_LEG_DONE;
        eg_cur = eg_info->units ? (FF_EG_BASE_UNIT + eg_info->units - 1u) : FF_EG_BASE_UNIT;
        eg_sd = NOR_UNIT;
    } else if (eg_rc == PATCH_CANCELLED) {
        eg_state = SAP1_LEG_CANCELLED;
    } else {
        eg_state = SAP1_LEG_ERROR;
    }
    __atomic_store_n(&eg->units_done, eg_ver, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->units_total, eg_info->units, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->unit, eg_cur, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->step_done, eg_sd, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->step_total, NOR_UNIT, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->phase, (uint8_t)eg_phase, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->attempt, eg_attempt ? eg_attempt : 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->failures, eg_fail, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->touched, eg_touch ? 1u : 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->result, eg_rc, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->media_error, eg_merr, __ATOMIC_RELAXED);
    __atomic_store_n(&eg->state, eg_state, __ATOMIC_RELAXED);

    if (f->li_done) {
        /* Once LI completes (or stops), mirror live EG progress onto view 0 too. */
        w->flash.unit = eg_cur;
        w->flash.phase = (uint8_t)eg_phase;
        w->flash.attempt = eg_attempt ? eg_attempt : 1u;
        if (w->job.activity != WB_STOPPING && w->job.activity != WB_IDLE)
            w->job.activity = (eg_phase == 1u + FS_ERASE || eg_phase == 1u + FS_PROGRAM) ? WB_TARGET : WB_VERIFY;
        __atomic_store_n(&w->job.step_done, eg_sd, __ATOMIC_RELAXED);
        __atomic_store_n(&w->job.step_total, NOR_UNIT, __ATOMIC_RELAXED);
    }
}

static int feed_one_eg_slot(struct flash_file *f, struct flash_eg_ring *ring,
                            const struct patch_reader *eg) {
    const struct flash_file_info *eg_info = &f->plan.info[FLASH_FILE_EG];
    if (f->eg_queued >= eg_info->units) {
        if (!f->eg_eof) {
            ring->eof = 1u;
            smp_sev();
            f->eg_eof = 1;
        }
        return PATCH_OK;
    }
    uint32_t tail = ring->tail;
    smp_rmb();
    if ((uint32_t)(ring->head - tail) >= FF_RING_SLOTS)
        return PATCH_OK;

    uint32_t slot = ring->head & FF_RING_MASK;
    uint8_t *slot_buf = ring->buf + (size_t)slot * NOR_UNIT;
    uint64_t off = (uint64_t)f->eg_queued * NOR_UNIT;
    uint64_t rem = eg_info->payload_bytes - off;
    uint32_t n = rem < NOR_UNIT ? (uint32_t)rem : NOR_UNIT;
    if (eg->read(eg->context, off, slot_buf, n))
        return whiteboard_cancelled() ? PATCH_CANCELLED : PATCH_IO;

    ring->meta[slot].unit = FF_EG_BASE_UNIT + f->eg_queued;
    ring->meta[slot].payload_len = n;
    smp_wmb();
    ring->head = ring->head + 1u;
    ++f->eg_queued;
#ifdef USB_HOST_TEST
    {
        uint32_t depth = ring->head - ring->tail;
        if (depth > flash_both_host_ring_high) flash_both_host_ring_high = depth;
    }
#endif
    if (f->eg_queued == eg_info->units) {
        ring->eof = 1u;
        f->eg_eof = 1;
    }
    smp_sev();
    return PATCH_OK;
}

static void both_stop_legs(struct flash_file *f, struct flash_eg_ring *ring, int rc) {
    if (f->li_result == PATCH_OK) f->li_result = rc;
    f->li_done = 1;
    f->eg_eof = 1;
    ring->cancel = 1u;
    ring->eof = 1u;
    smp_sev();
}

static int exec_both_step(struct flash_file *f, const struct patch_reader *eg,
                          const struct patch_reader *li, uint8_t *stage,
                          uint8_t *work, unsigned capacity) {
    (void)work;
    if (!eg || !li || !stage || capacity < FLASH_LPAGE) return PATCH_STATE;
    const struct flash_file_info *li_info = &f->plan.info[FLASH_FILE_LI];
    const struct flash_file_info *eg_info = &f->plan.info[FLASH_FILE_EG];
    uint32_t pages = li_info->units;
    if (pages > HISTORY_FIRST) return PATCH_TARGET;

    struct flash_eg_ring *ring = &flash_eg_ring_state;
    struct published_whiteboard *w = whiteboard_writer();

    if (!f->parallel_active) {
        if (whiteboard_cancelled()) return PATCH_CANCELLED;
        memset(ring, 0, sizeof *ring);
        ring->buf = flash_eg_ring_buf;
        ring->total_units = eg_info->units;
        f->li_done = 0;
        f->li_touched = 0;
        f->eg_eof = 0;
        f->eg_nor_marked = 0;
        f->li_verified = 0;
        f->li_failures = 0;
        f->li_step_done = 0;
        f->eg_queued = 0;
        f->li_result = PATCH_OK;
        f->li_media_error = 0;

        /* Pre-fill the first EG unit before releasing/waking CPU1 so CPU1
         * begins erasing immediately and any early card-read error aborts
         * before launching a secondary worker. */
        int frc = feed_one_eg_slot(f, ring, eg);
        if (frc) {
            w->flash_legs.eg.result = frc;
            w->flash_legs.eg.state = frc == PATCH_CANCELLED ? SAP1_LEG_CANCELLED : SAP1_LEG_ERROR;
            return frc;
        }

        int launched = 0;
#if ZR_SMP && defined(__aarch64__) && !defined(USB_HOST_TEST)
        nor_worker_bind(&ring->cancel, &ring->step_done);
        if (cpu_dispatch_core1(flash_eg_worker_entry, ring) == 0) {
            launched = 1;
        } else {
            nor_worker_bind(NULL, NULL);
        }
#elif defined(USB_HOST_TEST)
        memset(&host_eg_worker, 0, sizeof host_eg_worker);
        if (!flash_both_host_fail_smp) {
            launched = 1;
            flash_both_host_parallel_used = 1u;
        }
#endif
        if (!launched) {
            /* Graceful fallback to sequential LI-then-EG if secondary core is unavailable. */
            w->flash_legs.active = 1u;
            w->flash_legs.mode = SAP1_FLASH_MODE_SEQUENTIAL;
            w->flash_legs.li.state = SAP1_LEG_RUNNING;
            w->flash_legs.eg.state = SAP1_LEG_IDLE;
            f->phase = FF_EXEC_LI;
            f->unit = 0;
            f->seq_active = 0;
            f->li_buf_count = 0;
            return PATCH_OK;
        }
        w->flash_legs.active = 1u;
        w->flash_legs.mode = SAP1_FLASH_MODE_PARALLEL;
        w->flash_legs.li.state = SAP1_LEG_RUNNING;
        w->flash_legs.eg.state = SAP1_LEG_RUNNING;
        f->parallel_active = 1;
        active_parallel_file = f;
        whiteboard_set_flash_hook(sync_active_both_hook);
    }

    /* Propagate host cancellation to CPU1 and check if CPU1 raised a fatal error. */
    if (whiteboard_cancelled() && !ring_cancelled(ring)) {
        both_stop_legs(f, ring, PATCH_CANCELLED);
    } else if (ring_cancelled(ring)) {
        f->li_done = 1;
        if (!f->eg_eof) {
            ring->eof = 1u;
            f->eg_eof = 1;
            smp_sev();
        }
    }

    sync_both_whiteboard(f, ring);

    /* Top up the EG DRAM ring from card on CPU0 while slots are free. */
    while (!f->eg_eof && !ring_cancelled(ring)) {
        uint32_t tail = ring->tail;
        smp_rmb();
        if ((uint32_t)(ring->head - tail) >= FF_RING_SLOTS) break;
        int frc = feed_one_eg_slot(f, ring, eg);
        if (frc) {
            both_stop_legs(f, ring, frc);
            break;
        }
        patch_control_point();
        if (whiteboard_cancelled()) {
            both_stop_legs(f, ring, PATCH_CANCELLED);
            break;
        }
    }

    /* Run up to 8 LI pages on CPU0 concurrently with CPU1's EG leg. */
    if (!f->li_done && !ring_cancelled(ring)) {
        struct flash_sequence *s = &f->seq;
        for (unsigned burst = 0; burst < 8u; ++burst) {
            if (whiteboard_cancelled()) {
                both_stop_legs(f, ring, PATCH_CANCELLED);
                break;
            }
            if (ring_cancelled(ring)) {
                f->li_done = 1;
                break;
            }
            if (!f->seq_active) {
                if (f->unit >= pages) {
                    f->li_done = 1;
                    f->li_buf_count = 0;
                    break;
                }
                if (!f->li_buf_count || f->unit < f->li_buf_base ||
                    f->unit >= f->li_buf_base + f->li_buf_count) {
                    uint32_t batch = pages - f->unit;
                    if (batch > NOR_UNIT / FLASH_LPAGE) batch = NOR_UNIT / FLASH_LPAGE;
                    f->li_buf_count = 0;
                    if (li->read(li->context, (uint64_t)f->unit * FLASH_LPAGE,
                                 stage, batch * FLASH_LPAGE)) {
                        both_stop_legs(f, ring, whiteboard_cancelled() ? PATCH_CANCELLED : PATCH_IO);
                        break;
                    }
                    f->li_buf_base = f->unit;
                    f->li_buf_count = batch;
                }
                *s = (struct flash_sequence){ .phase = FS_LWRITE, .base = f->unit, .units = 1 };
                f->seq_active = 1;
            }
            w->flash.unit = f->unit;
            w->flash.phase = (uint8_t)(1u + FS_LWRITE);
            w->flash.attempt = s->failures + 1u;
            w->job.activity = WB_TARGET;
            w->job.step_done = 0;
            w->job.step_total = FLASH_LPAGE;
            f->li_step_done = 0;
            w->flash_legs.li.unit = f->unit;
            w->flash_legs.li.step_done = 0;
            w->flash_legs.li.attempt = s->failures + 1u;
            if (!f->li_opened) {
                unsigned orc = nand_ftl_patch_open(pages);
                if (whiteboard_cancelled()) {
                    both_stop_legs(f, ring, PATCH_CANCELLED);
                    break;
                }
                if (orc) {
                    s->media_error = (int)orc;
                    f->li_media_error = (int32_t)orc;
                    ++s->failures;
                    if (s->failures >= 3u) both_stop_legs(f, ring, PATCH_IO);
                    sync_both_whiteboard(f, ring);
                    break;
                }
                f->li_opened = 1;
            }
            f->li_touched = 1;
            w->flash.touched = 1;
            w->flash_legs.li.touched = 1;
            const uint8_t *page_data = stage + (size_t)(f->unit - f->li_buf_base) * FLASH_LPAGE;
            int rc = nand_nisi_write_batch(f->unit, pages, page_data, f->unit + 1u == pages);
            if (whiteboard_cancelled()) {
                both_stop_legs(f, ring, PATCH_CANCELLED);
                break;
            }
            if (rc) {
                f->li_opened = 0;
                s->media_error = rc;
                f->li_media_error = rc;
                ++s->failures;
                if (s->failures >= 3u)
                    both_stop_legs(f, ring, rc == ND_HASH ? PATCH_VERIFY : PATCH_IO);
                sync_both_whiteboard(f, ring);
                break;
            }
            f->li_failures += s->failures;
            ++f->li_verified;
            f->li_media_error = 0;
            f->li_step_done = FLASH_LPAGE;
            f->seq_active = 0;
            w->job.step_done = FLASH_LPAGE;
            sync_both_whiteboard(f, ring);
            patch_control_point();
            ++f->unit;
            if (f->unit == pages) {
                f->li_done = 1;
                f->li_buf_count = 0;
                break;
            }
        }
    }

#ifdef USB_HOST_TEST
    flash_both_host_step(ring);
#endif

    sync_both_whiteboard(f, ring);

    if (!f->li_done || !eg_worker_joined(ring))
        return PATCH_OK;

    /* Both legs have stopped and CPU1 has returned to idle WFE. */
#if ZR_SMP && defined(__aarch64__) && !defined(USB_HOST_TEST)
    nor_worker_bind(NULL, NULL);
#endif
    whiteboard_set_flash_hook(NULL);
    active_parallel_file = NULL;
    f->parallel_active = 0;
    sync_both_whiteboard(f, ring);

    int li_rc = f->li_result;
    int eg_rc = ring->result;
    if (li_rc != PATCH_OK && li_rc != PATCH_CANCELLED)
        return li_rc;
    if (eg_rc != PATCH_OK && eg_rc != PATCH_CANCELLED) {
        f->seq.media_error = ring->media_error;
        w->flash.unit = ring->current_unit;
        return eg_rc;
    }
    if (whiteboard_cancelled() || li_rc == PATCH_CANCELLED || eg_rc == PATCH_CANCELLED)
        return PATCH_CANCELLED;

    w->flash.unit = FF_EG_BASE_UNIT + eg_info->units - 1u;
    w->job.step_done = NOR_UNIT;
    f->phase = FF_DONE;
    return PATCH_OK;
}
#else
static int exec_both_step(struct flash_file *f, const struct patch_reader *eg,
                          const struct patch_reader *li, uint8_t *stage,
                          uint8_t *work, unsigned capacity) {
    (void)work;
    if (!eg || !li || !stage || capacity < FLASH_LPAGE) return PATCH_STATE;
    const struct flash_file_info *li_info = &f->plan.info[FLASH_FILE_LI];
    if (li_info->units > HISTORY_FIRST) return PATCH_TARGET;
    if (whiteboard_cancelled()) return PATCH_CANCELLED;
    struct published_whiteboard *w = whiteboard_writer();
    f->li_verified = 0;
    f->li_failures = 0;
    w->flash_legs.active = 1u;
    w->flash_legs.mode = SAP1_FLASH_MODE_SEQUENTIAL;
    w->flash_legs.li.state = SAP1_LEG_RUNNING;
    w->flash_legs.eg.state = SAP1_LEG_IDLE;
    f->phase = FF_EXEC_LI;
    f->unit = 0;
    f->seq_active = 0;
    f->li_buf_count = 0;
    return PATCH_OK;
}
#endif

int flash_file_step(struct flash_file *f, const struct patch_reader *eg,
                    const struct patch_reader *li, uint8_t *stage,
                    uint8_t *work, unsigned capacity) {
    switch (f->phase) {
    case FF_SCAN:      return scan_step(f, eg, li, work, capacity);
    case FF_EXEC_LI:   return exec_li_step(f, li, stage, work, capacity);
    case FF_EXEC_EG:   return exec_eg_step(f, eg, stage, work, capacity);
    case FF_EXEC_BOTH: return exec_both_step(f, eg, li, stage, work, capacity);
    default:           return PATCH_STATE;
    }
}
#endif
