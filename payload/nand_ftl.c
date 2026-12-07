#include "client_framed.h"
#include "whiteboard.h"
#include "patch_job.h"
#include "nf_init.h"
#include "nand_private.h"
/* FTL-faithful logical NAND commands (lstat/lread/lpull/lwrite/ldiscard).
 * Reuses the qualified ordinary read, bulk capture and single-op mutate primitives.
 * All state lives in nand_arena+0x4000 (0B BSS); invalidated on physical/dump ops. */
#include "nand_ftl.h"
#include "nand_history.h"
#include "probe.h"
#include "shell.h"
#include "crc32.h"
#include "icache.h"
#include "usb/internal.h"
#include <stddef.h>
#include <string.h>

#if defined(__aarch64__) && !defined(USB_HOST_TEST)
extern uint32_t crc32_zero_words(uint32_t, unsigned);
#endif

#define FTL_L   __attribute__((section(".ftl_code_l")))
#define FTL_A   __attribute__((section(".ftl_code_a")))
#define FTL_B   __attribute__((section(".ftl_code_b")))
#define FTL_C   __attribute__((section(".ftl_code_c")))
#define FTL_S   __attribute__((section(".shell_stream")))
#define FTL_U   __attribute__((section(".ftl_code_u")))
#define FTL_ROA __attribute__((section(".ftl_ro_a")))
#define FTL_ROB __attribute__((section(".ftl_ro_b")))
#define NOINL   __attribute__((noinline))

#define FTL_MAGIC       0x314c5446u /* "FTL1" */
#define FTL_BLOCKS      1024u
#define MAP_VEC_FIRST   1u
#define MAP_VEC_PAGES   108u        /* idx 1..108: 108 * 512 = 55,296 u32 entries */
#define MAP_STATE_FIRST 109u        /* idx 109..110: 2 pages (1024 u32 words, 1014 active) */
#define MAP_BMAP_FIRST  111u        /* idx 111..114: 4 pages (8192B row liveness bitmap) */
#define MAP_JRN_FIRST   115u        /* idx 115..255: 141 binary journal pages */
#define MAP_JRN_CAP     141u
#define OVL_CAP         1024u       /* stock 0xa04af4320 pending overlay cap (0x400) */
#define KILL_CAP        64u         /* stock 0xa04afb020 orphan-row kill list cap (0x40) */
#define TAIL_JW_CAP     256u        /* up to 128 unjournaled tail pages * 2 u32 op1 words */
#define OPS_CAP         (4u + MAP_JRN_FIRST + 4u + 2u + 5u) /* map erases/pages, header rotation and data op */
#define CHECK_BATCH     8u          /* max physical page reads per cooperative step */
#define UNMAPPED_ROW    0xffffffffu

enum {
    PH_IDLE, PH_STAT, PH_READ_DUMP,
    PH_CHECK, PH_CONFIRM, PH_RECHECK, PH_EXEC, PH_ERROR
};

enum { OP_STAT = 1, OP_READ, OP_WRITE, OP_DISCARD, OP_LPULL };

enum {
    K_ERASE = 1,
    K_DATA,          /* type 2: logical data page */
    K_JRN_PAIR,      /* type 7: [tail_op1*, op3(A), op3(B), op4(A,B), op5(0,0)] */
    K_JRN_DATA,      /* type 7: [tail_op1*, op1(lpn,old,new), op5(ca,cb)] */
    K_JRN_DISC,      /* type 7: [tail_op1*, op2(lpn,old), op5(ca,cb)] */
    K_MAP_ERASE, K_MAP_PAGE, K_HEADER_ERASE, K_HEADER, K_HEADER_COMMIT, K_HEADER_RETIRE
};

struct ftl_op {
    uint8_t kind, flags; /* flags bit0: block erased earlier in plan */
    uint16_t row;
};

struct ftl_ovl {
    uint32_t lpn, row;
};

struct __attribute__((aligned(64))) nand_ftl {
    uint32_t magic, mounted, generation, state;
    /* Contiguous plan CRC header: op..op_count (20B) + ops[0..op_count-1] */
    uint32_t op, req_lpn, old_row, new_row, op_count;
    struct ftl_op ops[OPS_CAP];
    uint32_t age, skip_lf, line_len;
    uint32_t code, read_code, read_status, read_crc;
    uint32_t crc, target_crc, staged_crc;
    char *out_p;
    uint32_t out_n, out_cap;
    uint8_t blank, in_ovl;
    uint16_t cached_vec;

    /* Zeroed at mount_ftl start [hdr_seq .. map_blocks) */
    uint64_t hdr_seq, max_seq, next_seq, last_seq;
    uint32_t hdr_block, hdr_page;
    uint32_t logical_pages, journal_used, mapped_pages, history_mapped, ovl_count, kill_count, tail_jwords;
    uint32_t checkpoint_mapped, checkpoint_private;
    uint16_t hdr_end;
    uint8_t alloc_mode, max_seq_type, erased_mask;
    uint16_t map_blocks[4];

    /* Initialized to 0xff at mount_ftl start [max_tail_old_row .. report_row);
     * pair/cursor/prev and q[0..1] stay contiguous for multi-key o_list16. */
    uint32_t max_tail_old_row;
    uint16_t pair[2], cursor[2], prev[2];
    uint16_t q[2][6];

    /* Command & plan working fields */
    uint32_t report_row, dump_row, jrn_row, op_index, check_page;
    uint16_t plan_pair[2], plan_cur[2];
    uint16_t post_q[2][6];
    uint16_t new_map[4], header_start, other_header;
    uint16_t publish_row, next_header_page;
    uint8_t header[0x2f8] __attribute__((aligned(4)));
    struct nand_write_result wres;
    uint8_t good_bitmap[128];
    char line[16];
    uint8_t no_confirm;

    /* Keep staged_main and page_buf at <4KiB offsets for 1-insn add addressing */
    uint8_t __attribute__((aligned(64))) staged_main[NAND_FTL_LPAGE_BYTES];
    uint8_t __attribute__((aligned(64))) page_buf[2080];

    uint32_t kill_rows[KILL_CAP];
    uint32_t tail_jw[TAIL_JW_CAP];
    uint32_t block_state[FTL_BLOCKS];
    uint8_t live_bitmap[8192];
    struct ftl_ovl ovl[OVL_CAP];
    uint32_t __attribute__((aligned(8))) vec_buf[512];
};

#define FTL_DIRECT ((struct nand_ftl *)(void *)(nand_arena + NAND_FTL_ARENA_OFFSET))
static FTL_L __attribute__((noipa)) struct nand_ftl *ftl_ptr(void) { return FTL_DIRECT; }
static FTL_L NOINL struct nand_ftl *ftl_live(void) {
    struct nand_ftl *f = ftl_ptr();
    return whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE && f->magic==FTL_MAGIC ? f : 0;
}
/* Call only after admission. Physical jobs and scout share this arena. */
static FTL_L struct nand_ftl *ftl_acquire(void) {
    struct nand_ftl *f = ftl_ptr();
    if (f->magic != FTL_MAGIC) {
        f->magic = FTL_MAGIC;
        f->mounted = 0;
        f->state = PH_IDLE;
        f->generation = 0;
    }
    return f;
}
FTL_U unsigned nand_ftl_is_mounted(void) {
    struct nand_ftl *f = ftl_live();
    return f && f->mounted ? 1u : 0u;
}
_Static_assert(sizeof(struct nand_ftl) <= NAND_FTL_ARENA_LIMIT, "FTL struct exceeds 32KiB arena slice");
_Static_assert(offsetof(struct nand_ftl, ops) - offsetof(struct nand_ftl, op) == 20u,
               "plan CRC header fields must remain contiguous");
_Static_assert(offsetof(struct nand_ftl, prev) - offsetof(struct nand_ftl, pair) == 8u,
               "pair/cursor/prev must remain contiguous");
_Static_assert(offsetof(struct nand_ftl, live_bitmap) == offsetof(struct nand_ftl, block_state) + 4096u,
               "block_state and live_bitmap must remain contiguous");

static FTL_ROB const char hdr_sig[33] = ".__ANAND_DEVICE_DRIVER_SIG_TJ__.";
static FTL_ROA const char k_stat0[] = "hdr_block hdr_page :hdr_seq :next_seq";
static FTL_ROA const char k_stat1[] = "logical_pages mapped_pages unmapped_pages live_pages";
static FTL_ROB const char k_stat2[] = "free_even free_odd active wl bad bad_bitmap";
static FTL_ROA const char k_lwrite[] = "lpn ~old_row new_row block page jrn_row";

static inline const uint32_t *u32p(const void *p) { return (const uint32_t *)p; }
static inline uint32_t *buf32(struct nand_ftl *f) { return (uint32_t *)(void *)f->page_buf; }
static inline uint64_t pack_seq(uint32_t hi, uint32_t lo) { return ((uint64_t)hi << 32) | lo; }
static inline uint64_t meta_seq(const uint8_t *p) { return pack_seq(u32p(p)[516], u32p(p)[517]); }

static FTL_C NOINL uint32_t crc_lpage(const void *p) {
    return crc32_update(UINT32_MAX, p, NAND_FTL_LPAGE_BYTES) ^ UINT32_MAX;
}

static FTL_A NOINL unsigned seq_track(struct nand_ftl *f, uint64_t seq, uint8_t type) {
    if (seq != UINT64_MAX && seq > f->max_seq) {
        f->max_seq = seq;
        f->max_seq_type = type;
        return 1u;
    }
    return 0;
}

static FTL_L NOINL void o_ch(char c) {
    struct nand_ftl *f = ftl_ptr();
    if (f->out_n < f->out_cap) f->out_p[f->out_n++] = c;
}
static FTL_S NOINL void o_str(const char *s) { while (*s) o_ch(*s++); }
static FTL_S NOINL void o_num(uint32_t v, unsigned digits) {
    char b[12]; unsigned n = 0, base = digits ? 16u : 10u;
    do { b[n++] = "0123456789abcdef"[v % base]; v /= base; } while (v || n < digits);
    while (n) o_ch(b[--n]);
}
/* Space-separated keys: '#k'->8hex, '~k'->dec/"none", ':k'->0xHI:0xLO (lo,hi pair), 'k'->dec. */
static FTL_S void o_pairs(const char *keys, const uint32_t *vals) {
    while (*keys) {
        char mode = (*keys == '#' || *keys == '~' || *keys == ':') ? *keys++ : 0;
        o_ch(' ');
        while (*keys && *keys != ' ') o_ch(*keys++);
        o_ch('=');
        uint32_t v = *vals++;
        if (mode == ':') {
            uint32_t hi = *vals++;
            o_str("0x"); o_num(hi, 8u); o_str(":0x"); o_num(v, 8u);
        } else if (mode == '~' && v == UNMAPPED_ROW) {
            o_str("none");
        } else {
            o_num(v, mode == '#' ? 8u : 0u);
        }
        if (*keys == ' ') ++keys;
    }
}
static FTL_C void o_list16(const char *keys, const uint16_t *arr, unsigned n) {
    while (*keys) {
        o_ch(' ');
        while (*keys && *keys != ' ') o_ch(*keys++);
        for (unsigned i = 0; i < n; ++i) {
            uint16_t v = *arr++;
            o_ch(i ? ',' : '=');
            if (v == 0xffffu) o_str("none"); else o_num(v, 0);
        }
        if (*keys == ' ') ++keys;
    }
}

static FTL_A NOINL unsigned good_block(const struct nand_ftl *f, uint32_t blk) {
    return blk < FTL_BLOCKS && ((f->good_bitmap[blk >> 3] >> (blk & 7u)) & 1u);
}
/* mode: 0=active data blk, 1=map blk */
static FTL_U NOINL unsigned valid_blk(const struct nand_ftl *f, uint16_t b, unsigned par, unsigned mode) {
    if (b < f->hdr_end || b >= FTL_BLOCKS || (b & 1u) != par || !good_block(f, b)) return 0;
    unsigned mb = 0;
    for (unsigned i = 0; i < 4u; ++i) if (f->map_blocks[i] == b) mb = 1u;
    return mb == mode;
}
static FTL_S NOINL unsigned valid_pair(const struct nand_ftl *f, uint16_t pa, uint16_t pb, unsigned allow_ff) {
    if (allow_ff && pa == 0xffffu && pb == 0xffffu) return 1u;
    return valid_blk(f, pa, 0, 0) && valid_blk(f, pb, 1u, 0);
}
static FTL_C NOINL unsigned valid_pair_cursors(const struct nand_ftl *f, const uint16_t p[2], const uint16_t c[2]) {
    if (p[0] == 0xffffu && p[1] == 0xffffu) return c[0] >= 64u && c[1] >= 64u;
    return valid_pair(f, p[0], p[1], 0) && c[0] <= 64u && c[1] <= 64u && (c[0] == c[1] || c[0] == c[1] + 1u);
}
static inline uint32_t map_row_of(const uint16_t mb[4], uint32_t idx) {
    return ((uint32_t)mb[idx >> 6] << 6) | (idx & 63u);
}
static FTL_U NOINL unsigned admit_ftl(const struct nand_ftl *f) {
#ifdef PAYLOAD_MILESTONE_N
    if (shell_patch_committed())
        return nand_write_active() ? ND_BUSY : nand_check_read_admit();
#endif
    return nand_write_active() ? ND_BUSY : nand_session_admit(f->generation);
}
static unsigned admit_ftl_read(const struct nand_ftl *f) {
#ifdef PAYLOAD_MILESTONE_N
    if (shell_patch_checking() || nand_ftl_local_reader())
        return nand_write_active() ? ND_BUSY : nand_check_read_admit();
#endif
    return admit_ftl(f);
}

static FTL_U unsigned blk_live(const struct nand_ftl *f, uint32_t blk) {
    const uint8_t *p = f->live_bitmap + ((blk - f->hdr_end) << 3);
    unsigned n = 0;
    for (unsigned i = 0; i < 8u; ++i) {
        unsigned v = p[i];
        while (v) { v &= v - 1u; ++n; }
    }
    return n;
}

/* Stock 4118c7f4 / 4118c070: mode 0=read bit, 1=set on active blk, 2=clear on active blk; -1 on err. */
static FTL_S NOINL int bmap_op(struct nand_ftl *f, uint32_t row, int mode) {
    uint32_t base = (uint32_t)f->hdr_end << 6;
    if (row < base || row >= NAND_MANAGED_PAGES) return -1;
    uint32_t rel = row - base;
    uint8_t *byte = &f->live_bitmap[rel >> 3], mask = (uint8_t)(1u << (rel & 7u));
    if (mode == 0) return (*byte & mask) ? 1 : 0;
    if ((f->block_state[(row >> 6) - f->hdr_end] & 3u) != 1u) return 0;
    if (mode == 1) { *byte |= mask; return 0; }
    if (blk_live(f, row >> 6) == 0) return -1;
    *byte &= (uint8_t)~mask;
    return 0;
}

/* Stock 4118c4f4(blk): bounds check [hdr_end, 1024), active-pair guard, dead-block transition. */
static FTL_S NOINL unsigned release_if_dead(struct nand_ftl *f, uint32_t blk) {
    uint32_t b16 = blk & 0xffffu;
    if (b16 < f->hdr_end || b16 >= FTL_BLOCKS) return ND_HASH;
    if (b16 != f->pair[0] && b16 != f->pair[1]) {
        uint32_t idx = b16 - f->hdr_end;
        if (((f->block_state[idx] >> 2) & 1u) == 0 && blk_live(f, b16) == 0)
            f->block_state[idx] = (f->block_state[idx] & ~3u) | 4u;
    }
    return ND_OK;
}

/* Stock 4118c070 + 4118c4f4: update live_bitmap on active blocks, release dead old block. */
static FTL_S unsigned track_and_release(struct nand_ftl *f, uint32_t old_row,
                                        uint32_t new_row, unsigned check_rel) {
    if ((new_row != UNMAPPED_ROW && bmap_op(f, new_row, 1) < 0) ||
        (old_row != UNMAPPED_ROW && bmap_op(f, old_row, 2) < 0))
        return ND_HASH;
    return check_rel ? release_if_dead(f, old_row >> 6) : ND_OK;
}

static FTL_S unsigned is_killed_row(const struct nand_ftl *f, uint32_t row) {
    for (unsigned i = 0; i < f->kill_count; ++i)
        if (f->kill_rows[i] == row) return 1u;
    return 0;
}

/* Stock 4118dd9c: update existing pending-overlay entry in place, else append up to 1024. */
static FTL_S unsigned ovl_put(struct nand_ftl *f, uint32_t lpn, uint32_t row) {
    if (lpn >= f->logical_pages || (row != UNMAPPED_ROW && row >= NAND_MANAGED_PAGES))
        return ND_HASH;
    for (unsigned i = 0; i < f->ovl_count; ++i)
        if (f->ovl[i].lpn == lpn) { f->ovl[i].row = row; return ND_OK; }
    if (f->ovl_count >= OVL_CAP) return ND_RANGE;
    f->ovl[f->ovl_count++] = (struct ftl_ovl){ lpn, row };
    return ND_OK;
}

static FTL_S void append_op1_words(uint32_t *dst, uint32_t lpn, uint32_t old_row, uint32_t new_row) {
    uint32_t l20 = lpn & 0xfffffu;
    uint32_t o20 = old_row == UNMAPPED_ROW ? 0xfffffu : (old_row & 0xfffffu);
    dst[0] = 1u | (l20 << 4) | ((o20 & 0xff000u) << 12);
    dst[1] = (o20 & 0xfffu) | ((new_row & 0xfffffu) << 12);
}
static FTL_S void append_op2_words(uint32_t *dst, uint32_t lpn, uint32_t old_row) {
    dst[0] = 2u | ((lpn & 0xffffffu) << 8);
    dst[1] = old_row;
}

/* Stock 4118cba4: (state & 3)==0 & not queued; mode 1 picks first free, mode 0 excludes prev[0..1] & minimizes wear. */
static FTL_U NOINL uint16_t select_candidate(const struct nand_ftl *f, unsigned parity,
                                               const uint16_t excl[6], const uint16_t *reserved) {
    uint64_t win = icache_window_open();
    uint16_t best = 0xffffu;
    uint32_t best_wear = UINT32_MAX;
    for (uint32_t b = f->hdr_end; b < FTL_BLOCKS; ++b) {
        if ((b & 1u) != parity) continue;
        uint32_t w = f->block_state[b - f->hdr_end];
        if ((w & 3u) != 0) continue;
        unsigned skip = 0;
        for (unsigned i = 0; i < 6u; ++i) if (excl[i] == b) skip = 1u;
        if (reserved)
            for (unsigned i = 0; i < 4; ++i) if (reserved[i] == b) skip = 1u;
        if (skip) continue;
        if (f->alloc_mode == 1u) { best = (uint16_t)b; break; }
        if (b != f->prev[0] && b != f->prev[1] && (w >> 15) < best_wear) {
            best_wear = w >> 15;
            best = (uint16_t)b;
        }
    }
    icache_window_close(win);
    return best;
}

static uint16_t find_candidate(const struct nand_ftl *f, unsigned parity, const uint16_t excl[6]) {
    return select_candidate(f, parity, excl, NULL);
}

static FTL_U unsigned span_all_ff(const uint64_t *m256, const uint64_t m3[3]) {
    uint64_t acc = m3[0] & m3[1] & m3[2];
    for (unsigned i = 0; i < 256u; ++i) acc &= m256[i];
    return acc == UINT64_MAX;
}

#ifdef PAYLOAD_MILESTONE_N
static FTL_U NOINL unsigned read_phys_fast(struct nand_ftl *f, uint32_t row) {
    uint32_t chain[2] = { UINT32_MAX, UINT32_MAX };
    struct nand_record rec = { 0 };
    nd.measured &= ~NM_META;
    uint64_t win = icache_window_open();
    (void)nand_capture(row, nd_observation, nd_observation + 2048u, chain, &rec);
    unsigned code = rec.flags >> NP_REASON_SHIFT;
    f->read_code = code; f->read_status = rec.status; f->read_crc = rec.crc;
    unsigned measured = (rec.flags & (NP_OBSERVED | NP_GUARD)) == (NP_OBSERVED | NP_GUARD) &&
                        rec.status != UINT32_MAX;
    if (!measured) { icache_window_close(win); return code ? code : ND_EXTENT; }
    unsigned ff = span_all_ff((const uint64_t *)(const void *)nd_observation,
                              (const uint64_t *)(const void *)(nd_observation + 2048u));
    icache_window_close(win);
    if (code == ND_OK || (code == ND_ECC && ff)) {
        f->blank = (uint8_t)ff;
        return ND_OK;
    }
    return code;
}
#endif

static FTL_U NOINL unsigned read_phys(struct nand_ftl *f, uint32_t row) {
#ifdef PAYLOAD_MILESTONE_N
    if (whiteboard_get()->info.mount==WB_MOUNTING && nand_ftl_deadline_expired()) return ND_TIMEOUT;
#endif
    f->blank = 0;
    if (row >= NAND_MANAGED_PAGES) return ND_RANGE;
#ifdef PAYLOAD_MILESTONE_N
    patch_control_point();
    if ((shell_patch_active() || shell_patch_committed()) && nd.profile == NPRO_ORDINARY &&
        !nd.active && !nd.raw_attempt && !nd.poison && !nd.quarantined &&
        ns.owner == SO_ORDINARY && sc.owner == SO_ORDINARY)
        return read_phys_fast(f, row);
#endif
    unsigned code = nand_read_once(row >> 6, row & 63u, 1);
    f->read_code = code; f->read_status = nd.page.status; f->read_crc = nd.page.crc;
    unsigned measured = (nd.measured & NM_RAM) == NM_RAM && (nd.page.flags & NP_OBSERVED) &&
                        !nd.canary_before && !nd.canary_after && (nd.page.flags & NP_GUARD);
    unsigned ff = nd.data_all_ff && nd.meta_all_ff;
    if (!measured || nd.page.status == UINT32_MAX) return code ? code : ND_EXTENT;
    if (code == ND_OK || (code == ND_ECC && ff && nd.page.changed == NAND_SPAN)) {
        if (code == ND_ECC && nd.poison && nd.reason == ND_ECC && nd.retired && !nd.quarantined)
            nd.poison = nd.reason = 0;
        f->blank = (uint8_t)ff;
        return ND_OK;
    }
    return code;
}

static FTL_S unsigned read_map_typed(struct nand_ftl *f, uint32_t idx, uint8_t type) {
    unsigned rc = read_phys(f, map_row_of(f->map_blocks, idx));
    const uint8_t *obs = nd_observation;
    if (rc || f->blank) return rc;
    if (obs[2048] != 0xffu) return ND_HASH;
    if (type == 7u && obs[2049] == 0u) return ND_OK;
    if (obs[2049] != type) return ND_HASH;
    if (type != 4u) (void)seq_track(f, meta_seq(obs), type);
    return ND_OK;
}

static unsigned base_vector(struct nand_ftl *f,unsigned v,struct nand_record *error);
static FTL_B NOINL unsigned lookup_req_lpn(struct nand_ftl *f) {
    uint32_t lpn = f->req_lpn;
    f->in_ovl = 0;
    if (lpn >= f->logical_pages) return ND_RANGE;
    uint64_t win = f->ovl_count > 16u ? icache_window_open() : 0;
    for (unsigned i = f->ovl_count; i > 0; --i) {
        if (f->ovl[i - 1].lpn == lpn) {
            uint32_t r = f->ovl[i - 1].row;
            if (r != UNMAPPED_ROW) {
                int lb = bmap_op(f, r, 0);
                if (lb < 0) { icache_window_close(win); return ND_HASH; }
                if (lb == 0) r = UNMAPPED_ROW;
            }
            f->in_ovl = 1u;
            f->old_row = r;
            icache_window_close(win);
            return ND_OK;
        }
    }
    icache_window_close(win);
    struct nand_record error={0};
    unsigned rc=base_vector(f,lpn>>9,&error);
    if(rc) return rc;
    uint32_t r=f->vec_buf[lpn&511u];
    if (r != UNMAPPED_ROW && is_killed_row(f, r)) r = UNMAPPED_ROW;
    f->old_row = r;
    return ND_OK;
}

/* Stock 41191f70..41192194: binary journal replay. */
static FTL_A unsigned replay_journal_page(struct nand_ftl *f, const uint8_t *obs) {
    uint64_t win = icache_window_open();
    unsigned rc = ND_OK;
    memcpy(f->page_buf, obs, 2048u);
    const uint32_t *jw = buf32(f);
    unsigned idx = 0;
    while (idx < 512u) {
        uint32_t w0 = jw[idx];
        unsigned op = w0 & 0xfu;
        if (op < 1u || op > 5u) break; /* 41191fb4..41191fbc: sub #1; cmp #4; b.hi done */
        if (op == 5u) {
            f->cursor[0] = (uint16_t)((w0 >> 16) & 0xffu);
            f->cursor[1] = (uint16_t)(w0 >> 24);
            ++idx;
            continue;
        }
        if (idx + 1u >= 512u) { rc = ND_HASH; break; }
        uint32_t w1 = jw[idx + 1u];
        idx += 2u;
        if (op == 1u) {
            uint32_t l20 = (w0 >> 4) & 0xfffffu;
            uint32_t o20 = ((w0 >> 12) & 0xff000u) | (w1 & 0xfffu);
            uint32_t n20 = (w1 >> 12) & 0xfffffu;
            uint32_t old_r = o20 == 0xfffffu ? UNMAPPED_ROW : o20;
            uint32_t new_r = n20 == 0xfffffu ? UNMAPPED_ROW : n20;
            if (l20 == 0xfffffu) {
                if (f->kill_count < KILL_CAP) f->kill_rows[f->kill_count++] = old_r;
                rc = track_and_release(f, old_r, UNMAPPED_ROW, 1u);
            } else {
                rc = ovl_put(f, l20, new_r);
                if (!rc) rc = track_and_release(f, old_r, new_r, o20 != 0xfffffu);
            }
        } else if (op == 2u) {
            rc = ovl_put(f, w0 >> 8, UNMAPPED_ROW);
            if (!rc) rc = track_and_release(f, w1, UNMAPPED_ROW, 1u);
        } else if (op == 3u) {
            uint32_t blk = (w0 >> 16) & 0xffffu;
            if (blk < f->hdr_end || blk >= FTL_BLOCKS) { rc = ND_HASH; break; }
            uint32_t idx_b = blk - f->hdr_end;
            uint32_t wear8 = (w1 >> 15) & 0xffu;
            f->block_state[idx_b] = (f->block_state[idx_b] & 0x7ff8u) |
                                    (wear8 << 15) | (((w1 >> 10) & 1u) << 2) | ((w1 >> 8) & 3u);
        } else {
            memcpy(f->prev, f->pair, sizeof f->prev);
            f->pair[0] = (uint16_t)(w0 >> 16);
            f->pair[1] = (uint16_t)(w1 >> 16);
            f->cursor[0] = f->cursor[1] = 0;
            for (unsigned p = 0; p < 2u; ++p)
                if (!rc && f->prev[p] != 0xffffu) rc = release_if_dead(f, f->prev[p]);
        }
        if (rc) break;
    }
    icache_window_close(win);
    return rc;
}

/* Stock 4118f320: alternating A/B tail replay from (cursor[0], cursor[1]). */
static FTL_A unsigned replay_pair_tail(struct nand_ftl *f, const uint8_t *obs) {
    if (!valid_pair_cursors(f, f->pair, f->cursor)) return ND_HASH;
    if (f->cursor[1] < 64u) {
        uint16_t ca = f->cursor[0], cb = f->cursor[1];
        while (cb < 64u) {
            unsigned use_a = (ca == cb);
            uint32_t row = ((uint32_t)f->pair[!use_a] << 6) | cb;
            unsigned rc = read_phys(f, row);
            if (rc) return rc;
            if (f->blank) break;
            if (obs[2048] != 0xffu) return ND_HASH;
            if (obs[2049] != 0u) {
                if (obs[2049] != 2u) return ND_HASH;
                uint32_t lpn = u32p(obs)[513], old_r = u32p(obs)[514];
                if (f->tail_jwords + 2u > TAIL_JW_CAP) return ND_RANGE;
                rc = ovl_put(f, lpn, row);
                if (!rc) rc = track_and_release(f, old_r, row, old_r != UNMAPPED_ROW);
                if (rc) return rc;
                append_op1_words(f->tail_jw + f->tail_jwords, lpn, old_r, row);
                f->tail_jwords += 2u;
                if (seq_track(f, meta_seq(obs), 2u)) f->max_tail_old_row = old_r;
            }
            if (use_a) ca = cb + 1u;
            else       cb = cb + 1u;
        }
        f->cursor[0] = ca;
        f->cursor[1] = cb;
    }
    if (f->max_tail_old_row != UNMAPPED_ROW) {
        uint32_t blk = f->max_tail_old_row >> 6;
        if (blk < f->hdr_end || blk >= FTL_BLOCKS) return ND_HASH;
        uint32_t idx = blk - f->hdr_end;
        if ((f->block_state[idx] & 3u) == 0)
            f->block_state[idx] = (f->block_state[idx] & ~7u) | 1u;
    }
    return ND_OK;
}

/* Stock 411916dc: low byte = ND_* rc; bit8..9 = cls (0=blank/non-ff/ecc, 1=type0, 2=other, 3=sig). */
static FTL_U unsigned classify_hdr_page(struct nand_ftl *f, uint32_t row) {
    unsigned rc = read_phys(f, row);
    const uint8_t *obs = nd_observation;
    if (rc == ND_ECC) return 0;
    if (rc || obs[2048] != 0xffu) return rc;
    if (f->blank) return f->read_code == ND_OK ? 2u << 8 : 0;
    if (obs[2049] == 0u) return 1u << 8;
    if (memcmp(obs, hdr_sig, 33u) != 0) return 2u << 8;
    f->last_seq = meta_seq(obs);
    (void)seq_track(f, f->last_seq, 8u);
    return 3u << 8;
}

/* Stock 41191248: bounded 10-non-blank / 2-candidate scan, ordered by page-0 seq, downward pair scan. */
static FTL_U unsigned scan_header(struct nand_ftl *f, const uint8_t *obs) {
    uint16_t cand_blk[2] = { 0xffffu, 0xffffu };
    uint64_t cand_seq[2] = { 0, 0 };
    unsigned counted = 0, ncand = 0, r = 0;
    uint32_t b = 0;
    do {
        r = classify_hdr_page(f, b << 6);
        if (r & 0xffu) return r & 0xffu;
        if (r >> 8) ++counted;
        if ((r >> 8) == 3u) { cand_blk[ncand] = (uint16_t)b; cand_seq[ncand++] = f->last_seq; }
    } while (counted < 10u && ++b < FTL_BLOCKS && ncand < 2u);
    if (ncand == 0) return ND_HASH;

    unsigned swap = (ncand == 2u && !(cand_seq[0] > cand_seq[1])) ? 1u : 0;
    for (unsigned ci = 0; ci < ncand; ++ci) {
        uint32_t blk = cand_blk[ci ^ swap];
        unsigned append_page = 64;
        for (int pg = 62; pg >= 0; pg -= 2) {
            r = classify_hdr_page(f, (blk << 6) | (uint32_t)pg);
            if (r & 0xffu) return r & 0xffu;
            /* The stock classifier returns class 2 for a clean, erased page
             * and class 0 for persistent C002. Only a clean empty pair is
             * eligible for append. Never reuse an abandoned or torn pair. */
            if (f->blank && f->read_code == ND_OK && append_page == (unsigned)pg + 2) {
                append_page=(unsigned)pg;
            }
            if ((r >> 8) != 3u) continue;
            memcpy(f->header, obs, sizeof f->header);
            /* Stock classifier copies the accepted even page's OOB sequence into its RAM header. */
            memcpy(f->header + 0x24, obs + 2048 + 16, 8);
            unsigned rc = read_phys(f, (blk << 6) | (uint32_t)(pg + 1));
            if (rc == ND_ECC) continue;
            if (rc) return rc;
            if (obs[2049] != 9u) continue;
            uint64_t h9_seq = meta_seq(obs);
            if (ci == 0) (void)seq_track(f, h9_seq, 8u);
            const uint16_t *h16 = (const uint16_t *)(const void *)f->header;
            uint16_t he = h16[0x25];
            if (h16[0x16] != FTL_BLOCKS || he < 2u || he > 32u || h16[0x24] >= he ||
                h16[0x18] != FTL_BLOCKS - he)
                return ND_HASH;
            f->hdr_block = blk; f->hdr_page = (uint32_t)pg; f->hdr_seq = h9_seq;
            f->header_start = h16[0x24];
            f->hdr_end = he;
            if (blk < f->header_start || blk >= he) return ND_HASH;
            f->other_header = ncand == 2u ? cand_blk[(ci ^ swap) ^ 1u] : UINT16_MAX;
            f->next_header_page = append_page;
            memcpy(f->map_blocks, f->header + 0xd0u, 8u);
            f->logical_pages = u32p(f->header)[0x38];
            memcpy(f->good_bitmap, f->header + 0x50u, 128u);
            return ND_OK;
        }
    }
    return ND_HASH;
}

#ifdef USB_HOST_TEST
unsigned nand_ftl_test_mounts;
#endif
static FTL_U unsigned mount_ftl(struct nand_ftl *f) {
#ifdef USB_HOST_TEST
    ++nand_ftl_test_mounts;
#endif
    unsigned rc = admit_ftl_read(f);
    const uint8_t *obs = nd_observation;
    if (rc) return rc;
    f->mounted = 0;
    memset(&f->hdr_seq, 0, offsetof(struct nand_ftl, map_blocks) - offsetof(struct nand_ftl, hdr_seq));
    memset(&f->max_tail_old_row, 0xff, offsetof(struct nand_ftl, report_row) - offsetof(struct nand_ftl, max_tail_old_row));

    rc = scan_header(f, obs);
    if (rc) return rc;
    if (f->logical_pages == 0 || f->logical_pages > MAP_VEC_PAGES * 512u) return ND_HASH;
    for (unsigned i = 0; i < 4u; ++i) {
        uint16_t mb = f->map_blocks[i];
        if (!valid_blk(f, mb, mb & 1u, 1u)) return ND_HASH;
        for (unsigned j = 0; j < i; ++j) if (f->map_blocks[j] == mb) return ND_HASH;
    }

    rc = read_map_typed(f, 0, 3u);
    if (rc || f->blank) return rc ? rc : ND_HASH;
    memcpy(f->pair, obs, sizeof f->pair);
    f->cursor[0] = obs[4]; f->cursor[1] = obs[5];
    if (!valid_pair(f, f->pair[0], f->pair[1], 1u)) return ND_HASH;

    for (uint32_t i = 0; i < 6u; ++i) {
        rc = read_map_typed(f, MAP_STATE_FIRST + i, i < 2u ? 5u : 6u);
        if (rc || f->blank) return rc ? rc : ND_HASH;
        memcpy((uint8_t *)f->block_state + (i << 11), obs, 2048u);
    }

    f->journal_used = MAP_JRN_CAP;
    for (uint32_t j = 0; j < MAP_JRN_CAP; ++j) {
        rc = read_map_typed(f, MAP_JRN_FIRST + j, 7u);
        if (rc) return rc;
        if (f->blank) { f->journal_used = j; break; }
        if (obs[2049] == 0u) continue;
        rc = replay_journal_page(f, obs);
        if (rc) return rc;
    }

    rc = replay_pair_tail(f, obs);
    if (rc) return rc;

    for (uint32_t b = f->hdr_end; b < FTL_BLOCKS; ++b)
        if (!good_block(f, b)) f->block_state[b - f->hdr_end] |= 7u;
    for (unsigned p = 0; p < 2u; ++p)
        for (unsigned i = 0; i < 6u; ++i)
            f->q[p][i] = find_candidate(f, p, f->q[p]);
    f->prev[0] = f->prev[1] = 0xffffu; /* Stock 41189200: reset prev_pair after fill_queues */
    f->next_seq = f->max_seq + 1u;     /* Stock 411910d0 (ZR 4138dbd8): post-queue final release */
    if ((f->max_seq_type == 2u || f->max_seq_type == 7u || f->max_seq_type == 8u) &&
        f->max_tail_old_row != UNMAPPED_ROW) {
        rc = release_if_dead(f, f->max_tail_old_row >> 6);
        if (rc) return rc;
    }

    f->mapped_pages=UINT32_MAX;
    f->history_mapped=UINT32_MAX;
    f->magic = FTL_MAGIC;
    f->cached_vec = 0xffffu;
    f->mounted = 1u;
    return ND_OK;
}

static unsigned mount_error(void) {
    const struct info_common *i=&whiteboard_get()->info;
    switch(i->mount) {
    case WB_FAILED: return i->mount_reason;
    case WB_NF_UNAVAILABLE: case WB_DISABLED: return ND_CONFIG;
    case WB_ARENA_UNAVAILABLE: return ND_CONTEXT;
    default: return 0;
    }
}
static unsigned ensure_map(struct nand_ftl *f,unsigned read_only) {
    unsigned rc=mount_error();
    if(rc) return rc;
    rc=read_only ? admit_ftl_read(f) : admit_ftl(f);
    if (rc || f->mounted) return rc;
    rc=mount_ftl(f);
    whiteboard_mount(rc ? WB_FAILED : WB_READY,rc,0);
    return rc;
}
#ifdef PAYLOAD_MILESTONE_N
static uint32_t attach_started;
int nand_ftl_local_reader(void) {
    const struct published_whiteboard *w=whiteboard_get();
    return w->info.mount==WB_MOUNTING || (!w->job.operation && w->job.activity==WB_DISCOVERY);
}
int nand_ftl_deadline_expired(void) {
    return (uint32_t)(nand_io_clock()-attach_started)>=60u*8000u;
}
void nand_ftl_boot_mount(unsigned arena_error) {
    if (whiteboard_get()->info.known&16) return;
    if (arena_error) { whiteboard_mount(WB_ARENA_UNAVAILABLE,arena_error,1); return; }
    if (!nf_read_ready()) {
        whiteboard_mount(WB_NF_UNAVAILABLE,nf_diag.reason ? nf_diag.reason : NF_NEED_INIT,1); return;
    }
    whiteboard_mount(WB_MOUNTING,0,0); whiteboard_writer()->job.activity=WB_ATTACH;
    attach_started=nand_io_clock();
    unsigned rc=nand_check_read_admit();
    if (!rc && !nand_write_active() && !nand_ftl_active() && !nand_scout_owned()) rc=mount_ftl(ftl_acquire());
    else if(!rc) rc=ND_BUSY;
    whiteboard_mount(rc ? WB_FAILED : WB_READY,rc,1); whiteboard_writer()->job.activity=WB_IDLE;
}
#endif
static FTL_B NOINL unsigned pop_plan_q(const struct nand_ftl *f, unsigned parity, uint16_t q[6], uint16_t *out_blk) {
    if (q[0] == 0xffffu) return ND_RANGE;
    uint16_t head = q[0];
    if (!valid_blk(f, head, parity, 0) || (f->block_state[head - f->hdr_end] & 3u) ||
        head == f->pair[parity] || blk_live(f, head)) return ND_RANGE;
    uint16_t repl = select_candidate(f, parity, q, f->new_map);
    if (repl == 0xffffu) return ND_RANGE;
    *out_blk = q[0];
    for (unsigned i = 0; i < 5u; ++i) q[i] = q[i + 1u];
    q[5] = repl;
    return ND_OK;
}

static int erase_op(unsigned kind) {
    return kind == K_ERASE || kind == K_MAP_ERASE || kind == K_HEADER_ERASE || kind == K_HEADER_RETIRE;
}

static FTL_U NOINL void push_op(struct nand_ftl *f, unsigned kind, uint32_t row) {
    uint8_t flags = 0;
    if (!erase_op(kind))
        for (unsigned i = 0; i < f->op_count; ++i)
            if (erase_op(f->ops[i].kind) && (f->ops[i].row >> 6) == (row >> 6)) flags = 1;
    f->ops[f->op_count++] = (struct ftl_op){ kind, flags, (uint16_t)row };
}

/* Stock 41385dc0 / 411892b8. Plan the copy into fresh map blocks and
 * the header publication in the SAME confirmed operation as the triggering page. */
#ifdef PAYLOAD_MILESTONE_N
static unsigned checkpoint_plan(struct nand_ftl *f) {
    unsigned rc;
    uint16_t dest = f->hdr_block;
    unsigned page = f->next_header_page;
    if (f->hdr_block < f->header_start || f->hdr_block >= f->hdr_end ||
        f->next_seq > UINT64_MAX - OPS_CAP) return ND_RANGE;
    for (unsigned i = 0; i < 4; ++i) {
        unsigned parity = i & 1u;
        rc = pop_plan_q(f, parity, f->post_q[parity], &f->new_map[i]);
        if (rc) return rc;
        push_op(f, K_MAP_ERASE, (unsigned)f->new_map[i] << 6);
    }
    for (unsigned idx = 0; idx < MAP_JRN_FIRST; ++idx)
        push_op(f, K_MAP_PAGE, map_row_of(f->new_map, idx));
    /* Deferred from mount: only a contiguous, fully erased suffix is eligible. */
    for (unsigned p=page;p<64;p+=2) {
        for (unsigned mate=0;mate<2;mate++) {
            rc=read_phys(f,(dest<<6)+p+mate);
            if (rc && rc!=ND_ECC) return rc;
            if (rc || f->read_code!=ND_OK || !f->blank) { page=p+2; break; }
        }
    }
    if (page >= 64) {
        do {
            if (++dest == f->hdr_end) dest = f->header_start;
            if (dest == f->hdr_block) return ND_RANGE;
        } while (!good_block(f, dest));
        page = 0;
    }
    /* A cut after publishing or while rotating can leave two signatures.
     * Remove the obsolete candidate before introducing a third. */
    if (f->other_header != UINT16_MAX && f->other_header != dest) {
        if (f->other_header < f->header_start || f->other_header >= f->hdr_end ||
            f->other_header == f->hdr_block || !good_block(f, f->other_header)) return ND_HASH;
        push_op(f, K_HEADER_ERASE, (unsigned)f->other_header << 6);
    }
    if (!page) push_op(f, K_HEADER_ERASE, (unsigned)dest << 6);
    f->publish_row = (uint16_t)(dest * 64u + page);
    push_op(f, K_HEADER, f->publish_row);
    push_op(f, K_HEADER_COMMIT, f->publish_row + 1u);
    if (dest != f->hdr_block) push_op(f, K_HEADER_RETIRE, f->hdr_block << 6);
    return ND_OK;
}

#endif

static FTL_U NOINL unsigned build_plan_mode(struct nand_ftl *f, unsigned defer_jrn) {
    f->op_count = f->op_index = f->check_page = 0;
    memcpy(f->post_q, f->q, sizeof f->q);
    memset(f->new_map, 0xff, sizeof f->new_map);
    if (f->op == OP_DISCARD && f->old_row == UNMAPPED_ROW) return ND_OK;

    uint32_t jrn = f->journal_used;
    uint16_t pr[2] = { f->pair[0], f->pair[1] }, cu[2] = { f->cursor[0], f->cursor[1] };
    if (!valid_pair_cursors(f, pr, cu)) return ND_HASH;
    unsigned need_pair = (f->op == OP_WRITE && cu[1] >= 64u) ? 1u : 0u;
    unsigned checkpointed = 0;
    const uint16_t *map = f->map_blocks;
    if (jrn + 1u + need_pair > MAP_JRN_CAP || (!f->in_ovl && f->ovl_count >= OVL_CAP)) {
#ifndef PAYLOAD_MILESTONE_N
        return ND_RANGE;
#else
        unsigned rc = checkpoint_plan(f);
        if (rc) return rc;
        map = f->new_map;
        jrn = 0;
        checkpointed = 1u;
#endif
    }

    if (need_pair) {
        for (unsigned p = 0; p < 2u; ++p) {
            if (pop_plan_q(f, p, f->post_q[p], &pr[p])) return ND_RANGE;
            push_op(f, K_ERASE, (uint32_t)pr[p] << 6);
        }
        memcpy(f->plan_pair, pr, sizeof pr);
        cu[0] = cu[1] = 0;
        push_op(f, K_JRN_PAIR, map_row_of(map, MAP_JRN_FIRST + jrn++));
    }
    if (f->op == OP_WRITE) {
        if (!valid_pair(f, pr[0], pr[1], 0) || cu[1] >= 64u) return ND_HASH;
        unsigned use_a = (cu[0] == cu[1]);
        uint32_t drow = ((uint32_t)pr[!use_a] << 6) | cu[1];
        cu[!use_a] = cu[1] + 1u;
        f->new_row = drow;
        push_op(f, K_DATA, drow);
    }
    memcpy(f->plan_cur, cu, sizeof cu);
    unsigned post_tail = (need_pair || checkpointed) ? 0u : f->tail_jwords;
    unsigned emit_jrn = !(defer_jrn && f->op == OP_WRITE && cu[1] < 64u &&
                          post_tail + 2u < TAIL_JW_CAP && !checkpointed &&
                          (!post_tail || (f->tail_jw[0] & 0xfu) == 1u));
    if (emit_jrn) {
        f->jrn_row = map_row_of(map, MAP_JRN_FIRST + jrn);
        push_op(f, f->op == OP_WRITE ? K_JRN_DATA : K_JRN_DISC, f->jrn_row);
    } else {
        f->jrn_row = UNMAPPED_ROW;
    }
    return ND_OK;
}

static FTL_U NOINL unsigned build_plan(struct nand_ftl *f) {
    return build_plan_mode(f, 0);
}

static FTL_B NOINL void seed_plan_crc(struct nand_ftl *f) {
    f->crc = crc32_update(UINT32_MAX, &f->op, 20u + f->op_count * sizeof(struct ftl_op));
    if (f->op == OP_WRITE)
        f->crc = crc32_update(f->crc, f->staged_main, NAND_FTL_LPAGE_BYTES);
}

static FTL_U unsigned check_step(struct nand_ftl *f) {
    unsigned budget = 0;
    while (f->op_index < f->op_count && budget < CHECK_BATCH) {
        const struct ftl_op *op = &f->ops[f->op_index];
        if (!erase_op(op->kind) && (op->flags & 1u)) { ++f->op_index; f->check_page = 0; continue; }
#ifdef PAYLOAD_MILESTONE_N
        if (shell_patch_committed()) {
            if (erase_op(op->kind) ||
                (op->kind == K_DATA && (f->erased_mask & 1u)) ||
                ((op->kind == K_JRN_DATA || op->kind == K_JRN_DISC || op->kind == K_JRN_PAIR) &&
                 (f->erased_mask & 2u))) {
                ++f->op_index; f->check_page = 0; continue;
            }
        }
#endif
        unsigned rc = read_phys(f, erase_op(op->kind) ? (op->row + f->check_page) : op->row);
        ++budget;
        if (rc) return rc;
        if (!erase_op(op->kind) && !f->blank) return ND_HASH;
#ifdef PAYLOAD_MILESTONE_N
        if (!shell_patch_committed())
#endif
        f->crc = crc32_update(f->crc, nd_observation, NAND_SPAN);
        if (erase_op(op->kind)) {
            if (++f->check_page == 64u) { f->check_page = 0; ++f->op_index; }
        } else ++f->op_index;
    }
    return ND_OK;
}

static FTL_U void prepare_exec_page(struct nand_ftl *f, const struct ftl_op *op) {
    memset(f->page_buf, 0, 2048u);
    uint32_t *w = buf32(f), *m = w + 512;
    uint8_t mtype = 2u;
    uint32_t mw1 = f->req_lpn, mw2 = f->old_row, mw3 = 0x0000000fu;
    if (op->kind == K_DATA) {
        memcpy(f->page_buf, f->staged_main, 2048u);
    } else {
        if (f->tail_jwords) {
            memcpy(w, f->tail_jw, f->tail_jwords * sizeof(uint32_t));
            w += f->tail_jwords;
            f->tail_jwords = 0;
        }
        if (op->kind == K_JRN_PAIR) {
            uint16_t oldp[2] = { f->pair[0], f->pair[1] };
            for (unsigned p = 0; p < 2u; ++p) {
                uint16_t nb = f->plan_pair[p];
                uint32_t st = ((f->block_state[nb - f->hdr_end] + 0x8000u) & ~7u) | 1u;
                f->block_state[nb - f->hdr_end] = st;
                f->pair[p] = nb;
                w[p * 2u] = 3u | ((uint32_t)nb << 16);
                w[p * 2u + 1u] = ((st & 3u) << 8) | (((st >> 2) & 1u) << 10) | (st & 0xffff8000u);
                w[4u + p] = (p ? 0u : 4u) | ((uint32_t)nb << 16);
            }
            f->cursor[0] = f->cursor[1] = 0;
            w[6] = 5u;
            for (unsigned p = 0; p < 2u; ++p)
                if (oldp[p] != 0xffffu) (void)release_if_dead(f, oldp[p]);
        } else {
            if (op->kind == K_JRN_DATA) append_op1_words(w, f->req_lpn, f->old_row, f->new_row);
            else append_op2_words(w, f->req_lpn, f->old_row);
            w[2] = 5u | ((uint32_t)(f->plan_cur[0] & 0xffu) << 16) | ((uint32_t)(f->plan_cur[1] & 0xffu) << 24);
            memcpy(f->cursor, f->plan_cur, sizeof f->cursor);
        }
        ++f->journal_used;
        mtype = 7u; mw1 = mw2 = UNMAPPED_ROW; mw3 = 0;
    }
    uint64_t seq = f->next_seq++;
    f->last_seq = seq;
    m[0] = 0xffu | ((uint32_t)mtype << 8);
    m[1] = mw1; m[2] = mw2; m[3] = mw3;
    m[4] = (uint32_t)(seq >> 32); m[5] = (uint32_t)seq;
}

/* Apply the new/retired map states to a slice of the type-5 table.
 * Stock keeps bit 2 set for both map blocks and released map blocks. */
static void checkpoint_states(struct nand_ftl *f, uint32_t *words, unsigned first, unsigned count) {
    for (unsigned i = 0; i < 4; ++i) {
        unsigned slot = f->new_map[i] - f->hdr_end;
        if (slot >= first && slot - first < count) {
            uint32_t *v = &words[slot - first];
            *v = ((*v + 0x8000u) & ~7u) | 5u;
        }
        slot = f->map_blocks[i] - f->hdr_end;
        if (slot >= first && slot - first < count) {
            uint32_t *v = &words[slot - first];
            if ((*v & 3u) == 1u) *v = (*v & ~7u) | 4u;
        }
    }
}

static unsigned checkpoint_page(struct nand_ftl *f, const struct ftl_op *op) {
    uint32_t *w = buf32(f);
    unsigned idx, type;
    memset(w, 0, 2048);
    if (op->kind == K_MAP_PAGE) {
        for (idx = 0; idx < 4 && f->new_map[idx] != (op->row >> 6); ++idx) {}
        idx = idx * 64 + (op->row & 63u);
        if (idx >= MAP_JRN_FIRST) return ND_RANGE;
        if (idx == 0) {
            f->checkpoint_mapped=f->checkpoint_private=0;
            type = 3;
            memcpy(w, f->pair, sizeof f->pair);
            f->page_buf[4] = (uint8_t)f->cursor[0];
            f->page_buf[5] = (uint8_t)f->cursor[1];
        } else if (idx < MAP_STATE_FIRST) {
            type = 4;
            unsigned rc = read_map_typed(f, idx, 4);
            if (rc) return rc;
            memcpy(w, nd_observation, 2048);
            unsigned base = (idx - MAP_VEC_FIRST) * 512;
            for (unsigned i = 0; i < f->ovl_count; ++i) {
                unsigned j = f->ovl[i].lpn - base;
                if (j < 512) w[j] = f->ovl[i].row;
            }
            if (f->kill_count)
                for (unsigned j = 0; j < 512; ++j)
                    if (is_killed_row(f, w[j])) w[j] = UNMAPPED_ROW;
            for (unsigned j=0;j<512 && base+j<f->logical_pages;++j) {
                if (w[j]==UNMAPPED_ROW) continue;
                int live=bmap_op(f,w[j],0);
                if (live<0) return ND_HASH;
                if (live) { ++f->checkpoint_mapped; f->checkpoint_private+=history_lpn(base+j); }
            }
        } else if (idx < MAP_BMAP_FIRST) {
            type = 5;
            unsigned first = (idx - MAP_STATE_FIRST) * 512;
            memcpy(w, f->block_state + first, 2048);
            checkpoint_states(f, w, first, 512);
        } else {
            type = 6;
            memcpy(w, f->live_bitmap + (idx - MAP_BMAP_FIRST) * 2048, 2048);
        }
    } else {
        type = op->kind == K_HEADER ? 8 : 9;
        if (type == 8) {
            memcpy(w, f->header, sizeof f->header);
            memcpy(f->page_buf + 0xd0, f->new_map, sizeof f->new_map);
        }
    }
    f->last_seq = f->next_seq++;
    w[512] = 0xff | (type << 8);
    w[513] = w[514] = UNMAPPED_ROW;
    w[515] = 0;
    w[516] = (uint32_t)(f->last_seq >> 32);
    w[517] = (uint32_t)f->last_seq;
    return ND_OK;
}

static FTL_U unsigned exec_one_step(struct nand_ftl *f) {
    f->mounted = 0;
    const struct ftl_op *op = &f->ops[f->op_index];
    uint32_t row = op->row;
    uint16_t blk = (uint16_t)(row >> 6);
    if (op->kind == K_HEADER_ERASE || op->kind == K_HEADER_RETIRE ||
        op->kind == K_HEADER || op->kind == K_HEADER_COMMIT) {
        if (!good_block(f, blk) || blk < f->header_start || blk >= f->hdr_end ||
            (erase_op(op->kind) && blk == f->hdr_block) ||
            (!erase_op(op->kind) && row != f->publish_row + (unsigned)(op->kind == K_HEADER_COMMIT)))
            return ND_RANGE;
    } else if (!valid_blk(f, blk, blk & 1u, op->kind == K_JRN_PAIR ||
                          op->kind == K_JRN_DATA || op->kind == K_JRN_DISC)) return ND_RANGE;

    unsigned rc = ND_OK;
    if (erase_op(op->kind)) {
        if ((row & 63u) != 0) return ND_RANGE;
        patch_control_point();
        if (whiteboard_flash_cancelled()) return ND_SESSION;
        nand_array_mutate(1u, row, 0, &f->wres);
        if (f->wres.submit || f->wres.completion || !f->wres.launched) return ND_COMMAND;
        rc = read_phys(f, row);
        if (rc || !f->blank) return rc ? rc : ND_HASH;
    } else {
        if (op->kind >= K_MAP_PAGE) {
            rc = checkpoint_page(f, op);
            if (rc) return rc;
        } else {
            uint64_t win = icache_window_open();
            prepare_exec_page(f, op);
            icache_window_close(win);
        }
        patch_control_point();
        if (whiteboard_flash_cancelled()) return ND_SESSION;
        nand_array_mutate(0, row, f->page_buf, &f->wres);
        if (f->wres.submit || f->wres.gate_clear || f->wres.completion || !f->wres.launched)
            return ND_COMMAND;
        rc = read_phys(f, row);
        uint64_t win = icache_window_open();
        int bad = rc || f->read_code != ND_OK || memcmp(nd_observation, f->page_buf, NAND_SPAN) != 0;
        icache_window_close(win);
        if (bad) return rc ? rc : ND_HASH;
    }
    uint64_t win = icache_window_open();
    if (op->kind == K_JRN_PAIR) f->erased_mask |= 1u;
    if (op->kind == K_HEADER_COMMIT) {
        /* Only the verified odd page publishes the replacement map. Until then
         * a cold mount still owns the old four blocks. */
        checkpoint_states(f, f->block_state, 0, FTL_BLOCKS);
        f->mapped_pages=f->checkpoint_mapped; f->history_mapped=f->checkpoint_private;
        memcpy(f->map_blocks, f->new_map, sizeof f->map_blocks);
        memcpy(f->header + 0xd0, f->map_blocks, sizeof f->map_blocks);
        f->hdr_block = blk;
        f->hdr_page = f->publish_row & 63u;
        f->hdr_seq = f->last_seq;
        f->next_header_page = f->hdr_page + 2;
        f->other_header = UINT16_MAX;
        f->journal_used = f->ovl_count = f->kill_count = f->tail_jwords = 0;
        f->max_tail_old_row = UNMAPPED_ROW;
        f->cached_vec = UINT16_MAX;
        f->erased_mask |= 2u;
    }
    if (++f->op_index == f->op_count) {
        if (f->op_count && f->ops[f->op_count - 1u].kind == K_DATA) {
            append_op1_words(f->tail_jw + f->tail_jwords, f->req_lpn, f->old_row, f->new_row);
            f->tail_jwords += 2u;
            memcpy(f->cursor, f->plan_cur, sizeof f->cursor);
        }
        memcpy(f->q, f->post_q, sizeof f->q);
        uint32_t nr = f->op == OP_WRITE ? f->new_row : UNMAPPED_ROW;
        rc = ovl_put(f, f->req_lpn, nr);
        if (!rc) rc = track_and_release(f, f->old_row, nr, f->old_row != UNMAPPED_ROW);
        if (rc) { icache_window_close(win); return rc; }
        unsigned added = (nr != UNMAPPED_ROW) - (unsigned)(f->old_row != UNMAPPED_ROW);
        if(f->mapped_pages!=UINT32_MAX) f->mapped_pages += added;
        if (f->history_mapped!=UINT32_MAX && history_lpn(f->req_lpn)) f->history_mapped += added;
        f->max_seq = f->last_seq;
        f->mounted = 1u;
    }
    icache_window_close(win);
    return ND_OK;
}

static FTL_B NOINL void o_op_head(const struct nand_ftl *f, unsigned done) {
    if (done) o_str("DONE ");
    o_str(f->op == OP_WRITE ? "NAND LWRITE" : "NAND LDISCARD");
    uint32_t v[6] = { f->req_lpn, f->old_row, f->op == OP_WRITE ? f->new_row : f->jrn_row,
                      f->new_row >> 6, f->new_row & 63u, f->jrn_row };
    o_pairs(f->op == OP_WRITE ? k_lwrite : "lpn ~old_row jrn_row", v);
}

static FTL_B unsigned stat_line(struct nand_ftl *f) {
    unsigned r = f->report_row++;
    if (r >= 3u) { f->state = PH_IDLE; return 0; }
    o_str("NAND LSTAT");
    if (r == 0) {
        uint32_t v[6] = { f->hdr_block, f->hdr_page,
                          (uint32_t)f->hdr_seq, (uint32_t)(f->hdr_seq >> 32),
                          (uint32_t)f->next_seq, (uint32_t)(f->next_seq >> 32) };
        o_pairs(k_stat0, v);
        o_list16("map_blocks", f->map_blocks, 4u);
        o_pairs("journal_used", &f->journal_used);
        o_str("/141");
    } else if (r == 1u) {
        uint32_t live_total = 0;
        for (uint32_t b = f->hdr_end; b < FTL_BLOCKS; ++b) live_total += blk_live(f, b);
        uint32_t v[4] = { f->logical_pages, f->mapped_pages, f->logical_pages - f->mapped_pages, live_total };
        if (f->mapped_pages==UINT32_MAX) {
            o_pairs("logical_pages",v); o_str(" mapped_pages=unknown unmapped_pages=unknown");
            o_pairs("live_pages",v+3);
        } else o_pairs(k_stat1,v);
#ifdef PAYLOAD_MILESTONE_N
        if (f->history_mapped==UINT32_MAX) o_str(" history_mapped=unknown");
        else o_pairs("history_mapped", &f->history_mapped);
#endif
        o_list16("pair cursor prev_pair", f->pair, 2u);
    } else {
        uint32_t v[6] = { 0, 0, 0, 0, 0, 0 };
        for (uint32_t b = 0; b < FTL_BLOCKS; ++b) {
            unsigned g = good_block(f, b);
            if (!g) ++v[5];
            if (b < f->hdr_end) continue;
            uint32_t low2 = f->block_state[b - f->hdr_end] & 3u;
            ++v[low2 ? low2 + 1u : (b & 1u)];
        }
        o_pairs(k_stat2, v);
        o_list16("even_q odd_q", f->q[0], 6u);
    }
    o_str("\r\n");
    return f->out_n;
}

FTL_C void nand_ftl_lpull_info(uint32_t out[3]) {
    const struct nand_ftl *f = ftl_ptr();
    out[0] = f->logical_pages; out[1] = f->hdr_block; out[2] = f->hdr_page;
}

static FTL_C NOINL uint32_t emit_fill_page(uint8_t *main_dst, uint32_t fill_byte, uint32_t *main_crc) {
    memset(main_dst, (int)fill_byte, NAND_FTL_LPAGE_BYTES);
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
    if (!fill_byte && crc32_hardware()) {
        *main_crc = crc32_zero_words(*main_crc, NAND_FTL_LPAGE_BYTES / 8u);
        return crc32_zero_words(UINT32_MAX, NAND_FTL_LPAGE_BYTES / 8u) ^ UINT32_MAX;
    }
#endif
    *main_crc = crc32_update(*main_crc, main_dst, NAND_FTL_LPAGE_BYTES);
    return crc_lpage(main_dst);
}

static unsigned base_vector(struct nand_ftl *f,unsigned v,struct nand_record *error) {
    uint64_t meta64[3];
    uint8_t *meta=(uint8_t *)meta64;
    if (f->cached_vec != v) {
        uint32_t mrow = map_row_of(f->map_blocks, v + MAP_VEC_FIRST);
        uint32_t mchain[2] = { UINT32_MAX, UINT32_MAX };
        struct nand_record mrec = { 0 };
        patch_control_point();
        uint64_t win = icache_window_open();
        (void)nand_capture(mrow, (uint8_t *)f->vec_buf, meta, mchain, &mrec);
        unsigned ok = (mrec.flags & NP_VALID) && meta[0] == 0xffu && meta[1] == 4u;
        if (!ok && meta[0] == 0xffu && meta[1] == 0xffu &&
            (mrec.flags & (NP_GUARD | NP_OBSERVED)) == (NP_GUARD | NP_OBSERVED) &&
            ((mrec.flags & NP_VALID) || (mrec.flags >> NP_REASON_SHIFT) == ND_ECC))
            ok = span_all_ff((const uint64_t *)(const void *)f->vec_buf, meta64);
        icache_window_close(win);
        if (!ok) {
            f->cached_vec = 0xffffu;
            unsigned rsn = (mrec.flags >> NP_REASON_SHIFT) ? (mrec.flags >> NP_REASON_SHIFT) : ND_HASH;
            *error = (struct nand_record){ mrow, mrec.status, 0,
                (uint16_t)((rsn << NP_REASON_SHIFT) | (mrec.flags & (NP_GUARD | NP_ADMIT_WAIT))), mrec.polls };
            return rsn;
        }
        f->cached_vec = (uint16_t)v;
    }
    return ND_OK;
}

FTL_C uint32_t nand_ftl_lpull_page(uint32_t lpn, uint8_t *main_dst,
                                   uint32_t *main_crc, struct nand_record *rec) {
    struct nand_ftl *f = ftl_ptr();
    uint64_t meta64[3];
    uint8_t *meta = (uint8_t *)meta64;
    uint32_t r = UNMAPPED_ROW;
    unsigned hit = 0;

    for (unsigned i = f->ovl_count; i > 0; --i) {
        if (f->ovl[i - 1u].lpn == lpn) {
            r = f->ovl[i - 1u].row;
            if (r != UNMAPPED_ROW) {
                int lb = bmap_op(f, r, 0);
                if (lb < 0) {
                    *rec = (struct nand_record){ r, 0, 0, (uint16_t)(ND_HASH << NP_REASON_SHIFT), 0 };
                    return emit_fill_page(main_dst, 0xa5u, main_crc);
                }
                if (lb == 0) r = UNMAPPED_ROW;
            }
            hit = 1u;
            break;
        }
    }

    if (!hit) {
        uint32_t v = lpn >> 9;
        if(base_vector(f,v,rec)) return emit_fill_page(main_dst,0xa5u,main_crc);
        r = f->vec_buf[lpn & 511u];
        if (r != UNMAPPED_ROW && is_killed_row(f, r)) r = UNMAPPED_ROW;
    }

    if (r == UNMAPPED_ROW) {
        *rec = (struct nand_record){ UNMAPPED_ROW, 0, 0, NP_UNMAPPED, 0 };
        return emit_fill_page(main_dst, 0, main_crc);
    }

    uint32_t before = *main_crc;
    uint32_t chain2[2] = { before, UINT32_MAX };
    patch_control_point();
    (void)nand_capture(r, main_dst, meta, chain2, rec);
    *main_crc = chain2[0];
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
    uint32_t data_crc = crc32_hardware()
        ? (chain2[0] ^ crc32_zero_words(before ^ UINT32_MAX, NAND_FTL_LPAGE_BYTES / 8u) ^ UINT32_MAX)
        : crc_lpage(main_dst);
#else
    uint32_t data_crc = crc_lpage(main_dst);
#endif
    if ((rec->flags & NP_VALID) &&
        (meta[0] != 0xffu || meta[1] != 2u || ((const uint32_t *)(const void *)meta)[1] != lpn)) {
        rec->flags = (uint16_t)((rec->flags & ~NP_VALID) | (ND_HASH << NP_REASON_SHIFT));
    }
    rec->crc = (rec->flags & NP_OBSERVED) ? data_crc : 0;
    return data_crc;
}

FTL_C unsigned nand_ftl_active(void) { struct nand_ftl *f = ftl_live(); return f && f->state != PH_IDLE; }
FTL_C void nand_ftl_cancel(void) {
    struct nand_ftl *f = ftl_live();
    if (f) {
        if (f->state == PH_EXEC) nand_ftl_media_changed(3);
        f->state = PH_IDLE;
    }
}
FTL_C void nand_ftl_media_changed(unsigned cause) {
    unsigned state=whiteboard_get()->info.mount;
    if (state==WB_ARENA_UNAVAILABLE || state==WB_DISABLED || state==WB_NF_UNAVAILABLE) return;
    struct nand_ftl *f=ftl_live();
    if (f) {
        f->mounted=0;
        f->cached_vec=UINT16_MAX;
        f->mapped_pages=f->history_mapped=UINT32_MAX;
    }
    whiteboard_mount(WB_INVALID,cause,0);
    if (cause==2 || (cause==3 && !shell_patch_committed())) whiteboard_writer()->job.archive=WB_UNSEEN;
}
FTL_C void nand_ftl_invalidate(void) {
    struct nand_ftl *f=ftl_live();
    if (f && !nand_scout_owned()) { nand_ftl_media_changed(1); f->magic=0; }
}
FTL_C void nand_ftl_tick(unsigned us) {
    struct nand_ftl *f = ftl_live();
    if (f && f->state == PH_CONFIRM)
        f->age = us > UINT32_MAX - f->age ? UINT32_MAX : f->age + us;
}

static unsigned logical_idle(unsigned idle) {
    return idle && whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE &&
        !nand_active() && !nand_ftl_active() && !nand_write_active() && !nand_scout_owned();
}
static struct nand_ftl *begin_logical(unsigned kind,unsigned skip_lf) {
    struct nand_ftl *f=ftl_acquire();
    f->op=kind; f->state=PH_ERROR; f->code=mount_error();
    if (f->code) return f;
    unsigned gen=cdc_generation();
    f->code=nand_session_admit(gen);
    if (f->code) return f;
    f->generation=gen;
    f->read_code=f->read_status=f->read_crc=0;
    f->crc=UINT32_MAX; f->age=0; f->skip_lf=skip_lf; f->line_len=0; f->no_confirm=0;
    return f;
}
static unsigned start_observer(struct nand_ftl *f,uint32_t lpn_end) {
    unsigned kind=f->op;
    f->code=ensure_map(f,0);
    if (f->code) return 1;

    if (kind == OP_STAT) { f->report_row = 0; f->state = PH_STAT; return 1; }
#ifdef PAYLOAD_MILESTONE_N
    if (kind == OP_LPULL && f->history_mapped && f->req_lpn < HISTORY_END && lpn_end >= HISTORY_FIRST) {
        f->code = ND_RANGE;
        return 1;
    }
#endif
    if (kind == OP_LPULL) {
        if (lpn_end >= f->logical_pages) { f->code = ND_RANGE; return 1; }
        f->cached_vec = 0xffffu;
        f->code = nand_lpull_start(f->req_lpn, lpn_end - f->req_lpn + 1u);
        if (!f->code) f->state = PH_IDLE;
        return 1;
    }
    f->code = lookup_req_lpn(f);
    if (f->code) return 1;
#ifdef PAYLOAD_MILESTONE_N
    if (history_lpn(f->req_lpn) && f->old_row != UNMAPPED_ROW) { f->code = ND_RANGE; return 1; }
#endif
    if (f->old_row == UNMAPPED_ROW) { f->dump_row = 0xffffu; f->state = PH_READ_DUMP; return 1; }
    const uint8_t *obs = nd_observation;
    f->code = read_phys(f, f->old_row);
    if (f->code || f->blank || obs[2048] != 0xffu || obs[2049] != 2u ||
        u32p(obs)[513] != f->req_lpn) {
        if (!f->code) f->code = ND_HASH;
        return 1;
    }
    memcpy(f->page_buf, obs, NAND_SPAN);
    f->staged_crc = crc_lpage(f->page_buf);
    f->dump_row = 0;
    f->state = PH_READ_DUMP;
    return 1;
}
#if PAYLOAD_SAP1 && PAYLOAD_DEV_EXTRACT
unsigned nand_ftl_observe(unsigned opcode,uint32_t first,uint32_t last,unsigned idle) {
    if (!logical_idle(idle)) return ND_BUSY;
    unsigned kind=opcode==SAP1_OP_NAND_LSTAT ? OP_STAT : opcode==SAP1_OP_NAND_LREAD ? OP_READ : OP_LPULL;
    struct nand_ftl *f=begin_logical(kind,0);
    if (!f->code) {
        f->req_lpn=first;
        if (kind==OP_LPULL && last<first) f->code=ND_RANGE;
        else start_observer(f,last);
    }
    return f->code;
}
unsigned nand_ftl_result(void) {
    struct nand_ftl *f=ftl_live();
    return f ? f->code : ND_CONTEXT;
}
#endif
#if PAYLOAD_DEV_EXTRACT
FTL_A
#endif
unsigned nand_ftl_command(char *args, unsigned idle, unsigned fs, unsigned skip_lf) {
    const char *verbs = "lstat lread lwrite ldiscard lpull";
    unsigned kind = 0;
    for (unsigned k = 1u; *verbs; ++k) {
        const char *p = args;
        while (*verbs && *verbs != ' ' && *p == *verbs) { ++p; ++verbs; }
        if ((!*verbs || *verbs == ' ') && (!*p || *p == ' ')) { kind = k; break; }
        while (*verbs && *verbs != ' ') ++verbs;
        if (*verbs == ' ') ++verbs;
    }
    /* Leave the original arguments for nand_command's ownership/busy reply. */
    if (!kind || !logical_idle(idle)) return 0;

    char *a[4]; unsigned n = 0, no_confirm = 0, bad_flag = 0;
    for (char *p = args; *p;) {
        while (*p == ' ') ++p;
        if (!*p) break;
        char *t = p;
        while (*p && *p != ' ') ++p;
        if (*p) *p++ = 0;
        static const char nc[] = "--no-confirm";
        unsigned eq = 1u;
        for (unsigned i = 0; i < sizeof nc && eq; ++i) if (t[i] != nc[i]) eq = 0;
        if (n && eq) {
            if (no_confirm || (kind != OP_WRITE && kind != OP_DISCARD)) bad_flag = 1;
            no_confirm = 1;
            continue;
        }
        if (n < 4u) a[n++] = t; else bad_flag = 1;
    }

    struct nand_ftl *f=begin_logical(kind,skip_lf);
    if (f->code) return 1;
    f->code=ND_SYNTAX;
    if (bad_flag) return 1;
    f->no_confirm = (uint8_t)no_confirm;

    unsigned want = kind == OP_STAT ? 1u : (kind == OP_WRITE || kind == OP_LPULL) ? 3u : 2u;
    if (n != want) return 1;
    uint32_t lpn_end = 0;
    if (kind != OP_STAT) {
        uint64_t lpn64 = 0;
        if (!probe_number(a[1], &lpn64) || (lpn64 >> 32)) return 1;
        f->req_lpn = (uint32_t)lpn64;
        if (kind == OP_LPULL) {
            uint64_t end64 = 0;
            if (!probe_number(a[2], &end64) || (end64 >> 32)) return 1;
            if (end64 < lpn64) { f->code = ND_RANGE; return 1; }
            lpn_end = (uint32_t)end64;
        } else if (kind == OP_WRITE) {
            if (!fs) { f->code = ND_IO; return 1; }
            if (nand_storage_blocked()) { f->code = ND_BUSY; return 1; }
            unsigned lc = shell_nand_load_logical(a[2], f->staged_main);
            if (lc) { f->code = lc; return 1; }
            f->staged_crc = crc_lpage(f->staged_main);
        }
    }

    if (kind==OP_STAT || kind==OP_READ || kind==OP_LPULL) return start_observer(f,lpn_end);
    f->code=ensure_map(f,0);
    if (f->code) return 1;

#ifdef PAYLOAD_MILESTONE_N
    if ((kind == OP_WRITE || kind == OP_DISCARD) && history_lpn(f->req_lpn) && patch_history_occupied()) {
        f->code = ND_BUSY;
        return 1;
    }
#endif
    f->code = lookup_req_lpn(f);
    if (f->code) return 1;

    f->code = build_plan(f);
    if (f->code) return 1;
    if (kind == OP_DISCARD && f->old_row == UNMAPPED_ROW) {
        f->dump_row = 0xfffdu; f->state = PH_READ_DUMP; return 1;
    }
    seed_plan_crc(f);
    f->state = PH_CHECK;
    return 1;
}

FTL_U unsigned nand_ftl_step(char *out, unsigned cap) {
    struct nand_ftl *f = ftl_live();
    if (!f || f->state == PH_IDLE) return 0;
    f->out_p = out; f->out_n = 0; f->out_cap = cap;

    if (f->state != PH_ERROR) {
        f->code = admit_ftl(f);
        if (!f->code && f->state == PH_CONFIRM && f->age >= SHELL_XFER_IDLE_US) f->code = ND_TIMEOUT;
        if (f->code) {
            if (f->state == PH_EXEC) nand_ftl_media_changed(3);
            f->state = PH_ERROR;
        }
    }

    if (f->state == PH_STAT) return stat_line(f);
    if (f->state == PH_READ_DUMP) {
        if (f->dump_row >= 0xfffdu) {
            o_str(f->dump_row == 0xffffu ? "NAND LREAD" : "NAND LDISCARD");
            o_pairs("lpn", &f->req_lpn);
            o_str(f->dump_row == 0xffffu ? " unmapped=1" : " unmapped=1 noop=1");
            goto done_nl;
        }
        if (f->dump_row == 0) {
            const uint32_t *m = buf32(f) + 512;
            uint32_t v[7] = { f->req_lpn, f->old_row, f->old_row >> 6, f->old_row & 63u,
                              m[5], m[4], f->staged_crc };
            o_str("NAND LREAD");
            o_pairs("lpn row block page :seq #crc32", v);
            o_str(" meta24=");
            for (unsigned i = 0; i < 24u; ++i) o_num(f->page_buf[2048u + i], 2u);
            o_str("\r\n");
            f->dump_row = 1u;
            return f->out_n;
        }
        for (unsigned k = 0; k < 8u && f->dump_row <= 128u; ++k, ++f->dump_row) {
            unsigned off = (f->dump_row - 1u) << 4;
            const uint8_t *r = f->page_buf + off;
            o_num(off, 4u); o_ch(' '); o_ch(' ');
            for (unsigned i = 0; i < 16u; ++i) { o_num(r[i], 2u); o_ch(' '); }
            o_ch(' ');
            for (unsigned i = 0; i < 16u; ++i) o_ch((uint8_t)(r[i] - 32u) < 95u ? (char)r[i] : '.');
            o_str("\r\n");
        }
        if (f->dump_row > 128u) f->state = PH_IDLE;
        return f->out_n;
    }

    if (f->state == PH_CONFIRM) {
        uint8_t c;
        for (unsigned i = 0; i < 64u && cdc_read(&c); ++i) {
            if (c==1 && PAYLOAD_SAP1) { sap1_text_fault(); return 0; }
            if (c == '\n' && f->skip_lf) { f->skip_lf = 0; continue; }
            f->skip_lf = c == '\r';
            if (c == '\r' || c == '\n') {
                uint32_t v = 0;
                f->line[f->line_len] = 0;
                if (!nand_hex8(f->line, &v) || v != f->target_crc) {
                    f->code = ND_HASH; f->state = PH_ERROR;
                } else {
                    f->op_index = f->check_page = 0; seed_plan_crc(f); f->state = PH_RECHECK;
                }
                break;
            }
            if (f->line_len < 9u) f->line[f->line_len++] = c ? (char)c : '?';
        }
    } else if (f->state == PH_CHECK || f->state == PH_RECHECK) {
        f->code = check_step(f);
        if (f->code) f->state = PH_ERROR;
        else if (f->op_index == f->op_count) {
#ifdef PAYLOAD_MILESTONE_N
            if (shell_patch_committed()) {
                f->op_index = 0; f->state = PH_EXEC;
                return 0;
            }
#endif
            uint32_t sum = f->crc ^ UINT32_MAX;
            if ((f->op == OP_WRITE && crc_lpage(f->staged_main) != f->staged_crc) ||
                (f->state == PH_RECHECK && sum != f->target_crc)) {
                f->code = ND_HASH; f->state = PH_ERROR;
            } else if (f->state == PH_RECHECK || f->no_confirm) {
                f->op_index = 0; f->state = PH_EXEC;
            } else {
                f->target_crc = sum; f->age = 0; f->line_len = 0;
                f->state = PH_CONFIRM;
                o_op_head(f, 0);
                uint32_t vc[3] = { f->op_count, f->op == OP_WRITE ? f->staged_crc : f->target_crc, f->target_crc };
                o_pairs(f->op == OP_WRITE ? "ops #staged_crc32 #target_crc32" : "ops #target_crc32", vc);
                o_str("\r\ntype the target hash again to confirm:\r\n");
                return f->out_n;
            }
        }
    } else if (f->state == PH_EXEC) {
        f->code = exec_one_step(f);
        if (f->code) { nand_ftl_media_changed(3); f->state=PH_ERROR; }
        else if (f->op_index == f->op_count) {
            uint32_t vs[3] = { (uint32_t)f->last_seq, (uint32_t)(f->last_seq >> 32), f->staged_crc };
            o_op_head(f, 1u);
            o_pairs(f->op == OP_WRITE ? ":seq #crc32" : ":seq", vs);
            goto done_nl;
        }
    }

    if (f->state == PH_ERROR) {
        o_str("ERR NAND FTL");
        o_pairs("code read_code #status #read_crc32", &f->code);
        o_pairs("op_idx", &f->op_index);
done_nl:
        o_str("\r\n");
        f->state = PH_IDLE;
    }
    return f->out_n;
}

#ifdef PAYLOAD_MILESTONE_N
/* Patch sessions borrow the same logical reader and confirmed writer as lpull
 * and lwrite. A catalogue offset never becomes a raw physical page number. */
__attribute__((section(".patch_ftl"))) unsigned nand_ftl_patch_open(uint32_t pages) {
    unsigned unavailable=mount_error();
    if (unavailable) return unavailable;
    if (nand_ftl_active() || nand_active() || nand_scout_owned() || nand_write_active()) return ND_BUSY;
    unsigned generation=cdc_generation();
    int local=shell_patch_local() || nand_ftl_local_reader();
    unsigned admission=local ? nand_check_read_admit() : nand_session_admit(generation);
    if (admission) return admission;
    struct nand_ftl *f = ftl_acquire();
    if (!local) f->generation=generation;
    unsigned rc=ensure_map(f,1);
    if(rc) return rc;
    return pages <= f->logical_pages ? ND_OK : ND_RANGE;
}
__attribute__((section(".patch_ftl"))) unsigned nand_ftl_patch_page(uint32_t lpn, uint8_t *dst,
                                                                    unsigned *mapped) {
    struct nand_ftl *f = ftl_ptr();
    unsigned rc = admit_ftl_read(f);
    if (rc || !f->mounted || lpn >= f->logical_pages)
        return rc ? rc : ND_RANGE;
    struct nand_record rec;
    uint32_t chain = UINT32_MAX;
    nand_ftl_lpull_page(lpn, dst, &chain, &rec);
    *mapped = !(rec.flags & NP_UNMAPPED);
    return !*mapped || (rec.flags & NP_VALID) ? ND_OK : ND_HASH;
}
FTL_U int nand_history_mount(void *unused) {
    (void)unused;
    if (nand_ftl_active() || nand_active() || nand_scout_owned()) return ND_BUSY;
    struct nand_ftl *f=ftl_acquire();
    f->mounted=0;
    whiteboard_mount(WB_INVALID,4,0);
    return ensure_map(f,1);
}
FTL_U uint64_t nand_history_sequence(void) { return ftl_ptr()->next_seq; }
FTL_U uint32_t nand_history_mapped(void) {
    struct nand_ftl *f=ftl_ptr();
    if (!f->mounted || f->logical_pages<HISTORY_END) return UINT32_MAX;
    if (f->history_mapped!=UINT32_MAX) return f->history_mapped;
    unsigned count=0;
    for (uint32_t lpn=HISTORY_FIRST;lpn<HISTORY_END;++lpn) {
        if (!(lpn&511)) {
            patch_control_point();
            const struct patch_whiteboard *w=&whiteboard_get()->job;
            /* Once both CLEANUP roots retire, finish proving empty. */
            if (whiteboard_cancelled() && (w->verified_copies || w->durable_phase!=HIST_CLEANUP))
                return UINT32_MAX;
        }
        f->req_lpn=lpn;
        if(lookup_req_lpn(f)) return UINT32_MAX;
        count+=f->old_row!=UNMAPPED_ROW;
    }
    return f->history_mapped=count;
}
FTL_U int nand_history_read(void *unused, uint32_t lpn, uint8_t *dst, unsigned *mapped) {
    (void)unused;
    struct nand_ftl *f = ftl_ptr();
    if (!history_lpn(lpn) || !f->mounted) return ND_RANGE;
    f->req_lpn = lpn;
    unsigned rc = lookup_req_lpn(f);
    if (rc) return rc;
    *mapped = f->old_row != UNMAPPED_ROW;
    if (!dst || !*mapped) return 0;
    rc=read_phys(f,f->old_row);
    if(rc) return rc;
    if (nd_observation[2048]!=0xff || nd_observation[2049]!=2 || u32p(nd_observation)[513]!=lpn) return ND_HASH;
    memcpy(dst,nd_observation,2048);
    return 0;
}
static FTL_U int patch_lpn_write(uint32_t lpn, const uint8_t *data, unsigned defer_jrn) {
    if (!shell_patch_committed()) return ND_SESSION;
    struct nand_ftl *f = ftl_ptr();
    unsigned rc = admit_ftl(f);
    if (rc || !f->mounted || f->state != PH_IDLE) return rc ? rc : ND_BUSY;
    f->op = data ? OP_WRITE : OP_DISCARD;
    f->req_lpn = lpn;
    f->code = f->read_code = f->read_status = f->read_crc = 0;
    if (data) {
        uint64_t win = icache_window_open();
        memcpy(f->staged_main, data, sizeof f->staged_main);
        icache_window_close(win);
    }
    rc = lookup_req_lpn(f);
    if (rc || (!data && f->old_row == UNMAPPED_ROW)) return rc;
    if (!data && defer_jrn && (f->in_ovl || f->ovl_count < OVL_CAP) &&
        f->tail_jwords + 2u < TAIL_JW_CAP &&
        (!f->tail_jwords || (f->tail_jw[0] & 0xfu) == 2u)) {
        rc = ovl_put(f, f->req_lpn, UNMAPPED_ROW);
        if (!rc) rc = track_and_release(f, f->old_row, UNMAPPED_ROW, 1u);
        if (rc) return rc;
        append_op2_words(f->tail_jw + f->tail_jwords, f->req_lpn, f->old_row);
        f->tail_jwords += 2u;
        if (f->mapped_pages != UINT32_MAX) --f->mapped_pages;
        if (f->history_mapped != UINT32_MAX && history_lpn(f->req_lpn)) --f->history_mapped;
        return ND_OK;
    }
    if ((rc = build_plan_mode(f, defer_jrn))) return rc;
    f->state = PH_CHECK;
    while (nand_ftl_active()) {
        if (whiteboard_flash_cancelled()) {
            nand_ftl_cancel();  /* Existing invalidation for an incomplete PH_EXEC. */
            return ND_SESSION;
        }
        nand_ftl_step(NULL, 0);
    }
    return f->code;
}
FTL_U int nand_history_write_batch(void *unused, uint32_t lpn, const uint8_t *data, unsigned flush) {
    (void)unused;
    return history_lpn(lpn) ? patch_lpn_write(lpn, data, !flush) : ND_RANGE;
}
FTL_U int nand_history_write(void *unused, uint32_t lpn, const uint8_t *data) {
    return nand_history_write_batch(unused, lpn, data, 1);
}
FTL_U int nand_nisi_write_batch(uint32_t lpn, uint32_t pages, const uint8_t *data, unsigned flush) {
    if (pages>HISTORY_FIRST || lpn>=pages) return ND_RANGE;
    return patch_lpn_write(lpn, data, data && !flush);
}
FTL_U int nand_nisi_write(uint32_t lpn, uint32_t pages, const uint8_t *data) {
    return nand_nisi_write_batch(lpn, pages, data, 1);
}

#endif
