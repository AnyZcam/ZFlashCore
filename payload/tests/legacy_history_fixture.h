#ifndef SAPP_NAND_HISTORY_H
#define SAPP_NAND_HISTORY_H
#include "sappatch.h"

#define HISTORY_FIRST 0xa740u
#define HISTORY_END   0xd740u
#define HISTORY_PAGE  2048u
#define HISTORY_CHUNK 65536u
#define HISTORY_NONE  UINT32_MAX

static inline unsigned history_lpn(uint32_t lpn) {
    return lpn >= HISTORY_FIRST && lpn < HISTORY_END;
}

enum history_phase { HIST_INTENT = 1, HIST_PREPARED, HIST_ACTIVE, HIST_REVERTING, HIST_CLEANUP };

/* Little-endian wire fields. The profile, never the patch file, fixes the LPN range.
 * Unit numbers and byte offsets are relative to the catalogued NOR region. */
struct history_identity {
    uint8_t transaction[16], forward[32], package[32], stock[32], patched[32], collateral[32];
    uint64_t utc; /* zero = unknown */
    uint32_t model, firmware, region, base, length, unit, first, end;
    uint32_t records, units, inverse_bytes, collateral_bytes;
};

struct history_root {
    uint8_t magic[8];
    uint32_t version, bytes;
    struct history_identity id;
    uint64_t generation;
    uint32_t phase, last_verified, inflight, reserved;
    uint8_t directory_hash[32], inverse_hash[32], scratch_hash[32], digest[32];
};

struct history_unit {
    uint32_t number, first_record, records, reserved;
    uint8_t stock[32], patched[32];
};
struct history_chunk { uint32_t bytes; uint8_t digest[32]; };

/* The NOR witness contains metadata only. The inverse and scratch never enter it. */
struct history_marker {
    uint8_t magic[8];
    uint32_t version, bytes;
    struct history_identity id;
    uint8_t digest[32];
};

_Static_assert(sizeof(struct history_identity) == 232 && sizeof(struct history_root) == 400 &&
               sizeof(struct history_marker) == 280 && sizeof(struct history_unit) == 80 &&
               sizeof(struct history_chunk) == 36, "SAPHIST2 wire layout");

/* Private logical store. A null read destination queries the MAPPING only.
 * A null write discards one LPN. Implementations return zero only after a
 * durable operation. There is no card/USB history writer. */
struct history_io {
    void *context;
    int (*read)(void *, uint32_t, uint8_t *, unsigned *mapped);
    int (*write)(void *, uint32_t, const uint8_t *);
    int (*remount)(void *);
    unsigned qualified;
};

struct history_store {
    struct history_io io;
    const struct patch_region *region;
    struct history_root root;
    unsigned copies, newest;
    uint32_t cache_lpn;
    uint8_t page[HISTORY_PAGE], cache[HISTORY_PAGE];
};

void history_init(struct history_store *, const struct history_io *, const struct patch_region *);
int history_marker_check(const struct history_marker *, const struct patch_region *);
int history_open(struct history_store *, const struct history_marker *);
int history_verify(struct history_store *);
int history_revert_check(struct history_store *, const struct patch_reader *live);
int history_unit_at(struct history_store *, unsigned index, struct history_unit *);
int history_patch_unit(struct history_store *, unsigned number, const struct patch_reader *forward,
                       uint8_t *stock, unsigned bytes);
int history_repair_roots(struct history_store *, const struct history_marker *, const struct patch_reader *live);

/* Inspect the forward file and stock NOR, then build a metadata-only witness.
 * The coordinator must durably install the witness in the NOR slot before stage.
 * live.size includes the complete last erase unit, even if EG ends part-way. */
int history_plan(struct history_store *, const struct patch_reader *forward,
                 const struct patch_reader *live, const uint8_t transaction[16],
                 uint64_t utc, struct history_marker *);
int history_stage(struct history_store *, const struct history_marker *,
                  const struct patch_reader *forward, const struct patch_reader *live,
                  uint8_t *unit_buffer, unsigned buffer_bytes);

/* The NOR writer supplies a reconstructed full stock unit before erase and
 * a fresh NOR reader after program. The returned scratch is for local RMW. */
int history_arm_unit(struct history_store *, uint32_t number, const uint8_t *stock, unsigned bytes);
int history_read_scratch(struct history_store *, uint8_t *stock, unsigned bytes);
int history_original_unit(struct history_store *, uint32_t number, uint8_t *current, unsigned bytes);
int history_finish_unit(struct history_store *, const struct patch_reader *live);
int history_transition(struct history_store *, enum history_phase, const struct patch_reader *live);
int history_cleanup_complete(struct history_store *, const struct history_marker *, const struct patch_reader *live);
int history_remove(struct history_store *, const struct patch_reader *live);
#endif
