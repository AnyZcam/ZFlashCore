#ifndef SAPP_HISTORY_MIXED_H
#define SAPP_HISTORY_MIXED_H
#include "nand_history.h"
#include "patch_bundle.h"
#include "client_protocol.h"

struct mixed_identity {
    uint32_t model, firmware, format, members, units, inverse_bytes;
    uint8_t transaction[16], forward[32];
    char name[CLIENT_NAME_MAX+1];
    char vendor[PATCH_VENDOR_MAX];
    char model_name[PATCH_MODEL_MAX];
};
struct mixed_manifest { uint32_t region, units; uint8_t stock[32], result[32]; };
struct mixed_root {
    uint8_t magic[8];
    uint32_t version, bytes;
    struct mixed_identity id;
    uint32_t phase, revert, done, inflight, last;
    struct { uint32_t region, unit; } last_tag, pending_tag;
    uint64_t generation, applied_generation, applied_utc;
    struct mixed_manifest members[PATCH_MAX_MEMBERS];
    uint8_t archive[32], scratch[32], digest[32];
};
struct mixed_entry {
    uint32_t region, unit, mapping, offset, bytes, first_record, end_record;
    uint8_t stock[32], result[32];
};
struct mixed_extent { uint32_t offset, length; };
_Static_assert(sizeof(struct mixed_root)<=HISTORY_PAGE && sizeof(struct mixed_entry)==92,"history wire ABI");
struct mixed_io {
    struct history_io store;
    uint32_t (*mapped_count)(void);
    int (*read_unit)(const struct patch_region *, uint32_t relative_unit, uint8_t *, unsigned *mapped);
    int (*write_unit)(const struct patch_region *, uint32_t relative_unit, const uint8_t *, unsigned mapped);
};
/* inverse/dir writes have separate sequential page buffers while staging. */
struct mixed_stream { uint32_t pos; sha256_ctx hash; uint8_t buf[HISTORY_PAGE]; };
struct mixed_store {
    struct mixed_root root;
    struct mixed_io io;
    struct mixed_stream directory, inverse;
    uint32_t dir_page, inv_page; /* 1-based cached page index; 0 = empty */
    unsigned copies, newest, occupied_roots, uncertain;
    struct legacy_root_info legacy;
    unsigned legacy_copies;
    void (*published)(const struct mixed_store *);
    int (*stop)(void);
};
int mixed_open(struct mixed_store *);
int mixed_metadata_valid(const struct mixed_root *);
int mixed_entry_at(struct mixed_store *, unsigned, struct mixed_entry *);
int mixed_plan(struct mixed_store *,const struct patch_bundle *,const struct patch_reader *,
               const char *basename,uint64_t sequence);
int mixed_stage(struct mixed_store *,const struct patch_bundle *,uint8_t *unit);
int mixed_apply_step(struct mixed_store *, const struct patch_bundle *,uint8_t *unit);
int mixed_restore_check(struct mixed_store *,uint8_t *unit);
int mixed_restore_begin(struct mixed_store *,uint8_t *unit);
int mixed_restore_step(struct mixed_store *,uint8_t *unit);
int mixed_verify_archive(struct mixed_store *);
int mixed_cleanup(struct mixed_store *);
/* Building blocks shared by the 3-phase parallel patch/revert engine. */
int mixed_arm_nohash(struct mixed_store *, unsigned index, const uint8_t *unit,
                     unsigned bytes, const uint8_t stock[32]);
int mixed_commit_unit(struct mixed_store *, unsigned index, uint32_t region,
                      uint32_t unit_num, int clear_inflight);
int mixed_overlay_forward(const struct patch_member *, const struct mixed_entry *, uint8_t *unit);
int mixed_overlay_inverse(struct mixed_store *, const struct mixed_entry *, uint8_t *unit, unsigned size);
int mixed_scratch_read(struct mixed_store *, uint8_t *unit, unsigned bytes);
int mixed_check_restore_unit(struct mixed_store *, unsigned index, const struct mixed_entry *,
                             const struct patch_region *, uint8_t *unit, unsigned mapped, unsigned *already);
int mixed_restore_enter_reverting(struct mixed_store *);
int mixed_finalize_apply(struct mixed_store *);
int mixed_finalize_revert(struct mixed_store *);
#endif
