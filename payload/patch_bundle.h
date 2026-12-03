#ifndef SAPP_PATCH_BUNDLE_H
#define SAPP_PATCH_BUNDLE_H
#include "sappatch.h"

/* Largest supported profile has EG, NISI and the unit-885 qualification extent. */
#define PATCH_MAX_MEMBERS 3u
struct patch_envelope {
    uint8_t magic[8];
    uint16_t version, header_bytes, entry_bytes, reserved;
    uint32_t firmware, count;
    uint64_t bytes;
    char vendor[PATCH_VENDOR_MAX];
    char model[PATCH_MODEL_MAX];
    uint8_t body[32];
};
struct patch_entry { uint32_t region, flags; uint64_t offset, bytes; };
_Static_assert(sizeof(struct patch_envelope) == 128 &&
               offsetof(struct patch_envelope, vendor) == 32 &&
               offsetof(struct patch_envelope, model) == 64 &&
               offsetof(struct patch_envelope, body) == 96 &&
               sizeof(struct patch_entry) == 24, "SAPLUGIN v7");
struct patch_member {
    struct patch_reader parent, file;
    uint64_t offset;
    struct patch_header header;
    const struct patch_region *region;
    uint32_t touched_units;
    uint64_t inverse_extents, literal_bytes;
};
struct patch_bundle {
    unsigned version, count, file_sha_valid;
    uint8_t file_sha[32];
    struct patch_member members[PATCH_MAX_MEMBERS];
};
/* Fast metadata-only gate (Gate 0): validate envelope/member structural sanity
 * and device-fit identity (vendor string, model string, firmware u32) without
 * gating on region/region_bytes/package digest, hashing bodies, or touching media. */
int patch_bundle_metadata_check(struct patch_bundle *, const struct patch_reader *);
/* Run after patch_bundle_metadata_check(): resolve organizational region layout,
 * authenticate the file body with ONE streaming digest pass (optionally also
 * capturing the full-file digest in the same pass), and verify record table order
 * and touched-unit/inverse counts without per-record literal re-hashing. */
int patch_bundle_verify_body(struct patch_bundle *, const struct patch_reader *, int compute_file_sha);
/* Convenience wrapper: metadata gate + body verification + full-file digest. */
int patch_bundle_open(struct patch_bundle *, const struct patch_reader *);
#endif
