#include "patch_bundle.h"
#include <string.h>

static int member_read(void *context, uint64_t off, void *dst, unsigned size) {
    const struct patch_member *m = context;
    if (off > m->file.size || size > m->file.size - off) return PATCH_FORMAT;
    return m->parent.read(m->parent.context, m->offset + off, dst, size);
}

static int check_member_metadata(struct patch_member *m, const struct patch_reader *file,
                                 uint64_t offset, uint64_t bytes,
                                 const struct patch_identity *device) {
    if (bytes < sizeof m->header || offset > file->size || bytes > file->size - offset)
        return PATCH_FORMAT;
    m->parent = *file;
    m->offset = offset;
    m->file = (struct patch_reader){m, member_read, bytes};
    m->region = NULL;
    m->touched_units = 0;
    m->inverse_extents = 0;
    m->literal_bytes = 0;
    struct patch_header *h = &m->header;
    if (member_read(m, 0, h, sizeof *h)) return PATCH_IO;
    return patch_header_metadata_check(h, bytes, device);
}

/* Authenticate one member's body (for standalone v5; v4 envelopes already cover
 * every member byte in one top-level body digest) and validate record ordering
 * and touched-unit/inverse counts in a single batched table walk. */
static int verify_member_body(struct patch_member *m, int verify_body_hash, uint8_t *file_sha_out) {
    struct patch_header *h = &m->header;
    m->region = patch_find_region(h->region, h->firmware);
    int e = patch_header_layout_check(h, m->region);
    if (e) return e;
    if (!m->region->unit) return PATCH_TARGET;
    if (verify_body_hash) {
        uint8_t digest[32];
        e = patch_hash_dual(&m->file, h->table, m->file.size - h->table, digest, file_sha_out);
        if (e || memcmp(digest, h->body, 32)) return e ? e : PATCH_FILE_HASH;
    }
    m->touched_units = 0;
    m->inverse_extents = 0;
    m->literal_bytes = 0;
    if (!h->count) return h->data == m->file.size ? PATCH_OK : PATCH_FORMAT;
    enum { REC_BATCH = 64 };
    struct patch_record recs[REC_BATCH];
    uint64_t end = 0, cursor = h->data;
    uint32_t last_unit = UINT32_MAX;
    uint32_t idx = 0;
    while (idx < h->count) {
        unsigned batch = h->count - idx;
        if (batch > REC_BATCH) batch = REC_BATCH;
        if (member_read(m, h->table + (uint64_t)idx * sizeof(struct patch_record),
                        recs, batch * (unsigned)sizeof(struct patch_record)))
            return PATCH_IO;
        for (unsigned j = 0; j < batch; ++j) {
            const struct patch_record *r = &recs[j];
            if (r->region != h->region || !r->length || r->offset < end ||
                r->offset > h->region_bytes || r->length > h->region_bytes - r->offset ||
                r->data != cursor || r->length > m->file.size - cursor)
                return PATCH_ORDER;
            end = r->offset + r->length;
            cursor += r->length;
            uint32_t first_u = (uint32_t)(r->offset / m->region->unit);
            uint32_t end_u = (uint32_t)((end - 1u) / m->region->unit);
            m->touched_units += end_u - first_u + (last_unit == first_u ? 0u : 1u);
            m->inverse_extents += (uint64_t)(end_u - first_u + 1u);
            m->literal_bytes += r->length;
            last_unit = end_u;
        }
        idx += batch;
    }
    return cursor == m->file.size ? PATCH_OK : PATCH_FORMAT;
}

int patch_bundle_metadata_check(struct patch_bundle *b, const struct patch_reader *file) {
    struct patch_envelope h;
    memset(b, 0, sizeof *b);
    if (file->size < sizeof h) return PATCH_FORMAT;
    if (file->read(file->context, 0, &h, sizeof h)) return PATCH_IO;
    if (memcmp(h.magic, PATCH_MAGIC, sizeof h.magic)) return PATCH_FORMAT;
    const struct patch_identity *device = patch_device_identity();
    b->version = h.version;
    if (h.version == PATCH_FORMAT_V6) {
        b->count = 1;
        return check_member_metadata(b->members, file, 0, file->size, device);
    }
    if (h.version != PATCH_FORMAT_V7 || h.header_bytes != sizeof h ||
        h.entry_bytes != sizeof(struct patch_entry) || h.reserved ||
        !h.count || h.count > PATCH_MAX_MEMBERS || h.bytes != file->size ||
        !patch_id_string_valid(h.vendor, sizeof h.vendor) ||
        !patch_id_string_valid(h.model, sizeof h.model))
        return PATCH_FORMAT;
    if (!device || memcmp(h.vendor, device->vendor, sizeof h.vendor) ||
        memcmp(h.model, device->model, sizeof h.model) || h.firmware != device->firmware)
        return PATCH_TARGET;
    uint64_t at = sizeof h + (uint64_t)h.count * sizeof(struct patch_entry);
    if (at > h.bytes) return PATCH_FORMAT;
    uint32_t previous = 0;
    for (unsigned i = 0; i < h.count; ++i) {
        struct patch_entry entry;
        if (file->read(file->context, sizeof h + i * sizeof entry, &entry, sizeof entry)) return PATCH_IO;
        if (entry.flags || entry.offset != at || entry.region <= previous) return PATCH_ORDER;
        struct patch_member *m = &b->members[i];
        int e = check_member_metadata(m, file, at, entry.bytes, device);
        if (e) return e;
        if (m->header.region != entry.region ||
            memcmp(m->header.vendor, h.vendor, sizeof h.vendor) ||
            memcmp(m->header.model, h.model, sizeof h.model) ||
            m->header.firmware != h.firmware)
            return PATCH_TARGET;
        previous = entry.region;
        at += entry.bytes;
    }
    if (at != file->size) return PATCH_FORMAT;
    b->count = h.count;
    return PATCH_OK;
}

int patch_bundle_verify_body(struct patch_bundle *b, const struct patch_reader *file, int compute_file_sha) {
    int e;
    b->file_sha_valid = 0;
    if (b->version == PATCH_FORMAT_V7) {
        struct patch_envelope h;
        if (file->read(file->context, 0, &h, sizeof h)) return PATCH_IO;
        uint8_t hash[32];
        e = patch_hash_dual(file, sizeof h, h.bytes - sizeof h, hash,
                            compute_file_sha ? b->file_sha : NULL);
        if (e || memcmp(hash, h.body, 32)) return e ? e : PATCH_FILE_HASH;
        if (compute_file_sha) b->file_sha_valid = 1;
        for (unsigned i = 0; i < b->count; ++i) {
            if ((e = verify_member_body(&b->members[i], 0, NULL))) return e;
        }
        return PATCH_OK;
    }
    e = verify_member_body(&b->members[0], 1, compute_file_sha ? b->file_sha : NULL);
    if (!e && compute_file_sha) b->file_sha_valid = 1;
    return e;
}

int patch_bundle_open(struct patch_bundle *b, const struct patch_reader *file) {
    int e = patch_bundle_metadata_check(b, file);
    if (e) return e;
    return patch_bundle_verify_body(b, file, 1);
}
