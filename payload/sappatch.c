#include "sappatch.h"
#include "crc32.h"
#include <string.h>

const char *patch_error_name(int e) {
    static const char *const names[] = {"ok",
                                        "read",
                                        "format",
                                        "target",
                                        "record order",
                                        "table/data hash",
                                        "record preimage",
                                        "literal hash",
                                        "installed hash",
                                        "result hash",
                                        "history state",
                                        "history capacity",
                                        "confirmation",
                                        "readback",
                                        "unavailable", "cancelled"};
    return (unsigned)e < sizeof names / sizeof *names ? names[e] : "storage";
}
void patch_digest(const void *data, unsigned length, uint8_t out[32]) {
    sha256_ctx s;
    sha256_init(&s);
    sha256_update(&s, data, length);
    sha256_final(&s, out);
}
int patch_digest_matches(sha256_ctx *s, const uint8_t expected[32]) {
    uint8_t actual[32];
    sha256_final(s, actual);
    return !memcmp(actual, expected, 32);
}
int patch_hash_dual(const struct patch_reader *r, uint64_t body_at, uint64_t body_n,
                    uint8_t body_out[32], uint8_t *file_out) {
    sha256_ctx body, full;
    _Alignas(8) uint8_t buf[4096];
    if (body_at > r->size || body_n > r->size - body_at)
        return PATCH_FORMAT;
    sha256_init(&body);
    if (file_out) {
        sha256_init(&full);
        uint64_t pos = 0;
        while (pos < body_at) {
            unsigned take = body_at - pos > sizeof buf ? sizeof buf : (unsigned)(body_at - pos);
            if (r->read(r->context, pos, buf, take))
                return PATCH_IO;
            sha256_update(&full, buf, take);
            pos += take;
        }
    }
    uint64_t at = body_at, n = body_n;
    while (n) {
        unsigned take = n > sizeof buf ? sizeof buf : (unsigned)n;
        if (r->read(r->context, at, buf, take))
            return PATCH_IO;
        sha256_update(&body, buf, take);
        if (file_out)
            sha256_update(&full, buf, take);
        at += take;
        n -= take;
    }
    sha256_final(&body, body_out);
    if (file_out)
        sha256_final(&full, file_out);
    return PATCH_OK;
}
int patch_hash(const struct patch_reader *r, uint64_t at, uint64_t n, uint8_t out[32]) {
    return patch_hash_dual(r, at, n, out, NULL);
}
int patch_record_read(const struct patch_reader *f, const struct patch_header *h, uint32_t i,
                      struct patch_record *r) {
    if (i >= h->count)
        return PATCH_FORMAT;
    return f->read(f->context, h->table + (uint64_t)i * sizeof *r, r, sizeof *r) ? PATCH_IO
                                                                                 : PATCH_OK;
}
int patch_body_check(const struct patch_reader *file, const struct patch_header *h) {
    uint8_t digest[32];
    int e = patch_hash(file, h->table, file->size - h->table, digest);
    return e ? e : memcmp(digest, h->body, 32) ? PATCH_FILE_HASH : PATCH_OK;
}
int patch_record_next(const struct patch_reader *file, const struct patch_header *h,
                      struct patch_cursor *c) {
    struct patch_record *r = &c->record;
    if (!c->index)
        c->data = h->data;
    if (c->index == h->count) {
        r->length = 0;
        return c->data == file->size ? PATCH_OK : PATCH_FORMAT;
    }
    int e = patch_record_read(file, h, c->index++, r);
    if (e)
        return e;
    if (r->region != h->region || !r->length || r->offset < c->end || r->offset > h->region_bytes ||
        r->length > h->region_bytes - r->offset || r->data != c->data ||
        r->length > file->size - c->data)
        return PATCH_ORDER;
    c->end = r->offset + r->length;
    c->data += r->length;
    return PATCH_OK;
}
/* Validate one record's live preimage against target flash using CRC32. Patch
 * body bytes (table + literals) are authenticated by the SHA-256 body digest. */
static int check_record_preimage(const struct patch_reader *live, const struct patch_record *r) {
    _Alignas(8) uint8_t buf[PATCH_CHUNK];
    uint32_t crc = UINT32_MAX;
    uint64_t pos = 0;
    while (pos < r->length) {
        unsigned n = r->length - pos > sizeof buf ? sizeof buf : (unsigned)(r->length - pos);
        if (live->read(live->context, r->offset + pos, buf, n))
            return PATCH_IO;
        crc = crc32_update(crc, buf, n);
        pos += n;
    }
    return (crc ^ UINT32_MAX) == r->original_crc32 ? PATCH_OK : PATCH_PREIMAGE;
}
static int str_eq(const char *a, const char *b) {
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}
int patch_id_string_valid(const char *s, size_t cap) {
    if (!s || !cap || !s[0])
        return 0;
    size_t i = 0;
    while (i < cap && s[i]) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c > 0x7eu || c == '"')
            return 0;
        ++i;
    }
    if (i == cap)
        return 0;
    for (++i; i < cap; ++i)
        if (s[i])
            return 0;
    return 1;
}
uint32_t patch_model_compat_id(const char *model) {
    if (!model)
        return 0;
    if (str_eq(model, "ZR"))
        return 1u;
    if (str_eq(model, "Z8"))
        return 2u;
    if (str_eq(model, "Z6III"))
        return 3u;
    if (str_eq(model, "Zf"))
        return 4u;
    if (str_eq(model, "Z5II"))
        return 5u;
    if (str_eq(model, "Z50II"))
        return 6u;
    if (str_eq(model, "Z9"))
        return 7u;
    return 0;
}
/* Gate 0 (Metadata Gate): cheap structural sanity + vendor/model/firmware fit
 * against the device identity. region, region_bytes, and package digest are
 * NOT camera-fit gate criteria. */
int patch_header_metadata_check(const struct patch_header *h, uint64_t file_size,
                                const struct patch_identity *device) {
    if (memcmp(h->magic, PATCH_MAGIC, sizeof h->magic) || h->version != PATCH_FORMAT_V6 ||
        h->header_bytes != sizeof *h || h->record_bytes != sizeof(struct patch_record) ||
        h->reserved || h->flags || !patch_id_string_valid(h->vendor, sizeof h->vendor) ||
        !patch_id_string_valid(h->model, sizeof h->model) || h->table != sizeof *h ||
        h->data != h->table + (uint64_t)h->count * h->record_bytes || h->file_bytes != file_size ||
        h->data > file_size || h->count > file_size - h->data ||
        file_size - h->data > h->region_bytes)
        return PATCH_FORMAT;
    if (!device || memcmp(h->vendor, device->vendor, sizeof h->vendor) ||
        memcmp(h->model, device->model, sizeof h->model) || h->firmware != device->firmware)
        return PATCH_TARGET;
    return PATCH_OK;
}
/* Organizational layout binding for the write/check machinery: resolves region
 * geometry and ensures declared region_bytes fits the catalog extent. Package
 * and whole-region digests remain informational provenance only. */
int patch_header_layout_check(const struct patch_header *h, const struct patch_region *region) {
    if (!region || h->region != region->id || h->firmware != region->firmware ||
        memcmp(h->vendor, region->vendor, sizeof h->vendor) ||
        memcmp(h->model, region->model, sizeof h->model) ||
        !h->region_bytes || h->region_bytes > region->length)
        return PATCH_TARGET;
    return PATCH_OK;
}
int patch_header_check(const struct patch_header *h, uint64_t file_size,
                       const struct patch_region *region) {
    struct patch_identity id = {0};
    if (region) {
        memcpy(id.vendor, region->vendor, sizeof id.vendor);
        memcpy(id.model, region->model, sizeof id.model);
        id.firmware = region->firmware;
    }
    int e = patch_header_metadata_check(h, file_size, region ? &id : NULL);
    return e ? e : patch_header_layout_check(h, region);
}
static int validate(const struct patch_reader *file, const struct patch_reader *live,
                    const struct patch_region *region, const struct patch_header *h, int recovery) {
    int header_error = patch_header_check(h, file->size, region);
    if (header_error)
        return header_error;
    if (live->size < h->region_bytes || live->size > region->length)
        return PATCH_TARGET;
    int e = patch_body_check(file, h);
    if (e)
        return e;
    if (!recovery && !h->count)
        return file->size != h->data ? PATCH_FORMAT : PATCH_OK;
    struct patch_cursor c = {0};
    for (;;) {
        if ((e = patch_record_next(file, h, &c)))
            return e;
        if (!c.record.length)
            break;
        if (!recovery && (e = check_record_preimage(live, &c.record)))
            return e;
    }
    return PATCH_OK;
}
int patch_preflight(const struct patch_reader *file, const struct patch_reader *live,
                    const struct patch_region *region, const struct patch_header *h) {
    return validate(file, live, region, h, 0);
}
int patch_recovery_preflight(const struct patch_reader *file, const struct patch_reader *live,
                             const struct patch_region *region, const struct patch_header *h) {
    if (!region || memcmp(h->result, region->stock, 32))
        return PATCH_TARGET;
    return validate(file, live, region, h, 1);
}
