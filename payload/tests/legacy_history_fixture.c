/* Frozen host-only archive oracle for the existing legacy crash/capacity regressions. */
#ifndef FTL_HISTORY_FIXTURE
#error Legacy history fixture is for the native test executable only
#endif
/* One logical NAND archive, with no card or transport output. The data path
 * accepts only a forward patch and a reader for installed NOR. */
#include "legacy_history_fixture.h"
#include "crc32.h"
#include <stddef.h>
#include <string.h>

#define DIR_FIRST (HISTORY_FIRST + 1u)
static const uint32_t root_lpn[2] = { HISTORY_FIRST, HISTORY_END - 1u };

static unsigned pages(uint32_t bytes) { return bytes / HISTORY_PAGE + !!(bytes % HISTORY_PAGE); }
static unsigned chunks(const struct history_identity *id) {
    return id->inverse_bytes / HISTORY_CHUNK + !!(id->inverse_bytes % HISTORY_CHUNK);
}
static unsigned directory_bytes(const struct history_identity *id) {
    return id->units * sizeof(struct history_unit) + chunks(id) * sizeof(struct history_chunk);
}
static unsigned inverse_first(const struct history_identity *id) {
    return DIR_FIRST + pages(directory_bytes(id));
}
static unsigned scratch_first(const struct history_identity *id) {
    return inverse_first(id) + pages(id->inverse_bytes);
}
static int zero(const void *bytes, unsigned n) {
    const uint8_t *p = bytes;
    while (n--) if (*p++) return 0;
    return 1;
}
static int sealed(const void *record, size_t bytes, const uint8_t digest[32]) {
    uint8_t actual[32];
    patch_digest(record, bytes, actual);
    return !memcmp(actual, digest, 32);
}
static int identity_ok(const struct history_identity *id, const struct patch_region *r) {
    uint32_t mid = r ? patch_model_compat_id(r->model) : 0;
    if (!r || (mid != 1 && mid != 2) || r->id == PATCH_NISI ||
        (r->unit != 65536 && r->unit != 131072) || r->base % r->unit || !r->length ||
        id->model != mid || id->firmware != r->firmware || id->region != r->id ||
        id->base != r->base || id->length != r->length || id->unit != r->unit ||
        id->first != HISTORY_FIRST || id->end != HISTORY_END ||
        memcmp(id->stock, r->stock, 32) || memcmp(id->package, r->package, 32) ||
        zero(id->transaction, 16) || !id->records || !id->units ||
        id->units > (r->length - 1) / r->unit + 1 ||
        id->inverse_bytes < sizeof(struct patch_header) ||
        id->inverse_bytes > (HISTORY_END - HISTORY_FIRST) * HISTORY_PAGE ||
        id->records > (id->inverse_bytes - sizeof(struct patch_header)) / sizeof(struct patch_record) ||
        (id->collateral_bytes && id->collateral_bytes != (0u - r->length) % r->unit))
        return PATCH_TARGET;
    return scratch_first(id) + r->unit / HISTORY_PAGE <= root_lpn[1] ? PATCH_OK : PATCH_SPACE;
}

void history_init(struct history_store *s, const struct history_io *io, const struct patch_region *r) {
    memset(s, 0, sizeof *s);
    s->io = *io;
    s->region = r;
    s->cache_lpn = HISTORY_NONE;
}

int history_marker_check(const struct history_marker *m, const struct patch_region *r) {
    if (memcmp(m->magic, "SAPBAK1", 8) || m->version != 2 || m->bytes != sizeof *m ||
        !sealed(m, offsetof(struct history_marker, digest), m->digest)) return PATCH_STATE;
    return identity_ok(&m->id, r);
}
static int writable(const struct history_store *s) {
    return s->io.qualified && s->io.read && s->io.write && s->io.remount;
}
static int save_page(struct history_store *s, uint32_t lpn, const uint8_t *p) {
    unsigned mapped;
    s->cache_lpn = HISTORY_NONE;
    if (!writable(s)) return PATCH_UNAVAILABLE;
    if (!history_lpn(lpn)) return PATCH_TARGET;
    if (s->io.write(s->io.context, lpn, p) ||
        s->io.read(s->io.context, lpn, p ? s->cache : NULL, &mapped)) return PATCH_IO;
    return (!!p == !!mapped && (!p || !memcmp(p, s->cache, HISTORY_PAGE))) ? PATCH_OK : PATCH_VERIFY;
}
static int empty(struct history_store *s, uint32_t first, uint32_t end) {
    for (uint32_t p = first; p < end; ++p) {
        unsigned mapped;
        if (s->io.read(s->io.context, p, NULL, &mapped)) return PATCH_IO;
        if (mapped) return PATCH_STATE;
    }
    return PATCH_OK;
}
static int discard_range(struct history_store *s, uint32_t first, uint32_t end) {
    for (uint32_t p = first; p < end; ++p) {
        unsigned mapped;
        if (s->io.read(s->io.context, p, NULL, &mapped)) return PATCH_IO;
        if (mapped) {
            int e = save_page(s, p, NULL);
            if (e) return e;
        }
    }
    return empty(s, first, end);
}
static int path_ok(unsigned before, unsigned after) {
    return (before == HIST_INTENT && (after == HIST_PREPARED || after == HIST_CLEANUP)) ||
           (before == HIST_PREPARED && (after == HIST_ACTIVE || after == HIST_REVERTING)) ||
           (before == HIST_ACTIVE && after == HIST_REVERTING) ||
           (before == HIST_REVERTING && after == HIST_CLEANUP);
}
static int root_ok(const struct history_root *r) {
    unsigned units = (r->id.length - 1) / r->id.unit + 1;
    return !memcmp(r->magic, "SAPHIST2", 8) && r->version == 2 && r->bytes == sizeof *r &&
           r->generation && !r->reserved && r->phase >= HIST_INTENT && r->phase <= HIST_CLEANUP &&
           (r->last_verified == HISTORY_NONE || r->last_verified < units) &&
           (r->inflight == HISTORY_NONE || (r->inflight < units &&
            (r->phase == HIST_PREPARED || r->phase == HIST_REVERTING))) &&
           sealed(r, offsetof(struct history_root, digest), r->digest);
}

/* Read both roots independently. Keep the copy mask for the verification barrier
 * before any destructive action. A foreign but valid record blocks takeover. */
static int load_roots(struct history_store *s, const struct history_identity *id) {
    struct history_root found[2];
    unsigned valid = 0, occupied = 0, unreadable = 0;
    s->copies = 0;
    s->cache_lpn = HISTORY_NONE;
    for (unsigned i = 0; i < 2; ++i) {
        unsigned mapped;
        if (s->io.read(s->io.context, root_lpn[i], s->page, &mapped)) {
            unreadable = 1;
            continue;
        }
        if (!mapped) continue;
        occupied |= 1u << i;
        memcpy(&found[i], s->page, sizeof found[i]);
        if (!sealed(&found[i], offsetof(struct history_root, digest), found[i].digest) ||
            !zero(s->page + sizeof found[i], HISTORY_PAGE - sizeof found[i])) continue;
        if (memcmp(id, &found[i].id, sizeof *id) || !root_ok(&found[i])) return PATCH_STATE;
        valid |= 1u << i;
    }
    if (!valid) {
        memset(&s->root, 0, sizeof s->root);
        return unreadable ? PATCH_IO : occupied ? PATCH_STATE : PATCH_OK;
    }
    unsigned newest = valid == 2 || (valid == 3 && found[1].generation > found[0].generation);
    if (valid == 3) {
        const struct history_root *a = &found[newest ^ 1], *b = &found[newest];
        if (a->generation == b->generation) {
            if (memcmp(a, b, sizeof *a)) return PATCH_STATE;
        } else {
            if (b->generation - a->generation != 1 ||
                (a->phase != b->phase && !path_ok(a->phase, b->phase)) ||
                (a->phase != HIST_INTENT &&
                 (memcmp(a->directory_hash, b->directory_hash, 32) ||
                  memcmp(a->inverse_hash, b->inverse_hash, 32)))) return PATCH_STATE;
            valid = 1u << newest; /* older replica needs repair */
        }
    }
    s->newest = newest;
    s->copies = valid;
    s->root = found[newest];
    return PATCH_OK;
}
int history_open(struct history_store *s, const struct history_marker *m) {
    s->copies = 0;
    int e = history_marker_check(m, s->region);
    if (e || !s->io.read) return e ? e : PATCH_UNAVAILABLE;
    e = load_roots(s, &m->id);
    return e ? e : s->copies ? PATCH_OK : PATCH_STATE;
}
static int put_root(struct history_store *s, unsigned i, const struct history_root *r) {
    memset(s->page, 0, HISTORY_PAGE);
    memcpy(s->page, r, sizeof *r);
    return save_page(s, root_lpn[i], s->page);
}
static int publish(struct history_store *s, struct history_root *next) {
    if (!writable(s)) return PATCH_UNAVAILABLE;
    uint64_t previous = next->generation;
    if (previous == UINT64_MAX) return PATCH_STATE;
    int e = load_roots(s, &next->id);
    if (e) return e;
    if (s->root.generation != previous || (previous && s->copies != 3)) return PATCH_STATE;
    next->generation++;
    patch_digest(next, offsetof(struct history_root, digest), next->digest);
    unsigned first = (unsigned)(previous & 1);
    if ((e = put_root(s, first, next)) || (e = put_root(s, first ^ 1, next))) {
        s->copies = 0;
        return e;
    }
    s->root = *next;
    s->copies = 3;
    return PATCH_OK;
}

struct part { struct history_store *s; uint32_t first, bytes; };
static int part_read(void *ctx, uint64_t at, void *buf, unsigned len) {
    struct part *p = ctx;
    struct history_store *s = p->s;
    if (at > p->bytes || len > p->bytes - at) return PATCH_FORMAT;
    uint8_t *out = buf;
    while (len) {
        uint32_t lpn = p->first + (uint32_t)at / HISTORY_PAGE, off = (uint32_t)at % HISTORY_PAGE;
        if (s->cache_lpn != lpn) {
            unsigned mapped;
            s->cache_lpn = HISTORY_NONE;
            if (s->io.read(s->io.context, lpn, s->cache, &mapped) || !mapped) return PATCH_IO;
            s->cache_lpn = lpn;
        }
        unsigned n = HISTORY_PAGE - off;
        if (n > len) n = len;
        memcpy(out, s->cache + off, n);
        out += n; at += n; len -= n;
    }
    return PATCH_OK;
}
static int hash_check(const struct patch_reader *r, uint64_t at, uint64_t n, const uint8_t want[32]) {
    uint8_t hash[32];
    int e = patch_hash(r, at, n, hash);
    return e ? e : memcmp(hash, want, 32) ? PATCH_VERIFY : PATCH_OK;
}
static int match_live(const struct history_identity *id, const struct patch_reader *live, int stock) {
    if (!live || (uint64_t)id->length + id->collateral_bytes > live->size) return PATCH_TARGET;
    int e = hash_check(live, 0, id->length, stock ? id->stock : id->patched);
    return e ? e : hash_check(live, id->length, id->collateral_bytes, id->collateral);
}

int history_plan(struct history_store *s, const struct patch_reader *forward,
                 const struct patch_reader *live, const uint8_t transaction[16],
                 uint64_t utc, struct history_marker *m) {
    struct patch_header h;
    const struct patch_region *r = s->region;
    if (!r || (r->unit != 65536 && r->unit != 131072) || !r->length || live->size < r->length ||
        forward->size < sizeof h || forward->size > (HISTORY_END - HISTORY_FIRST) * HISTORY_PAGE)
        return PATCH_SPACE;
    if (forward->read(forward->context, 0, &h, sizeof h)) return PATCH_IO;
    struct patch_reader region = *live;
    region.size = r->length;
    int e = patch_preflight(forward, &region, r, &h);
    if (e || memcmp(h.original, r->stock, 32) || !h.count) return e ? e : PATCH_TARGET;
    memset(m, 0, sizeof *m);
    memcpy(m->magic, "SAPBAK1", 8);
    m->version = 2; m->bytes = sizeof *m;
    struct history_identity *id = &m->id;
    memcpy(id->transaction, transaction, 16);
    id->utc = utc;
    id->model = patch_model_compat_id(r->model); id->firmware = r->firmware; id->region = r->id;
    id->base = r->base; id->length = r->length; id->unit = r->unit;
    id->first = HISTORY_FIRST; id->end = HISTORY_END;
    id->records = h.count; id->inverse_bytes = (uint32_t)forward->size;
    memcpy(id->package, h.package, 32); memcpy(id->stock, h.original, 32); memcpy(id->patched, h.result, 32);
    struct patch_cursor c = {0};
    unsigned next_unit = 0;
    for (unsigned i = 0; i < h.count; ++i) {
        if ((e = patch_record_next(forward, &h, &c))) return e;
        unsigned first = c.record.offset / r->unit, end = (c.end - 1) / r->unit + 1;
        if (first < next_unit) first = next_unit;
        id->units += end - first;
        next_unit = end;
    }
    if (next_unit == (r->length - 1) / r->unit + 1)
        id->collateral_bytes = (0u - r->length) % r->unit;
    if ((e = identity_ok(id, r)) || (e = patch_hash(live, r->length, id->collateral_bytes, id->collateral)) ||
        (e = patch_hash(forward, 0, forward->size, id->forward))) return e;
    patch_digest(m, offsetof(struct history_marker, digest), m->digest);
    return s->io.read ? empty(s, HISTORY_FIRST, HISTORY_END) : PATCH_UNAVAILABLE;
}

/* Two page-sized sequential streams share a transaction. The directory holds
 * sorted unit descriptors followed by one length/digest per inverse chunk. */
struct sink {
    struct history_store *s;
    struct sink *directory;
    uint32_t first, size, pos;
    sha256_ctx hash, chunk;
    uint8_t buf[HISTORY_PAGE];
};
static void start_sink(struct sink *w, struct history_store *s, uint32_t first,
                       uint32_t size, struct sink *directory) {
    w->s = s; w->first = first; w->size = size; w->pos = 0; w->directory = directory;
    sha256_init(&w->hash);
    sha256_init(&w->chunk);
}
static int emit(struct sink *w, const void *data, unsigned bytes) {
    const uint8_t *p = data;
    if (bytes > w->size - w->pos) return PATCH_SPACE;
    while (bytes) {
        unsigned off = w->pos % HISTORY_PAGE, n = HISTORY_PAGE - off;
        if (n > bytes) n = bytes;
        memcpy(w->buf + off, p, n);
        sha256_update(&w->hash, p, n);
        if (w->directory) sha256_update(&w->chunk, p, n);
        w->pos += n; p += n; bytes -= n;
        if (off + n == HISTORY_PAGE || w->pos == w->size) {
            memset(w->buf + off + n, 0, HISTORY_PAGE - off - n);
            int e = save_page(w->s, w->first + (w->pos - 1) / HISTORY_PAGE, w->buf);
            if (e) return e;
        }
        if (w->directory && (w->pos % HISTORY_CHUNK == 0 || w->pos == w->size)) {
            struct history_chunk chunk = { .bytes = (w->pos - 1) % HISTORY_CHUNK + 1 };
            sha256_final(&w->chunk, chunk.digest);
            sha256_init(&w->chunk);
            int e = emit(w->directory, &chunk, sizeof chunk);
            if (e) return e;
        }
    }
    return PATCH_OK;
}
static int walk_units(const struct history_identity *id, const struct patch_reader *file,
                      const struct patch_header *h, const struct patch_reader *live, uint8_t *buf,
                      struct sink *writer, struct part *reader) {
    struct patch_cursor c = {0};
    int e = patch_record_next(file, h, &c);
    if (e) return e;
    uint64_t position = c.record.offset;
    unsigned count = 0;
    while (c.record.length) {
        if (count >= id->units) return PATCH_FORMAT;
        unsigned number = position / id->unit;
        uint64_t start = (uint64_t)number * id->unit, end = start + id->unit;
        struct history_unit u = { .number = number, .first_record = c.index - 1 };
        if (writer) {
            if (end > live->size || live->read(live->context, start, buf, id->unit)) return PATCH_IO;
            patch_digest(buf, id->unit, u.stock);
        }
        do {
            uint64_t stop = c.end < end ? c.end : end;
            unsigned n = stop - position;
            if (writer && file->read(file->context, c.record.data + position - c.record.offset,
                                     buf + (position - start), n)) return PATCH_IO;
            ++u.records;
            position = stop;
            if (stop == c.end) {
                if ((e = patch_record_next(file, h, &c))) return e;
                position = c.record.offset;
            }
        } while (c.record.length && position < end);
        if (writer) {
            patch_digest(buf, id->unit, u.patched);
            if ((e = emit(writer, &u, sizeof u))) return e;
        } else {
            struct history_unit stored;
            if ((e = part_read(reader, count * sizeof u, &stored, sizeof stored))) return e;
            if (stored.number != u.number || stored.first_record != u.first_record ||
                stored.records != u.records || stored.reserved) return PATCH_FORMAT;
        }
        ++count;
    }
    return count == id->units ? PATCH_OK : PATCH_FORMAT;
}
static void reverse_hashes(uint8_t a[32], uint8_t b[32]) {
    uint8_t tmp[32];
    memcpy(tmp, a, 32); memcpy(a, b, 32); memcpy(b, tmp, 32);
}
/* The inverse header covers the body digest. Hash the body once, then emit the
 * same descriptors and original NOR literals. Memory stays bounded by one unit. */
static int inverse_body(const struct patch_reader *forward, const struct patch_header *h,
                        const struct patch_reader *live, sha256_ctx *hash, struct sink *out) {
    struct patch_cursor c = {0};
    int e;
    for (unsigned i = 0; i < h->count; ++i) {
        if ((e = patch_record_next(forward, h, &c))) return e;
        uint32_t tmp_crc = c.record.original_crc32;
        c.record.original_crc32 = c.record.result_crc32;
        c.record.result_crc32 = tmp_crc;
        sha256_update(hash, (const uint8_t *)&c.record, sizeof c.record);
        if (out && (e = emit(out, &c.record, sizeof c.record))) return e;
    }
    memset(&c, 0, sizeof c);
    for (unsigned i = 0; i < h->count; ++i) {
        if ((e = patch_record_next(forward, h, &c))) return e;
        uint32_t original_crc = UINT32_MAX;
        for (unsigned off = 0; off < c.record.length;) {
            uint8_t buf[PATCH_CHUNK];
            unsigned n = c.record.length - off;
            if (n > sizeof buf) n = sizeof buf;
            if (live->read(live->context, c.record.offset + off, buf, n)) return PATCH_IO;
            original_crc = crc32_update(original_crc, buf, n);
            sha256_update(hash, buf, n);
            if (out && (e = emit(out, buf, n))) return e;
            off += n;
        }
        if ((original_crc ^ UINT32_MAX) != c.record.original_crc32) return PATCH_PREIMAGE;
    }
    return PATCH_OK;
}
static int verify_archive(struct history_store *s, const struct history_root *r) {
    const struct history_identity *id = &r->id;
    struct part dp = {s, DIR_FIRST, directory_bytes(id)}, ip = {s, inverse_first(id), id->inverse_bytes};
    struct patch_reader dir = {&dp, part_read, dp.bytes}, inv = {&ip, part_read, ip.bytes};
    struct patch_header h;
    s->cache_lpn = HISTORY_NONE;
    int e = hash_check(&dir, 0, dir.size, r->directory_hash);
    if (e || (e = hash_check(&inv, 0, inv.size, r->inverse_hash)) ||
        (e = part_read(&ip, 0, &h, sizeof h)) ||
        (e = patch_header_check(&h, inv.size, s->region))) return e;
    if (h.count != id->records || memcmp(h.original, id->patched, 32) ||
        memcmp(h.result, id->stock, 32)) return PATCH_TARGET;
    if ((e = patch_body_check(&inv, &h)) ||
        (e = walk_units(id, &inv, &h, NULL, NULL, NULL, &dp))) return e;
    for (unsigned i = 0; i < chunks(id); ++i) {
        struct history_chunk chunk;
        uint32_t offset = i * HISTORY_CHUNK, n = id->inverse_bytes - offset;
        if (n > HISTORY_CHUNK) n = HISTORY_CHUNK;
        if ((e = part_read(&dp, (uint64_t)id->units * sizeof(struct history_unit) +
                                i * sizeof chunk, &chunk, sizeof chunk))) return e;
        if (chunk.bytes != n) return PATCH_FORMAT;
        if ((e = hash_check(&inv, offset, n, chunk.digest))) return e;
    }
    return PATCH_OK;
}
int history_verify(struct history_store *s) {
    if (!s->copies || s->root.phase < HIST_PREPARED || s->root.phase >= HIST_CLEANUP) return PATCH_STATE;
    return verify_archive(s, &s->root);
}
int history_stage(struct history_store *s, const struct history_marker *m,
                  const struct patch_reader *forward, const struct patch_reader *live,
                  uint8_t *unit_buffer, unsigned buffer_bytes) {
    if (!writable(s)) return PATCH_UNAVAILABLE;
    int e = history_marker_check(m, s->region);
    if (e || !unit_buffer || buffer_bytes < m->id.unit) return e ? e : PATCH_SPACE;
    struct history_marker check;
    if ((e = history_plan(s, forward, live, m->id.transaction, m->id.utc, &check))) return e;
    if (memcmp(&check, m, sizeof check)) return PATCH_STATE;
    struct history_root root = { .version = 2, .bytes = sizeof root, .id = m->id,
                                 .phase = HIST_INTENT, .last_verified = HISTORY_NONE, .inflight = HISTORY_NONE };
    memcpy(root.magic, "SAPHIST2", 8);
    if ((e = publish(s, &root))) return e;
    const struct history_identity *id = &root.id;
    struct sink dir, inv;
    start_sink(&dir, s, DIR_FIRST, directory_bytes(id), NULL);
    start_sink(&inv, s, inverse_first(id), id->inverse_bytes, &dir);
    struct patch_header h;
    if (forward->read(forward->context, 0, &h, sizeof h)) return PATCH_IO;
    if ((e = patch_header_check(&h, forward->size, s->region)) ||
        (e = walk_units(id, forward, &h, live, unit_buffer, &dir, NULL))) return e;
    reverse_hashes(h.original, h.result);
    sha256_ctx body;
    sha256_init(&body);
    if ((e = inverse_body(forward, &h, live, &body, NULL))) return e;
    sha256_final(&body, h.body);
    if ((e = emit(&inv, &h, sizeof h))) return e;
    sha256_init(&body);
    if ((e = inverse_body(forward, &h, live, &body, &inv))) return e;
    if (!patch_digest_matches(&body, h.body) || inv.pos != inv.size || dir.pos != dir.size) return PATCH_VERIFY;
    sha256_final(&inv.hash, root.inverse_hash);
    sha256_final(&dir.hash, root.directory_hash);
    if (s->io.remount(s->io.context)) return PATCH_IO;
    if ((e = verify_archive(s, &root)) ||
        (e = hash_check(forward, 0, forward->size, id->forward)) ||
        (e = match_live(id, live, 1))) return e;
    root.phase = HIST_PREPARED;
    return publish(s, &root);
}

static int current_roots(struct history_store *s) {
    if (!writable(s)) return PATCH_UNAVAILABLE;
    if (s->copies != 3) return PATCH_STATE;
    struct history_root previous = s->root;
    int e = load_roots(s, &previous.id);
    return e ? e : s->copies == 3 && !memcmp(&previous, &s->root, sizeof previous) ? PATCH_OK : PATCH_STATE;
}
static int find_unit(struct history_store *s, uint32_t number, struct history_unit *out) {
    const struct history_identity *id = &s->root.id;
    struct part dp = {s, DIR_FIRST, directory_bytes(id)};
    struct patch_reader reader = {&dp, part_read, dp.bytes};
    int e = hash_check(&reader, 0, reader.size, s->root.directory_hash);
    if (e) return e;
    unsigned lo = 0, hi = id->units;
    while (lo < hi) {
        unsigned middle = lo + (hi - lo) / 2;
        if ((e = part_read(&dp, middle * sizeof *out, out, sizeof *out))) return e;
        if (out->number == number)
            return out->records && out->first_record < id->records &&
                   out->records <= id->records - out->first_record ? PATCH_OK : PATCH_FORMAT;
        if (out->number < number) lo = middle + 1;
        else hi = middle;
    }
    return PATCH_TARGET;
}
int history_unit_at(struct history_store *s, unsigned index, struct history_unit *out) {
    if (!s->copies || index >= s->root.id.units || s->root.phase < HIST_PREPARED ||
        s->root.phase > HIST_REVERTING) return PATCH_STATE;
    struct part dir = {s, DIR_FIRST, directory_bytes(&s->root.id)};
    return part_read(&dir, index * sizeof *out, out, sizeof *out);
}
static int check_scratch(struct history_store *s) {
    if (s->root.inflight == HISTORY_NONE) return PATCH_STATE;
    struct history_unit u;
    int e = find_unit(s, s->root.inflight, &u);
    if (e || memcmp(u.stock, s->root.scratch_hash, 32)) return e ? e : PATCH_VERIFY;
    struct part p = {s, scratch_first(&s->root.id), s->root.id.unit};
    struct patch_reader r = {&p, part_read, p.bytes};
    return hash_check(&r, 0, r.size, u.stock);
}
int history_read_scratch(struct history_store *s, uint8_t *stock, unsigned bytes) {
    if (!s->copies || bytes != s->root.id.unit || !stock) return PATCH_STATE;
    int e = check_scratch(s);
    if (e) return e;
    struct part p = {s, scratch_first(&s->root.id), bytes};
    if ((e = part_read(&p, 0, stock, bytes))) return e;
    return sealed(stock, bytes, s->root.scratch_hash) ? PATCH_OK : PATCH_VERIFY;
}
static int overlay_unit(struct history_store *s, const struct history_unit *u,
                        const struct patch_reader *file, uint8_t *current, const uint8_t digest[32]) {
    unsigned bytes = s->root.id.unit;
    struct patch_header h;
    if (file->read(file->context, 0, &h, sizeof h)) return PATCH_IO;
    int e = patch_header_check(&h, file->size, s->region);
    if (e) return e;
    uint64_t start = (uint64_t)u->number * bytes, end = start + bytes;
    for (unsigned i = 0; i < u->records; ++i) {
        struct patch_record record;
        if ((e = patch_record_read(file, &h, u->first_record + i, &record))) return e;
        if (record.offset >= s->region->length || record.length > s->region->length - record.offset ||
            record.data > file->size || record.length > file->size - record.data) return PATCH_FORMAT;
        uint64_t lo = record.offset > start ? record.offset : start;
        uint64_t hi = record.offset + record.length;
        if (hi > end) hi = end;
        if (lo >= hi) return PATCH_FORMAT;
        if (file->read(file->context, record.data + lo - record.offset, current + (lo - start), hi - lo)) return PATCH_IO;
    }
    return sealed(current, bytes, digest) ? PATCH_OK : PATCH_VERIFY;
}
int history_patch_unit(struct history_store *s, unsigned number, const struct patch_reader *forward,
                       uint8_t *stock, unsigned bytes) {
    if (!s->copies || s->root.phase != HIST_PREPARED || bytes != s->root.id.unit) return PATCH_STATE;
    struct history_unit u;
    int e = find_unit(s, number, &u);
    if (e || !sealed(stock, bytes, u.stock)) return e ? e : PATCH_PREIMAGE;
    return overlay_unit(s, &u, forward, stock, u.patched);
}
int history_original_unit(struct history_store *s, uint32_t number, uint8_t *current, unsigned bytes) {
    if (!s->copies || s->root.phase != HIST_REVERTING || bytes != s->root.id.unit || !current)
        return PATCH_STATE;
    struct history_unit u;
    int e = find_unit(s, number, &u);
    if (e) return e;
    if (sealed(current, bytes, u.stock)) return PATCH_OK;
    if (number == s->root.inflight) return history_read_scratch(s, current, bytes);
    if (!sealed(current, bytes, u.patched)) return PATCH_VERIFY;
    struct part ip = {s, inverse_first(&s->root.id), s->root.id.inverse_bytes};
    struct patch_reader inv = {&ip, part_read, ip.bytes};
    return overlay_unit(s, &u, &inv, current, u.stock);
}
int history_arm_unit(struct history_store *s, uint32_t number, const uint8_t *stock, unsigned bytes) {
    int e = current_roots(s);
    if (e) return e;
    struct history_root r = s->root;
    if ((r.phase != HIST_PREPARED && r.phase != HIST_REVERTING) || r.inflight != HISTORY_NONE ||
        bytes != r.id.unit || !stock) return PATCH_STATE;
    struct history_unit u;
    if ((e = find_unit(s, number, &u))) return e;
    if (!sealed(stock, bytes, u.stock)) return PATCH_VERIFY;
    unsigned first = scratch_first(&r.id);
    for (unsigned i = 0; i < bytes / HISTORY_PAGE; ++i)
        if ((e = save_page(s, first + i, stock + i * HISTORY_PAGE))) return e;
    struct part p = {s, first, bytes};
    struct patch_reader stored = {&p, part_read, bytes};
    if ((e = hash_check(&stored, 0, bytes, u.stock))) return e;
    r.inflight = number;
    memcpy(r.scratch_hash, u.stock, 32);
    return publish(s, &r);
}
int history_finish_unit(struct history_store *s, const struct patch_reader *live) {
    int e = current_roots(s);
    if (e || s->root.inflight == HISTORY_NONE || !live) return e ? e : PATCH_STATE;
    struct history_root r = s->root;
    struct history_unit u;
    if ((e = find_unit(s, r.inflight, &u)) ||
        (e = hash_check(live, (uint64_t)r.inflight * r.id.unit, r.id.unit,
                        r.phase == HIST_REVERTING ? u.stock : u.patched))) return e;
    r.last_verified = r.inflight;
    r.inflight = HISTORY_NONE;
    memset(r.scratch_hash, 0, sizeof r.scratch_hash);
    return publish(s, &r);
}

struct recovery_view { struct history_store *s; const struct patch_reader *live; };
static int recovery_read(void *context, uint64_t at, void *dst, unsigned n) {
    struct recovery_view *v = context;
    const struct history_root *r = &v->s->root;
    uint64_t begin = (uint64_t)r->inflight * r->id.unit, end = begin + r->id.unit;
    uint8_t *p = dst;
    struct part scratch = {v->s, scratch_first(&r->id), r->id.unit};
    while (n) {
        unsigned take = n;
        if (at < begin && take > begin - at) take = begin - at;
        if (at >= begin && at < end) {
            if (take > end - at) take = end - at;
            if (part_read(&scratch, at - begin, p, take)) return PATCH_IO;
        } else if (v->live->read(v->live->context, at, p, take)) return PATCH_IO;
        p += take; at += take; n -= take;
    }
    return PATCH_OK;
}
static int recoverable(struct history_store *s, const struct patch_reader *live) {
    const struct history_identity *id = &s->root.id;
    if (!live || live->size < (uint64_t)id->length + id->collateral_bytes) return PATCH_TARGET;
    int e = history_verify(s);
    if (e || (s->root.inflight != HISTORY_NONE && (e = check_scratch(s)))) return e;
    struct part ip = {s, inverse_first(id), id->inverse_bytes};
    struct patch_reader inv = {&ip, part_read, ip.bytes};
    struct recovery_view view = {s, live};
    struct patch_reader current = {&view, recovery_read, id->length};
    struct patch_header h;
    if ((e = part_read(&ip, 0, &h, sizeof h)) ||
        (e = patch_recovery_preflight(&inv, &current, s->region, &h))) return e;
    current.size = live->size;
    return hash_check(&current, id->length, id->collateral_bytes, id->collateral);
}
int history_revert_check(struct history_store *s, const struct patch_reader *live) {
    if (!s->copies) return PATCH_STATE;
    return s->root.phase == HIST_INTENT || s->root.phase == HIST_CLEANUP ?
        match_live(&s->root.id, live, 1) : recoverable(s, live);
}
int history_repair_roots(struct history_store *s, const struct history_marker *m,
                         const struct patch_reader *live) {
    if (!writable(s)) return PATCH_UNAVAILABLE;
    int e = history_open(s, m);
    if (e || s->copies == 3) return e;
    switch (s->root.phase) {
    case HIST_INTENT: case HIST_CLEANUP: e = match_live(&m->id, live, 1); break;
    case HIST_ACTIVE:
        e = history_verify(s);
        if (!e) {
            e = match_live(&m->id, live, 0);
            if (e == PATCH_VERIFY) e = match_live(&m->id, live, 1);
        }
        break;
    default: e = recoverable(s, live); break;
    }
    if (e || (e = put_root(s, s->newest ^ 1, &s->root))) return e;
    s->copies = 3;
    return PATCH_OK;
}
int history_transition(struct history_store *s, enum history_phase next, const struct patch_reader *live) {
    int e = current_roots(s);
    if (e) return e;
    struct history_root r = s->root;
    if (next == HIST_PREPARED || !path_ok(r.phase, next)) return PATCH_STATE;
    if (next == HIST_REVERTING) {
        if ((e = recoverable(s, live))) return e;
        r.last_verified = HISTORY_NONE;
    } else {
        if (r.inflight != HISTORY_NONE) return PATCH_STATE;
        if (r.phase != HIST_INTENT && (e = history_verify(s))) return e;
        if ((e = match_live(&r.id, live, next == HIST_CLEANUP))) return e;
        /* All units have verified and no erase is in flight. An interrupted
         * release can restart from PREPARED. ACTIVE retains only the diff and metadata. */
        if (next == HIST_ACTIVE) {
            uint32_t scratch = scratch_first(&r.id);
            if ((e = discard_range(s, scratch, scratch + r.id.unit / HISTORY_PAGE))) return e;
        }
    }
    r.phase = next;
    return publish(s, &r);
}
int history_cleanup_complete(struct history_store *s, const struct history_marker *m, const struct patch_reader *live) {
    int e = history_marker_check(m, s->region);
    if (e || !s->io.remount || !s->io.read) return e ? e : PATCH_UNAVAILABLE;
    if ((e = match_live(&m->id, live, 1))) return e;
    if (s->io.remount(s->io.context)) return PATCH_IO;
    s->cache_lpn = HISTORY_NONE;
    return empty(s, HISTORY_FIRST, HISTORY_END);
}
int history_remove(struct history_store *s, const struct patch_reader *live) {
    int e = current_roots(s);
    if (e || s->root.phase != HIST_CLEANUP) return e ? e : PATCH_STATE;
    if ((e = match_live(&s->root.id, live, 1))) return e;
    unsigned end = scratch_first(&s->root.id) + s->root.id.unit / HISTORY_PAGE;
    /* Refuse unexplained pages. All owned body pages were unmapped before INTENT. */
    if ((e = empty(s, end, root_lpn[1]))) return e;
    if ((e = discard_range(s, DIR_FIRST, end))) return e;
    s->copies = 0;
    if ((e = save_page(s, root_lpn[1], NULL)) || (e = save_page(s, root_lpn[0], NULL))) return e;
    if (s->io.remount(s->io.context)) return PATCH_IO;
    s->cache_lpn = HISTORY_NONE;
    return empty(s, HISTORY_FIRST, HISTORY_END);
}
