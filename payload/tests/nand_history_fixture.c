#include "legacy_history_fixture.h"
#include <string.h>

int hist_media_read(void *, uint32_t, uint8_t *, unsigned *);
int hist_media_write(void *, uint32_t, const uint8_t *);
int hist_media_mount(void *);
uint8_t *hist_media_page(uint32_t);

static struct history_store store;
static struct history_marker marker;
static struct patch_region catalog;
static struct patch_reader forward, live;
static uint8_t work[131072];
static const uint8_t transaction[16] = "fixture txn 0001";

static int memory_read(void *ctx, uint64_t off, void *dst, unsigned n) {
    memcpy(dst, (uint8_t *)ctx + off, n);
    return 0;
}
int hist_bind(void *file, unsigned len, void *nor, unsigned span, unsigned unit, unsigned base) {
    struct patch_header h;
    if (len < sizeof h) return PATCH_FORMAT;
    memcpy(&h, file, sizeof h);
    catalog = (struct patch_region){ .firmware = h.firmware, .id = h.region,
                                     .base = base, .length = h.region_bytes, .unit = unit };
    memcpy(catalog.vendor, h.vendor, sizeof catalog.vendor);
    memcpy(catalog.model, h.model, sizeof catalog.model);
    memcpy(catalog.stock, h.original, 32);
    memcpy(catalog.package, h.package, 32);
    struct history_io io = {NULL, hist_media_read, hist_media_write, hist_media_mount, 1};
    history_init(&store, &io, &catalog);
    forward = (struct patch_reader){file, memory_read, len};
    live = (struct patch_reader){nor, memory_read, span};
    return history_plan(&store, &forward, &live, transaction, 0, &marker);
}
void hist_qualified(unsigned q) { store.io.qualified = q; }
int hist_stage(void) { return history_stage(&store, &marker, &forward, &live, work, sizeof work); }
int hist_verify(void) { return history_verify(&store); }
int hist_reopen(void) {
    struct history_io io = store.io;
    if (hist_media_mount(NULL)) return PATCH_IO;
    history_init(&store, &io, &catalog);
    return history_open(&store, &marker);
}
int hist_repair(void) { return history_repair_roots(&store, &marker, &live); }
int hist_transition(unsigned p) { return history_transition(&store, p, &live); }
int hist_arm(unsigned n, const uint8_t *unit) { return history_arm_unit(&store, n, unit, catalog.unit); }
int hist_finish(void) { return history_finish_unit(&store, &live); }
int hist_restore(unsigned n, uint8_t *unit) { return history_original_unit(&store, n, unit, catalog.unit); }
int hist_remove(void) { return history_remove(&store, &live); }
int hist_empty(void) { return history_cleanup_complete(&store, &marker, &live); }
unsigned hist_phase(void) { return store.root.phase; }
unsigned hist_copies(void) { return store.copies; }
void hist_inverse_hash(uint8_t out[32]) { memcpy(out, store.root.inverse_hash, 32); }
void hist_forge(unsigned lpn, int mode) {
    uint8_t *page = hist_media_page(lpn);
    struct history_root r;
    memcpy(&r, page, sizeof r);
    if (mode == 1) r.last_verified = 0;
    if (mode == 2) ++r.id.transaction[2];
    if (mode == 3) r.generation += 5;
    patch_digest(&r, offsetof(struct history_root, digest), r.digest);
    memcpy(page, &r, sizeof r);
}
