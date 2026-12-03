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

/* Private logical store. A null read destination queries the MAPPING only.
 * A null write discards one LPN. Implementations return zero only after a
 * durable operation. There is no card/USB history writer. */
struct history_io {
    void *context;
    int (*read)(void *, uint32_t, uint8_t *, unsigned *mapped);
    int (*write)(void *, uint32_t, const uint8_t *);
    int (*remount)(void *);
    unsigned qualified;
    int (*write_batch)(void *, uint32_t, const uint8_t *, unsigned flush);
};

/* Recognize sealed legacy roots for read-only recovery reporting. */
struct legacy_root_info {
    uint64_t generation;
    uint32_t version, phase;
    uint8_t identity_digest[32];
};
int history_legacy_decode(const uint8_t page[HISTORY_PAGE],struct legacy_root_info *);
#endif
