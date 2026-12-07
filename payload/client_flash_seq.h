#ifndef SAPP_CLIENT_FLASH_SEQ_H
#define SAPP_CLIENT_FLASH_SEQ_H
#include <stddef.h>
#include <stdint.h>

#if defined(PAYLOAD_MODEL_Z8) || defined(PAYLOAD_MODEL_ZF) || defined(PAYLOAD_MODEL_Z5II) || defined(PAYLOAD_MODEL_Z50II)
#define FLASH_GROUP_BYTES 65536u
#else
#define FLASH_GROUP_BYTES 131072u
#endif
#define FLASH_NOR_PAGE 256u
#define FLASH_LPAGE 2048u
enum flash_phase { FS_ERASE, FS_SCAN, FS_BLANK, FS_PROGRAM, FS_COMPARE, FS_LWRITE, FS_LREAD };
enum flash_result { FS_MORE, FS_DONE, FS_RANGE, FS_IO, FS_MISMATCH };
struct flash_media {
    void *context;
    int (*erase)(void *, uint32_t group);
    int (*write)(void *, uint32_t unit, uint32_t off, const uint8_t *, uint32_t bytes);
    int (*read)(void *, uint32_t unit, uint32_t off, uint8_t *, uint32_t bytes);
};
struct flash_sequence {
    const uint8_t *image;         /* Immutable for the lifetime of the job. */
    size_t bytes;
    uint32_t base, units, index, offset, verified, failures, attempt;
    enum flash_phase phase;
    enum flash_result result;
    int media_error;
};
enum flash_result flash_eg_begin(struct flash_sequence *, uint32_t groups, const uint8_t *, size_t bytes);
enum flash_result flash_li_begin(struct flash_sequence *, uint32_t base_lpn, const uint8_t *, size_t bytes);
/* Each turn issues at most one media operation. The owner services control
 * and cancellation between turns, and supplies an aligned page of scratch. */
enum flash_result flash_sequence_step(struct flash_sequence *, const struct flash_media *, uint8_t scratch[FLASH_LPAGE]);
#endif
