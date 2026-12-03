#ifndef SAPPATCH_H
#define SAPPATCH_H
#include <stdint.h>
#include <stddef.h>
#include "sha256.h"

#define PATCH_MAGIC "ZPLUGIN" /* 8-byte wire magic including terminating NUL (5a 50 4c 55 47 49 4e 00). */
#define PATCH_FORMAT_V6 6u    /* Single-member SAPLUGIN v6 (256-byte header, 32-byte CRC32 records). */
#define PATCH_FORMAT_V7 7u    /* Multi-member SAPLUGIN v7 bundle envelope (128-byte envelope wrapping v6 members). */
#define PATCH_VENDOR_MAX 32u
#define PATCH_MODEL_MAX  32u
#define PAYLOAD_VENDOR_NAME "Nikon"
#define PATCH_EG 1u
#define PATCH_NISI 2u
#define PATCH_ZR_885 UINT32_C(0x80000001)
#define PATCH_CHUNK 512u
struct patch_header {
    uint8_t magic[8];
    uint16_t version, header_bytes, record_bytes, reserved;
    uint32_t count, region, firmware, flags;
    char vendor[PATCH_VENDOR_MAX];
    char model[PATCH_MODEL_MAX];
    uint64_t region_bytes, table, data, file_bytes;
    uint8_t package[32], original[32], result[32], body[32];
};
struct patch_record {
    uint32_t region, length;
    uint64_t offset, data;
    uint32_t original_crc32, result_crc32;
};
_Static_assert(sizeof(struct patch_header) == 256 &&
               offsetof(struct patch_header, vendor) == 32 &&
               offsetof(struct patch_header, model) == 64 &&
               offsetof(struct patch_header, region_bytes) == 96 &&
               offsetof(struct patch_header, package) == 128 &&
               offsetof(struct patch_header, body) == 224,
               "SAPLUGIN v6 header");
_Static_assert(sizeof(struct patch_record) == 32 &&
               offsetof(struct patch_record, original_crc32) == 24 &&
               offsetof(struct patch_record, result_crc32) == 28,
               "SAPLUGIN v6 record");
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error SAPLUGIN wire structures require a little-endian CPU
#endif
struct patch_identity {
    char vendor[PATCH_VENDOR_MAX];
    char model[PATCH_MODEL_MAX];
    uint32_t firmware;
};
struct patch_region {
    char vendor[PATCH_VENDOR_MAX];
    char model[PATCH_MODEL_MAX];
    uint32_t id, firmware, base, length, unit;
    uint8_t package[32], stock[32];
};
/* Offset reads must either deliver every requested byte or return an error. */
struct patch_reader {
    void *context;
    int (*read)(void *, uint64_t, void *, unsigned);
    uint64_t size;
};
/* Sequential table cursor. A zero-length current record denotes the end. */
struct patch_cursor {
    struct patch_record record;
    uint64_t end, data;
    uint32_t index;
};
enum patch_error {
    PATCH_OK,
    PATCH_IO,
    PATCH_FORMAT,
    PATCH_TARGET,
    PATCH_ORDER,
    PATCH_FILE_HASH,
    PATCH_PREIMAGE,
    PATCH_LITERAL,
    PATCH_BASE,
    PATCH_RESULT,
    PATCH_STATE,
    PATCH_SPACE,
    PATCH_CONFIRM,
    PATCH_VERIFY,
    PATCH_UNAVAILABLE,
    PATCH_CANCELLED
};
const char *patch_error_name(int error);
const struct patch_identity *patch_device_identity(void);
uint32_t patch_model_compat_id(const char *model);
int patch_id_string_valid(const char *s, size_t cap);
const struct patch_region *patch_find_region(uint32_t id, uint32_t firmware);
int patch_header_metadata_check(const struct patch_header *, uint64_t file_size,
                                const struct patch_identity *device);
int patch_header_layout_check(const struct patch_header *, const struct patch_region *);
int patch_header_check(const struct patch_header *, uint64_t file_size,
                       const struct patch_region *);
int patch_record_read(const struct patch_reader *file, const struct patch_header *h, uint32_t index,
                      struct patch_record *r);
int patch_body_check(const struct patch_reader *file, const struct patch_header *h);
int patch_record_next(const struct patch_reader *file, const struct patch_header *h,
                      struct patch_cursor *cursor);
int patch_preflight(const struct patch_reader *file, const struct patch_reader *live,
                    const struct patch_region *region, const struct patch_header *header);
int patch_recovery_preflight(const struct patch_reader *, const struct patch_reader *,
                             const struct patch_region *, const struct patch_header *);
int patch_hash(const struct patch_reader *source, uint64_t offset, uint64_t size, uint8_t out[32]);
int patch_hash_dual(const struct patch_reader *source, uint64_t body_at, uint64_t body_n,
                    uint8_t body_out[32], uint8_t *file_out);
void patch_digest(const void *data, unsigned length, uint8_t out[32]);
int patch_digest_matches(sha256_ctx *ctx, const uint8_t expected[32]);
#endif
