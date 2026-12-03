/* sha256.h - streaming SHA-256 (FIPS 180-4), freestanding C99 */
#ifndef SHA256_H
#define SHA256_H

#include <stdint.h>

typedef struct {
    uint32_t h[8];
    uint32_t len_lo, len_hi;
    unsigned char buf[64];
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const void *data, unsigned long len);
void sha256_final(sha256_ctx *c, unsigned char out[32]);

#endif
