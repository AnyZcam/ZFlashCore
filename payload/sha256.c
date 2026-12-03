/* sha256.c - streaming SHA-256 (FIPS 180-4), freestanding C99 */
#include "sha256.h"
#include "icache.h"
#include <stdint.h>

#if defined(__aarch64__) && !defined(USB_HOST_TEST)
extern void sha256_blocks_aarch64(uint32_t state[8], const void *p, unsigned long blocks);
static inline void sha256_blocks(uint32_t *s, const unsigned char *p, unsigned long blocks)
{
    sha256_blocks_aarch64(s, p, blocks);
}
#else
#define ROR(x, n) ((uint32_t)(((x) >> (n)) | ((x) << (32 - (n)))))

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static void sha256_block(uint32_t *s, const unsigned char *p)
{
    uint32_t a = s[0], b = s[1], c = s[2], d = s[3];
    uint32_t e = s[4], f = s[5], g = s[6], h = s[7];
    uint32_t w[16], t, u;
    unsigned i;

    for (i = 0; i < 64; i++) {
        if (i < 16) {
            t = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                ((uint32_t)p[2] << 8) | (uint32_t)p[3];
            p += 4;
        } else {
            t = w[(i + 1) & 15];
            u = w[(i + 14) & 15];
            t = (ROR(t, 7) ^ ROR(t, 18) ^ (t >> 3)) +
                (ROR(u, 17) ^ ROR(u, 19) ^ (u >> 10)) +
                w[i & 15] + w[(i + 9) & 15];
        }
        w[i & 15] = t;
        t += h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) +
             (g ^ (e & (f ^ g))) + K[i];
        u = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) +
            ((a & b) | (c & (a | b)));
        h = g;
        g = f;
        f = e;
        e = d + t;
        d = c;
        c = b;
        b = a;
        a = t + u;
    }
    s[0] += a;
    s[1] += b;
    s[2] += c;
    s[3] += d;
    s[4] += e;
    s[5] += f;
    s[6] += g;
    s[7] += h;
}

static inline void sha256_blocks(uint32_t *s, const unsigned char *p, unsigned long blocks)
{
    while (blocks--) {
        sha256_block(s, p);
        p += 64;
    }
}
#endif

static void put32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

void sha256_init(sha256_ctx *c)
{
    c->h[0] = 0x6a09e667;
    c->h[1] = 0xbb67ae85;
    c->h[2] = 0x3c6ef372;
    c->h[3] = 0xa54ff53a;
    c->h[4] = 0x510e527f;
    c->h[5] = 0x9b05688c;
    c->h[6] = 0x1f83d9ab;
    c->h[7] = 0x5be0cd19;
    c->len_lo = 0;
    c->len_hi = 0;
}

void sha256_update(sha256_ctx *c, const void *data, unsigned long len)
{
    const unsigned char *p = data;
    unsigned n = c->len_lo & 63;

    c->len_lo += (uint32_t)len;
    c->len_hi += (uint32_t)(len >> 16 >> 16) + (c->len_lo < (uint32_t)len);
    if (len < 64 - n) {
        while (len--)
            c->buf[n++] = *p++;
        return;
    }
    uint64_t window = icache_window_open();
    if (n) {
        while (n < 64) {
            c->buf[n++] = *p++;
            len--;
        }
        sha256_blocks(c->h, c->buf, 1);
        n = 0;
    }
    if (len >= 64 && !((uintptr_t)p & 3u)) {
        unsigned long blocks = len >> 6;
        sha256_blocks(c->h, p, blocks);
        p += blocks << 6;
        len &= 63;
    }
    while (len) {
        c->buf[n++] = *p++;
        len--;
        if (n == 64) {
            sha256_blocks(c->h, c->buf, 1);
            n = 0;
        }
    }
    icache_window_close(window);
}

void sha256_final(sha256_ctx *c, unsigned char out[32])
{
    unsigned i, n = c->len_lo & 63;

    c->buf[n++] = 0x80;
    uint64_t window = icache_window_open();
    while (n != 56) {
        if (n == 64) {
            sha256_blocks(c->h, c->buf, 1);
            n = 0;
        }
        c->buf[n++] = 0;
    }
    put32(c->buf + 56, (c->len_hi << 3) | (c->len_lo >> 29));
    put32(c->buf + 60, c->len_lo << 3);
    sha256_blocks(c->h, c->buf, 1);
    icache_window_close(window);
    for (i = 0; i < 8; i++)
        put32(out + 4 * i, c->h[i]);
}
