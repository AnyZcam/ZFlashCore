/* Compile with -fno-tree-loop-distribute-patterns; no libc self-calls. */
#include <string.h>
#include <stdint.h>
#ifdef USB_SHELL
typedef uint64_t copy_word __attribute__((may_alias));
#endif
void *memcpy(void *restrict dst, const void *restrict src, size_t n) {
    unsigned char *d = dst; const unsigned char *s = src;
#ifdef USB_SHELL
    /* Aligned ordinary RAM only. Other alignments retain byte copies; never
     * load beyond n or introduce unaligned accesses/NEON/cache changes. */
    if (!(((uintptr_t)d^(uintptr_t)s)&7)) {
        while (n && ((uintptr_t)d&7)) { *d++=*s++; --n; }
        while (n>=8) {
            *(copy_word *)(void *)d=*(const copy_word *)(const void *)s;
            d+=8; s+=8; n-=8;
        }
    }
#endif
    while (n--) *d++ = *s++;
    return dst;
}
void *memset(void *dst, int c, size_t n) {
    unsigned char *d = dst;
#ifdef USB_SHELL
    /* Ordinary RAM, including the stack event snapshot: preserve every byte
     * while avoiding one uncached store per byte. Never used for MMIO. */
    unsigned char byte = (unsigned char)c;
    while (n && ((uintptr_t)d&7)) { *d++=byte; --n; }
    uint64_t word=(uint64_t)byte*UINT64_C(0x0101010101010101);
    while (n>=8) { *(copy_word *)(void *)d=word; d+=8; n-=8; }
#endif
    while (n--) *d++ = (unsigned char)c;
    return dst;
}
int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
#ifdef USB_SHELL
    if (!(((uintptr_t)x^(uintptr_t)y)&7)) {
        while (n && ((uintptr_t)x&7)) { if (*x!=*y) return *x-*y; ++x; ++y; --n; }
        while (n>=8 && *(const copy_word *)(const void *)x==*(const copy_word *)(const void *)y) {
            x+=8; y+=8; n-=8;
        }
    }
#endif
    while (n--) { if (*x != *y) return *x - *y; ++x; ++y; }
    return 0;
}
char *strchr(const char *s, int c) {
    unsigned char target = (unsigned char)c;
    for (;;) { if ((unsigned char)*s == target) return (char *)s; if (!*s) return 0; ++s; }
}
