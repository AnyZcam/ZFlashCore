#include "sappatch.h"
#include "model_profile.h"
/* Digests cover the encoded package and the installed bytes (member CRC16 excluded). */
#if defined(PAYLOAD_MODEL_ZR)
static const struct patch_identity device_identity = {
    PAYLOAD_VENDOR_NAME,
    PAYLOAD_MODEL_NAME,
#ifdef PAYLOAD_MODEL_ZR
    0x0001000au
#endif
};
static const struct patch_region regions[] = {
#ifdef PAYLOAD_MODEL_ZR
    {PAYLOAD_VENDOR_NAME, "ZR", PATCH_EG, 0x0001000a, 0x160000, 0x5412ca5, 0x20000,
     "\x43\xbf\x4f\x5f\x12\x78\xfa\x6b\x0a\x55\x1c\xeb\x6f\xa4\xee\x74\x9d\xc7\x4b\xbc\x8a\x5e\xf4"
     "\xfb\xa1\x9b\x30\x06\x21\x84\xe5\x46",
     "\x60\x6d\x61\x16\xdc\x8e\x15\x60\xfb\x16\x08\x74\x3a\x18\x84\x0e\x0f\x7a\xb2\x61\x7d\x11\xbc"
     "\xf0\x2a\xf0\x25\x40\x5a\xca\x15\x42"},
    {PAYLOAD_VENDOR_NAME, "ZR", PATCH_NISI, 0x0001000a, 0x0, 0x1a1c000, 0x800,
     "\x43\xbf\x4f\x5f\x12\x78\xfa\x6b\x0a\x55\x1c\xeb\x6f\xa4\xee\x74\x9d\xc7\x4b\xbc\x8a\x5e\xf4"
     "\xfb\xa1\x9b\x30\x06\x21\x84\xe5\x46",
     "\x45\xe3\xff\x24\x4a\x8c\x70\x35\x7c\x08\xc9\xca\x9e\x6d\x93\x32\xda\x70\xdd\x62\x25\x9d\x70"
     "\xe5\xbb\xc0\x19\x5f\x5e\xa3\x1f\xfb"},
    {PAYLOAD_VENDOR_NAME, "ZR", PATCH_ZR_885, 0x0001000a, 0x6ea0000, 0x20000, 0x20000,
     "\x43\xbf\x4f\x5f\x12\x78\xfa\x6b\x0a\x55\x1c\xeb\x6f\xa4\xee\x74\x9d\xc7\x4b\xbc\x8a\x5e\xf4"
     "\xfb\xa1\x9b\x30\x06\x21\x84\xe5\x46",
     "\xb5\xa4\x1c\x37\x58\x76\x3b\xbe\xc7\x27\x69\xfa\xb4\xa2\x53\x3b\xf2\xdb\x0b\x63\x12\xd9\x3d"
     "\x25\xa6\x95\xf9\xe4\xb9\xe0\x22\x60"},
#endif
};
#endif
const struct patch_identity *patch_device_identity(void) {
#if defined(PAYLOAD_MODEL_ZR)
    return &device_identity;
#else
    return 0;
#endif
}
const struct patch_region *patch_find_region(uint32_t id, uint32_t firmware) {
#if defined(PAYLOAD_MODEL_ZR)
    for (unsigned i = 0; i < sizeof regions / sizeof *regions; ++i)
        if (regions[i].id == id && regions[i].firmware == firmware)
            return &regions[i];
#else
    (void)id;
    (void)firmware;
#endif
    return 0;
}
