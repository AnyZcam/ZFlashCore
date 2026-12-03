#ifndef ZFLASH_CRC32_H
#define ZFLASH_CRC32_H
#include <stdint.h>
#include <stddef.h>
/* CRC-32/ISO-HDLC: start UINT32_MAX, update, finish xor UINT32_MAX. */
uint32_t crc32_update(uint32_t crc, const void *data, size_t length);
unsigned crc32_hardware(void); /* Runtime feature check; zero on native fixtures. */
#endif
