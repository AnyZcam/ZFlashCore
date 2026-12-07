#ifndef Z6III_NOR_H
#define Z6III_NOR_H
#include <stdint.h>
#include "model_profile.h"
#define NOR_BASE 0x40000000u
#define NOR_CONTROL 0x0e007000u
#define NOR_BOUND 0x08000000u /* FACT stock software window; capacity UNKNOWN. */
#if defined(PAYLOAD_MODEL_Z8) || defined(PAYLOAD_MODEL_ZF) || defined(PAYLOAD_MODEL_Z5II) || defined(PAYLOAD_MODEL_Z50II)
#define NOR_UNIT 0x10000u
#define NOR_EG_END 0x05980000u /* FACT Z8 C3.11, Zf C3.01, Z5II C1.10 & Z50II C1.03 R02 end (u22..u1431, 0x5820000 B). Z5II gated via strap 0x0d151058.bit9, Z50II via PDR9 0x0d151024.bit6; 0x10000 fails closed on 128 KiB silicon. */
#elif defined(PAYLOAD_MODEL_ZR)
#define NOR_UNIT 0x20000u
#define NOR_EG_END 0x06400000u /* FACT ZR C1.11 R02 end (u11..u799, 0x62a0000 B). */
#else
#define NOR_UNIT 0x20000u
#define NOR_EG_END 0x05980000u /* FACT Z6III C2.00 & Z9 C5.30 R02 end (u11..u715, 0x5820000 B; Z9 Micron MT35XU01G 2c:5b:1b, strap 0x0d151058.bit9=1 confirmed live). */
#endif
#ifdef PAYLOAD_MODEL_Z50II
#define NOR_STRAP_ADDR  0x0d151024u /* FACT Z50II loader-1.03.bin 0x08202464 PDR9 bit 6 (0=64KiB, 1=128KiB). */
#define NOR_STRAP_SHIFT 10u
#else
#define NOR_STRAP_ADDR  0x0d151058u /* FACT B124/125 PDR22 bit 9 (0=64KiB, 1=128KiB). */
#define NOR_STRAP_SHIFT 7u
#endif
#define NOR_BOOT_END 0x160000u /* Conservative pre-MAIN policy bound (byte-addressed);
 * ZR/Z6III 0..10, Z8 0..21. ZR supplied loader file ends 0xe4000. */
struct nor_protected_range {
    uint32_t first_unit; /* inclusive erase-unit index */
    uint32_t end_unit;   /* exclusive erase-unit index */
    const char *label;   /* human-readable warning label */
};
#define NOR_DATA_MAX 512u
#define NOR_SHELL_DATA_MAX 32u
enum nor_result { NOR_OK, NOR_ARGUMENT, NOR_BUS, NOR_TIMEOUT, NOR_CANCEL,
    /* Value 5 retained for diagnostic compatibility; no longer returned. */
    NOR_POISONED, NOR_NOT_ERASED, NOR_VERIFY, NOR_FLASH_ERROR, NOR_BUSY };
struct nor_diagnostics {
    uint32_t poisoned, result, cleanup, phase, last_command, last_transfer;
    uint32_t geometry, status05, status70, mismatch, expected, actual;
    /* Sticky first failure, independent of later operation results. Phase is
     * the last phase reached at latching, not necessarily the fault site. */
    uint32_t poison_result, poison_cleanup, poison_phase;
};
extern struct nor_diagnostics nor_diag;
int nor_span(uint32_t off, uint32_t len);
#ifndef PAYLOAD_NOR_READONLY
int nor_danger(uint32_t unit);
const char *nor_danger_label(uint32_t unit);
#endif
int nor_read(uint32_t off, void *bytes, uint32_t len);
int nor_stream_read(uint32_t off, void *bytes, uint32_t len);
int nor_stream_crc_read(uint32_t off, void *bytes, uint32_t len, uint32_t *crc);
/* Shared whole-range NOR verify/hash readers (4 KiB I-cache windows + control points). */
int nor_flash_read(uint32_t off, void *bytes, uint32_t len);
int nor_flash_crc_read(uint32_t off, void *bytes, uint32_t len, uint32_t *crc);
int nor_id(uint32_t *id);
int nor_stat(void);
#ifdef PAYLOAD_NOR_RW265
enum nor_probe_framing { NOR_PROBE_DDR, NOR_PROBE_SDR3, NOR_PROBE_SDR4 };
struct nor_sfdp_sample {
    uint32_t header[2], burst[2], parameter[2], density, vcr0, jedec;
    unsigned density_read, qualified;
};
int nor_sfdp_probe(enum nor_probe_framing framing, struct nor_sfdp_sample *sample);
#endif
#ifndef PAYLOAD_NOR_READONLY
int nor_program(uint32_t off, const uint8_t *data, uint32_t len);
int nor_erase(uint32_t unit);
/* Shared committed whole-unit NOR mutation primitives (patch/revert/flash). */
int nor_flash_erase(uint32_t unit);
int nor_flash_program(uint32_t unit, const uint8_t *data, uint32_t len);
#if PAYLOAD_FLASH_FILE
void nor_worker_bind(volatile uint32_t *cancel, volatile uint32_t *step_done);
#endif
#endif
/* Only production main provides this hook: pump USB and account a100us spin
 * slice without entering shell parsing, FatFs, or any NOR operation. */
void shell_nor_poll(void);
#ifdef NOR_HOST_TEST
int nor_hw_read(uint32_t address, uint32_t *value);
int nor_hw_write(uint32_t address, uint32_t value);
void nor_hw_pause(void);
unsigned nor_hw_epoch(void);
int nor_hw_connected(void);
#endif
#endif
