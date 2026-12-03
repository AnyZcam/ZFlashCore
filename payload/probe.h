#ifndef ZFLASH_PROBE_H
#define ZFLASH_PROBE_H
#include <stdint.h>
#include <stddef.h>
/* Layout shared with probe_trap.S. Under ZR_SMP each core gets its own
 * 64-byte-aligned slot (probe_fault aliases slot 0 for CPU0/single-core). */
struct probe_fault_state {
    uint32_t active, faulted;
    uint64_t esr, far, elr;
};
struct probe_fault_slot {
    struct probe_fault_state state;
    uint8_t pad[32];
};
struct probe_boot_state { uint64_t current_el, sctlr, scr, spsel, daif, vbar; };
extern volatile struct probe_fault_state probe_fault;
extern volatile struct probe_fault_slot probe_fault_slots[4];
extern struct probe_boot_state probe_boot;
extern int probe_ready;
enum { PROBE_OK = 0, PROBE_ALIGN = -1, PROBE_LENGTH = -2,
       PROBE_POLICY = -3, PROBE_UNAVAILABLE = -4, PROBE_BUS = -5 };
void probe_init(void);
void probe_reset(void);
int probe_number(const char *text, uint64_t *value);
int probe_check(uint64_t address, uint64_t length, int write);
int probe_read32(uint64_t address, uint32_t *value);
int probe_write32(uint64_t address, uint32_t value);
/* Assembly entry points; callers use the checked C wrappers above. */
int probe_vectors_install(struct probe_boot_state *boot);
/* Read-only live recheck for the dedicated NF prefix; does not install vectors. */
int probe_context_ready(void);
int probe_load32(uint64_t address, uint32_t *value);
/* Internal NOR stream helper: aligned words, bounded by the caller. On a
 * precise read abort, the completed prefix remains and no later load occurs. */
int probe_copy32(uint64_t address, void *destination, uint32_t words);
int probe_copy_crc32(uint64_t address, void *destination, uint32_t even_words, uint32_t *crc);
int probe_store32(uint64_t address, uint32_t value);
/* Prepared NOR page feeder: exactly 64 aligned 32-bit aperture stores. */
int probe_eg_feed_page(uint64_t address, const uint8_t *source);
#endif
