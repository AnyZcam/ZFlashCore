#ifndef ZFLASH_NVME_IO_H
#define ZFLASH_NVME_IO_H
#include "nvme_c.h"
#ifdef NVME_HOST_TEST
/* Native offline fixtures only; no physical-address dereferences. */
u32 nvme_test_read32(u64 addr);
uint16_t nvme_test_read16(u64 addr);
u64 nvme_test_read64(u64 addr);
void nvme_test_write32(u64 addr, u32 value);
void nvme_test_write64(u64 addr, u64 value);
u64 nvme_test_ticks(void);
void nvme_test_barrier(void);
#define io_read32 nvme_test_read32
#define io_read16 nvme_test_read16
#define io_read64 nvme_test_read64
#define io_write32 nvme_test_write32
#define io_write64 nvme_test_write64
#define io_ticks nvme_test_ticks
#define io_barrier nvme_test_barrier
#else
static inline u32 io_read32(u64 a) { return *(volatile u32 *)(uintptr_t)a; }
static inline uint16_t io_read16(u64 a) { return *(volatile uint16_t *)(uintptr_t)a; }
static inline u64 io_read64(u64 a) { return *(volatile u64 *)(uintptr_t)a; }
static inline void io_write32(u64 a, u32 v) { *(volatile u32 *)(uintptr_t)a = v; }
static inline void io_write64(u64 a, u64 v) { *(volatile u64 *)(uintptr_t)a = v; }
static inline void io_barrier(void) { __asm__ volatile("dsb sy" ::: "memory"); }
static inline u64 io_ticks(void) {
    u64 value;
    __asm__ volatile("mrs %0, cntpct_el0" : "=r"(value));
    return value;
}
#endif
#endif
