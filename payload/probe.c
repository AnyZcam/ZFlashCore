#include "probe.h"
#include "model_profile.h"
#include "cpu_zr.h"
#ifdef PAYLOAD_SAPPATCH
#include "whiteboard.h"
#include "nor.h"
#ifdef PAYLOAD_MILESTONE_N
#include "nand_ftl.h"
#endif
#endif
#if ZR_SMP && defined(__aarch64__) && !defined(USB_HOST_TEST) && !defined(NOR_HOST_TEST)
_Alignas(64) volatile struct probe_fault_slot probe_fault_slots[4] __attribute__((used));
_Static_assert(sizeof(struct probe_fault_slot) == 64, "per-core fault slot stride");
__asm__(".globl probe_fault\n.set probe_fault, probe_fault_slots\n.size probe_fault, 32\n");
#else
volatile struct probe_fault_state probe_fault;
#endif
struct probe_boot_state probe_boot;
int probe_ready;
_Static_assert(offsetof(struct probe_fault_state, esr) == 8, "trap ESR offset");
_Static_assert(offsetof(struct probe_fault_state, far) == 16, "trap FAR offset");
_Static_assert(offsetof(struct probe_fault_state, elr) == 24, "trap ELR offset");
_Static_assert(sizeof(struct probe_fault_state) == 32, "trap state size");
_Static_assert(sizeof(struct probe_boot_state) == 48, "boot state size");
/* No address policy: mem read/write may target any aligned address.
 * The exception-vector trap (probe_load32/probe_store32) is the safety
 * boundary — a nonexistent or faulting access reports ESR/FAR instead of
 * hanging. Alignment and length remain well-formedness constraints. */
static volatile struct probe_fault_state *fault_local(void) {
#if ZR_SMP && defined(__aarch64__) && !defined(USB_HOST_TEST) && !defined(NOR_HOST_TEST)
    uint64_t mpidr;
    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(mpidr));
    return &probe_fault_slots[mpidr & 3u].state;
#else
    return &probe_fault;
#endif
}
void probe_reset(void) {
    volatile struct probe_fault_state *f = fault_local();
    f->active = f->faulted = 0;
    f->esr = f->far = f->elr = 0;
}
void probe_init(void) {
    probe_reset();
    probe_ready = probe_vectors_install(&probe_boot) == 0;
}
int probe_number(const char *p, uint64_t *result) {
    unsigned base = 10; uint64_t n = 0;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) { base = 16; p += 2; }
    else for (const char *q = p; *q; ++q)
        if ((*q >= 'a' && *q <= 'f') || (*q >= 'A' && *q <= 'F')) base = 16;
    if (!*p) return 0;
    for (; *p; ++p) {
        unsigned d = *p >= '0' && *p <= '9' ? (unsigned)(*p-'0') :
                     *p >= 'a' && *p <= 'f' ? (unsigned)(*p-'a'+10) :
                     *p >= 'A' && *p <= 'F' ? (unsigned)(*p-'A'+10) : 99;
        if (d >= base || n > (UINT64_MAX-d)/base) return 0;
        n = n*base+d;
    }
    *result = n; return 1;
}
int probe_check(uint64_t address, uint64_t length, int write) {
    if (address & 3) return PROBE_ALIGN;
    if (!length || length > 0x400 || (length & 3) || (write && length != 4)) return PROBE_LENGTH;
    if (length > UINT64_MAX-address) return PROBE_LENGTH;
    return PROBE_OK;
}
int probe_read32(uint64_t address, uint32_t *value) {
    int r = probe_check(address, 4, 0);
    if (r) return r;
    if (!probe_ready) return PROBE_UNAVAILABLE;
    probe_reset();
    return probe_load32(address, value) ? PROBE_BUS : PROBE_OK;
}
int probe_write32(uint64_t address, uint32_t value) {
    int r = probe_check(address, 4, 1);
    if (r) return r;
    if (!probe_ready) return PROBE_UNAVAILABLE;
    probe_reset();
#ifdef PAYLOAD_SAPPATCH
    if ((address>=NOR_BASE && address-NOR_BASE<NOR_BOUND) ||
        (address>=NOR_CONTROL && address-NOR_CONTROL<0x1000)) whiteboard_nor_changed();
#ifdef PAYLOAD_MILESTONE_N
    if ((address>=0x17800000 && address<0x17804000) || (address>=0x17a00000 && address<0x17a01000))
        nand_ftl_media_changed(2);
    else if (address>=(uintptr_t)nand_arena && address-(uintptr_t)nand_arena<65536)
        nand_ftl_invalidate();
#endif
#endif
    return probe_store32(address, value) ? PROBE_BUS : PROBE_OK;
}
