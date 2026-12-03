#include "cpu_zr.h"
#if ZR_SMP
#include "icache.h"
#include "platform.h"
#include "probe.h"
#include "shell.h"
#include <stddef.h>

/* MAIN 0x4016071c and 0x401607f0 use a shared magic and one aligned
 * 64-bit WorkSRAM entry per secondary. RESET_RELEASE takes a mask. */
#define BOOT_MAGIC_ADDR 0x0821ffc0u
#define BOOT_MAGIC      0x0400a151u
#define CORE1_VECTOR    0x0821ffd8u
#define RESET_STATUS    0x0d154044u
#define RESET_RELEASE   0x0d154244u
#define SECONDARIES     0x0eu
#define AFFINITY_MASK   UINT64_C(0xff00ffffff)

enum {
    CPU_OK = 0,
    CPU_ERR_CONTEXT = -1,
    CPU_ERR_NOT_BOOT = -2,
    CPU_ERR_ACCESS = -3,
    CPU_ERR_UNOWNED = -4,
    CPU_ERR_ATTEMPTED = -5,
    CPU_ERR_HEADER_IN_USE = -6,
    CPU_ERR_READBACK = -7,
    CPU_ERR_TIMEOUT = -8,
    CPU_ERR_AFFINITY = -9,
    CPU_ERR_MODE = -10,
    CPU_ERR_BUSY = -11
};

struct cpu_slot {
    uint32_t state, reserved;
    uint64_t mpidr, el, sctlr;
    uint64_t work_fn, work_arg, stack, vbar;
};
_Static_assert(sizeof(struct cpu_slot) == 1u << CPU_SLOT_SHIFT, "slot stride");
_Static_assert(offsetof(struct cpu_slot, mpidr) == CPU_SLOT_MPIDR &&
               offsetof(struct cpu_slot, el) == CPU_SLOT_EL &&
               offsetof(struct cpu_slot, sctlr) == CPU_SLOT_SCTLR &&
               offsetof(struct cpu_slot, work_fn) == CPU_SLOT_WORK_FN &&
               offsetof(struct cpu_slot, work_arg) == CPU_SLOT_WORK_ARG &&
               offsetof(struct cpu_slot, stack) == CPU_SLOT_STACK &&
               offsetof(struct cpu_slot, vbar) == CPU_SLOT_VBAR, "entry layout");
_Alignas(64) volatile struct cpu_slot cpu_slots[4];
extern void cpu_secondary_entry(void);
extern int cpu_store_vector(uint64_t address, uint64_t entry);
#if PAYLOAD_FLASH_FILE
extern uint8_t __cpu1_stack_top[];
extern uint8_t __vectors[];
#endif

static uint64_t local_mpidr(void) {
    uint64_t id;
    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(id));
    return id;
}

static uint32_t slot_state(unsigned n) {
    uint32_t state = cpu_slots[n].state;
    __asm__ volatile("dmb sy" ::: "memory");
    return state;
}

static int read_word(uint32_t addr, uint32_t *value, uint32_t *fault_addr) {
    if (!probe_read32(addr, value)) return 1;
    if (fault_addr) *fault_addr = addr;
    return 0;
}

static int check_affinity(unsigned n, uint64_t local) {
    uint64_t expected = (local & AFFINITY_MASK) | n;
    return (cpu_slots[n].mpidr & AFFINITY_MASK) == expected ? CPU_OK : CPU_ERR_AFFINITY;
}

static int release_core(unsigned n, uint32_t *status_io, uint64_t local, uint32_t *fault_addr) {
    uint32_t status = *status_io;
    uint32_t bit = 1u << n, state = slot_state(n);
    if (state == CPU_SLOT_ARRIVED && (status & bit))
        return check_affinity(n, local);
    if (state || (status & bit))
        return state ? CPU_ERR_ATTEMPTED : CPU_ERR_UNOWNED;

    uint32_t magic, lo, hi, vector = CORE1_VECTOR + (n - 1u) * 8u;
    uint64_t entry = (uintptr_t)cpu_secondary_entry;
    if (!read_word(BOOT_MAGIC_ADDR, &magic, fault_addr)) return CPU_ERR_ACCESS;
    if (magic != BOOT_MAGIC && (status & SECONDARIES)) return CPU_ERR_HEADER_IN_USE;
    if (probe_write32(BOOT_MAGIC_ADDR, BOOT_MAGIC)) {
        if (fault_addr) *fault_addr = BOOT_MAGIC_ADDR;
        return CPU_ERR_ACCESS;
    }
    probe_reset();
    if (cpu_store_vector(vector, entry)) {
        if (fault_addr) *fault_addr = vector;
        return CPU_ERR_ACCESS;
    }
    if (!read_word(BOOT_MAGIC_ADDR, &magic, fault_addr) ||
        !read_word(vector, &lo, fault_addr) ||
        !read_word(vector + 4, &hi, fault_addr))
        return CPU_ERR_ACCESS;
    if (magic != BOOT_MAGIC || ((uint64_t)hi << 32 | lo) != entry)
        return CPU_ERR_READBACK;

    /* Once issued, retain both the entry and the slot until cold boot. A
     * delayed secondary can still publish after the foreground timeout. */
    cpu_slots[n].work_fn = 0;
    cpu_slots[n].work_arg = 0;
    cpu_slots[n].stack = 0;
    cpu_slots[n].vbar = 0;
    cpu_slots[n].state = CPU_SLOT_ARMED;
    __asm__ volatile("dsb sy\n\tisb" ::: "memory");
    if (probe_write32(RESET_RELEASE, bit)) {
        if (fault_addr) *fault_addr = RESET_RELEASE;
        return CPU_ERR_ACCESS;
    }
    __asm__ volatile("dsb sy\n\tisb" ::: "memory");
    uint64_t start = platform_ticks();
    for (unsigned i = 0; i < PAYLOAD_COUNTER_POLL_CAP; ++i) {
        if (!(status & bit) && !read_word(RESET_STATUS, &status, fault_addr))
            return CPU_ERR_ACCESS;
        if ((status & bit) && slot_state(n) == CPU_SLOT_ARRIVED) {
            *status_io = status;
            return check_affinity(n, local);
        }
        if (platform_ticks() - start >= 250u * PAYLOAD_COUNTER_TICKS_MS) break;
    }
    *status_io = status;
    return CPU_ERR_TIMEOUT;
}

#if PAYLOAD_FLASH_FILE
int cpu_core1_idle(void) {
    uint64_t fn = cpu_slots[1].work_fn;
    __asm__ volatile("dmb sy" ::: "memory");
    return fn == 0;
}

int cpu_dispatch_core1(void (*fn)(void *), void *arg) {
    if (!fn || !probe_ready || probe_context_ready()) return CPU_ERR_CONTEXT;
    uint64_t local = local_mpidr();
    if ((local & 0xff) != 0) return CPU_ERR_NOT_BOOT;
    uint32_t status = 0;
    if (!read_word(RESET_STATUS, &status, NULL)) return CPU_ERR_ACCESS;
    int r = release_core(1u, &status, local, NULL);
    if (r != CPU_OK) return r;
    if (cpu_slots[1].el != 3u || (cpu_slots[1].sctlr & 5u) != 0) return CPU_ERR_MODE;
    if (!cpu_core1_idle()) return CPU_ERR_BUSY;
    /* Ensure the one-time full-image I-cache sweep completes on CPU0 before CPU1
     * can enter icache_window_open() concurrently during SHA-256 or NOR reads. */
    icache_window_close(icache_window_open());
    cpu_slots[1].work_arg = (uint64_t)(uintptr_t)arg;
    cpu_slots[1].stack = (uint64_t)(uintptr_t)__cpu1_stack_top;
    cpu_slots[1].vbar = (uint64_t)(uintptr_t)__vectors;
    __asm__ volatile("dsb sy" ::: "memory");
    cpu_slots[1].work_fn = (uint64_t)(uintptr_t)fn;
    __asm__ volatile("dsb sy\n\tsev" ::: "memory");
    return CPU_OK;
}
#endif

#if ZR_CPU_PROOF
static void hex64(uint64_t v) {
    shell_hex8((uint32_t)(v >> 32));
    shell_hex8((uint32_t)v);
}

static void digit(unsigned n) {
    char text[2] = { (char)('0' + n), 0 };
    shell_out(text);
}

static void fault(uint32_t addr) {
    shell_out("ERR cpu access addr="); shell_hex8(addr); shell_out("\r\n");
}

static void entry_state(unsigned n) {
    shell_out(" mpidr="); hex64(cpu_slots[n].mpidr);
    shell_out(" el="); digit((unsigned)cpu_slots[n].el);
    shell_out(" sctlr="); hex64(cpu_slots[n].sctlr);
    shell_out("\r\n");
}

static void describe(uint32_t status, uint64_t local) {
    shell_out("cpu info cores=4 mechanism=sram-entry+reset-release reset_status=");
    shell_hex8(status); shell_out(" boot_mpidr="); hex64(local); shell_out("\r\n");
    for (unsigned n = 1; n <= 3; ++n) {
        uint32_t state = slot_state(n);
        shell_out("core="); digit(n);
        shell_out((status & (1u << n)) ? " reset=released" : " reset=held");
        if (state == CPU_SLOT_ARRIVED) {
            shell_out(" mailbox=arrived"); entry_state(n);
        } else {
            shell_out(state == CPU_SLOT_ARMED ? " mailbox=waiting\r\n" : " mailbox=empty\r\n");
        }
    }
}

void cpu_proof(unsigned n) {
    if (!probe_ready || probe_context_ready()) {
        shell_out("ERR cpu boot context\r\n");
        return;
    }
    uint64_t local = local_mpidr();
    if ((local & 0xff) != 0) { shell_out("ERR cpu requires boot core\r\n"); return; }
    uint32_t status = 0, fault_addr = 0;
    if (!read_word(RESET_STATUS, &status, &fault_addr)) { fault(fault_addr); return; }
    if (!n) { describe(status, local); return; }
    int r = release_core(n, &status, local, &fault_addr);
    switch (r) {
    case CPU_OK:
        shell_out("cpu kick ok core="); digit(n); entry_state(n);
        break;
    case CPU_ERR_AFFINITY:
        shell_out("ERR cpu affinity core="); digit(n); entry_state(n);
        break;
    case CPU_ERR_ATTEMPTED:
        shell_out("ERR cpu already attempted; cpu info\r\n");
        break;
    case CPU_ERR_UNOWNED:
        shell_out("ERR cpu already released; unowned\r\n");
        break;
    case CPU_ERR_HEADER_IN_USE:
        shell_out("ERR cpu shared boot header in use\r\n");
        break;
    case CPU_ERR_READBACK:
        shell_out("ERR cpu vector readback; release withheld\r\n");
        break;
    case CPU_ERR_ACCESS:
        fault(fault_addr);
        break;
    case CPU_ERR_TIMEOUT:
        shell_out("ERR cpu timeout core="); digit(n);
        shell_out(" reset_ack="); digit(!!(status & (1u << n)));
        shell_out(" mailbox="); shell_hex8(slot_state(n)); shell_out("\r\n");
        break;
    default:
        shell_out("ERR cpu boot context\r\n");
        break;
    }
}
#endif
#endif
