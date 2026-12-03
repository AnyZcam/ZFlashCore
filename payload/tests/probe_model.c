/* Synthetic bus/exception boundary for production parser and shell fixtures.
 * No host mmap, no USB devices. Actual A64 handler is tested separately. */
#include "probe.h"
#include "nf_init.h"
#include "app_diag.h"
#include "probe_model.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
volatile struct app_diagnostics app_diag;
static unsigned accesses, writes, fail_at, fnv, mismatch;
static uint64_t nand_reads[512];
static unsigned nand_count;
static unsigned nf_enabled, nf_count, nf_ready_after, nf_polls;
static uint32_t nf300, nf304, nf_config, nf_registers[0x2100/4];
static struct probe_model_nf_access nf_trace[512];
void (*probe_model_nf_hook)(unsigned, uint32_t, uint32_t *);
static uint32_t scratch[1024];
void probe_model_reset(void) {
    accesses = writes = fail_at = fnv = mismatch = 0;
    nand_count=0;
    nf_enabled=nf_count=nf_polls=nf_config=0; probe_model_nf_hook=0;
    memset(scratch, 0, sizeof scratch); probe_init();
}
void probe_model_abort(unsigned n, unsigned invalid_far) { fail_at = accesses+n; fnv = invalid_far; }
void probe_model_mismatch(void) { mismatch = 1; }
unsigned probe_model_accesses(void) { return accesses; }
unsigned probe_model_writes(void) { return writes; }
unsigned probe_model_nand_reads(void) { return nand_count; }
uint64_t probe_model_nand_address(unsigned index) { assert(index<nand_count); return nand_reads[index]; }
void probe_model_nf(unsigned ready_after,uint32_t pre300,uint32_t pre304) {
    nf_enabled=1; nf_count=nf_polls=0; nf_ready_after=ready_after; nf300=pre300; nf304=pre304;
}
void probe_model_nf_configure(void) {
    probe_model_reset(); probe_model_nf(1,7,0); nf_config=1;
    memset(nf_registers,0,sizeof nf_registers);
    nf_registers[0x410/4]=0xa0000000; nf_registers[0x43c/4]=0x5a000003;
    nf_registers[0x42c/4]=0xa5000700;
}
unsigned probe_model_nf_count(void) { return nf_count; }
struct probe_model_nf_access probe_model_nf_at(unsigned index) { assert(index<nf_count); return nf_trace[index]; }
int probe_context_ready(void) {
    return probe_boot.current_el==12 && !(probe_boot.sctlr&5) && !(probe_boot.scr&(1u<<19)) &&
        probe_boot.spsel==1 && (probe_boot.daif&0x3c0)==0x3c0 && probe_boot.vbar==UINT64_C(0x840216000) ? 0 : -1;
}
int probe_vectors_install(struct probe_boot_state *p) {
    *p = (struct probe_boot_state){12, 0x1000, 0, 1, 0x3c0, UINT64_C(0x840216000)};
    return 0;
}
static int access_fault(uint64_t address, unsigned kind) {
    assert(!probe_fault.active && !probe_fault.faulted);
    assert(!probe_fault.esr && !probe_fault.far && !probe_fault.elr);
    probe_fault.active = kind;
    if (++accesses == fail_at) {
        probe_fault.esr = 0x96000010u | (kind == 2 ? 64 : 0) | (fnv ? 1024 : 0);
        probe_fault.far = address;
        probe_fault.elr = kind == 1 ? UINT64_C(0x840202004) : UINT64_C(0x840202044);
        probe_fault.faulted = 1; probe_fault.active = 0; return 1;
    }
    probe_fault.active = 0; return 0;
}
int probe_load32(uint64_t address, uint32_t *value) {
    if (address>=0x17800000 && address<0x17810000) {
        assert(nand_count<sizeof nand_reads/sizeof nand_reads[0]); nand_reads[nand_count++]=address;
    }
    if (nf_enabled) {
        assert(nf_count<512);
        struct probe_model_nf_access *a=&nf_trace[nf_count++];
        *a=(struct probe_model_nf_access){0,(uint32_t)address,0};
        if (access_fault(address,1)) return 1;
        if (address==0x17a00300) *value=nf300;
        else if (address==0x17a00304) *value=nf304;
        else if (address==0x17800118) { assert(nf300==7); *value=++nf_polls>=nf_ready_after ? 0x200 : 0; }
        else if (nf_config && address!=0x17800808 && address!=0x1780080c && address!=0x17800424 &&
                 address!=0x17800818 && address!=0x17800428 && address!=0x17800814 && address!=0x1780081c &&
                 !(address==0x17801008 && nf_diag.stage==NF_CFG_LATCH+7)) {
            assert(address>=0x17800000 && address<0x17802100 && !(address&3));
            *value=nf_registers[(address-0x17800000)/4];
            if (address==0x17800120) *value=0xabc00002;
            if (address==0x17800014) *value=0x8000;
            if (nf_diag.stage==NF_E_WAIT) *value&=~0x02000000u;
        } else {
            const uint32_t addresses[]={0x17800808,0x1780080c,0x17800424,0x17800818,0x17800428,0x17800814,0x1780081c,0x17801008};
            const uint32_t values[]={0xab34cd98,0x40000000,0x00800080,0x100,0x01001000,0x00030001,0x40,2};
            assert(nf300==7 && nf_polls>=nf_ready_after);
            unsigned i=0; while (i<8 && addresses[i]!=address) ++i; assert(i<8); *value=values[i];
        }
        if (probe_model_nf_hook) probe_model_nf_hook(0,(uint32_t)address,value);
        a->value=*value; return 0;
    }
    if (access_fault(address, 1)) return 1;
    *value = address >= UINT64_C(0x840220000) && address < UINT64_C(0x840221000) ?
        scratch[(address-UINT64_C(0x840220000))/4] : (uint32_t)address ^ 0x41424344;
    if (mismatch) { *value ^= 1; mismatch = 0; }
    return 0;
}
int probe_store32(uint64_t address, uint32_t value) {
    ++writes;
    if (nf_enabled) {
        assert(nf_count<512);
        nf_trace[nf_count++]=(struct probe_model_nf_access){1,(uint32_t)address,value};
        assert(nf_config ? (address>=0x17800000 && address<0x17802100 && !(address&3) && address!=0x17800400 && address!=0x17800404) : (address==0x0d1520ac || address==0x17a0032c || address==0x17a00300));
        if (access_fault(address,2)) return 1;
        if (address==0x17a00300) nf300=value;
        if (nf_config) nf_registers[(address-0x17800000)/4]=value;
        if (probe_model_nf_hook) probe_model_nf_hook(1,(uint32_t)address,&value);
        return 0;
    }
    if (access_fault(address, 2)) return 1;
    if (address >= UINT64_C(0x840220000) && address < UINT64_C(0x840221000))
        scratch[(address-UINT64_C(0x840220000))/4] = value;
    return 0;
}
void probe_policy_tests(void) {
    const struct { const char *s; uint64_t value; } good[] = {
        {"0",0},{"10",10},{"010",10},{"0x10",16},{"0XABCDEF",0xabcdef},
        {"d151058",0xd151058},{"DeAdBeEf",0xdeadbeef},{"0x840220000",UINT64_C(0x840220000)},
        {"35435708416",UINT64_C(0x840220000)},
        {"18446744073709551615",UINT64_MAX},{"ffffffffffffffff",UINT64_MAX},
    };
    const char *bad[] = {"", "0x", "0X", "+4", "-4", "4 ", " 4", "1_000", "1.0", "g00d", "0x0x4",
        "0x10000000000000000", "18446744073709551616", "fffffffffffffffff", "123junk"};
    uint64_t n;
    for (unsigned i=0; i<sizeof good/sizeof good[0]; ++i) {
        assert(probe_number(good[i].s, &n)); assert(n == good[i].value);
    }
    for (unsigned i=0; i<sizeof bad/sizeof bad[0]; ++i) assert(!probe_number(bad[i], &n));
    /* No address policy: any aligned address passes check for reads and
     * writes; only alignment and length bound the verb. Spot-check a few
     * formerly denied addresses plus the display/QoS banks. */
    const uint64_t allowed[] = {0,0x8200000,0x8204a8c,0xd000000,0xd010000,0xdeadc000,
        0x15486100,0x15486440,0x14010140,0x17800000,
        UINT64_C(0x800000000),UINT64_C(0x8002ffffc),UINT64_C(0x800400000)};
    for (unsigned i=0; i<sizeof allowed/sizeof allowed[0]; ++i)
        assert(!probe_check(allowed[i],4,0) && !probe_check(allowed[i],4,1));
    assert(probe_check(0x40000001,4,0) == PROBE_ALIGN);
    assert(probe_check(0x40000000,0,0) == PROBE_LENGTH);
    assert(probe_check(0x40000000,2,0) == PROBE_LENGTH);
    assert(probe_check(0x40000000,0x404,0) == PROBE_LENGTH);
    assert(!probe_check(0x40000000,0x400,0));
    assert(probe_check(UINT64_C(0x840220000),8,1) == PROBE_LENGTH);
    assert(probe_check(UINT64_MAX-3,4,0) == PROBE_LENGTH); /* overflow */
    probe_model_reset(); uint32_t value=0x12345678;
    probe_ready=0;
    assert(probe_read32(0x40000000,&value) == PROBE_UNAVAILABLE && !accesses);
    assert(probe_write32(UINT64_C(0x840220000),0) == PROBE_UNAVAILABLE && !accesses);
    probe_ready=1;
    assert(probe_read32(0xd151059,&value) == PROBE_ALIGN && !accesses);
    assert(!probe_write32(0x40000000,0) && writes==1);
    probe_model_abort(1,0);
    assert(probe_read32(0x40000000,&value) == PROBE_BUS && value == 0x12345678);
    assert(probe_fault.faulted && !probe_fault.active && probe_fault.esr == 0x96000010);
    assert(!probe_read32(0x40000000,&value) && !probe_fault.faulted && !probe_fault.esr);
    puts("PASS probe parser: 64-bit hex/decimal/overflow, alignment/length bounds, no address policy, fail-closed init, simulated fault/reset");
}
