/* Synthetic NF MMIO + DMA into process RAM only; no device/tty/file access. */
#include "nand_model.h"
#include "nand.h"
#include "nand_private.h"
#include "nand_scan.h"
#include "nand_write.h"
#include "probe.h"
#include "usb/internal.h"
#include <assert.h>
#include <string.h>
struct nand_model_state nm;
static uint32_t regs[0x2100/4],operand[6],busy_left,admit_left,inflight,fraction;
static unsigned media_operand;
static const uint32_t latch_address[]={0x17800808,0x1780080c,0x17800424,0x17800818,0x17800428,0x17800814,0x1780081c,0x17801008};
static const uint32_t latch_value[]={0x00aa002c,0x40000101,0x00100040,0x800,0x00800800,0x003f0018,2,0};
static const uint32_t request_address[]={0x17800400,0x17800404,0x17800004,0x17800008,0x1780000c,0x17800000};
int __real_probe_load32(uint64_t,uint32_t *);
int __real_probe_store32(uint64_t,uint32_t);
static void advance(unsigned us) {
    nm.virtual_us+=us;if (nm.clock_frozen) return;
    unsigned period=usb.speed ? 125 : 1000;fraction+=us;
    unsigned ticks=fraction/period;fraction%=period;
    uint32_t value=usb_test_read(DSTS);
    usb_test_write(DSTS,(((((value>>3)+ticks)&0x3fff)<<3)|(value&7)));
}
void nand_test_clock_step(void) { advance(125); }
void nand_test_lease_step(void) {
    unsigned mode=nm.lease_fault;nm.lease_fault=0;
    if (mode==1) ++ns.lease_live;
    if (mode==2) ++ns.lease_generation;
    if (mode==3) ++nand_diag.job;
    if (mode==4) ++nand_diag.nonce;
    if (mode==5) cdc_commit_control(usb_diag.control_value^1u);
}
void nand_model_begin(void) {
    memset(&nm,0,sizeof nm);memset(regs,0,sizeof regs);nm.enabled=1;
    nm.busy=1;nm.dma_bytes=NAND_SPAN;nm.completion=0x8000;nm.status_before=0x8000;nm.latency_us=80;
    nm.access_us=1;
    nm.mutate_completion=0x8000;nm.mutate_busy=1;
    regs[0x410/4]=1;regs[0x43c/4]=3;regs[0x42c/4]=0xa5000401;regs[0x1034/4]=0x01030300;
    inflight=busy_left=admit_left=fraction=media_operand=0;
}
void nand_model_end(void) { nm.enabled=0; }
uint8_t nand_model_byte(uint32_t row,unsigned offset) {
    if (nm.media && row/64==nm.media_block) return nm.media[(row%64)*NAND_SPAN+offset];
    if (nm.observation) return nm.observation[offset];
    if (nm.content_kind) {
        if (nm.content_kind==1) return offset==nm.content_offset ? 0 : 255;
        if (nm.content_kind==2) {
            if (offset<33) return (uint8_t)".__ANAND_DEVICE_DRIVER_SIG_TJ__."[offset];
        }
        if (nm.content_kind==3 && offset<5) return (uint8_t)"NISI"[offset];
        if ((nm.content_kind==2 || nm.content_kind==3) && offset>=0x38 && offset<0x3c) return (uint8_t)"ARMd"[offset-0x38];
        if (nm.content_kind==4 && offset<2048) return 0;
        if (nm.content_kind==5) return 0xa5;
        if (nm.content_kind==6) return offset==nm.content_offset ? 0xa5 : 255;
        return 255;
    }
    if (nm.all_ff || (offset<2048 ? nm.data_ff : nm.meta_ff)) return 255;
    if (nm.zero_crc && row==64 && offset>=2068) return (uint8_t[]){0xf3,0x92,0x2f,0x5c}[offset-2068];
    if (offset==2048) return row%64==0 && (row/64)%17==0 ? 0 : 255;
    return (uint8_t)((offset*17u)^(row*29u)^(row>>8)^0x5a);
}
static int attempt(uint64_t address,unsigned write) {
    assert(!nand_diag.poison); /* No NF MMIO after retained failure. */
    if (nand_diag.raw_attempt) {
        assert(nand_diag.raw_nonce && !nand_diag.qualification);
        assert(nand_diag.discovery_used==(ns.owner==SO_SCOUT ? 0u : 1u));
        if (ns.owner==SO_SCOUT) assert(sc.state==SS_ACTIVE && sc.admitted>=1 && sc.admitted<=SCOUT_LIMIT);
    }
    ++nm.accesses;advance(nm.access_us);
    if (nm.ownership_at==nm.accesses) cdc_lease_diag.held_mask=1;
    if (nm.clock_jump_at==nm.accesses) {
        uint32_t v=usb_test_read(DSTS);usb_test_write(DSTS,(((((v>>3)+0x2000)&0x3fff)<<3)|(v&7)));
    }
    if (nm.context_at==nm.accesses) probe_boot.sctlr|=1;
    if (nm.session_at==nm.accesses) cdc_commit_control(usb_diag.control_value^1u);
    if (nm.fail_at!=nm.accesses) return 0;
    probe_fault.faulted=1;probe_fault.active=0;probe_fault.esr=0x96000010|(write ? 64 : 0);
    probe_fault.far=address;probe_fault.elr=write ? 0x840202044 : 0x840202004;return 1;
}
static unsigned mutation_pending,mutation_command,mutation_row,mutation_wait,mutation_admit;
static void mutation_trace(unsigned op,uint32_t address,uint32_t value) {
    unsigned n=nm.mutate_trace_count++;
    if (n<128) { nm.mutate_trace[n].operation=op;nm.mutate_trace[n].address=address;nm.mutate_trace[n].value=value; }
}
void nand_test_mutate(unsigned active) {
    nm.mutating=active;
    if (active) {
        nm.mutate_accesses=nm.mutate_trace_count=0;mutation_pending=0;
        mutation_admit=nm.mutate_admission;regs[0x1000/4]=0x24680000;
    }
}
void nand_test_clean(const void *p,unsigned n) {
    assert(nm.mutating && p==nand_data() && n==NAND_SPAN);
    ++nm.cleaned;memcpy(nm.clean_bytes,p,n);mutation_trace(3,NAND_DMA,n);
}
static int mutation_access(uint64_t address,unsigned write) {
    ++nm.mutate_accesses;advance(nm.access_us);
    if (nm.mutate_accesses!=nm.mutate_fail_at) return 0;
    probe_fault.faulted=1;probe_fault.active=0;probe_fault.far=address;
    probe_fault.esr=0x96000010|(write ? 64 : 0);return 1;
}
static int mutation_load(uint64_t address,uint32_t *v) {
    if (mutation_access(address,0)) { mutation_trace(4,address,0);return 1; }
    if (address==0x17800120) *v=mutation_admit ? (--mutation_admit,0xabc00001) : 0xabc00002;
    else if (address==0x17800014) {
        assert(mutation_pending);
        if (mutation_wait || nm.mutate_never) { if (mutation_wait) --mutation_wait;*v=0; }
        else {
            *v=nm.mutate_completion;mutation_pending=0;
            if (!(*v&0x4000) && (*v&0x8000)) {
                if (nm.media && mutation_row/64==nm.media_block) {
                    if (mutation_command==0x40001000) memset(nm.media,255,64*NAND_SPAN);
                    else memcpy(nm.media+(mutation_row%64)*NAND_SPAN,nand_data(),NAND_SPAN);
                }
                if (nm.mutate_hook)
                    nm.mutate_hook(mutation_command==0x40001000,mutation_row,nand_data());
            }
        }
    } else { assert(address==0x17801000);*v=regs[0x1000/4]; }
    mutation_trace(1,address,*v);return 0;
}
static int mutation_store(uint64_t address,uint32_t v) {
    mutation_trace(2,address,v);if (mutation_access(address,1)) return 1;
    assert(address==0x17801000 || address==0x17800400 || address==0x17800404 ||
        address==0x17800004 || address==0x17800008 || address==0x1780000c || address==0x17800000);
    regs[(address-0x17800000)/4]=v;
    if (address==0x17800004) mutation_row=v;
    if (address==0x17800000) {
        assert(v==0x40202100 || v==0x40001000);mutation_command=v;
        assert(mutation_row<65536 && regs[12/4]==0);
        if (v==0x40202100) {
            assert((regs[0x1000/4]&1) && regs[0x400/4]==2 && regs[0x404/4]==0x04180400 && regs[8/4]==NAND_DMA);
            regs[0x1000/4]^=0xa5000000;++nm.programs;
        } else { assert(!(mutation_row&63) && !regs[8/4]);++nm.erases; }
        mutation_pending=1;mutation_wait=nm.mutate_busy;
    }
    return 0;
}
int __wrap_probe_load32(uint64_t address,uint32_t *value) {
    if (address>=NAND_BASE && address+4<=NAND_END) { memcpy(value,nand_arena+(address-NAND_BASE),4);return 0; }
    if (!nm.enabled) return __real_probe_load32(address,value);
    if (nm.mutating) return mutation_load(address,value);
    if (attempt(address,0)) return 1;
    if (address==0x17a00300) *value=7;
    else if (address==0x17a00304) *value=0;
    else if (address==0x17800118) *value=0x200;
    else if (address==0x17800120) {
        if (nand_diag.page.admit_polls==1 || nm.quiet_phase!=nand_diag.stage) admit_left=nm.admission_busy;
        nm.quiet_phase=nand_diag.stage;
        ++nm.admit_polls;*value=admit_left ? (--admit_left,0xabc00001) : 0xabc00002;
    } else if (address==0x17800014) {
        if (!inflight) *value=nm.status_before;
        else {
            ++nm.read_polls;
            if (busy_left || nm.never) { if (busy_left) --busy_left;*value=0; }
            else {
                advance(nm.latency_us);*value=nm.completion;
                if (nm.media_ff_ecc && nm.media && operand[2]/64==nm.media_block) {
                    unsigned ff=1;
                    for (unsigned i=0;i<NAND_SPAN;++i) if (nand_model_byte(operand[2],i)!=255) ff=0;
                    if (ff) *value=0xc002;
                }
                if (nm.fail_row_enabled && operand[2]==nm.fail_row) *value=0x4002;
                if (nm.weak && operand[2]%37==0) *value|=9u<<2;
                if (!nm.stale) {
                    assert(nm.dma_bytes<=NAND_SPAN);
                    for (unsigned i=0;i<nm.dma_bytes;++i) nand_data()[i]=nand_model_byte(operand[2],i);
                    nm.bytes_written+=nm.dma_bytes;
                    if (nm.guard_before) nand_arena[nm.guard_before==1 ? 0x3f : 0]^=1;
                    if (nm.guard_after) nand_arena[nm.guard_after==1 ? 0x858 : 4095]^=1;
                    if (nm.guard_byte_plus_one) nand_arena[nm.guard_byte_plus_one-1]^=1;
                }
                inflight=0;nm.status_before=*value;
            }
        }
    } else {
        unsigned i=0;while (i<8 && latch_address[i]!=address) ++i;
        if (i<8) *value=latch_value[i];
        else {
            assert(address>=0x17800000 && address<0x17802100 && !(address&3));
            if (address==0x1780042c && nand_diag.stage==641) regs[0x42c/4]^=nm.fresh_c2;
            *value=regs[(address-0x17800000)/4];
        }
    }
    if (nm.override_stage==nand_diag.stage) *value=nm.override_value;
    return 0;
}
int __wrap_probe_store32(uint64_t address,uint32_t value) {
    if (!nm.enabled) return __real_probe_store32(address,value);
    if (nm.mutating) return mutation_store(address,value);
    if (nm.page_hook && nand_diag.stage==721) nm.page_hook(nand_diag.page.row);
    ++nm.writes;if (attempt(address,1)) return 1;
    unsigned stage=nand_diag.stage;
    if (stage>=640 && stage<=643) {
        const uint32_t expected_addr[]={0x1780042c,0x1780042c,0x1780100c,0x17801010};
        unsigned i=stage-640;assert(address==expected_addr[i]);
        unsigned raw=nand_diag.raw_attempt;
        uint32_t expected=i==0 ? (regs[0x42c/4]&~1u)|(raw ? 0 : 1) :
            i==1 ? (regs[0x42c/4]&~0x700u)|(raw ? 0 : 0x300) : i==2 ? (raw ? 0xffff0000 : 0xffff0002) : 0x800;
        assert(value==expected);++nm.profile_writes;
    } else {
        /* An idle FTL lookup retains the previous diagnostic stage. Its
         * six actual descriptor writes still identify the row and order. */
        unsigned i=nm.row_source ? media_operand : stage-721;
        assert(i<6 && (!inflight || ns.owner==NAND_SCAN_OWNER || ns.owner==SO_ORDINARY));
        if (nm.row_source && nand_diag.active) assert(stage==721+i);
        if (nand_diag.raw_attempt) {
            assert(nand_diag.profile==NPRO_RAW24 && nm.profile_writes==4);
            if (ns.owner!=NAND_SCAN_OWNER) assert(nm.commands==(ns.owner==SO_SCOUT ? sc.admitted-1 : 0));
            for (unsigned j=0;j<NAND_SPAN;++j) assert(nand_data()[j]==0xa5);
        }
        assert(address==request_address[i]);operand[i]=value;
        if (nm.row_source) {
            if (i==2) nm.row_source(value);
            media_operand=(i+1)%6;
        }
        if (i==5) {
            assert(operand[0]==2 && operand[1]==0x04180400 && operand[2]<NAND_PAGES &&
                operand[3]==NAND_DMA && operand[4]==0 && operand[5]==0x40202200);
            if (nm.commands<8) nm.rows_first[nm.commands]=operand[2];
            ++nm.commands;nm.row_last=operand[2];inflight=1;busy_left=nm.busy;
        }
    }
    assert(address>=0x17800000 && address<0x17802100 && address!=0x17801000);
    regs[(address-0x17800000)/4]=value;return 0;
}
