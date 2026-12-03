#include "nand_ftl.h"
#include "whiteboard.h"
/* Ordinary ECC READ, legacy RAW_SINGLE, and bounded RAW24 SCOUT.
 * No stock API/recovery/IRQ/array mutation. */
#include "nand_private.h"
#include "nf_init.h"
#include "probe.h"
#include "shell.h"
#include "nvme_c.h"
#include "usb/internal.h"
#include "perf.h"
#include "platform.h"
#include "crc32.h"
#ifdef NAND_BUILD_HASH_HEADER
#include NAND_BUILD_HASH_HEADER
#else
#include "nand_build_hash.h"
#endif
#include "scout.h"
#include "nand_scan.h"
#include <string.h>
uint8_t nand_arena[65536] __attribute__((aligned(4096),section(".nand_memory")));
static const uint32_t latches[]={0x17800808,0x1780080c,0x17800424,0x17800818,0x17800428,0x17800814,0x1780081c,0x17801008};
static const uint32_t request_address[]={0x17800400,0x17800404,0x17800004,0x17800008,0x1780000c,0x17800000};
static const uint32_t profile_address[]={0x1780042c,0x1780042c,0x1780100c,0x17801010};
static const uint32_t profile_keep[]={~1u,~0x700u,0,0};
static const uint32_t profile_value[]={1,0x300,0xffff0002,0x800};
static const uint32_t raw_profile_value[]={0,0,0xffff0000,0x800};
static const uint32_t profile_mask[NPRO_COUNT]={0x401,0x301,0};
static const uint8_t build_hash[32]=NAND_BUILD_HASH;
static void record_begin(uint32_t row) {
    nd.stage=nd.prefill=0;
    nd.page=(struct nand_page){.row=row};
    nd.pre_status=nd.admission=nd.canary_before=nd.canary_after=0;
    nd.changed_first=nd.changed_last=UINT32_MAX;
    nd.trace_count=nd.attempts=nd.issued=0;
    memset((void *)nd.trace,0,sizeof nd.trace);
    nd.fault_address=nd.fault_operation=nd.fault_value=0;nd.esr=nd.far=nd.elr=0;
    nd.measured=nd.data_all_ff=nd.meta_all_ff=0;
    nd.first_status=nd.prior_status=nd.transitions=nd.status_samples=nd.fresh_seen=0;
}
void nand_cold_init(void) {
    memset(nand_arena,0,sizeof nand_arena); nd.magic=0x3152444e; nd.bytes=sizeof nd;
    scout_cold_init();
}
uint8_t *nand_data(void) { return nand_arena+0x40; }
unsigned nand_status(uint32_t s) {
    if (s==UINT32_MAX) return NR_INVALID;
    if (s&0x4000) return s&2 ? NR_ECC : NR_ERROR;
    return s&0x8000 ? NR_COMPLETE : NR_BUSY;
}
void nand_fail(unsigned reason) {
    if (!nd.poison) { nd.poison=1; nd.reason=reason; }
    nd.active=0;
    if (!nd.retired || nand_scout_owned()) nd.quarantined=1;
}
void nand_session_lost(void) {
    if (nand_scout_owned()) { scout_session_lost();return; }
    if (nd.active || ns.job_state) nand_fail(ND_SESSION);
}
void nand_usb_account(uint32_t begin) {
    if (whiteboard_get()->info.mount==WB_ARENA_UNAVAILABLE) return;
    nand_scout_monitor(); /* SCOUT binding is now checked only at NEW admission. */
    if (nd.magic==0x3152444e && (nd.active || (!nand_scout_owned() && ns.job_state))) nd.usb_ticks+=perf_clock()-begin;
}
unsigned nand_context(void) {
    return probe_ready && !probe_fault.active && !probe_context_ready();
}
static unsigned read_local(void) {
#ifdef PAYLOAD_MILESTONE_N
    return shell_patch_local() || nand_ftl_local_reader();
#else
    return shell_patch_local();
#endif
}
/* Private patch I/O keeps a hardware deadline even with USB SOF stopped. */
uint32_t nand_io_clock(void) {
#ifdef PAYLOAD_MILESTONE_N
    if (read_local())
        return (uint32_t)(platform_ticks() / (PAYLOAD_COUNTER_HZ / 8000u));
#endif
    return perf_clock();
}
unsigned nand_watch(unsigned service) {
    if (nd.poison) return 0;
    if (!ns.scout_running && service && !shell_patch_active() &&
        whiteboard_get()->job.activity!=WB_ATTACH) shell_storage_poll();
    if (!ns.scout_running && !read_local() && (!cdc_connected() || cdc_generation()!=ns.generation || usb_diag.failure ||
        !usb.configuration || nd.clock_hz!=(usb.speed ? 8000u : 1000u))) {
        nand_fail(ND_SESSION); return 0;
    }
    uint32_t now=nand_io_clock(),delta=now-ns.clock_last;
    if (delta>=0x2000) { nand_fail(ND_CLOCK); return 0; }
    ns.clock_last=now; ns.ticks+=delta; nd.elapsed=ns.ticks-ns.started;
    return 1;
}
static unsigned read_allowed(uint32_t address) {
    for (unsigned i=0;i<8;++i) if (address==latches[i]) return 1;
    const uint32_t extra[]={0x17a00300,0x17a00304,0x17800118,0x17800120,
        0x17800014,0x17800410,0x1780043c,0x1780042c,0x17801034};
    for (unsigned i=0;i<sizeof extra/sizeof extra[0];++i) if (address==extra[i]) return 1;
    return 0;
}
static __attribute__((noinline)) unsigned write_allowed(unsigned stage,uint32_t address,uint32_t value) {
    if (!ns.scout_running && (ns.owner==SO_NONE || sc.owner!=ns.owner || ns.owner==SO_SCOUT)) return 0;
    if (stage>=640 && stage<644) {
        unsigned n=stage-640;
        if (nd.profile!=NPRO_CONFIGURED || n!=ns.profile_cursor || address!=profile_address[n] ||
            (ns.profile_target!=NPRO_ORDINARY && ns.profile_target!=NPRO_RAW24) ||
            (ns.profile_target==NPRO_RAW24)!=!!nd.raw_attempt) return 0;
        uint32_t expected=(ns.profile_target==NPRO_RAW24 ? raw_profile_value : profile_value)[n];
        if (n<2) {
            if (ns.last_op!=1 || ns.last_stage!=stage || ns.last_address!=address) return 0;
            expected|=ns.last_value&profile_keep[n];
        }
        if (value!=expected) return 0;
        ++ns.profile_cursor; return 1;
    }
    if (stage>=721 && stage<=726) {
        unsigned n=stage-721;
        const uint32_t values[]={2,0x04180400,nd.page.row,NAND_DMA,0,0x40202200};
        if (n!=ns.request_cursor || address!=request_address[n] || value!=values[n] ||
            nd.page.row>=NAND_PAGES || (nd.profile!=NPRO_ORDINARY && nd.profile!=NPRO_RAW24) ||
            (nd.profile==NPRO_RAW24 && (!nd.raw_attempt ||
                (!ns.scout_running && (ns.owner!=SO_RAW_SINGLE || nd.page.row!=64 || nd.reads!=1)))) ||
            (nd.profile==NPRO_ORDINARY && nd.raw_attempt) || nd.retired || nd.quarantined) return 0;
        ++ns.request_cursor; return 1;
    }
    return 0;
}
static unsigned access(unsigned stage,uint32_t address,uint32_t *value,unsigned write) {
    nd.stage=stage;
    if (!ns.scout_running) {
        if (!nand_watch(0)) return 0;
        if (!nand_context()) { nand_fail(ND_CONTEXT); return 0; }
    }
    if (write ? !write_allowed(stage,address,*value) : !read_allowed(address)) {
        nand_fail(ND_ORDER); return 0;
    }
    unsigned index=nd.trace_count++;
    volatile struct nand_sample *s=&nd.trace[index%NAND_TRACE];
    s->serial=index; s->stage=stage; s->address=address; s->value=write ? *value : 0; s->operation=write ? 2 : 1;
    if (write) {
        if (ns.owner==SO_SCOUT && stage==640) scout_profile_attempt();
        ++nd.attempts;
        if (nd.raw_attempt) {
            if (stage>=640 && stage<644) { nd.raw_c[stage-640]=*value;nd.raw_c_attempted|=1u<<(stage-640); }
            else { nd.raw_r[stage-721]=*value;nd.raw_r_attempted|=1u<<(stage-721); }
        }
    }
    probe_reset();
    if (write ? probe_store32(address,*value) : probe_load32(address,value)) {
        s->operation|=0x400;
        nd.fault_address=address; nd.fault_operation=write ? 2 : 1; nd.fault_value=s->value;
        nd.esr=probe_fault.esr; nd.far=probe_fault.far; nd.elr=probe_fault.elr;
        nand_fail(ND_FAULT); return 0;
    }
    s->value=*value; s->operation|=0x100;
    ns.last_stage=stage; ns.last_address=address; ns.last_value=*value; ns.last_op=write ? 2 : 1;
    if (write) {
        ++nd.issued;
        if (nd.raw_attempt) {
            if (stage>=640 && stage<644) nd.raw_c_issued|=1u<<(stage-640);
            else nd.raw_r_issued|=1u<<(stage-721);
        }
    }
    if (nd.raw_attempt && !write) {
        if (stage==644 || (stage==605 && ns.owner==SO_SCOUT && sc.admitted>1)) { nd.raw_check=*value;nd.raw_measured|=1; }
        else if (stage==630 || stage==710) { unsigned i=stage==710;nd.raw_quiet[i]=*value;nd.raw_measured|=2u<<(i*2); }
        else if (stage==631 || stage==700) { unsigned i=stage==700;nd.raw_pre[i]=*value;nd.raw_measured|=4u<<(i*2); }
    }
    if (stage==700) { nd.pre_status=*value;nd.measured|=NM_PRE; }
    else if (stage==710) { nd.admission=*value;nd.measured|=NM_ADMIT; }
    else if (stage==730) {
        nd.prior_status=nd.status_samples ? nd.page.status : nd.pre_status;
        if (!nd.status_samples) nd.first_status=*value;
        if (*value!=nd.prior_status) ++nd.transitions;
        ++nd.status_samples;nd.page.status=*value;nd.measured|=NM_STATUS|NM_TRANSITION;
        if (*value!=UINT32_MAX && (!(nd.pre_status&0x8000) || nand_status(*value)==NR_BUSY)) nd.fresh_seen=1;
    }
    return ns.scout_running ? 1 : nand_watch(0);
}
static unsigned rd(unsigned stage,uint32_t address,uint32_t *value) { return access(stage,address,value,0); }
static unsigned wr(unsigned stage,uint32_t address,uint32_t value) { return access(stage,address,&value,1); }
static unsigned match(unsigned stage,uint32_t address,uint32_t mask,uint32_t expected) {
    uint32_t value;
    if (!rd(stage,address,&value)) return 0;
    if (value==UINT32_MAX || (value&mask)!=expected) { nand_fail(value==UINT32_MAX ? ND_ONES : ND_PREFLIGHT); return 0; }
    return 1;
}
unsigned nand_preflight(void) {
    if (nd.profile>=NPRO_COUNT) { nand_fail(ND_ORDER);return 0; }
    if (!match(600,0x17a00300,UINT32_MAX,7) || !match(601,0x17a00304,1,0) ||
        !match(602,0x17800118,0x200,0x200) || !match(603,0x17800410,1,1) ||
        !match(604,0x1780043c,3,3) || !match(605,0x1780042c,0x701,profile_mask[nd.profile]) ||
        !match(606,0x17801034,0x02000000,0)) return 0;
    for (unsigned i=0;i<8;++i) {
        uint32_t v;
        if (!rd(620+i,latches[i],&v)) return 0;
        if (v==UINT32_MAX) { nand_fail(ND_ONES); return 0; }
        nd.latches[i]=v;
        if (ns.owner==SO_SCOUT && sc.admitted>1) {
            const struct nand_diagnostics *first=(const void *)scout_slot(0)->frozen_ndr1_prefix;
            if (v!=first->latches[i]) { nand_fail(ND_PREFLIGHT);return 0; }
        }
    }
    uint32_t id=nd.latches[0],a=(nd.latches[2]>>20)&15;
    if (!(id&255) || (id&255)==255 || !((id>>16)&255) || ((id>>16)&255)==255 ||
        (nd.latches[1]>>30)!=1 || (nd.latches[2]&65535)!=64 ||
        (uint64_t)a*nd.latches[3]!=2048 || nd.latches[4]!=0x00800800 ||
        (nd.latches[5]&0x30000)!=0x30000 || nd.latches[7]!=0) {
        nand_fail(ND_PREFLIGHT); return 0;
    }
    return nand_watch(1);
}
static unsigned clock_ready(void) {
    uint32_t start=ns.ticks;
    for (unsigned i=0;ns.ticks==start && i<10000;++i) {
#ifdef USB_HOST_TEST
        nand_test_clock_step();
#else
        /* A stopped counter must return ND_CLOCK to the local attach owner. */
        if (whiteboard_get()->job.activity!=WB_ATTACH) platform_delay_us(1);
        if (!ns.scout_running && !read_local()) { (void)usb_tick(1); shell_tick(1); }
#endif
        if (!nand_watch(1)) return 0;
    }
    if (ns.ticks==start) { nand_fail(ND_CLOCK); return 0; }
    return 1;
}
static unsigned admit(unsigned idle,uint32_t row,uint32_t raw_nonce) {
    if (nd.magic!=0x3152444e || nd.sink_quarantined || (raw_nonce && (nd.poison || nd.quarantined))) return ND_POISON;
    if (!nf_read_ready()) return ND_CONFIG;
    if (!idle || nd.active || shell_diag.io_active || !nvme_dma_retired() || cdc_rx_blocked() ||
        cdc_lease_diag.held_mask || cdc_lease_diag.quarantine_mask ||
        (!read_local() && !cdc_connected())) return ND_BUSY;
    if (!nand_context()) return ND_CONTEXT;
    unsigned owner=raw_nonce ? SO_RAW_SINGLE : SO_ORDINARY;
    if ((ns.owner!=SO_NONE && ns.owner!=owner) || sc.owner!=ns.owner) return ND_LADDER;
    if (ns.owner==SO_NONE) scout_claim_owner(owner);
    /* Ordinary read errors are retained until the next admitted read, as
     * with scan. This is software state reset, not a controller recovery. */
    if (!raw_nonce) nd.poison=nd.reason=nd.quarantined=0;
    record_begin(row);
    nd.active=1; nd.retired=1; ns.generation=cdc_generation(); nd.generation=ns.generation;
    if (raw_nonce) {
        /* Admission is spent before clock probing/preflight/profile MMIO. */
        nd.raw_attempt=1;nd.discovery_used|=1;nd.raw_nonce=raw_nonce;nd.raw_row=row;
        nd.raw_init_generation=nf_diag.init_generation;nd.raw_config_generation=nf_diag.generation;
        memcpy((void *)nd.build_hash,build_hash,sizeof build_hash);
    } else if (!nd.pinned && !(row&63)) {
        unsigned block=row>>6;
        if (block>=1 && block<=13) nd.discovery_used|=1u<<(block-1);
        nd.candidate_valid=0;
    }
    nd.clock_hz=(read_local() || usb.speed) ? 8000 : 1000;
    ns.clock_last=nand_io_clock(); ns.ticks=ns.clock_last; ns.started=ns.ticks;
    if (raw_nonce) nd.raw_clock_start=ns.clock_last;
    nd.elapsed=0; return clock_ready() ? ND_OK : nd.reason;
}
static unsigned profile(unsigned target) {
    if (nd.profile!=NPRO_CONFIGURED) return nd.profile==target;
    ns.profile_cursor=0;ns.profile_target=target;
    for (unsigned i=0;i<4;++i) {
        uint32_t value=(target==NPRO_RAW24 ? raw_profile_value : profile_value)[i],previous;
        if (i<2) {
            if (!rd(640+i,profile_address[i],&previous)) return 0;
            if (previous==UINT32_MAX) { nand_fail(ND_ONES); return 0; }
            value|=previous&profile_keep[i];
        }
        if (!wr(640+i,profile_address[i],value)) return 0;
    }
    if (!match(644,0x1780042c,0x701,profile_mask[target])) return 0;
    nd.profile=target; return nand_watch(1);
}
/* phase2 = pre-RAW-profile admission; phase0 = immediately before READ. */
static unsigned poll(unsigned phase) {
    unsigned completion=phase==1;
    uint32_t start=ns.ticks,value=0;
    for (unsigned i=0;i<100000;++i) {
        if (completion) ++nd.page.complete_polls; else ++nd.page.admit_polls;
        if (!rd(completion ? 730 : phase==2 ? 630 : 710,completion ? 0x17800014 : 0x17800120,&value)) return 0;
        if (ns.scout_running && !nand_watch(0)) return 0; /* Pre-submit quiet wait only. */
        if (completion) nd.page.status=value; else nd.admission=value;
        if (value==UINT32_MAX) { nand_fail(ND_ONES); return 0; }
        if (ns.ticks-start>=5*nd.clock_hz) { nand_fail(ND_TIMEOUT); return 0; }
        if (!completion) { if ((value&255)!=1) return 1; }
        else {
            unsigned state=nand_status(value);
            if (state!=NR_BUSY && nd.fresh_seen) nd.page.flags|=NP_FRESH_LEGACY;
            if (state==NR_ERROR || state==NR_ECC) { nand_fail(state==NR_ECC ? ND_ECC : ND_COMMAND); return 0; }
            if (state==NR_COMPLETE) {
                if (!nd.fresh_seen) { nand_fail(ND_FRESHNESS); return 0; }
                return 1;
            }
        }
        if ((i&31)==31 && !nand_watch(1)) return 0;
        if (ns.ticks-start>=5*nd.clock_hz) { nand_fail(ND_TIMEOUT); return 0; }
    }
    nand_fail(ND_TIMEOUT); return 0;
}
static unsigned quiescent(unsigned phase) {
    uint32_t value;
    if (ns.scout_running) return poll(phase); /* No SCOUT pre-status/freshness sample. */
    if (!poll(phase) || !rd(phase==2 ? 631 : 700,0x17800014,&value)) return 0;
    if (value==UINT32_MAX || (value&0x4000)) { nand_fail(value==UINT32_MAX ? ND_ONES : ND_PREFLIGHT);return 0; }
    return 1;
}
static uint8_t fill(unsigned i,unsigned seed) { (void)i;(void)seed;return 0xa5; }
/* RAM-only, bounded observation. Never write/recycle the NF-owned slot. The
 * separate span copy makes CRC/FF/extent refer to the same observed bytes; it
 * does not assert a coherent DMA instant, validity or error retirement. */
static void snapshot(void) {
    const volatile uint8_t *slot=nand_arena;
    usb_barrier();
    for (unsigned i=0;i<0x40;++i) if (slot[i]!=0xc3) ++nd.canary_before;
    nd.measured|=NM_BEFORE;
    for (unsigned i=0x858;i<4096;++i) if (slot[i]!=0xc3) ++nd.canary_after;
    nd.measured|=NM_AFTER;
    if (!nd.canary_before && !nd.canary_after) nd.page.flags|=NP_GUARD;
    nd.data_all_ff=nd.meta_all_ff=1;
    for (unsigned i=0;i<NAND_SPAN;++i) {
        uint8_t b=slot[0x40+i];nd_observation[i]=b;
        if (b!=255) { if (i<2048) nd.data_all_ff=0;else nd.meta_all_ff=0; }
        if (b!=fill(i,nd.prefill)) { if (!nd.page.changed) nd.changed_first=i;nd.changed_last=i;++nd.page.changed; }
    }
    nd.measured|=NM_DATA_FF|NM_META_FF|NM_EXTENT|NM_META;
}
static void snapshot_crc(void) {
    nd.page.crc=crc32_update(UINT32_MAX,nd_observation,NAND_SPAN)^UINT32_MAX;
    nd.measured|=NM_CRC;
}
/* Shared ordinary/SCOUT/scan submission. No watchdog/session/context/ownership/trace work in this
 * primitive. Arm the existing scalar probes once per access; only a BUSY
 * result samples the clock. R6 evidence is finalized on return. */
struct scout_poll { uint32_t status,polls,ticks; };
static __attribute__((noinline,section(".scout_validation"))) unsigned scout_submit_poll(struct scout_poll *r,uint32_t start,uint32_t hz) {
    if (probe_store32(0x17800000,0x40202200)) return ND_FAULT;
    for (;;) {
        unsigned fault=probe_load32(0x17800014,&r->status);
        ++r->polls;
        if (fault) return ND_FAULT;
        if (r->status&0x4000) return r->status&2 ? ND_ECC : ND_COMMAND;
        if (r->status&0x8000) return ND_OK;
        r->ticks=nand_io_clock()-start;
        if (r->polls>=100000 || r->ticks>=5*hz) return ND_TIMEOUT;
    }
}
static __attribute__((section(".scout_validation"))) unsigned scout_page(uint32_t row) {
    ns.request_cursor=0;ns.submit=0;nd.prefill=0xa5;
    for (unsigned i=0;i<4096;++i) nand_arena[i]=(i>=0x40 && i<0x858) ? 0xa5 : 0xc3;
    nd.measured|=NM_PREFILL;usb_barrier();
    if (!quiescent(0)) return nd.reason;
    nd.retired=0;++nd.reads;
    const uint32_t values[]={2,0x04180400,row,NAND_DMA,0};
    for (unsigned i=0;i<5;++i) if (!wr(721+i,request_address[i],values[i])) return nd.reason;
    nd.stage=726;
    if (!write_allowed(726,0x17800000,0x40202200)) { nand_fail(ND_ORDER);return nd.reason; }
    unsigned serial=nd.trace_count++;
    volatile struct nand_sample *r6=&nd.trace[serial%NAND_TRACE];
    *r6=(struct nand_sample){serial,726,0x17800000,0x40202200,2};
    ++nd.attempts;
    if (nd.raw_attempt) { nd.raw_r[5]=0x40202200;nd.raw_r_attempted|=32; }
    ns.submit=1;
    struct scout_poll result={0};
    probe_reset();uint32_t start=nand_io_clock();
    unsigned code=scout_submit_poll(&result,start,nd.clock_hz);
    unsigned r6_fault=code==ND_FAULT && !result.polls;
    r6->operation|=r6_fault ? 0x400 : 0x100;
    if (!r6_fault) {
        ++nd.issued;if (nd.raw_attempt) nd.raw_r_issued|=32;
        ns.last_stage=726;ns.last_address=0x17800000;ns.last_value=0x40202200;ns.last_op=2;
    }
    nd.page.complete_polls=result.polls;nd.stage=result.polls ? 730 : 726;
    ns.ticks=start+result.ticks;nd.elapsed=ns.ticks-ns.started;nd.poll_ticks+=result.ticks;
    unsigned returned=result.polls-(code==ND_FAULT && !r6_fault);
    if (returned) {
        nd.page.status=result.status;nd.measured|=NM_STATUS;
        ns.last_stage=730;ns.last_address=0x17800014;ns.last_value=result.status;ns.last_op=1;
        serial=nd.trace_count++;
        nd.trace[serial%NAND_TRACE]=(struct nand_sample){serial,730,0x17800014,result.status,0x101};
    }
    if (code==ND_FAULT) {
        nd.fault_address=r6_fault ? 0x17800000 : 0x17800014;
        nd.fault_operation=r6_fault ? 2 : 1;nd.fault_value=r6_fault ? 0x40202200 : 0;
        nd.esr=probe_fault.esr;nd.far=probe_fault.far;nd.elr=probe_fault.elr;
        if (!r6_fault) {
            serial=nd.trace_count++;
            nd.trace[serial%NAND_TRACE]=(struct nand_sample){serial,730,0x17800014,0,0x401};
        }
    }
    if (code) {
        if (nd.profile==NPRO_ORDINARY && (code==ND_ECC || code==ND_COMMAND)) {
            /* A returned bit-14 result ends this request. Keep the ordinary
             * error and its observation, with validity still clear. */
            snapshot();snapshot_crc();
            if (result.status!=UINT32_MAX && (nd.page.flags&NP_GUARD)) {
                nd.retired=1;ns.submit=0;
            }
        }
        nand_fail(code);return nd.reason;
    }
    nd.stage=740;
    snapshot();
    uint32_t crc_begin=nd.raw_attempt ? 0 : nand_io_clock();snapshot_crc();
    if (!nd.raw_attempt) nd.crc_ticks+=nand_io_clock()-crc_begin;
    if (nd.canary_before || nd.canary_after) { nand_fail(ND_GUARD);return nd.reason; }
    nd.stage=741;
    if (!nd.page.changed || (nd.raw_attempt && (nd.changed_first!=0 || nd.changed_last!=NAND_SPAN-1))) {
        nand_fail(ND_EXTENT);return nd.reason;
    }
    nd.retired=1;ns.submit=0;nd.stage=750;return ND_OK;
}
static unsigned legacy_page_read(uint32_t row,unsigned qualification) {
    ns.page_start=perf_clock(); uint32_t usb_begin=nd.usb_ticks, crc_start=nd.crc_ticks;
    unsigned raw=nd.profile==NPRO_RAW24;
    if (!raw) record_begin(row); /* Keep raw C stores/checks and identity. */
    ns.request_cursor=0; ns.submit=0;
    if (!nand_watch(0) || !nand_context()) { if (!nd.poison) nand_fail(ND_CONTEXT); return nd.reason; }
    if (nd.quarantined || !nd.retired) { nand_fail(ND_ORDER); return nd.reason; }
    unsigned seed=qualification<3 ? (qualification==0 ? 0x35 : qualification==1 ? 0xa7 : 0x59) : (0x6d^(row*13));
    nd.prefill=raw ? 0xa5 : seed&255;
    for (unsigned i=0;i<4096;++i) nand_arena[i]=(i>=0x40 && i<0x858) ? fill(i-0x40,seed) : 0xc3;
    nd.measured|=NM_PREFILL;
    usb_barrier();
    uint32_t begin=ns.ticks;
    if (!quiescent(0)) return nd.reason;
    nd.poll_ticks+=ns.ticks-begin;
    nd.retired=0; ++nd.reads;
    const uint32_t values[]={2,0x04180400,row,NAND_DMA,0,0x40202200};
    for (unsigned i=0;i<6;++i) {
        if (i==5) ns.submit=1;
        if (!wr(721+i,request_address[i],values[i])) return nd.reason;
    }
    begin=ns.ticks;
    if (!poll(1)) {
        /* A returned fresh terminal error permits observation, not reuse. No
         * SOF/MMIO reads, USB polling, profile changes or recovery follow it. */
        if ((nd.reason==ND_ECC || nd.reason==ND_COMMAND) && (nd.page.flags&NP_FRESH_LEGACY) && nand_context()) { snapshot();snapshot_crc(); }
        return nd.reason;
    }
    nd.poll_ticks+=ns.ticks-begin;
    usb_barrier(); nd.stage=740;
    if (!nand_context()) { nand_fail(ND_CONTEXT);return nd.reason; }
    snapshot();
    uint32_t crc_begin=perf_clock();snapshot_crc();
    nd.crc_ticks+=perf_clock()-crc_begin;
    if (nd.canary_before || nd.canary_after) { nand_fail(ND_GUARD); return nd.reason; }
    nd.stage=741;
    if (!nd.page.changed) { nand_fail(ND_EXTENT); return nd.reason; }
    if (!raw) {
        if (qualification==1 && memcmp(nand_data(),nd_shadow,NAND_SPAN)) { nand_fail(ND_EXTENT); return nd.reason; }
        if (qualification==0) memcpy(nd_shadow,nand_data(),NAND_SPAN);
        if (qualification==2 && !memcmp(nand_data(),nd_shadow,NAND_SPAN)) nd.page.flags|=NP_EQUAL_NEIGHBOR;
        if (nd.data_all_ff) nd.page.flags|=NP_ALL_FF; /* Existing NDP1 meaning: main only. */
        if (((nd.page.status>>2)&255)>=8) nd.page.flags|=NP_WEAK;
    }
    nd.retired=1; ns.submit=0;
    if (!nand_watch(1)) return nd.reason;
    nd.page.ticks=ns.ticks-ns.started;
    nd.source_ticks+=(ns.ticks-ns.page_start)-(nd.usb_ticks-usb_begin)-(nd.crc_ticks-crc_start);
    if (!raw && qualification<3) {
        volatile struct nand_qual *q=&nd.qual[qualification];
        q->page=nd.page; memcpy((void *)q->meta,nand_data()+2048,24);
        q->before=nd.canary_before; q->after=nd.canary_after; q->first=nd.changed_first; q->last=nd.changed_last;
        if (qualification) ++nd.qualification;
        else { nd.candidate_row=row;nd.candidate_valid=1; }
    }
    if (!raw && nd.qualification>=3) nd.page.flags|=NP_VALID;
    nd.stage=750; return ND_OK;
}
/* Ordinary ECC policy around the same acquisition primitive as scout/scan.
 * Session/context/ownership are checked at page boundaries, never in R6->poll1.
 * The observation witness says nothing about a sampled hardware BUSY edge. */
static unsigned page_read(uint32_t row,unsigned qualification) {
    ns.page_start=nand_io_clock();uint32_t usb_begin=nd.usb_ticks,crc_start=nd.crc_ticks;
    record_begin(row);
    if (!nand_watch(0) || !nand_context()) { if (!nd.poison) nand_fail(ND_CONTEXT);return nd.reason; }
    if (nd.quarantined || !nd.retired || ns.owner!=SO_ORDINARY || sc.owner!=SO_ORDINARY) {
        nand_fail(ND_ORDER);return nd.reason;
    }
    ns.scout_running=1;
    unsigned code=scout_page(row);
    ns.scout_running=0;
    if ((nd.measured&NM_RAM)==NM_RAM) nd.page.flags|=NP_OBSERVED;
    if (code) return code;
    /* Optional comparison diagnostics never gate an ordinary read. */
    unsigned equal=qualification!=1 || !memcmp(nd_observation,nd_shadow,NAND_SPAN);
    if (qualification==0) memcpy(nd_shadow,nd_observation,NAND_SPAN);
    if (qualification==2 && !memcmp(nd_observation,nd_shadow,NAND_SPAN)) nd.page.flags|=NP_EQUAL_NEIGHBOR;
    if (nd.data_all_ff) nd.page.flags|=NP_ALL_FF;
    if (((nd.page.status>>2)&255)>=8) nd.page.flags|=NP_WEAK;
    nd.retired=1;
    /* Resynchronize with the read clock before accounting for boundary service. */
    ns.clock_last=ns.ticks=nand_io_clock();
    if (!nand_watch(1) || !nand_context()) { if (!nd.poison) nand_fail(ND_CONTEXT);return nd.reason; }
    nd.page.ticks=ns.ticks-ns.started;
    nd.source_ticks+=(ns.ticks-ns.page_start)-(nd.usb_ticks-usb_begin)-(nd.crc_ticks-crc_start);
    nd.page.flags|=NP_VALID;
    if (qualification<3) {
        volatile struct nand_qual *q=&nd.qual[qualification];
        q->page=nd.page;memcpy((void *)q->meta,nd_observation+2048,24);
        q->before=nd.canary_before;q->after=nd.canary_after;q->first=nd.changed_first;q->last=nd.changed_last;
        if (qualification) { ++nd.qualification_reads;if (equal) ++nd.qualification; }
        else { nd.candidate_row=row;nd.candidate_valid=1; }
    }
    nd.stage=750;return ND_OK;
}
unsigned nand_read_once(uint64_t block,uint64_t page,unsigned idle) {
    if (block>=1024 || page>=64) return ND_RANGE;
    if (nd.raw_attempt && (nd.poison || nd.quarantined)) return ND_POISON;
    if (nd.raw_attempt || (ns.owner!=SO_NONE && ns.owner!=SO_ORDINARY) || sc.owner!=ns.owner) return ND_LADDER;
    uint32_t row=(uint32_t)((block<<6)|page);
    unsigned r=admit(idle,row,0);if (r) return r;
    if (!nand_preflight() || !profile(NPRO_ORDINARY)) return nd.reason;
    unsigned qualification=3;
    if (!nd.pinned && !page) {
        qualification=0;
    } else if (nd.pinned && nd.qualification<3 && row==nd.target+(nd.qualification==2)) qualification=nd.qualification;
    r=page_read(row,qualification);nd.active=0;return r;
}
unsigned nand_raw_once(uint32_t nonce,unsigned idle) {
    if (!nonce) return ND_SYNTAX;
    if (nd.magic!=0x3152444e || nd.poison || nd.quarantined) return ND_POISON;
    if (ns.owner!=SO_NONE || sc.owner!=SO_NONE || nd.raw_attempt || nd.profile!=NPRO_CONFIGURED || nd.reads || nd.discovery_used || nd.qualification || nd.pinned) return ND_LADDER;
    unsigned r=admit(idle,64,nonce);if (r) return r;
    if (!nand_preflight() || !quiescent(2) || !profile(NPRO_RAW24)) return nd.reason;
    r=legacy_page_read(64,3);nd.active=0;return r;
}
unsigned nand_scout_run(uint32_t row,uint32_t nonce,unsigned first) {
    record_begin(row);
    memset((void *)nd.latches,0,sizeof nd.latches);
    memset((void *)&nd.raw_nonce,0,SCOUT_DIAG_BYTES - offsetof(struct nand_diagnostics,raw_nonce));
    nd.source_ticks=nd.poll_ticks=nd.crc_ticks=nd.usb_ticks=nd.card_ticks=nd.hash_ticks=0;
    nd.active=1;nd.generation=ns.generation=sc.session_generation;nd.clock_hz=sc.clock_hz;
    nd.raw_nonce=nonce;nd.raw_row=row;nd.raw_init_generation=sc.init_generation;nd.raw_config_generation=sc.configure_generation;
    memcpy((void *)nd.build_hash,build_hash,sizeof build_hash);
    ns.clock_last=perf_clock();ns.ticks=ns.started=ns.clock_last;nd.raw_clock_start=ns.clock_last;nd.elapsed=0;
    if (!clock_ready() || !nand_preflight()) return nd.reason;
    if (first && (!quiescent(2) || !profile(NPRO_RAW24))) return nd.reason;
    return scout_page(row);
}
/* Same RAW24 primitive, independent of the scout campaign/record protocol.
 * Clear software result state for EVERY iteration, including after timeout,
 * guard, extent or probe errors. No controller reset/abort/recovery writes. */
__attribute__((section(".scout_validation")))
unsigned nand_scan_page(uint32_t row,uint32_t nonce,unsigned install) {
    record_begin(row);nd.poison=nd.reason=nd.quarantined=0;nd.retired=1;
    memset((void *)nd.latches,0,sizeof nd.latches);
    memset((void *)&nd.raw_nonce,0,SCOUT_DIAG_BYTES- offsetof(struct nand_diagnostics,raw_nonce));
    nd.active=nd.raw_attempt=1;nd.discovery_used=1;
    nd.generation=ns.generation=cdc_generation();nd.clock_hz=usb.speed ? 8000 : 1000;
    nd.raw_nonce=nonce;nd.raw_row=row;
    nd.raw_init_generation=nf_diag.init_generation;nd.raw_config_generation=nf_diag.generation;
    memcpy((void *)nd.build_hash,build_hash,sizeof build_hash);
    ns.clock_last=perf_clock();ns.ticks=ns.started=ns.clock_last;nd.raw_clock_start=ns.clock_last;nd.elapsed=0;
    if (!clock_ready() || !nand_preflight()) return nd.reason;
    if (install && (!quiescent(2) || !profile(NPRO_RAW24))) return nd.reason;
    return scout_page(row);
}
static unsigned target_idle(unsigned idle) {
    if (nd.magic!=0x3152444e || nd.poison || nd.quarantined || nd.sink_quarantined) return ND_POISON;
    if (nd.raw_attempt || (ns.owner!=SO_NONE && ns.owner!=SO_ORDINARY) || sc.owner!=ns.owner) return ND_LADDER;
    if (!idle || nd.active || ns.job_state || shell_diag.io_active) return ND_BUSY;
    return nand_context() ? ND_OK : ND_CONTEXT;
}
unsigned nand_pin(uint64_t block,unsigned idle) {
    unsigned r=target_idle(idle);if (r) return r;
    if (block>=1024) return ND_RANGE;
    uint32_t row=(uint32_t)block<<6;
    if (nd.pinned) return nd.target==row ? ND_OK : ND_LADDER;
    if (!nd.retired || !nd.candidate_valid || nd.candidate_row!=row || nd.qualification_reads) return ND_LADDER;
    nd.target=row;nd.pinned=1;nd.qualification=1;return ND_OK;
}
unsigned nand_unpin(unsigned idle) {
    unsigned r=target_idle(idle);if (r) return r;
    if (nd.qualification_reads) return ND_LADDER; /* Cannot refund the two-read budget. */
    nd.pinned=nd.target=nd.qualification=0;return ND_OK;
}
unsigned nand_admit_dump(uint32_t first,uint32_t count,unsigned idle) {
    if (!count || first>=NAND_MANAGED_PAGES || count>NAND_MANAGED_PAGES-first) return ND_RANGE;
    if (nd.raw_attempt) return ND_LADDER;
    unsigned r=admit(idle,first,0);if (r) return r;
    if (!nand_preflight() || !profile(NPRO_ORDINARY)) return nd.reason;
    return ND_OK;
}
/* Dump/pull capture primitive: one page, request -> DMA slot -> staging.
 * Same admission gate, six request operands, single NF slot and shared
 * submit/poll as page_read; the R6 -> first-status path is that same code.
 * Nothing here is per byte or per access: no trace ring, 4KiB prefill, guard
 * sweep, A5 extent count, FF reduction, nested USB service or text.
 * DMA delivery is witnessed by a row-keyed word at each end of the 0x818 span
 * (both must be overwritten) plus one guard word on either side. Every result
 * is data: the record keeps what came back and the caller moves on. No retry,
 * recovery, reset or controller write other than the READ request.
 * chain[0]/chain[1] are the running main/meta file CRC states.
 * Linked into the existing .shell_stream code gap (bounded by link.ld), so
 * neither the low image nor the nearly full high code region grows. */
#define CAPTURE_CODE __attribute__((section(".shell_stream"),noinline))
typedef uint64_t __attribute__((may_alias)) slot_word;
#define SLOT_GUARD UINT64_C(0xc3c3c3c3c3c3c3c3)
#define SLOT_MARK UINT64_C(0x5aa5c33ca55a3cc3)
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
extern uint32_t nand_copy_crc2(const void *,void *,unsigned,uint32_t,uint32_t *);
extern uint32_t crc32_zero_words(uint32_t,unsigned);
#endif
static CAPTURE_CODE uint32_t copy_crc(const void *source,void *target,unsigned words,uint32_t crc,uint32_t *chain) {
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
    if (crc32_hardware()) return nand_copy_crc2(source,target,words,crc,chain);
#endif
    if (target!=source) memcpy(target,source,words*8);
    *chain=crc32_update(*chain,target,words*8);return crc32_update(crc,target,words*8);
}
/* A failed idle vector lookup owns the slot if it attempted R6 and lacks a
 * guarded terminal observation. Replace the evidence from the previous row. */
static __attribute__((cold,noinline)) void capture_quarantine(uint32_t row,unsigned code,const struct scout_poll *r) {
    record_begin(row);
    nd.stage=r->polls ? 730 : 726;
    nd.page.complete_polls=r->polls;
    if (r->polls>(unsigned)(code==ND_FAULT)) {
        nd.page.status=r->status;nd.measured|=NM_STATUS;
    }
    if (code==ND_FAULT) {
        nd.fault_address=r->polls ? 0x17800014 : 0x17800000;
        nd.fault_operation=r->polls ? 1 : 2;nd.fault_value=r->polls ? 0 : 0x40202200;
        nd.esr=probe_fault.esr;nd.far=probe_fault.far;nd.elr=probe_fault.elr;
    }
    ns.submit=1;nd.retired=0;nd.reason=code;
    nand_fail(code);
}
/* Pull frames carry one CRC over every [record16][main2048][meta24]; record
 * points at that wire copy. The page bytes were folded into data_crc a moment
 * ago, so do not load them again: a CRC state is linear,
 * state(s,D) = state(s,zeros) ^ state(0,D), which for the zlib-finalised
 * crc(D) gives state(s,D) = zeros(s ^ ~0) ^ crc(D) ^ ~0. */
uint32_t nand_frame_crc(uint32_t frame,const void *record,uint32_t data_crc) {
    frame=crc32_update(frame,record,sizeof(struct nand_record));
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
    if (crc32_hardware()) return crc32_zero_words(frame^UINT32_MAX,NAND_SPAN/8)^data_crc^UINT32_MAX;
#endif
    (void)data_crc; /* table-CRC builds simply read the page again */
    return crc32_update(frame,(const uint8_t *)record+sizeof(struct nand_record),NAND_SPAN);
}
/* Returns the CRC-32 of the 2,072 bytes stored to main+meta, placeholders included. */
CAPTURE_CODE uint32_t nand_capture(uint32_t row,uint8_t *main,uint8_t *meta,uint32_t *chain,struct nand_record *record) {
    volatile slot_word *slot=(volatile slot_word *)(void *)nand_arena;
    const uint64_t mark=SLOT_MARK^row^((uint64_t)row<<32);
    struct scout_poll result={0};
    uint32_t value,hz=nd.clock_hz,crc=0;
    unsigned code=ND_POISON,flags=0,waits=0;
    /* The managed-domain bound and the ordinary owner/profile are rechecked
     * at the only place a row reaches the controller. A refusal touches
     * neither the NF slot nor the retained diagnostics. */
    if (row>=NAND_MANAGED_PAGES) { code=ND_RANGE;goto emit; }
    if (ns.owner!=SO_ORDINARY || sc.owner!=SO_ORDINARY || nd.raw_attempt || nd.profile!=NPRO_ORDINARY) goto emit;
    /* A dump owns the live progress fields. A completed idle FTL lookup
     * reports through its own record and preserves the last ordinary read. */
    const unsigned publish=nd.active;
    if (!publish && nd.quarantined && !nd.retired) { code=ND_BUSY;goto emit; }
    if (publish) { nd.page.row=row;nd.stage=710; }
    probe_reset();
    uint32_t start=0;
    for (;;) {
        code=ND_FAULT;if (probe_load32(0x17800120,&value)) goto done;
        code=ND_ONES;if (value==UINT32_MAX) goto done;
        if ((value&255)!=1) break;
        /* Not admitted at once (never seen live): same 5s/100000 bound as before. */
        code=ND_TIMEOUT;
        if (!waits++) start=nand_io_clock();
        else if (waits>=100000 || nand_io_clock()-start>=5*hz) goto done;
    }
    /* Arm the witness only once the controller admits a request, so a late
     * transfer from an earlier timed-out page cannot stand in for this one. */
    slot[7]=slot[267]=SLOT_GUARD;slot[8]=mark;slot[266]=~mark; /* +38/+858 guards, +40/+850 span ends */
    usb_barrier();
    const uint32_t values[]={2,0x04180400,row,NAND_DMA,0};
    code=ND_FAULT;
    for (unsigned i=0;i<5;++i) {
        if (publish) nd.stage=721+i;
        if (probe_store32(request_address[i],values[i])) goto done;
    }
    if (publish) nd.stage=726;
    ++nd.reads;
    code=scout_submit_poll(&result,nand_io_clock(),hz);
    usb_barrier();
    nd.poll_ticks+=result.ticks;
    if (result.status==UINT32_MAX && (code==ND_ECC || code==ND_COMMAND)) code=ND_ONES;
    unsigned guard=slot[7]==SLOT_GUARD && slot[267]==SLOT_GUARD;
    unsigned landed=slot[8]!=mark && slot[266]!=~mark;
    if (guard) flags|=NP_GUARD;
    if (landed && (code==ND_OK || code==ND_ECC || code==ND_COMMAND)) flags|=NP_OBSERVED;
    if (code==ND_OK) code=!landed ? ND_EXTENT : !guard ? ND_GUARD : ND_OK;
    if (!publish && !(guard && (flags&NP_OBSERVED))) capture_quarantine(row,code,&result);
done:
    if (publish) {
        nd.page.status=result.status;
        if (code==ND_FAULT) { nd.esr=probe_fault.esr;nd.far=probe_fault.far;nd.elr=probe_fault.elr; }
    }
emit:;
    const uint8_t *source=nand_arena+0x40,*spare=nand_arena+0x840;
    if ((flags & NP_OBSERVED) && !shell_patch_active() && nand_private_record(spare)) {
        flags &= ~NP_OBSERVED;
        code = ND_RANGE;
    }
    if (!(flags&NP_OBSERVED)) {
        /* Unobserved bytes are never array content: A5 placeholders, crc 0.
         * The file chains still cover exactly the bytes that are emitted. */
        memset(main,0xa5,2048);memset(meta,0xa5,24);source=main;spare=meta;
    }
    crc=copy_crc(source,main,256,UINT32_MAX,chain);
    crc=copy_crc(spare,meta,3,crc,chain+1)^UINT32_MAX;
    if (waits) flags|=NP_ADMIT_WAIT;
    if (!code) flags|=NP_VALID;
    record->row=row;record->status=result.status;record->crc=flags&NP_OBSERVED ? crc : 0;
    record->flags=(uint16_t)(flags|code<<NP_REASON_SHIFT);
    record->polls=(uint16_t)(result.polls>0xffff ? 0xffff : result.polls);
    return crc;
}
void nand_finish_read(void) { if (!nd.poison) nd.active=0; }
