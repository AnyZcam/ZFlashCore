/* Fixed identity/configuration sequences only; no generic NF write aperture,
 * array transfer, IRQ, clock cleanup, retry, rollback or WARM path. */
#include "nf_init.h"
#include "nand.h"
#include "probe.h"
#include "platform.h"
#include "shell.h"
#include "nvme_c.h"
#include "usb/cdc.h"
#include "usb/internal.h"
#include "perf.h"
#include <string.h>

volatile struct nf_diagnostics nf_diag;
static uint32_t clock_last, clock_now, clock_still, released_at, released;
static uint32_t deadline_seconds, boot_init_state, boot_init_generation;
static uint32_t configure_used, cfg_cursor, requested_op, report_armed;
#ifdef PAYLOAD_MILESTONE_N
static unsigned booting;
/* Before USB enumeration the milestone prefix has already started CNTPCT. */
static uint32_t nf_clock(void) {
    if (booting) return platform_ticks() / (PAYLOAD_COUNTER_HZ / 1000u);
    return perf_clock();
}
#else
#define booting 0
#define nf_clock perf_clock
#endif
static const struct { uint32_t stage, address, value; } stores[] = {
    {NF_S1,0x0d1520ac,0x00800000}, {NF_S2,0x0d1520ac,0x00020000},
    {NF_S3,0x17a0032c,1}, {NF_S5,0x17a00300,0}, {NF_S6,0x17a00300,0},
    {NF_S7,0x17a00300,0}, {NF_S9,0x17a00300,1}, {NF_S10,0x17a00300,3},
    {NF_S11,0x17a00300,7}
};
static const uint32_t latch_address[] = {
    0x17800808,0x1780080c,0x17800424,0x17800818,
    0x17800428,0x17800814,0x1780081c,0x17801008
};
/* Packed stage|rmw_mode<<10, 0x17800000+off, literal-or-bits. Every RMW reads afresh. */
static const uint32_t cfg_keep[] = { 0, UINT32_MAX, ~1u, ~2u, ~0x700u };
#define CFG_S(st, ad, km, val) { (uint16_t)((st) | ((km) << 10)), (uint16_t)((ad) - 0x17800000u), (val) }
static const struct { uint16_t stage_km, off; uint32_t value; } cfg_stores[] = {
    CFG_S(201,0x17800410,1,1), CFG_S(202,0x1780043c,2,0),
    CFG_S(203,0x1780043c,3,0), CFG_S(204,0x1780043c,1,1),
    CFG_S(205,0x1780043c,1,2), CFG_S(206,0x17800114,0,0),
    CFG_S(207,0x17800114,1,0x80000000), CFG_S(208,0x17800130,0,0xff),
    CFG_S(209,0x17800154,0,0xff), CFG_S(210,0x17800440,0,0x1001f),
    CFG_S(211,0x1780042c,2,1), CFG_S(212,0x1780042c,4,0x400),
    CFG_S(213,0x1780100c,0,0xffff0002), CFG_S(214,0x17801010,0,0x800),
    CFG_S(301,0x17800004,0,1), CFG_S(302,0x17800008,0,3),
    CFG_S(303,0x1780000c,0,0), CFG_S(304,0x17800000,0,0x40000100),
    CFG_S(401,0x17801034,0,0x00030707), CFG_S(402,0x17801008,0,0),
    CFG_S(403,0x17801014,0,0x01020a03), CFG_S(404,0x17801018,0,0x0b020203),
    CFG_S(405,0x1780101c,0,0x02020101), CFG_S(406,0x17801020,0,0x00050205),
    CFG_S(407,0x17801024,0,0x072e060a), CFG_S(408,0x17801028,0,0x0a0c0505),
    CFG_S(409,0x1780102c,0,0x005b0202), CFG_S(410,0x17802080,0,0x20),
    CFG_S(411,0x17802084,0,0), CFG_S(412,0x17802000,0,2),
    CFG_S(413,0x17802004,0,0x00100004), CFG_S(414,0x17802008,0,0x00280001),
    CFG_S(415,0x1780200c,0,0x00800000), CFG_S(416,0x17802010,0,0),
    CFG_S(417,0x17801034,0,0x01030300), CFG_S(418,0x17801030,0,0x400),
    CFG_S(419,0x17801034,0,0x03030300),
    CFG_S(501,0x17800004,0,0), CFG_S(502,0x17800008,0,0),
    CFG_S(503,0x1780000c,0,0), CFG_S(504,0x17800000,0,0x40001100)
};
static unsigned cfg_stage(unsigned i) { return cfg_stores[i].stage_km & 0x3ffu; }
static unsigned cfg_km(unsigned i) { return cfg_stores[i].stage_km >> 10; }
static uint32_t cfg_addr(unsigned i) { return 0x17800000u + cfg_stores[i].off; }
static const struct { uint32_t row,data,transfer0,transfer1,command; } requests[] = {
    {1,3,0,0,0x40000100}, {0,0,0,0,0x40001100}
};
static unsigned config_read_allowed(unsigned stage,uint32_t address) {
    if (stage>=NF_CFG_LATCH && stage<NF_CFG_LATCH+8) return address==latch_address[stage-NF_CFG_LATCH];
    if (stage==NF_CFG_300) return address==0x17a00300;
    if (stage==NF_CFG_304) return address==0x17a00304;
    if (stage==NF_CFG_READY) return address==0x17800118;
    if (stage==NF_B_FEATURE4 || stage==NF_B_FEATURE5) return address==0x17800814;
    if (stage==NF_D_ADMIT || stage==NF_F_ADMIT) return address==0x17800120;
    if (stage==NF_D_COMPLETE || stage==NF_F_COMPLETE) return address==0x17800014;
    if (stage==NF_E_READBACK || stage==NF_E_WAIT) return address==0x17801034;
    return cfg_cursor<41 && cfg_km(cfg_cursor) &&
        cfg_stage(cfg_cursor)==stage && cfg_addr(cfg_cursor)==address;
}
static unsigned config_store_allowed(unsigned stage,uint32_t address,uint32_t value) {
    if (cfg_cursor>=41 || cfg_stage(cfg_cursor)!=stage || cfg_addr(cfg_cursor)!=address) return 0;
    uint32_t expected=cfg_stores[cfg_cursor].value;
    unsigned km=cfg_km(cfg_cursor);
    if (km) {
        if (!nf_diag.count) return 0;
        const volatile struct nf_sample *s=&nf_diag.sample[nf_diag.count-1];
        if (s->stage!=stage || s->address!=address || s->operation!=NF_READ || s->outcome!=NF_SAMPLE_OBSERVED) return 0;
        expected|=s->value&cfg_keep[km];
    }
    if (value!=expected) return 0;
    ++cfg_cursor; return 1;
}
static unsigned fail(unsigned reason) {
    if (nf_diag.state!=NF_POISONED) { nf_diag.state=NF_POISONED; nf_diag.reason=reason; }
    if (nf_diag.operation==NF_OP_INIT) nf_diag.init_state=boot_init_state=NF_POISONED;
    return nf_diag.reason;
}
void nf_init_session_lost(void) {
    if (report_armed && (nf_diag.state==NF_RUNNING || nf_diag.state==NF_OBSERVED || nf_diag.state==NF_CONFIGURED))
        (void)fail(NF_SESSION);
}
static unsigned session(void) {
    if (nf_diag.state!=NF_RUNNING) return 0;
    if (booting) return 1;
    if (!cdc_connected() || nf_diag.generation!=cdc_generation() || usb_diag.failure ||
        !usb.configuration || nf_diag.tick_hz!=(usb.speed ? 8000u : 1000u)) {
        (void)fail(NF_SESSION); return 0;
    }
    return 1;
}
/* Shell requests service USB transport without recursing into the parser. */
static unsigned service(unsigned spin) {
    if (!session()) return 0;
    if (booting) {
        if (spin) platform_delay_us(200);
    } else {
        shell_storage_poll();
        if (spin) {
#ifdef USB_HOST_TEST
            nf_test_spin(100);
#else
            platform_delay_us(100);
#endif
            (void)usb_tick(100); shell_tick(100);
        }
        if (!session()) return 0;
    }
    uint32_t now=nf_clock(), delta=now-clock_last;
    if (delta>=0x2000) { (void)fail(NF_CLOCK); return 0; }
    clock_last=now; clock_now+=delta;
    if (delta) clock_still=0; else if (spin && ++clock_still>=100) {
        (void)fail(NF_CLOCK); return 0;
    }
    if (released) {
        nf_diag.elapsed=clock_now-released_at;
        if (nf_diag.elapsed>=deadline_seconds*nf_diag.tick_hz) { (void)fail(NF_TIMEOUT); return 0; }
    }
    return 1;
}
static unsigned access(unsigned stage,uint32_t address,uint32_t *value,unsigned op) {
    nf_diag.stage=stage;
    if (!session()) return 0;
    if (!probe_ready || probe_fault.active || probe_context_ready()) { (void)fail(NF_CONTEXT); return 0; }
    if (nf_diag.count>=NF_SAMPLE_MAX) { (void)fail(NF_ORDER); return 0; }
    if (op==NF_STORE) {
        unsigned allowed;
        if (nf_diag.operation==NF_OP_CONFIGURE) allowed=config_store_allowed(stage,address,*value);
        else {
            unsigned n=nf_diag.store_attempts;
            allowed=n<sizeof stores/sizeof stores[0] && stores[n].stage==stage &&
                stores[n].address==address && stores[n].value==*value;
        }
        if (!allowed) { (void)fail(NF_ORDER); return 0; }
        ++nf_diag.store_attempts;
    } else if (op!=NF_READ || (nf_diag.operation==NF_OP_CONFIGURE ? !config_read_allowed(stage,address) : probe_check(address,4,0))) {
        (void)fail(NF_ORDER); return 0;
    }
    volatile struct nf_sample *s=&nf_diag.sample[nf_diag.count++];
    s->stage=(uint16_t)stage; s->address=address; s->value=op==NF_STORE ? *value : 0; s->operation=(uint8_t)op; s->outcome=0;
    probe_reset();
    int fault=op==NF_STORE ? probe_store32(address,*value) : probe_load32(address,value);
    if (fault) {
        s->outcome=NF_SAMPLE_FAULT;
        nf_diag.fault_stage=stage; nf_diag.fault_address=address;
        nf_diag.fault_value=s->value; nf_diag.fault_operation=op;
        nf_diag.esr=probe_fault.esr; nf_diag.far=probe_fault.far; nf_diag.elr=probe_fault.elr;
        (void)fail(NF_FAULT); return 0;
    }
    s->value=*value; s->outcome=op==NF_STORE ? NF_SAMPLE_ISSUED : NF_SAMPLE_OBSERVED;
    if (op==NF_STORE) ++nf_diag.issued;
    /* Publish returning poll observations before servicing USB: session/clock
     * loss there must not leave summary words behind the retained samples. */
    if (stage==NF_D_ADMIT) nf_diag.admission[0]=*value;
    else if (stage==NF_F_ADMIT) nf_diag.admission[1]=*value;
    else if (stage==NF_D_COMPLETE) nf_diag.completion[0]=*value;
    else if (stage==NF_F_COMPLETE) nf_diag.completion[1]=*value;
    else if (stage==NF_E_WAIT) nf_diag.phy_last=*value;
    /* The deadline begins immediately after the returning S11 store. */
    if (stage==NF_S11) {
        uint32_t now=nf_clock(), delta=now-clock_last;
        if (delta>=0x2000) { (void)fail(NF_CLOCK); return 0; }
        clock_last=now; clock_now+=delta; released=1; released_at=clock_now;
    }
    return service(0);
}
static unsigned read_at(unsigned stage,uint32_t address,uint32_t *value) {
    return access(stage,address,value,NF_READ);
}
static unsigned store_at(unsigned n) {
    uint32_t value=stores[n].value;
    return access(stores[n].stage,stores[n].address,&value,NF_STORE);
}
static unsigned exact(unsigned stage,uint32_t address,uint32_t expected,unsigned reason) {
    uint32_t value;
    if (!read_at(stage,address,&value)) return 0;
    if (value!=expected) { (void)fail(value==UINT32_MAX ? NF_ONES : reason); return 0; }
    return 1;
}
/* Require 500 slices and 100ms plus one tick so a partial first tick cannot
 * shorten the hold. Boot uses 200us slices on the calibrated platform timer. */
static unsigned hold(unsigned reset_hold) {
    uint32_t start=clock_now;
    for (unsigned n=0;n<1000;++n) {
        if (reset_hold) ++nf_diag.hold_slices; else ++nf_diag.wait_slices;
        if (!service(1)) return 0;
        if (n>=499 && clock_now-start>=nf_diag.tick_hz/10+1) return 1;
    }
    (void)fail(NF_CLOCK); return 0;
}
static unsigned plausible(const uint32_t *w) {
    for (unsigned i=0;i<8;++i) if (w[i]==UINT32_MAX) return 0;
    uint32_t id0=w[0]&255, id1=(w[0]>>16)&255, ppb=w[2]&65535, page=w[4]&65535;
    uint32_t a=(w[2]>>20)&15;
    return id0 && id0!=255 && id1 && id1!=255 &&
        (ppb==32 || ppb==64 || ppb==128 || ppb==256) &&
        (page==512 || page==2048 || page==4096 || page==8192) && (w[4]>>16) &&
        a && w[3] && (uint64_t)a*w[3]<=65535;
}
static unsigned admission(unsigned idle) {
    if (!idle || shell_diag.io_active || !nvme_dma_retired() || cdc_rx_blocked() ||
        cdc_lease_diag.held_mask || cdc_lease_diag.quarantine_mask || (!booting && !cdc_connected())) return NF_BUSY;
    if (!probe_ready || probe_fault.active || probe_context_ready()) return NF_CONTEXT;
    return NF_OK;
}
static void record_header(unsigned operation) {
    nf_diag.magic=0x3044464e; nf_diag.bytes=sizeof nf_diag;
    nf_diag.operation=operation; nf_diag.init_state=boot_init_state; nf_diag.init_generation=boot_init_generation;
}
static void begin(unsigned operation) {
    memset((void *)&nf_diag,0,sizeof nf_diag);
    record_header(operation); nf_diag.state=NF_RUNNING;
    nf_diag.generation=cdc_generation(); nf_diag.tick_hz=!booting && usb.speed ? 8000 : 1000;
    released_at=clock_now=clock_still=0; clock_last=nf_clock(); report_armed=!booting;
    released=operation==NF_OP_CONFIGURE; deadline_seconds=released ? 10 : 5;
}
unsigned nf_init_run(unsigned idle) {
    requested_op=NF_OP_INIT; report_armed=0;
    if (nand_scout_owned()) return NF_SPENT;
    if (boot_init_state!=NF_UNUSED) return NF_SPENT;
    unsigned r=admission(idle); if (r) return r;
    /* Consume before the first preflight read. A refused/failed admitted attempt
     * cannot become eligible by reconnecting or reinitializing the shell. */
    boot_init_state=NF_RUNNING; boot_init_generation=cdc_generation(); begin(NF_OP_INIT);
    if (!exact(NF_P1,0x17a00300,0,NF_PREFLIGHT) || !exact(NF_P2,0x17a00304,0,NF_PREFLIGHT)) return nf_diag.reason;
    /* Prove a progressing clock before any store. No NF reads in this gate. */
    while (!clock_now) if (!service(1)) return nf_diag.reason;
    if (!store_at(0) || !store_at(1) || !store_at(2) ||
        !exact(NF_S4,0x17a00300,0,NF_MISMATCH)) return nf_diag.reason;
    for (unsigned n=3;n<9;++n) {
        if (n==6) {
            nf_diag.stage=NF_S8;
            volatile struct nf_sample *s=&nf_diag.sample[nf_diag.count++];
            s->stage=NF_S8; s->address=0; s->operation=NF_HOLD; s->outcome=0; s->value=0;
            if (!hold(1)) return nf_diag.reason;
            s->value=nf_diag.hold_slices; s->outcome=NF_SAMPLE_OBSERVED;
        }
        unsigned check=n<6 ? NF_V5+n-3 : NF_V9+n-6;
        if (!store_at(n) || !exact(check,0x17a00300,stores[n].value,NF_MISMATCH)) return nf_diag.reason;
    }
    if (!exact(NF_T1,0x17a00300,7,NF_MISMATCH)) return nf_diag.reason;
    uint32_t ready=0, exs=0, words[2][8];
    while (nf_diag.polls<50) {
        ++nf_diag.polls;
        if (!read_at(NF_T2,0x17800118,&ready)) return nf_diag.reason;
        if (ready==UINT32_MAX) return fail(NF_ONES);
        if (ready&0x200) break;
        if (nf_diag.polls==50) return fail(NF_TIMEOUT);
        if (!hold(0)) return nf_diag.reason;
    }
    if (!read_at(NF_T3,0x17a00304,&exs)) return nf_diag.reason;
    if (exs==UINT32_MAX || (exs&1)) return fail(exs==UINT32_MAX ? NF_ONES : NF_MISMATCH);
    for (unsigned pass=0;pass<2;++pass)
        for (unsigned i=0;i<8;++i)
            if (!read_at((pass ? NF_T5 : NF_T4)+i,latch_address[i],&words[pass][i])) return nf_diag.reason;
    if (!exact(NF_FINAL_READY,0x17800118,ready,NF_CHANGED) ||
        !exact(NF_FINAL_300,0x17a00300,7,NF_CHANGED) ||
        !exact(NF_FINAL_304,0x17a00304,exs,NF_CHANGED)) return nf_diag.reason;
    for (unsigned i=0;i<8;++i) if (words[0][i]!=words[1][i]) return fail(NF_CHANGED);
    if (!plausible(words[0])) return fail(NF_GEOMETRY);
    nf_diag.init_state=boot_init_state=NF_OBSERVED;
    nf_diag.stage=NF_DONE; nf_diag.state=NF_OBSERVED; return NF_OK;
}

static unsigned config_step(unsigned index) {
    if (index!=cfg_cursor || index>=41) { (void)fail(NF_ORDER); return 0; }
    uint32_t value=cfg_stores[index].value, previous, addr=cfg_addr(index);
    unsigned st=cfg_stage(index), km=cfg_km(index);
    if (km) {
        if (!read_at(st,addr,&previous)) return 0;
        if (previous==UINT32_MAX) { (void)fail(NF_ONES); return 0; }
        value|=previous&cfg_keep[km];
    }
    return access(st,addr,&value,NF_STORE);
}
static unsigned wait_for(unsigned which) {
    static const uint32_t stages[]={NF_D_ADMIT,NF_D_COMPLETE,NF_E_WAIT,NF_F_ADMIT,NF_F_COMPLETE};
    uint32_t start=clock_now, address=which==NF_WAIT_PHY ? 0x17801034 :
        (which==NF_WAIT_D_ADMIT || which==NF_WAIT_F_ADMIT) ? 0x17800120 : 0x17800014;
    for (unsigned n=0;n<50;++n) {
        uint32_t value; ++nf_diag.polls; ++nf_diag.wait_polls[which];
        if (!read_at(stages[which],address,&value)) return 0;
        /* Error has priority over success, including both-set/all-ones. */
        if ((which==NF_WAIT_D_COMPLETE || which==NF_WAIT_F_COMPLETE) && (value&0x4000)) {
            (void)fail(NF_COMMAND_FAILED); return 0;
        }
        if (value==UINT32_MAX) { (void)fail(NF_ONES); return 0; }
        if (clock_now-start>=5*nf_diag.tick_hz) { (void)fail(NF_TIMEOUT); return 0; }
        unsigned done=which==NF_WAIT_PHY ? !(value&0x02000000) :
            (which==NF_WAIT_D_ADMIT || which==NF_WAIT_F_ADMIT) ? (value&255)!=1 : (value&0x8000)!=0;
        /* Late PHY clear is success here; intentionally not stock's -1 quirk. */
        if (done) return 1;
        if (n==49) { (void)fail(NF_TIMEOUT); return 0; }
        if (!hold(0)) return 0;
    }
    return 0;
}
static unsigned command_request(unsigned command) {
    if (command>1 || requests[command].transfer0 || requests[command].transfer1) { (void)fail(NF_ORDER); return 0; }
    nf_diag.transfer0=requests[command].transfer0; nf_diag.transfer1=requests[command].transfer1;
    unsigned at=command ? 37 : 14;
    if (cfg_stores[at].value!=requests[command].row || cfg_stores[at+1].value!=requests[command].data ||
        cfg_stores[at+2].value || cfg_stores[at+3].value!=requests[command].command) { (void)fail(NF_ORDER); return 0; }
    if (!wait_for(command ? NF_WAIT_F_ADMIT : NF_WAIT_D_ADMIT)) return 0;
    for (unsigned i=0;i<4;++i) if (!config_step(at+i)) return 0;
    return wait_for(command ? NF_WAIT_F_COMPLETE : NF_WAIT_D_COMPLETE);
}
unsigned nf_configure_run(unsigned idle) {
    requested_op=NF_OP_CONFIGURE; report_armed=0;
    if (nand_scout_owned()) return NF_SPENT;
    if (configure_used) return NF_SPENT;
    if (boot_init_state!=NF_OBSERVED || nf_diag.operation!=NF_OP_INIT || nf_diag.state!=NF_OBSERVED) return NF_NEED_INIT;
    unsigned r=admission(idle); if (r) return r;
    configure_used=1; cfg_cursor=0; begin(NF_OP_CONFIGURE);
    uint32_t value, words[8];
    if (!exact(NF_CFG_300,0x17a00300,7,NF_PREFLIGHT) || !read_at(NF_CFG_304,0x17a00304,&value)) return nf_diag.reason;
    if (value==UINT32_MAX || (value&1)) return fail(value==UINT32_MAX ? NF_ONES : NF_PREFLIGHT);
    if (!read_at(NF_CFG_READY,0x17800118,&value)) return nf_diag.reason;
    if (value==UINT32_MAX || !(value&0x200)) return fail(value==UINT32_MAX ? NF_ONES : NF_PREFLIGHT);
    while (!clock_now) if (!service(1)) return nf_diag.reason;
    for (unsigned i=0;i<8;++i) if (!read_at(NF_CFG_LATCH+i,latch_address[i],&words[i])) return nf_diag.reason;
    if (!plausible(words)) return fail(NF_GEOMETRY);
    /* Class bits01 enable both independent feature tests. The supplied live
     * capture predicts BOTH B04/B05; only these fresh reads select the path. */
    nf_diag.class_boolean=(words[1]>>30)!=1; nf_diag.completed=NF_DONE_LATCH;
    for (unsigned n=0;n<14;++n) {
        if (n==3 || n==4) {
            unsigned take=0;
            if (!nf_diag.class_boolean) {
                if (!read_at(n==3 ? NF_B_FEATURE4 : NF_B_FEATURE5,0x17800814,&value)) return nf_diag.reason;
                if (value==UINT32_MAX) return fail(NF_ONES);
                take=(value&(1u<<(n==3 ? 17 : 16)))!=0;
            }
            if (!take) { if (cfg_cursor!=n) return fail(NF_ORDER); ++cfg_cursor; continue; }
            nf_diag.b_taken|=1u<<(n-3);
        }
        if (!config_step(n)) return nf_diag.reason;
    }
    nf_diag.completed|=NF_DONE_B;
    /* C01-C04 are deliberately absent: retain clocks throughout. */
    if (!command_request(0)) return nf_diag.reason;
    nf_diag.completed|=NF_DONE_D;
    for (unsigned n=18;n<37;++n) {
        if (!config_step(n)) return nf_diag.reason;
        if (n==18 && !read_at(NF_E_READBACK,0x17801034,&value)) return nf_diag.reason;
    }
    if (!wait_for(NF_WAIT_PHY)) return nf_diag.reason;
    nf_diag.completed|=NF_DONE_E;
    if (!command_request(1)) return nf_diag.reason;
    nf_diag.completed|=NF_DONE_F;
    nf_diag.stage=NF_CFG_DONE; nf_diag.state=NF_CONFIGURED; return NF_OK;
}

#ifdef PAYLOAD_MILESTONE_N
void nf_boot_configure(void) {
    booting=1;
    unsigned result=nf_init_run(1);
    if (result==NF_OK) result=nf_configure_run(1);
    /* Admission can refuse before the first access or diagnostic record. */
    if (!nf_diag.magic) record_header(NF_OP_INIT);
    nf_diag.reason=result;
    booting=0;
}
#endif

unsigned nf_read_ready(void) {
    return configure_used && boot_init_state==NF_OBSERVED && nf_diag.operation==NF_OP_CONFIGURE &&
        nf_diag.state==NF_CONFIGURED && nf_diag.completed==31 && nf_diag.init_state==NF_OBSERVED;
}

struct output { char *p; unsigned n, cap; };
static void text(struct output *o,const char *s) { while (*s) { if (o->n<o->cap) o->p[o->n++]=*s; ++s; } }
static void number(struct output *o,uint64_t n,unsigned digits) {
    char b[24]; unsigned count=0, base=digits ? 16 : 10;
    do { b[count++]="0123456789abcdef"[n%base]; n/=base; } while (n || count<digits);
    while (count) { char s[2]={b[--count],0}; text(o,s); }
}
static __attribute__((noinline)) void field(struct output *o,const char *s,uint64_t n,unsigned digits) { text(o,s); number(o,n,digits); }
static __attribute__((noinline)) void fd(struct output *o,const char *s,uint64_t n) { field(o,s,n,0); }
static __attribute__((noinline)) void fx(struct output *o,const char *s,uint64_t n) { field(o,s,n,8); }
unsigned nf_init_line(unsigned row,unsigned result,char *buffer,unsigned capacity) {
    struct output o={buffer,0,capacity};
    if (!row) {
        text(&o,requested_op==NF_OP_CONFIGURE ? "NF CONFIGURE result=" : "NF INIT result=");
        text(&o,result==NF_OK ? (requested_op==NF_OP_CONFIGURE ? "configured" : "observed") : nf_diag.state==NF_POISONED ? "poisoned" : "refused");
        fd(&o," code=",result); fd(&o," state=",nf_diag.state); fd(&o," reason=",nf_diag.reason);
        fd(&o," stage=",nf_diag.stage); fd(&o," issued=",nf_diag.issued);
        fd(&o," attempts=",nf_diag.store_attempts); fd(&o," polls=",nf_diag.polls);
        fd(&o," samples=",nf_diag.count); fd(&o," hz=",nf_diag.tick_hz);
        fd(&o," elapsed=",nf_diag.elapsed); fd(&o," hold_slices=",nf_diag.hold_slices);
        fd(&o," wait_slices=",nf_diag.wait_slices); fd(&o," abi=",30);
        fd(&o," record_op=",nf_diag.operation); fd(&o," init_state=",nf_diag.init_state);
        fd(&o," init_generation=",nf_diag.init_generation); text(&o,"\r\n");
    } else if (row<=nf_diag.count) {
        const volatile struct nf_sample *s=&nf_diag.sample[row-1];
        fd(&o,"NF SAMPLE i=",row-1); fd(&o," stage=",s->stage);
        text(&o," op="); text(&o,s->operation==NF_STORE ? "W" : s->operation==NF_READ ? "R" : "H");
        fx(&o," addr=0x",s->address); fx(&o," value=0x",s->value);
        text(&o," outcome="); text(&o,s->outcome&NF_SAMPLE_FAULT ? "fault" :
            s->outcome&NF_SAMPLE_ISSUED ? "issued" : s->outcome&NF_SAMPLE_OBSERVED ? "observed" : "incomplete");
        text(&o,"\r\n");
    } else if (row==nf_diag.count+1) {
        fd(&o,"NF FAULT stage=",nf_diag.fault_stage); fd(&o," op=",nf_diag.fault_operation);
        fx(&o," addr=0x",nf_diag.fault_address); fx(&o," value=0x",nf_diag.fault_value);
        field(&o," ESR=0x",nf_diag.esr,16); field(&o," FAR=0x",nf_diag.far,16); field(&o," ELR=0x",nf_diag.elr,16);
        text(&o,"\r\n");
    } else if (row==nf_diag.count+2 && nf_diag.operation==NF_OP_CONFIGURE) {
        fd(&o,"NF CFG completed=",nf_diag.completed); fd(&o," class_boolean=",nf_diag.class_boolean);
        fd(&o," b_taken=",nf_diag.b_taken);
        const char *labels[]={" D_admit_polls="," D_complete_polls="," phy_polls="," F_admit_polls="," F_complete_polls="};
        for (unsigned i=0;i<NF_WAIT_COUNT;++i) fd(&o,labels[i],nf_diag.wait_polls[i]);
        fx(&o," D_admit=0x",nf_diag.admission[0]); fx(&o," D_complete=0x",nf_diag.completion[0]);
        fx(&o," phy=0x",nf_diag.phy_last); fx(&o," F_admit=0x",nf_diag.admission[1]);
        fx(&o," F_complete=0x",nf_diag.completion[1]);
        fx(&o," transfer0=0x",nf_diag.transfer0); fx(&o," transfer1=0x",nf_diag.transfer1); text(&o,"\r\n");
    } else if (row==nf_diag.count+2+(nf_diag.operation==NF_OP_CONFIGURE)) text(&o,"NF END identity=unidentified single_shot=1\r\n");
    return o.n;
}
#ifdef USB_HOST_TEST
void nf_test_cold_boot(void) {
    memset((void *)&nf_diag,0,sizeof nf_diag); boot_init_state=boot_init_generation=configure_used=report_armed=0;
}
#endif
