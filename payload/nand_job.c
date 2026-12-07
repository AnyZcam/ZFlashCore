#include "whiteboard.h"
/* Serial NF -> one DMA slot -> card staging, or straight into a CDC slot.
 * Capture runs as a batch loop inside one step: no per-page state machine
 * visit, text line or host RPC. See out/DESIGN.md for the NAND44 schema. */
#include "nand_private.h"
#include "shell.h"
#include "nf_init.h"
#include "probe.h"
#include "blk_c.h"
#include "usb/internal.h"
#include "perf.h"
#include "crc32.h"
#include "diskio.h"
#include "scout.h"
#include "nand_scan.h"
#include "nand_ftl.h"
#include "client_dev.h"
#include "icache.h"
#include <string.h>
enum { J_IDLE,J_REPORT,J_HEADER,J_OPEN,J_SEEK,J_RUN,J_SEND,J_END,J_CLOSE,J_FOOTER,J_DONE,
       J_VERIFY_OPEN,J_VERIFY_READ,J_VERIFY_CLOSE };
enum { CARD=1,PULL=2,VERIFY=3,LPULL=4 };
_Static_assert(J_REPORT==NAND_REPORT_JOB && J_VERIFY_CLOSE<NAND_SCAN_JOB,"shared job-state values");
#define FRAME_MAGIC 0x3250444eu /* "NDP2": NDP1 header layout, NAND44 records */
#define RECORD_BYTES 2088u      /* 16-byte status record + main2048 + meta24 */
#define LPULL_RECORD_BYTES 2064u /* 16-byte status record + main2048 */
#define BATCH 16u               /* pages per 32KiB main write */
#define GROUP 64u               /* pages per metadata/status write */
#define FRAME_PAGES 7u          /* records per <=16KiB CDC slot */
_Static_assert(64+FRAME_PAGES*RECORD_BYTES<=CDC_STREAM_CHUNK && FRAME_PAGES<=BATCH && !(RECORD_BYTES&7),"pull frame bounds");
_Static_assert(64+FRAME_PAGES*LPULL_RECORD_BYTES<=CDC_STREAM_CHUNK && !(LPULL_RECORD_BYTES&7),"lpull frame bounds");
_Static_assert(BATCH*2048==0x8000 && GROUP*24==0x600 && GROUP*sizeof(struct nand_record)<=0x2000,"sink staging bounds");
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
extern uint32_t crc32_zero_words(uint32_t,unsigned);
#endif
#define JOB_C __attribute__((section(".ftl_code_c")))
#define JOB_ROC __attribute__((section(".ftl_ro_c")))
static JOB_ROC const char lp_h0[]="NAND44-LPULL logical schema; build=" NAND_BUILD_ID;
static JOB_ROC const char lp_h2a[]=" logical_pages=";
static JOB_ROC const char lp_h2b[]=" hdr_block=";
static JOB_ROC const char lp_h2c[]=" hdr_page=";
static JOB_ROC const char lp_h2d[]=" offsets=logical";
static JOB_ROC const char lp_h13[]="RECORD bytes=16 stride=2064 le=row:u32,status:u32,crc32:u32,flags:u16,polls:u16 crc=zlib-of-main2048";
static JOB_ROC const char lp_h14[]="FILES lpull-main.bin lpull-status.bin=header2048+records+footer512; sink=USB-CDC-NDP2";
static JOB_ROC const char lp_h15[]="FLAGS valid=1 guard=4 observed=8 admit_wait=40 unmapped=80 reason=flags8-15 unmapped_row=ffffffff unmapped_fill=00";
static JOB_ROC const char lp_unm[]=" unmapped=";
static const char *const files[]={"0:/nand-main.bin","0:/nand-meta24.bin","0:/nand-status.bin"};
struct out { char *p; unsigned n,cap; };
static __attribute__((noinline)) void text(struct out *o,const char *p) { while (*p) { if (o->n<o->cap) o->p[o->n]=*p; ++o->n; ++p; } }
static void num(struct out *o,uint64_t v,unsigned digits) {
    char b[24]; unsigned n=0,base=digits ? 16 : 10;
    do { b[n++]="0123456789abcdef"[v%base];v/=base; } while (v || n<digits);
    while (n) { char s[2]={b[--n],0};text(o,s); }
}
static __attribute__((noinline)) void field(struct out *o,const char *label,uint64_t v,unsigned digits) { text(o,label);num(o,v,digits); }
static __attribute__((noinline)) void fd(struct out *o,const char *label,uint64_t v) { field(o,label,v,0); }
static __attribute__((noinline)) void fx(struct out *o,const char *label,uint64_t v) { field(o,label,v,8); }
static void padded(struct out *o) { while (o->n<127) text(o," "); text(o,"\n"); }
static JOB_C __attribute__((noinline)) void lpull_header_line(struct out *o,unsigned i) {
    uint32_t info[3];nand_ftl_lpull_info(info);
    if (i==0) text(o,lp_h0);
    else if (i==2) {
        fd(o,"RANGE first=",nd.first);fd(o," count=",nd.count);
        fd(o,lp_h2a,info[0]);fd(o,lp_h2b,info[1]);fd(o,lp_h2c,info[2]);text(o,lp_h2d);
    } else if (i==13) text(o,lp_h13);
    else if (i==14) text(o,lp_h14);
    else text(o,lp_h15);
}
/* 2048-byte text prologue of the status stream: sixteen 128-byte lines. */
static void header(char *p) {
    for (unsigned i=0;i<16;++i) {
        struct out o={p+128*i,0,128};
        if (ns.mode==LPULL && (i==0 || i==2 || i>=13)) lpull_header_line(&o,i);
        else if (i==0) text(&o,"NAND44 fastdump schema; build=" NAND_BUILD_ID);
        else if (i==1) text(&o,"PROFILE ordinary-ECC mode-index=3 skip=ffff0002 main=2048 managed-meta=24 physical-spare=128 CE=0");
        else if (i==2) { fd(&o,"RANGE first=",nd.first);fd(&o," count=",nd.count);text(&o," block<=1023 page<=63 offsets=physical unrequested-prefix=INVALID"); }
        else if (i==3) { fd(&o,"SESSION generation=",nd.generation);fx(&o," nonce=",nd.nonce);fd(&o," job=",nd.job);fd(&o," hz=",nd.clock_hz); }
        else if (i<12) { fd(&o,"LATCH i=",i-4);fx(&o," value=",nd.latches[i-4]); }
        else if (i==12) text(&o,"DMA CPU=840250040 NF=80250040 span=818 single-inflight=1 witness=head8,tail8 guards=8,8");
        else if (i==13) text(&o,"RECORD bytes=16 le=row:u32,status:u32,crc32:u32,flags:u16,polls:u16 crc=zlib-of-main2048+meta24");
        else if (i==14) text(&o,"FILES nand-main.bin nand-meta24.bin nand-status.bin=header2048+records+footer512; card=CFexpress-FatFs");
        else text(&o,"FLAGS valid=1 guard=4 observed=8 admit_wait=40 reason=flags8-15 error_bytes=observed-or-a5 unobserved_crc=0");
        padded(&o);
    }
}
static void footer(char *p) {
    for (unsigned i=0;i<4;++i) {
        struct out o={p+128*i,0,128};
        if (!i) { fd(&o,"END first=",nd.first);fd(&o," requested=",nd.count);fd(&o," acquired=",nd.acquired);
            fd(&o," emitted=",nd.emitted);
            if (ns.mode==LPULL) fd(&o,lp_unm,ns.unmapped_pages);
            fd(&o," error=",nd.error);fd(&o," page_errors=",ns.page_errors);text(&o," verify=external"); }
        else if (i==1) { fx(&o,"CRC main=",ns.crc[0]^UINT32_MAX);fx(&o," meta=",ns.crc[1]^UINT32_MAX);fx(&o," status_prefix=",ns.crc[2]^UINT32_MAX); }
        else if (i==2) { fx(&o,"STOP row=",nd.page.row);fx(&o," status=",nd.page.status);fd(&o," stage=",nd.stage);
            fd(&o," reason=",nd.reason);fd(&o," poison=",nd.poison);fd(&o," NF_quarantine=",nd.quarantined); }
        else { fd(&o,"TICKS capture=",nd.source_ticks);fd(&o," poll=",nd.poll_ticks);
            fd(&o," USB=",nd.usb_ticks);fd(&o," card=",nd.card_ticks);fd(&o," hz=",nd.clock_hz); }
        padded(&o);
    }
}
static unsigned connected(void) { return cdc_connected() && cdc_generation()==ns.generation && !usb_diag.failure; }
static void job_clock(void) {
    uint32_t now=perf_clock();ns.ticks=ns.clock_last=now;nd.elapsed=now-ns.started;
}
static FRESULT io_end(FRESULT r,uint32_t begin) {
    uint32_t elapsed=perf_clock()-begin;
    uint32_t nested=nd.usb_ticks-ns.io_usb;
    if (nested<=elapsed) elapsed-=nested;
    if (ns.mode==VERIFY) nd.hash_ticks+=elapsed;
    else nd.card_ticks+=elapsed;
    shell_diag.io_last=elapsed; shell_diag.io_result=r;
    shell_diag.io_active=ns.io_active=0; job_clock();return r;
}
#define IO(expr) (shell_diag.io_active=ns.io_active=1,io_end((expr),ns.age))
static void io_begin(void) { ns.age=perf_clock();ns.io_usb=nd.usb_ticks; }
unsigned nand_storage_writes_allowed(void) { return whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE && !nand_scout_owned() && ns.allow_writes && ns.mode==CARD && !nd.sink_quarantined; }
unsigned nand_storage_blocked(void) { return whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE && nd.magic==0x3152444e && nd.sink_quarantined; }
unsigned nand_active(void) { return ns.job_state!=J_IDLE; }
static void sink_error(unsigned error) {
    if (!nd.error) nd.error=error;
    ns.code=error;ns.failed=1;nand_fail(error);
    if (!blk_dma_retired() || !nand_context()) nd.sink_quarantined=1;
    ns.close_file=0;ns.job_state=nd.sink_quarantined ? J_DONE : J_CLOSE;
}
void nand_cancel_job(void) {
    if (ns.job_state==NAND_SCAN_JOB) return;
    if (!ns.job_state) return;
    if (nand_scout_owned() || ns.scout_reply) {
        if (nand_scout_owned()) scout_session_lost();
        ns.job_state=0;ns.scout_reply=0;return;
    }
    nand_session_lost(); if (!nd.error) nd.error=ND_SESSION;ns.failed=1;
    /* A completed CPU return is not sufficient to recycle an NVMe reader. */
    if (ns.open_mask && (!blk_dma_retired() || !nand_context())) nd.sink_quarantined=1;
    if (!nd.sink_quarantined && ns.mode!=PULL && ns.mode!=LPULL) {
        for (unsigned i=0;i<3;++i) if (ns.open_mask&(1u<<i)) {
            io_begin(); FRESULT r=IO(f_close(&ns.file[i]));
            if (r) { nd.error=ND_IO;nd.sink_quarantined=1;break; }
            ns.open_mask&=~(1u<<i);
        }
    }
    ns.allow_writes=0;ns.lease_live=0;ns.job_state=J_IDLE;nd.active=0;
}
static unsigned write_file(unsigned i,const void *p,unsigned count) {
    UINT done=0;
    if (!nand_context() || !blk_dma_retired()) { sink_error(ND_CONTEXT);return 0; }
    io_begin();FRESULT r=IO(f_write(&ns.file[i],p,count,&done));
    ns.bytes[i]+=done;nd.file_bytes[i]=ns.bytes[i];
    if (!connected()) { nand_cancel_job();return 0; }
    if (r || done!=count) { sink_error(r ? ND_IO : ND_SHORT);return 0; }
    return 1;
}
static void put32(uint8_t *p,uint32_t v) { for (unsigned i=0;i<4;++i) p[i]=(uint8_t)(v>>(8*i)); }
static JOB_C __attribute__((noinline)) uint32_t lpull_batch(uint8_t *dst,uint32_t first,unsigned count) {
    uint32_t payload_crc=UINT32_MAX;
    for (unsigned i=0;i<count;++i) {
        uint8_t *q=dst+i*LPULL_RECORD_BYTES;
        uint32_t data=nand_ftl_lpull_page(first+i,q+16,&ns.crc[0],nd_rec+i);
        if (nd_rec[i].flags&NP_UNMAPPED) ++ns.unmapped_pages;
        else if (!(nd_rec[i].flags&NP_VALID)) ++ns.page_errors;
        memcpy(q,nd_rec+i,sizeof(struct nand_record));
        payload_crc=crc32_update(payload_crc,q,sizeof(struct nand_record));
#if defined(__aarch64__) && !defined(USB_HOST_TEST)
        if (crc32_hardware()) { payload_crc=crc32_zero_words(payload_crc^UINT32_MAX,256)^data^UINT32_MAX;continue; }
#endif
        (void)data;
        payload_crc=crc32_update(payload_crc,q+sizeof(struct nand_record),2048);
    }
    return payload_crc;
}
/* type 1 header, 2 the staged batch (count records), 3 footer. */
static unsigned frame(unsigned type,unsigned count) {
    uint32_t generation=cdc_generation(),job=nd.job,nonce=nd.nonce;
    uint8_t *p=cdc_tx_reserve();if (!p) return 0;
    uint32_t token=++ns.lease_serial;
    if (!token || ns.lease_live) { ++nd.stale_leases;nd.error=ND_LEASE;nand_fail(ND_LEASE);nand_cancel_job();return 0; }
    ns.lease_live=token;ns.lease_generation=generation;
    unsigned rec_bytes=ns.mode==LPULL ? LPULL_RECORD_BYTES : RECORD_BYTES;
    unsigned bytes=0,first=ns.first;uint32_t payload_crc=UINT32_MAX;
    if (type==1) { header((char *)p+64);bytes=2048; }
    else if (type==3) { memcpy(p+64,ns.text,512);bytes=512; }
    else {
        /* Capture straight into the reserved slot: the NF slot is copied
         * once, to its wire position, and never read again. Nothing is
         * serviced between the reserve above and the commit below. */
        first=ns.next;
        uint32_t begin=perf_clock();
        /* I-cache window: capture, record copy and frame CRC of one frame. */
        uint64_t window=icache_window_open();
        if (ns.mode==LPULL) payload_crc=lpull_batch(p+64,first,count);
        else for (unsigned i=0;i<count;++i) {
            uint8_t *q=p+64+i*RECORD_BYTES;
            uint32_t data=nand_capture(first+i,q+16,q+2064,ns.crc,nd_rec+i);
            if (!(nd_rec[i].flags&NP_VALID)) ++ns.page_errors;
            memcpy(q,nd_rec+i,sizeof(struct nand_record));
            payload_crc=nand_frame_crc(payload_crc,q,data);
        }
        icache_window_close(window);
        nd.source_ticks+=perf_clock()-begin;
        ns.crc[2]=crc32_update(ns.crc[2],nd_rec,count*sizeof(struct nand_record));
        ns.next+=count;nd.acquired+=count;bytes=count*rec_bytes;
        /* Source time is not USB sink waiting: rearm that budget. */
        ns.progress_tick=perf_clock();ns.wait_steps=0;
    }
    if (type!=2) payload_crc=crc32_update(payload_crc,p+64,bytes);
    payload_crc^=UINT32_MAX;
    const uint32_t fields[]={FRAME_MAGIC,type,ns.frame_serial,generation,nonce,first,count,
        type==2 ? rec_bytes : 0,bytes,payload_crc,
        type==3 && !nd.error && nd.emitted==nd.count ? 1u : 0u,nd.error,nd.emitted,nd.count,job};
    for (unsigned i=0;i<15;++i) put32(p+4*i,fields[i]);
    put32(p+60,crc32_update(UINT32_MAX,p,60)^UINT32_MAX);
#ifdef USB_HOST_TEST
    nand_test_lease_step();
#endif
    /* No service between final binding check and commit. The private token
     * cannot survive session/job changes or be committed twice. */
    if (!connected() || generation!=ns.lease_generation || ns.lease_live!=token || nd.job!=job || nd.nonce!=nonce) {
        ++nd.stale_leases;nd.error=ND_LEASE;nand_fail(ND_LEASE);ns.lease_live=0;nand_cancel_job();return 0;
    }
    ns.lease_live=0;cdc_tx_commit(bytes+64);++ns.frame_serial;++nd.frames;nd.emitted+=count;
#if PAYLOAD_SAP1 && PAYLOAD_DEV_EXTRACT
    ns.wire_count+=bytes+64; if (type==3) ns.footer_sent=1;
#endif
    return 1;
}
static unsigned same(const char *a,const char *b) { while (*a && *a==*b) { ++a;++b; } return *a==*b; }
static char *token(char **p) {
    while (**p==' ') ++*p;
    if (!**p) return 0;
    char *s=*p;
    while (**p && **p!=' ') ++*p;
    if (**p) *(*p)++=0;
    return s;
}
static unsigned nonce_value(const char *p,uint32_t *v) {
    *v=0;
    for (unsigned i=0;i<8;++i) {
        unsigned d=p[i]>='0' && p[i]<='9' ? (unsigned)(p[i]-'0') : p[i]>='a' && p[i]<='f' ? (unsigned)(p[i]-'a'+10) : 99;
        if (d>15) return 0;
        *v=(*v<<4)|d;
    }
    return !p[8] && *v;
}
static unsigned refused(unsigned reason) { ns.code=reason;ns.report_row=0;ns.job_state=J_REPORT;return reason; }
static JOB_C __attribute__((noinline)) unsigned start_job(unsigned mode,uint32_t first,uint32_t count,uint32_t nonce) {
    if (++ns.job_serial==0) { nand_fail(ND_LEASE);return ND_LEASE; }
    ns.mode=mode;ns.first=ns.next=first;ns.total=count;
    ns.group_count=ns.batch_count=ns.report_row=ns.open_mask=ns.close_file=0;
    ns.failed=ns.lease_live=ns.verifiable=ns.unmapped_pages=0;
    ns.wire_count=ns.footer_sent=0;
    ns.nonce=nonce;ns.frame_serial=0;ns.code=0;ns.allow_writes=mode==CARD;
    nd.first=first;nd.count=count;nd.acquired=nd.emitted=nd.verified=nd.error=0;ns.page_errors=0;
    nd.sink=mode;nd.job=ns.job_serial;nd.nonce=nonce;nd.frames=nd.host_roundtrips=0;
    nd.source_ticks=nd.poll_ticks=nd.crc_ticks=nd.card_ticks=nd.hash_ticks=nd.usb_ticks=0;
    for (unsigned i=0;i<3;++i) { ns.crc[i]=UINT32_MAX;ns.bytes[i]=0;nd.file_bytes[i]=nd.crc[i]=nd.hash[i]=0; }
    header((char *)nd_hash);ns.crc[2]=crc32_update(UINT32_MAX,nd_hash,2048);
    ns.progress=cdc_stream_diag.tx_bytes;ns.age=ns.progress_tick=perf_clock();ns.wait_steps=0;ns.job_state=J_HEADER;return ND_OK;
}
JOB_C unsigned nand_lpull_start(uint32_t first,uint32_t count) {
    if (!count || ns.job_state || nd.sink_quarantined || nand_scout_owned()) return ND_BUSY;
    unsigned r=nand_admit_dump(1u,1u,1u);
    if (r) { nand_finish_read();return r; }
    return start_job(LPULL,first,count,0);
}
static unsigned ordinary_owner(unsigned idle) {
    if (!idle || ns.job_state || nd.sink_quarantined) return ND_BUSY;
    if (nand_scout_owned()) {
        ns.scout_nonce=ns.scout_index=SCOUT_NONE;
        unsigned r=scout_refused(ND_LADDER);ns.report_row=0;ns.job_state=J_REPORT;return r;
    }
    ns.scout_reply=0;
    return ND_OK;
}
static unsigned scan_request(uint32_t nonce,unsigned main_mode,unsigned idle) {
    unsigned r=nand_scan_start(nonce,idle);
    if (!r) { nand_ftl_invalidate(); sweep.main_mode=main_mode; }
    return r;
}
static unsigned observe_request(unsigned op,uint64_t a,uint64_t b) {
    switch(op) {
    case SAP1_OP_NAND_PIN: return refused(nand_pin(a,1));
    case SAP1_OP_NAND_UNPIN: return refused(nand_unpin(1));
    case SAP1_OP_NAND_RAW: ns.mode=0; return refused(nand_raw_once((uint32_t)a,1));
    default: ns.mode=0; return refused(nand_read_once(a,b,1));
    }
}
static unsigned verify_request(unsigned filesystem_ready) {
    /* Explicit, separate pass: re-read the files of the last completed
     * card dump of this boot against its capture CRCs. No NF access. */
    if (!ns.verifiable) return refused(ND_LADDER);
    if (!filesystem_ready) return refused(ND_IO);
    if (!nand_context() || !blk_dma_retired()) return refused(ND_CONTEXT);
    nand_ftl_invalidate();
    ns.mode=VERIFY;ns.generation=cdc_generation();ns.code=ns.failed=ns.open_mask=ns.hash_file=0;
    nd.verified=nd.error=nd.hash_ticks=nd.elapsed=0;ns.ticks=ns.clock_last=ns.started=perf_clock();
    ns.job_state=J_VERIFY_OPEN;return ND_OK;
}
static unsigned capture_request(unsigned mode,uint64_t b0,uint64_t p0,uint64_t b1,uint64_t p1,
                                uint32_t nonce,unsigned filesystem_ready) {
    if (b0>=1024 || b1>=1024 || p0>=64 || p1>=64) return refused(ND_RANGE);
    uint32_t first=(uint32_t)((b0<<6)|p0),last=(uint32_t)((b1<<6)|p1);
    if (last<first) return refused(ND_RANGE);
    if (mode==CARD && !filesystem_ready) return refused(ND_IO);
#ifdef PAYLOAD_MILESTONE_N
    if (patch_history_occupied()) return refused(ND_BUSY);
#endif
    unsigned r=nand_admit_dump(first,last-first+1,1);if (r) return refused(r);
    nand_ftl_invalidate();
    r=start_job(mode,first,last-first+1,nonce);
    return r ? refused(r) : ND_OK;
}
#if PAYLOAD_SAP1 && PAYLOAD_DEV_EXTRACT
unsigned nand_observe_request(const struct dev_request *r,unsigned idle,unsigned fs) {
    unsigned op=r->op; const uint32_t *v=r->word;
    if (op==SAP1_OP_NAND_SCAN) return scan_request(r->nonce,v[0],idle);
    if (op>=SAP1_OP_NAND_SCOUT && op<=SAP1_OP_NAND_SCOUT_RECORD) {
        if (!idle || ns.job_state || ns.scout_running) return ND_BUSY;
        unsigned code=op==SAP1_OP_NAND_SCOUT ? scout_request(r->nonce,v[0],idle) :
            scout_query(op==SAP1_OP_NAND_SCOUT_STATUS ? SQ_STATUS : SQ_RECORD,v[0],idle);
        ns.report_row=0; ns.job_state=J_REPORT; return code;
    }
    unsigned code=ordinary_owner(idle);
    if (code) return code;
    if (op==SAP1_OP_NAND_DUMP || op==SAP1_OP_NAND_PULL)
        return capture_request(op==SAP1_OP_NAND_DUMP ? CARD : PULL,v[0],v[1],v[2],v[3],r->nonce,fs);
    if (op==SAP1_OP_NAND_VERIFY) return verify_request(fs);
    return observe_request(op,op==SAP1_OP_NAND_RAW ? r->nonce : v[0],v[1]);
}
int nand_stream_description(unsigned op,struct sap1_stream *d) {
    if ((op==SAP1_OP_NAND_PULL && ns.mode!=PULL) ||
        (op==SAP1_OP_NAND_LPULL && ns.mode!=LPULL) || !nd.job) return 0;
    unsigned logical=op==SAP1_OP_NAND_LPULL;
    uint32_t count=nd.count, frames=2+(count+FRAME_PAGES-1)/FRAME_PAGES;
    *d=(struct sap1_stream){.dir=SAP1_DIR_D2H,.format=logical ? SAP1_FMT_NDP2_LOGICAL : SAP1_FMT_NDP2_PHYS,
        .first=nd.first,.requested=count,.native_job=nd.job,.nonce=nd.nonce,
        .bytes=(uint64_t)frames*64+2560+(uint64_t)count*(logical ? LPULL_RECORD_BYTES : RECORD_BYTES)};
    return 1;
}
void nand_stream_result(struct sap1_end *e) {
    e->bytes=ns.wire_count; e->extent=nd.emitted; e->errors=ns.page_errors; e->holes=ns.unmapped_pages;
    if (ns.footer_sent) e->end=!nd.error && nd.emitted==nd.count ? SAP1_END_FULL : SAP1_END_NATIVE_FOOTER;
}
unsigned nand_job_result(unsigned op) {
    if (op==SAP1_OP_NAND_SCAN) return ND_OK; /* Per-block errors are data. */
    if (op==SAP1_OP_NAND_DUMP || op==SAP1_OP_NAND_PULL || op==SAP1_OP_NAND_LPULL || op==SAP1_OP_NAND_VERIFY)
        return nd.error;
    return ns.code;
}
void nand_job_progress(unsigned op) {
    if (op==SAP1_OP_NAND_DUMP || op==SAP1_OP_NAND_PULL || op==SAP1_OP_NAND_LPULL) {
        struct published_whiteboard *w=whiteboard_writer();
        w->job.step_total=nd.count; w->job.step_done=nd.emitted; w->page_errors=ns.page_errors;
    }
}
#endif
unsigned nand_command(char *args,unsigned idle,unsigned filesystem_ready) {
    char *a[8],*p=args;unsigned n=0;
    while (n<8 && (a[n]=token(&p))) ++n;
    if (n && same(a[0],"scan")) {
        uint32_t nonce;
        if (!idle || ns.job_state) return ND_BUSY;
        if ((n!=2 && (n!=3 || !same(a[2],"main"))) || !nonce_value(a[1],&nonce)) return ND_SYNTAX;
        return scan_request(nonce,n==3,idle);
    }
    if (n && same(a[0],"scout")) {
        if (!idle || ns.job_state || ns.scout_running) return ND_BUSY;
        unsigned r=scout_command(a+1,n-1,idle);ns.report_row=0;ns.job_state=J_REPORT;return r;
    }
    unsigned gate=ordinary_owner(idle);
    if (gate) return gate;
    if (n==2 && same(a[0],"raw")) {
        uint32_t nonce;
        if (!nonce_value(a[1],&nonce)) return refused(ND_SYNTAX);
        return observe_request(SAP1_OP_NAND_RAW,nonce,0);
    }
    if (n==2 && same(a[0],"pin")) {
        uint64_t block;
        if (!probe_number(a[1],&block)) return refused(ND_SYNTAX);
        return observe_request(SAP1_OP_NAND_PIN,block,0);
    }
    if (n==1 && same(a[0],"unpin")) return observe_request(SAP1_OP_NAND_UNPIN,0,0);
    if (n==3 && same(a[0],"read")) {
        uint64_t block,page;
        if (!probe_number(a[1],&block) || !probe_number(a[2],&page)) return refused(ND_SYNTAX);
        return observe_request(SAP1_OP_NAND_READ,block,page);
    }
    if (n==1 && same(a[0],"verify")) {
        return verify_request(filesystem_ready);
    }
    if (!n) return refused(ND_SYNTAX);
    unsigned mode=same(a[0],"dump") ? CARD : same(a[0],"pull") ? PULL : 0;
    unsigned at=mode==PULL ? 2 : 1;uint32_t nonce=0;
    if (!mode || (n!=at && n!=at+4) || (mode==PULL && !nonce_value(a[1],&nonce))) return refused(ND_SYNTAX);
    uint64_t b0=0,p0=0,b1=1023,p1=63;
    if (n>at && (!probe_number(a[at],&b0) || !probe_number(a[at+1],&p0) ||
        !probe_number(a[at+2],&b1) || !probe_number(a[at+3],&p1))) return refused(ND_SYNTAX);
    return capture_request(mode,b0,p0,b1,p1,nonce,filesystem_ready);
}
static unsigned read_report(char *output,unsigned capacity) {
    struct out o={output,0,capacity};unsigned row=ns.report_row++;
    if (!row) { text(&o,nd.raw_attempt ? "NAND RAW24 code=" : "NAND READ code=");num(&o,ns.code,0);fd(&o," poison=",nd.poison);fd(&o," reason=",nd.reason);
        fd(&o," qual=",nd.qualification);fd(&o," record_row=",nd.page.row);fx(&o," status=0x",nd.page.status);
        fd(&o," correction=",(nd.page.status>>2)&255);fx(&o," flags=0x",nd.page.flags);fx(&o," crc32=",nd.page.crc); }
    else if (row==1) { fd(&o,"NAND GUARD before=",nd.canary_before);fd(&o," after=",nd.canary_after);fd(&o," changed=",nd.page.changed);
        fd(&o," first=",nd.changed_first);fd(&o," last=",nd.changed_last);field(&o," prefill=",nd.prefill,2);text(&o," retained_meta24=");
        if ((nd.measured&NM_META) && !nand_private_record(nd_observation+2048)) { for (unsigned i=0;i<24;++i) num(&o,nd_observation[2048+i],2); }
        else text(&o,"unmeasured"); }
    else if (row==2) { fd(&o,"NAND STATE profile=",nd.profile);fd(&o," stage=",nd.stage);fx(&o," pre=0x",nd.pre_status);
        fx(&o," admit=0x",nd.admission);fd(&o," admit_polls=",nd.page.admit_polls);fd(&o," complete_polls=",nd.page.complete_polls);
        fd(&o," quarantined=",nd.quarantined);fd(&o," retired=",nd.retired); }
    else if (row==3) { fx(&o,"NAND FAULT addr=0x",nd.fault_address);fd(&o," op=",nd.fault_operation);
        fx(&o," value=0x",nd.fault_value);field(&o," ESR=0x",nd.esr,16);field(&o," FAR=0x",nd.far,16);field(&o," ELR=0x",nd.elr,16); }
    else if (row==4) {
        fx(&o,"NAND MEASURE mask=0x",nd.measured);fd(&o," data_ff=",nd.data_all_ff);fd(&o," meta_ff=",nd.meta_all_ff);
        fx(&o," first_status=0x",nd.first_status);fx(&o," prior_status=0x",nd.prior_status);
        if (nd.raw_attempt) { fd(&o," transitions=",nd.transitions);fd(&o," samples=",nd.status_samples);fd(&o," fresh_seen=",nd.fresh_seen); }
        else { fd(&o," observed=",!!(nd.page.flags&NP_OBSERVED));text(&o," flag8=observed-v1; legacy-status-fields=unused"); }
        text(&o," obs=84025c600; unmeasured=unknown; error-bytes=INVALID");
    } else if (row==5) {
        field(&o,"NAND TARGET used=0x",nd.discovery_used,3);fd(&o," candidate=",nd.candidate_valid);fd(&o," row=",nd.candidate_row);
        fd(&o," pinned=",nd.pinned);fd(&o," T=",nd.target);fd(&o," qualification_reads=",nd.qualification_reads);
        if (nd.raw_attempt) text(&o," STOP; cold recovery required");
        else if (nd.poison || nd.quarantined) text(&o," read error retained; next configured ordinary read is allowed");
        else if (!nd.pinned) text(&o," managed blocks0..1023/pages0..63; optional pin diagnostics");
        else if (nd.qualification<3) {
            fd(&o," OPTIONAL nand read ",nd.target>>6);fd(&o," ",nd.qualification==2);
        } else text(&o," comparison complete; reads/dumps do not require pin/qualification");
    } else if (nd.raw_attempt && row==6) {
        fd(&o,"RAW24 attempted=",nd.raw_attempt);fx(&o," nonce=",nd.raw_nonce);fd(&o," requested_row=",nd.raw_row);
        fd(&o," init_gen=",nd.raw_init_generation);fd(&o," configure_gen=",nd.raw_config_generation);
        fd(&o," session_gen=",nd.generation);fd(&o," start_tick=",nd.raw_clock_start);
        text(&o," profile=RAW24; diagnostic-only; no valid page/dump/pin");
    } else if (nd.raw_attempt && row==7) {
        text(&o,"RAW24 build=" NAND_BUILD_ID " inputs_sha256=");
        for (unsigned i=0;i<32;++i) num(&o,nd.build_hash[i],2);
    } else if (nd.raw_attempt && row==8) {
        field(&o,"RAW24 C attempted=",nd.raw_c_attempted,2);field(&o," issued=",nd.raw_c_issued,2);
        for (unsigned i=0;i<4;++i) fx(&o," ",nd.raw_c[i]);
        fx(&o," check42c=",nd.raw_check);field(&o," measured=",nd.raw_measured,2);
    } else if (nd.raw_attempt && row==9) {
        field(&o,"RAW24 R attempted=",nd.raw_r_attempted,2);field(&o," issued=",nd.raw_r_issued,2);
        for (unsigned i=0;i<6;++i) fx(&o," ",nd.raw_r[i]);
    } else if (nd.raw_attempt && row==10) {
        fx(&o,"RAW24 pre-C quiet=",nd.raw_quiet[0]);fx(&o," status=",nd.raw_pre[0]);
        fx(&o," pre-R quiet=",nd.raw_quiet[1]);fx(&o," status=",nd.raw_pre[1]);
        text(&o," raw24 is not full OOB; FF does not prove erased; correction is numeric only");
    }
    else { if (cdc_tx_idle()) ns.job_state=J_IDLE;return 0; }
    text(&o,"\r\n");return o.n;
}
unsigned nand_step(char *output,unsigned capacity) {
    if (ns.job_state==NAND_SCAN_JOB) return nand_scan_step(output,capacity);
    if (ns.job_state==J_REPORT) {
        if (!ns.scout_reply) return read_report(output,capacity);
        unsigned n=scout_report(output,capacity,ns.report_row++);
        if (!n && cdc_tx_idle()) { ns.job_state=0;ns.scout_reply=0; }
        return n;
    }
    if (!ns.job_state) return 0;
    if (nand_scout_owned()) { scout_close(ST_OWNERSHIP,ND_LEASE);ns.job_state=0;return 0; }
    if (!connected()) { nand_cancel_job();return 0; }
    unsigned pull=ns.mode==PULL || ns.mode==LPULL;
    if (ns.job_state!=J_DONE && (!nand_context() || (!pull && !blk_dma_retired()))) {
        if (!pull) sink_error(ND_CONTEXT);
        else { nd.error=ND_CONTEXT;nand_fail(ND_CONTEXT);nand_cancel_job(); }
        return 0;
    }
    job_clock();
    if (pull) {
        uint32_t progress=cdc_stream_diag.tx_bytes;
        if (progress!=ns.progress) { ns.progress=progress;ns.progress_tick=perf_clock();ns.wait_steps=0; }
        if (perf_clock()-ns.progress_tick>=30*nd.clock_hz || ++ns.wait_steps>=30000000) {
            nd.error=ND_TIMEOUT;nand_cancel_job();return 0;
        }
    }
    uint32_t end=ns.first+ns.total;
    if (ns.job_state==J_HEADER) {
        if (pull && !frame(1,0)) return 0;
        ns.job_state=ns.mode==CARD ? J_OPEN : J_RUN;
    } else if (ns.job_state==J_OPEN) {
        unsigned i=ns.close_file;io_begin();FRESULT r=IO(f_open(&ns.file[i],files[i],FA_CREATE_ALWAYS|FA_WRITE));
        if (r) { sink_error(ND_IO);return 0; } ns.open_mask|=1u<<i;
        if (++ns.close_file==3) { ns.close_file=0;ns.job_state=J_SEEK; }
    } else if (ns.job_state==J_SEEK) {
        unsigned i=ns.close_file;
        if (i<2) { io_begin();FRESULT r=IO(f_lseek(&ns.file[i],ns.first*(i ? 24u : 2048u)));
            if (r || f_tell(&ns.file[i])!=ns.first*(i ? 24u : 2048u)) { sink_error(ND_IO);return 0; }
        } else if (!write_file(2,nd_hash,2048)) return 0;
        if (++ns.close_file==3) ns.job_state=J_RUN;
    } else if (ns.job_state==J_RUN) {
        /* The whole capture path. CARD: one 64-page group per step, written as
         * four 32KiB main batches plus one metadata and one record write; USB
         * is serviced by the NVMe waits. PULL: one frame per step, captured
         * directly into a free CDC slot (frame() waits for one).
         * Session, context and NVMe retirement were checked on entry and are
         * rechecked at every sink call; nothing is serviced inside a batch. */
        if (pull) {
            if (frame(2,end-ns.next>FRAME_PAGES ? FRAME_PAGES : end-ns.next) && ns.next==end) ns.job_state=J_END;
            return 0;
        }
        do {
            unsigned base=ns.group_count,n=GROUP-base;
            if (n>BATCH) n=BATCH;
            if (n>end-ns.next) n=end-ns.next;
            uint32_t begin=perf_clock();
            /* I-cache window: the capture batch and nothing else. */
            uint64_t window=icache_window_open();
            for (unsigned i=0;i<n;++i) {
                nand_capture(ns.next+i,nd_main+i*2048,nd_meta+(base+i)*24,ns.crc,nd_rec+base+i);
                if (!(nd_rec[base+i].flags&NP_VALID)) ++ns.page_errors;
            }
            icache_window_close(window);
            nd.source_ticks+=perf_clock()-begin;
            ns.crc[2]=crc32_update(ns.crc[2],nd_rec+base,n*sizeof(struct nand_record));
            ns.next+=n;ns.group_count+=n;ns.batch_count=n;nd.acquired+=n;
            if (!write_file(0,nd_main,n*2048)) return 0;
        } while (ns.group_count<GROUP && ns.next!=end);
        if (!write_file(1,nd_meta,ns.group_count*24) ||
            !write_file(2,nd_rec,ns.group_count*sizeof(struct nand_record))) return 0;
        nd.emitted+=ns.group_count;ns.group_count=0;
        if (ns.next==end) ns.job_state=J_END;
    } else if (ns.job_state==J_END) {
        footer(ns.text);ns.crc[2]=crc32_update(ns.crc[2],ns.text,512);
        for (unsigned i=0;i<3;++i) nd.crc[i]=ns.crc[i]^UINT32_MAX;
        if (ns.mode==CARD && !write_file(2,ns.text,512)) return 0;
        ns.close_file=0;ns.job_state=ns.mode==CARD ? J_CLOSE : J_FOOTER;
    } else if (ns.job_state==J_CLOSE) {
        /* f_close flushes and syncs; also the common exit for sink errors. */
        unsigned i=ns.close_file++;
        if (ns.open_mask&(1u<<i)) {
            if (!blk_dma_retired() || !nand_context()) { nd.sink_quarantined=1;ns.job_state=J_DONE;return 0; }
            io_begin();FRESULT r=IO(f_close(&ns.file[i]));
            if (r) { nd.error=ns.code=ND_IO;ns.failed=1;nand_fail(ND_IO);nd.sink_quarantined=1; }
            else ns.open_mask&=~(1u<<i);
        }
        if (nd.sink_quarantined || ns.close_file==3) ns.job_state=J_DONE;
    } else if (ns.job_state==J_FOOTER) {
        if (frame(3,0)) { nd.verified=nd.emitted;ns.job_state=J_DONE; }
    } else if (ns.job_state==J_VERIFY_OPEN) {
        unsigned i=ns.hash_file;io_begin();FRESULT r=IO(f_open(&ns.file[i],files[i],FA_READ));
        if (r) { sink_error(ND_IO);return 0; }ns.open_mask|=1u<<i;
        uint32_t start=i==0 ? nd.first*2048 : i==1 ? nd.first*24 : 0;
        ns.hash_left=i==0 ? nd.emitted*2048 : i==1 ? nd.emitted*24 : 2560+nd.emitted*16;
        if (f_size(&ns.file[i])!=start+ns.hash_left) { sink_error(ND_HASH);return 0; }
        io_begin();r=IO(f_lseek(&ns.file[i],start));
        if (r || f_tell(&ns.file[i])!=start) { sink_error(ND_IO);return 0; }
        ns.hash[i]=UINT32_MAX;ns.job_state=J_VERIFY_READ;
    } else if (ns.job_state==J_VERIFY_READ) {
        /* 32KiB per step through the idle main staging, not 4KiB. */
        unsigned i=ns.hash_file,n=ns.hash_left>BATCH*2048 ? BATCH*2048 : ns.hash_left;UINT got=0;
        if (!n) { ns.job_state=J_VERIFY_CLOSE;return 0; }
        io_begin();FRESULT r=IO(f_read(&ns.file[i],nd_main,n,&got));
        if (r || got!=n) { sink_error(r ? ND_IO : ND_SHORT);return 0; }
        uint32_t begin=perf_clock();
        uint64_t window=icache_window_open(); /* I-cache window: one CRC pass over RAM. */
        ns.hash[i]=crc32_update(ns.hash[i],nd_main,n);
        icache_window_close(window);
        ns.hash_left-=n;nd.hash_ticks+=perf_clock()-begin;
    } else if (ns.job_state==J_VERIFY_CLOSE) {
        unsigned i=ns.hash_file;io_begin();FRESULT r=IO(f_close(&ns.file[i]));
        if (r) { nd.sink_quarantined=1;sink_error(ND_IO);return 0; }
        ns.open_mask&=~(1u<<i);
        nd.hash[i]=ns.hash[i]^UINT32_MAX;
        if (nd.hash[i]!=nd.crc[i]) { sink_error(ND_HASH);return 0; }
        if (++ns.hash_file==3) { nd.verified=nd.emitted;ns.job_state=J_DONE; }
        else ns.job_state=J_VERIFY_OPEN;
    } else if (ns.job_state==J_DONE) {
        if (pull && !cdc_tx_idle()) return 0;
        struct out o={output,0,capacity};
        if (ns.mode==VERIFY) {
            text(&o,ns.failed ? "FAILED NAND VERIFY" : "DONE NAND VERIFY");fd(&o," verified=",nd.verified);fd(&o," of=",nd.emitted);
            fd(&o," error=",ns.code);
            for (unsigned i=0;i<3;++i) { fx(&o,i==0 ? " main=" : i==1 ? " meta=" : " status=",nd.hash[i]);fx(&o,"/",nd.crc[i]); }
            fd(&o," elapsed=",nd.elapsed);fd(&o," hash_ticks=",nd.hash_ticks);fd(&o," hz=",nd.clock_hz);text(&o,"\r\n");
        } else if (ns.mode==CARD) {
            ns.verifiable=!nd.error && !ns.failed && nd.emitted==nd.count;
            text(&o,nd.error ? "PARTIAL NAND DUMP" : "DONE NAND DUMP");fd(&o," first=",nd.first);fd(&o," requested=",nd.count);
            fd(&o," acquired=",nd.acquired);fd(&o," emitted=",nd.emitted);fd(&o," verified=",nd.verified);
            fd(&o," error=",nd.error);fd(&o," page_errors=",ns.page_errors);fx(&o," main_crc=",nd.crc[0]);fx(&o," meta_crc=",nd.crc[1]);
            fx(&o," status_crc=",nd.crc[2]);
            fd(&o," elapsed=",nd.elapsed);fd(&o," capture=",nd.source_ticks);fd(&o," poll=",nd.poll_ticks);
            fd(&o," card=",nd.card_ticks);fd(&o," usb=",nd.usb_ticks);fd(&o," hz=",nd.clock_hz);
            text(&o,ns.verifiable ? " verify=deferred; run nand verify\r\n" : "\r\n");
        }
        ns.allow_writes=0;ns.job_state=J_IDLE;nand_finish_read();return o.n;
    }
    if (!connected()) nand_cancel_job();
    return 0;
}
