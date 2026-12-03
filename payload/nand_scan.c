/* Bounded page-0 observation sweep. Returned errors are records, never exits. */
#include "nand_scan.h"
#include "nf_init.h"
#include "shell.h"
#include "nvme_c.h"
#include "usb/internal.h"
#include "perf.h"
#include <string.h>
enum { READ,HEX,DONE,DRAIN };
struct out { char *p;unsigned n; };
static void text(struct out *o,const char *p) { while (*p) o->p[o->n++]=*p++; }
static void num(struct out *o,uint32_t v,unsigned digits) {
    char b[10];unsigned n=0,base=digits ? 16 : 10;
    do { b[n++]="0123456789abcdef"[v%base];v/=base; } while (v || n<digits);
    while (n) o->p[o->n++]=b[--n];
}
static void field(struct out *o,const char *label,uint32_t v,unsigned digits) { text(o,label);num(o,v,digits); }
static void measured(struct out *o,const char *label,uint32_t v,unsigned mask,unsigned digits) {
    text(o,label);
    if ((nd.measured&mask)==mask) { if (digits) text(o,"0x");num(o,v,digits); }
    else text(o,"UNKNOWN");
}
static void bytes(struct out *o,const uint8_t *p,unsigned n) { while (n--) num(o,*p++,2); }
static void preview(struct out *o,const char *label,unsigned offset,unsigned n) {
    text(o,label);if (nd.measured&NM_META) bytes(o,nd_observation+offset,n);else text(o,"UNKNOWN");
}
static void next(void) {
    /* MAIN's recovered test order: ten nonzero, domain end, then two sigs. */
    if (sweep.main_mode) sweep.stop=sweep.nonzero>=10 ? 1 : sweep.block==1023 ? 2 : sweep.signatures>=2 ? 3 : 0;
    ++sweep.block;sweep.phase=sweep.block<1024 && !sweep.stop ? READ : DONE;
}
unsigned nand_scan_start(uint32_t nonce,unsigned idle) {
    if (!nonce) return ND_SYNTAX;
    if (!idle || ns.job_state || ns.scout_running || nd.active || shell_diag.io_active ||
        !nvme_dma_retired() || cdc_rx_blocked() || cdc_lease_diag.held_mask ||
        cdc_lease_diag.quarantine_mask || !cdc_connected()) return ND_BUSY;
    if (!nf_read_ready()) return ND_CONFIG;
    if (!nand_context()) return ND_CONTEXT;
    if (nd.magic!=0x3152444e || nd.sink_quarantined) return ND_POISON;
    if (sc.owner!=SO_NONE || (ns.owner!=SO_NONE && ns.owner!=NAND_SCAN_OWNER)) return ND_LADDER;
    unsigned install=ns.owner==SO_NONE;
    if (install && (nd.poison || nd.quarantined || nd.profile!=NPRO_CONFIGURED ||
        nd.raw_attempt || nd.reads || nd.discovery_used || nd.qualification || nd.pinned)) return ND_LADDER;
    memset(&sweep,0,sizeof sweep);sweep.nonce=nonce;sweep.started=perf_clock();sweep.install=install;
    ns.owner=NAND_SCAN_OWNER;ns.mode=ns.allow_writes=ns.scout_reply=0;ns.job_state=NAND_SCAN_JOB;
    return ND_OK;
}
unsigned nand_scan_step(char *output,unsigned capacity) {
    /* Longest REC is <512 bytes, including all decimal u32 maxima. The shell
     * supplies1024. Backpressure only delays the next serial invocation. */
    if (capacity<512) return 0;
    struct out o={output,0};
    if (sweep.phase==READ) {
        ns.scout_running=1;
        sweep.code=nand_scan_page(sweep.block<<6,sweep.nonce,sweep.install);
        ns.scout_running=0;sweep.install=0;nd.active=0;
        if ((nd.measured & NM_META) && nand_private_record(nd_observation+2048)) {
            nd.measured &= ~NM_META;
            sweep.code = ND_RANGE;
        }
        if (sweep.main_mode) {
            static const char signature[]=".__ANAND_DEVICE_DRIVER_SIG_TJ__.";
            _Static_assert(sizeof signature==33,"MAIN prefix includes NUL");
            sweep.cls_raw=sweep.code || (nd.data_all_ff && nd.meta_all_ff) ? 0 :
                !memcmp(nd_observation,signature,sizeof signature) ? 3 : 2;
            sweep.nonzero+=sweep.cls_raw!=0;sweep.signatures+=sweep.cls_raw==3;
        }
        unsigned content=!sweep.code && !(nd.data_all_ff && nd.meta_all_ff);
        if (sweep.code) ++sweep.err;else if (content) ++sweep.content;else ++sweep.ff;
        field(&o,"SCAN_REC b=",sweep.block,0);
        measured(&o," st=",nd.page.status,NM_STATUS,8);
        text(&o,sweep.code ? " cls=ERR" : content ? " cls=CONTENT" : " cls=FF");
        measured(&o," crc=",nd.page.crc,NM_CRC,8);
        measured(&o," ch=",nd.page.changed,NM_EXTENT,0);
        measured(&o," f=",nd.changed_first,NM_EXTENT,0);measured(&o," l=",nd.changed_last,NM_EXTENT,0);
        measured(&o," g=",nd.canary_before+nd.canary_after,NM_BEFORE|NM_AFTER,0);
        field(&o," ap=",nd.page.admit_polls,0);field(&o," cp=",nd.page.complete_polls,0);
        preview(&o," hdr=",0,16);preview(&o," x400=",0x400,32);preview(&o," meta=",2048,24);
        field(&o," stage=",nd.stage,0);field(&o," reason=",sweep.code,0);
        field(&o," quarantine=",nd.quarantined,0);
        if (sweep.main_mode) { text(&o," mode=main basis=raw24");field(&o," cls_raw=",sweep.cls_raw,0); }
        if (content) { sweep.offset=0;sweep.phase=HEX; } else next();
    } else if (sweep.phase==HEX) {
        unsigned n=NAND_SPAN-sweep.offset;if (n>32) n=32;
        field(&o,"SCAN_HEX b=",sweep.block,0);field(&o," off=",sweep.offset,0);
        text(&o," data=");bytes(&o,nd_observation+sweep.offset,n);
        sweep.offset+=n;if (sweep.offset==NAND_SPAN) next();
    } else if (sweep.phase==DONE) {
        text(&o,"SCAN_DONE");field(&o," nonce=",sweep.nonce,8);
        if (sweep.main_mode) { text(&o," b_first=0");field(&o," b_last=",sweep.block-1,0);field(&o," n=",sweep.block,0); }
        else text(&o," b_first=0 b_last=1023 n=1024");
        field(&o," ff=",sweep.ff,0);field(&o," content=",sweep.content,0);field(&o," err=",sweep.err,0);
        field(&o," elapsed_ticks=",perf_clock()-sweep.started,0);text(&o," sweeps=1");
        if (sweep.main_mode) {
            text(&o," mode=main basis=raw24");field(&o," sig=",sweep.signatures,0);field(&o," nonzero=",sweep.nonzero,0);
            text(&o,sweep.stop==1 ? " stop=10NZ" : sweep.stop==2 ? " stop=END" : " stop=2SIG");
        }
        text(&o,"\r\n");
        sweep.phase=DRAIN;return o.n;
    } else { if (cdc_tx_idle()) ns.job_state=0;return 0; }
    field(&o," nonce=",sweep.nonce,8);text(&o,"\r\n");return o.n;
}
