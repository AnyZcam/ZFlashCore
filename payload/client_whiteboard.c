#include "whiteboard.h"
#include "build_version.h"
#include "client_framed.h"
#include "probe.h"
#include <string.h>

#ifndef PAYLOAD_USB_WCID
#define PAYLOAD_USB_WCID 0
#endif
#ifndef PAYLOAD_DEV_EXTRACT
#define PAYLOAD_DEV_EXTRACT 0
#endif
#ifndef PAYLOAD_TEXT_SHELL
#define PAYLOAD_TEXT_SHELL 0
#endif
#if defined(PAYLOAD_MILESTONE_N)
#define SAPP_BUILD_PROFILE SAPP_PROFILE_N
#elif defined(PAYLOAD_MILESTONE_C)
#define SAPP_BUILD_PROFILE SAPP_PROFILE_C2
#elif defined(USB_SHELL)
#define SAPP_BUILD_PROFILE SAPP_PROFILE_SHELL
#else
#define SAPP_BUILD_PROFILE SAPP_PROFILE_OTHER
#endif

const struct build_identity sapp_build_identity __attribute__((used,section(".client_caps"))) = {
    .schema = 1,
    .flags = (uint8_t)((SAPP_BUILD_DIRTY ? SAPP_BUILD_FLAG_DIRTY : 0u) |
                       (SAPP_BUILD_GIT_VALID ? SAPP_BUILD_FLAG_GIT_VALID : 0u) |
                       (SAPP_BUILD_INPUTS_VALID ? SAPP_BUILD_FLAG_INPUTS_VALID : 0u) |
                       (PAYLOAD_DEV_EXTRACT ? SAPP_BUILD_FLAG_DEV_EXTRACT : 0u) |
                       (PAYLOAD_TEXT_SHELL ? SAPP_BUILD_FLAG_TEXT_SHELL : 0u) |
                       (PAYLOAD_USB_WCID ? SAPP_BUILD_FLAG_WCID : 0u) |
                       (SAPP_BUILD_RELEASE ? SAPP_BUILD_FLAG_RELEASE : 0u)),
    .profile = SAPP_BUILD_PROFILE,
    .utc_epoch = SAPP_BUILD_UTC_EPOCH,
    .git_sha1 = SAPP_BUILD_GIT_BYTES,
    .inputs_sha256 = SAPP_BUILD_INPUTS_BYTES,
    .utc_iso = SAPP_BUILD_UTC_STR,
    .model = SAPP_BUILD_DISPLAY_MODEL,
};

static struct published_whiteboard whiteboard;
#if SAPP_WB_LEGS
static void (*flash_progress_hook)(void);
void whiteboard_set_flash_hook(void (*fn)(void)) {
    __atomic_store_n(&flash_progress_hook, fn, __ATOMIC_RELEASE);
}
#endif
_Static_assert(sizeof(struct patch_whiteboard)==416 && offsetof(struct patch_whiteboard,name)==160, "transaction ABI");
_Static_assert(sizeof(struct info_common)==32 && offsetof(struct published_whiteboard,info)==432, "identity ABI");
#if PAYLOAD_DEV_EXTRACT
_Static_assert(sizeof(struct info_dev)==120 && offsetof(struct published_whiteboard,dev)==464, "developer whiteboard ABI");
#endif
enum { WHITEBOARD_BYTES=PAYLOAD_DEV_EXTRACT ? 584 : 464 };
#if PAYLOAD_FLASH_SCRATCH_TRIAL || SAPP_WB_LEGS
_Static_assert(offsetof(struct published_whiteboard,flash)==WHITEBOARD_BYTES, "flash tail follows the complete whiteboard ABI");
#else
_Static_assert(offsetof(struct published_whiteboard,build)==WHITEBOARD_BYTES, "build tail follows the complete whiteboard ABI");
#endif
#if SAPP_WB_LEGS
_Static_assert(sizeof(struct flash_leg_progress)==40, "flash leg progress layout");
_Static_assert(offsetof(struct published_whiteboard,flash_legs)==
               offsetof(struct published_whiteboard,flash)+sizeof whiteboard.flash,
               "flash_legs tail follows flash");
_Static_assert(offsetof(struct published_whiteboard,build)==
               offsetof(struct published_whiteboard,flash_legs)+sizeof whiteboard.flash_legs,
               "build tail follows flash_legs");
#elif PAYLOAD_FLASH_SCRATCH_TRIAL
_Static_assert(offsetof(struct published_whiteboard,build)>=
               offsetof(struct published_whiteboard,flash)+sizeof whiteboard.flash,
               "build tail follows flash");
#endif
_Static_assert(sizeof(struct build_identity)==112 &&
               offsetof(struct build_identity,utc_epoch)==8 &&
               offsetof(struct build_identity,git_sha1)==16 &&
               offsetof(struct build_identity,inputs_sha256)==36 &&
               offsetof(struct build_identity,utc_iso)==68 &&
               offsetof(struct build_identity,model)==92 &&
               offsetof(struct build_identity,reserved2)==108,
               "build_identity view-4 ABI");

const struct published_whiteboard *whiteboard_get(void) { return &whiteboard; }
struct published_whiteboard *whiteboard_writer(void) { return &whiteboard; }
void whiteboard_init(void) {
#if SAPP_WB_LEGS
    whiteboard_set_flash_hook(NULL);
#endif
    memset(&whiteboard,0,sizeof whiteboard);
    whiteboard.info.version=1;
    whiteboard.job.last_verified.unit=whiteboard.job.in_flight.unit=UINT32_MAX;
    whiteboard.job.total=whiteboard.job.step_total=UINT32_MAX;
    whiteboard.build=sapp_build_identity;
}
void whiteboard_mount(unsigned state,unsigned reason,int boot) {
    whiteboard.info.mount=state;
    whiteboard.info.mount_reason=reason;
    if (boot && state!=WB_MOUNTING) {
        whiteboard.info.boot_mount=state;
        whiteboard.info.boot_reason=reason;
        whiteboard.info.known|=16;
    }
}
int whiteboard_mount_unavailable(void) {
    unsigned m=whiteboard.info.mount;
    return m==WB_FAILED || m==WB_NF_UNAVAILABLE || m==WB_ARENA_UNAVAILABLE || m==WB_DISABLED;
}
void whiteboard_nor_changed(void) { whiteboard.info.stale |= whiteboard.info.known & 3u; }
void whiteboard_transport(uint32_t gen,unsigned link,unsigned held,unsigned quarantine) {
    whiteboard.current_gen=gen;
    whiteboard.link=link;
    whiteboard.latches=(whiteboard.latches&WB_CANCEL) | (held&3) | ((quarantine&3)<<2);
    if (whiteboard.job.activity && gen!=whiteboard.origin_gen) whiteboard.latches|=WB_DETACHED;
}
void whiteboard_bind(uint32_t gen,uint16_t request) {
    whiteboard.origin_gen=gen; whiteboard.origin_req=request;
}
void whiteboard_begin(unsigned op,uint32_t gen) {
#if PAYLOAD_FLASH_SCRATCH_TRIAL || SAPP_WB_LEGS
    memset(&whiteboard.flash,0,sizeof whiteboard.flash);
#endif
#if SAPP_WB_LEGS
    memset(&whiteboard.flash_legs,0,sizeof whiteboard.flash_legs);
#endif
    struct patch_whiteboard *j=&whiteboard.job;
    if (!++j->job_serial) ++j->job_serial;
    j->operation=sap1_request() ? sap1_operation() : op; j->activity=WB_PLAN; j->result=WB_RUNNING; j->error=0;
    j->step_done=0; j->step_total=UINT32_MAX;
    whiteboard.latches&=15; whiteboard.page_errors=0;
    whiteboard_bind(gen,sap1_request());
}
void whiteboard_end(unsigned result,int error) {
#if SAPP_WB_LEGS
    whiteboard_set_flash_hook(NULL);
#endif
    sap1_retired(whiteboard.job.activity);
    whiteboard.job.result=result; whiteboard.job.error=error; whiteboard.job.activity=WB_IDLE;
    whiteboard.latches&=15;
}
int whiteboard_cancel(uint32_t serial) {
    if (!serial || serial!=whiteboard.job.job_serial || !whiteboard.job.activity) return 0;
    whiteboard.latches|=WB_CANCEL;
    return 1;
}
int whiteboard_cancelled(void) { return !!(whiteboard.latches&WB_CANCEL); }
static void le(uint8_t *p,uint64_t x,unsigned n) {
    while (n--) { *p++=(uint8_t)x; x>>=8; }
}
#if SAPP_WB_LEGS
static void put_leg(uint8_t *p,const struct flash_leg_progress *l) {
    le(p+0,__atomic_load_n(&l->units_done,__ATOMIC_RELAXED),4);
    le(p+4,__atomic_load_n(&l->units_total,__ATOMIC_RELAXED),4);
    le(p+8,__atomic_load_n(&l->unit,__ATOMIC_RELAXED),4);
    le(p+12,__atomic_load_n(&l->step_done,__ATOMIC_RELAXED),4);
    le(p+16,__atomic_load_n(&l->step_total,__ATOMIC_RELAXED),4);
    le(p+20,__atomic_load_n(&l->attempt,__ATOMIC_RELAXED),4);
    le(p+24,__atomic_load_n(&l->failures,__ATOMIC_RELAXED),4);
    le(p+28,(uint32_t)__atomic_load_n(&l->result,__ATOMIC_RELAXED),4);
    le(p+32,(uint32_t)__atomic_load_n(&l->media_error,__ATOMIC_RELAXED),4);
    p[36]=__atomic_load_n(&l->phase,__ATOMIC_RELAXED);
    p[37]=__atomic_load_n(&l->state,__ATOMIC_RELAXED);
    p[38]=__atomic_load_n(&l->touched,__ATOMIC_RELAXED);
    p[39]=0;
}
#endif
unsigned whiteboard_encode(unsigned view,void *out,unsigned capacity) {
    static const uint16_t sizes[]={48,416,200,96,112};
    if (view>=5 || !out || capacity<sizes[view]) return 0;
#if SAPP_WB_LEGS
    if (view==0 || view==3) {
        void (*hook)(void)=__atomic_load_n(&flash_progress_hook,__ATOMIC_ACQUIRE);
        if (hook) hook();
    }
#endif
    uint8_t *p=out;
    const struct patch_whiteboard *j=&whiteboard.job;
    const struct info_common *i=&whiteboard.info;
    if (view==0) {
        p[0]=1; p[1]=whiteboard.link; p[2]=j->operation; p[3]=j->activity;
        le(p+4,whiteboard.current_gen,4); le(p+8,whiteboard.origin_gen,4);
        le(p+12,j->job_serial,4); le(p+16,whiteboard.origin_req,2);
        p[18]=j->archive; p[19]=j->durable_phase; p[20]=j->result;
        switch (j->activity) {
        case WB_TRANSFER:
            p[21]=(j->operation==SAP1_OP_NAND_PULL || j->operation==SAP1_OP_NAND_LPULL ||
                   j->operation==SAP1_OP_NAND_DUMP) ? SAP1_U_PAGES : SAP1_U_BYTES;
            break;
        case WB_PLAN: case WB_RECHECK: case WB_VERIFY: p[21]=SAP1_U_BYTES; break;
        case WB_TARGET: p[21]=j->operation==SAP1_OP_FLASH ? SAP1_U_BYTES : SAP1_U_TXN; break;
        case WB_ARCHIVING: case WB_CLEANUP: p[21]=SAP1_U_PAGES; break;
        default: p[21]=SAP1_U_UNKNOWN;
        }
        p[22]=(whiteboard.latches&15)|(i->mount<<4);
        p[23]=(whiteboard.latches>>4)|(i->mount_reason<<2);
        le(p+24,(uint32_t)j->error,4); le(p+28,j->step_done,4); le(p+32,j->step_total,4);
        le(p+36,j->done,4); le(p+40,j->total,4); le(p+44,whiteboard.page_errors,4);
    } else if (view==1) {
        le(p,j->root_generation,8); le(p+8,j->applied_generation,8); le(p+16,j->applied_utc,8);
        const uint32_t words[]={j->job_serial,j->done,j->total,j->step_done,j->step_total,(uint32_t)j->error,
            j->last_verified.region,j->last_verified.unit,j->in_flight.region,j->in_flight.unit,
            j->model,j->firmware,j->file_version,j->root_version};
        for(unsigned k=0;k<14;k++) le(p+24+4*k,words[k],4);
        memcpy(p+80,&j->operation,8); memcpy(p+88,j->transaction,16); memcpy(p+104,j->forward_sha256,32);
        for(unsigned k=0;k<PATCH_MAX_MEMBERS;k++) {
            le(p+136+8*k,j->member[k].region,4); le(p+140+8*k,j->member[k].units,4);
        }
        memcpy(p+160,j->name,sizeof j->name);
    } else if (view==2) {
        memcpy(p,i,32);
#if PAYLOAD_DEV_EXTRACT
        const struct info_dev *d=&whiteboard.dev;
        le(p+32,d->sampled_ms,8); le(p+40,d->sectors,8); le(p+48,d->fs_bytes,8); le(p+56,d->fs_free,8);
        le(p+64,d->known,4); le(p+68,d->strap,4); le(p+72,(uint32_t)d->fs_result,4);
        memcpy(p+76,d->card_model,40); memcpy(p+116,d->card_serial,20); memcpy(p+136,d->card_fw,8);
        memcpy(p+144,&d->battery_reason,8);
        if (d->known&(1u<<16)) {
            le(p+152,probe_boot.current_el,8); le(p+160,probe_boot.sctlr,8); le(p+168,probe_boot.scr,8);
            le(p+176,probe_boot.spsel,8); le(p+184,probe_boot.daif,8); le(p+192,probe_boot.vbar,8);
        } else memset(p+152,0,48);
#else
        memset(p+32,0,168);
#endif
    } else if (view==3) {
        p[0]=1;
#if PAYLOAD_FLASH_SCRATCH_TRIAL || SAPP_WB_LEGS
        p[1]=whiteboard.flash.kind;
#else
        p[1]=0;
#endif
#if SAPP_WB_LEGS
        p[2]=whiteboard.flash_legs.mode;
        p[3]=(whiteboard.flash_legs.active ? 1u : 0u) |
             (whiteboard.flash.touched ? 2u : 0u) |
             ((whiteboard.latches & WB_CANCEL) ? 4u : 0u);
#elif PAYLOAD_FLASH_SCRATCH_TRIAL
        p[2]=0;
        p[3]=(whiteboard.flash.touched ? 2u : 0u) |
             ((whiteboard.latches & WB_CANCEL) ? 4u : 0u);
#else
        p[2]=0;
        p[3]=(whiteboard.latches & WB_CANCEL) ? 4u : 0u;
#endif
        le(p+4,j->job_serial,4); le(p+8,whiteboard.origin_gen,4);
        le(p+12,whiteboard.origin_req,2);
        p[14]=j->activity; p[15]=j->result;
#if SAPP_WB_LEGS
        put_leg(p+16,&whiteboard.flash_legs.li);
        put_leg(p+56,&whiteboard.flash_legs.eg);
#else
        memset(p+16,0,80);
#endif
    } else {
        /* View 4: baked build-identity snapshot published at boot; zero compute per read. */
        memcpy(p,&whiteboard.build,sizeof whiteboard.build);
    }
    return sizes[view];
}
