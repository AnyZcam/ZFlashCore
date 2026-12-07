#include "model_profile.h"
#if PAYLOAD_FLASH_SCRATCH_TRIAL
#include "client_flash_trial.h"
#include "whiteboard.h"
#include "nor.h"
#include "nand_ftl.h"
#include "crc32.h"
#include "patch_job.h"
#include <string.h>

/* The build fixes both ZR C1.11 trial destinations. */
/* NOTE: FLASH_SCRATCH_UNIT (u885) lies inside ZR's protected tail (u800..u1023) after widening; retarget before future live use. */
_Static_assert(NOR_UNIT==FLASH_GROUP_BYTES && NAND_FTL_LPAGE_BYTES==FLASH_LPAGE,"ZR scratch geometry");
static int erase_group(void *ctx,uint32_t group) {
    (void)ctx;
    return group ? NOR_ARGUMENT : nor_erase(FLASH_SCRATCH_UNIT);
}
static int nor_write_page(void *ctx,uint32_t group,uint32_t off,const uint8_t *p,uint32_t n) {
    (void)ctx;
    if (group || off>NOR_UNIT-FLASH_NOR_PAGE || off%FLASH_NOR_PAGE || n!=FLASH_NOR_PAGE) return NOR_ARGUMENT;
    return nor_program(FLASH_SCRATCH_UNIT*NOR_UNIT+off,p,n);
}
static int nor_read_part(void *ctx,uint32_t group,uint32_t off,uint8_t *p,uint32_t n) {
    (void)ctx;
    if (group || off>=NOR_UNIT || n>NOR_UNIT-off) return NOR_ARGUMENT;
    return nor_stream_read(FLASH_SCRATCH_UNIT*NOR_UNIT+off,p,n);
}
static int li_write_page(void *ctx,uint32_t lpn,uint32_t off,const uint8_t *p,uint32_t n) {
    (void)ctx;
    if (lpn!=FLASH_SCRATCH_LPN || off || n!=FLASH_LPAGE) return ND_RANGE;
    /* Re-attach only if an earlier physical failure invalidated the map. */
    unsigned rc=nand_ftl_patch_open(FLASH_SCRATCH_LPN+1);
    if (whiteboard_cancelled()) return ND_SESSION;
    return rc ? (int)rc : nand_nisi_write(lpn,FLASH_SCRATCH_LPN+1,p);
}
static int li_read_page(void *ctx,uint32_t lpn,uint32_t off,uint8_t *p,uint32_t n) {
    (void)ctx;
    if (lpn!=FLASH_SCRATCH_LPN || off || n!=FLASH_LPAGE) return ND_RANGE;
    unsigned mapped=0, rc=nand_ftl_patch_page(lpn,p,&mapped);
    return rc ? (int)rc : mapped ? ND_OK : ND_HASH;
}
static const struct flash_media eg_media={NULL,erase_group,nor_write_page,nor_read_part};
static const struct flash_media li_media={NULL,NULL,li_write_page,li_read_page};
static int package_error(enum update_result r) {
    if (r==UPDATE_IO) return whiteboard_cancelled() ? PATCH_CANCELLED : PATCH_IO;
    if (r==UPDATE_MEMBER_CRC || r==UPDATE_AGGREGATE_CRC) return PATCH_FILE_HASH;
    return PATCH_FORMAT;
}
static void start_hash(struct flash_trial *t,enum trial_phase phase) {
    t->pos=0; t->target_crc=t->recheck_crc=UINT32_MAX; t->phase=phase;
}
static int capture(struct flash_trial *t,const struct patch_reader *file,uint8_t *stage,uint8_t *work,unsigned capacity) {
    struct update_plan *p=&t->package;
    const struct update_member *m=&p->member[t->role];
    struct patch_whiteboard *w=&whiteboard_writer()->job;
    if (t->phase==FT_DIRECTORY) {
        enum update_result r=update_plan_open(p,file,UPDATE_ZR);
        if (r!=UPDATE_MORE) return package_error(r);
        if (!m->name[0] || !m->bytes || m->bytes>NOR_UNIT ||
            (t->role==UPDATE_LI && m->bytes!=FLASH_LPAGE)) return PATCH_TARGET;
        t->stage_crc=UINT32_MAX;
        t->phase=FT_VERIFY_FILE;
    } else {
        uint32_t at=p->position;
        enum update_result r=update_plan_step(p,file,work,capacity);
        if (r!=UPDATE_MORE && r!=UPDATE_DONE) return package_error(r);
        /* The parser never combines data and its CRC in a single read. Capture
         * the same checked bytes, without reopening or rereading the file. */
        if (at>=m->offset && at-m->offset<m->bytes) {
            unsigned n=p->position-at;
            if (n>m->bytes-(at-m->offset)) return PATCH_FORMAT;
            memcpy(stage+(at-m->offset),work,n);
            t->stage_crc=crc32_update(t->stage_crc,work,n);
        }
        if (r==UPDATE_DONE) start_hash(t,FT_PREIMAGE);
    }
    w->activity=WB_VERIFY; w->step_done=p->position; w->step_total=p->body_bytes;
    return PATCH_OK;
}
static int hash_target(struct flash_trial *t,uint8_t *stage,uint8_t *work) {
    const struct update_member *m=&t->package.member[t->role];
    int li=t->role==UPDATE_LI;
    unsigned size=li ? FLASH_LPAGE : NOR_UNIT, n=li ? FLASH_LPAGE : NOR_DATA_MAX;
    if (li) {
        unsigned mapped=0;
        if (nand_ftl_patch_open(FLASH_SCRATCH_LPN+1) || nand_ftl_patch_page(FLASH_SCRATCH_LPN,work,&mapped)) return PATCH_IO;
        /* lpull returns the current page bytes for a mapping and zeros for a hole. */
    } else if (nor_read_part(NULL,0,t->pos,work,n)) return PATCH_IO;
    t->target_crc=crc32_update(t->target_crc,work,n);
    if (t->phase==FT_RECHECK && t->pos<m->bytes) {
        unsigned count=m->bytes-t->pos;
        t->recheck_crc=crc32_update(t->recheck_crc,stage+t->pos,count<n ? count : n);
    }
    t->pos+=n;
    struct patch_whiteboard *w=&whiteboard_writer()->job;
    w->activity=t->phase==FT_RECHECK ? WB_RECHECK : WB_PLAN;
    w->step_done=t->pos; w->step_total=size;
    if (t->pos!=size) return PATCH_OK;
    if ((t->target_crc^UINT32_MAX)!=t->required_crc)
        return PAYLOAD_DEV_EXTRACT ? PATCH_CONFIRM : PATCH_PREIMAGE;
    if (t->phase==FT_PREIMAGE) { t->phase=FT_CONSENT; return PATCH_OK; }
    if (t->stage_crc!=t->recheck_crc) return PATCH_FILE_HASH;
    enum flash_result r=li ? flash_li_begin(&t->seq,FLASH_SCRATCH_LPN,stage,m->bytes)
                           : flash_eg_begin(&t->seq,1,stage,m->bytes);
    if (r!=FS_MORE) return PATCH_TARGET;
    t->phase=FT_EXEC;
    return PATCH_OK;
}
static int execute(struct flash_trial *t,uint8_t *work) {
    struct flash_sequence *s=&t->seq;
    struct published_whiteboard *w=whiteboard_writer();
    int li=t->role==UPDATE_LI;
    enum flash_phase phase=s->phase;
    int writing=phase==FS_ERASE || phase==FS_PROGRAM || phase==FS_LWRITE;
    w->flash.phase=1+phase;
    w->flash.attempt=li ? s->failures+1 : s->attempt;
    w->job.activity=writing ? WB_TARGET : WB_VERIFY;
    w->job.step_done=s->offset; w->job.step_total=li ? FLASH_LPAGE : NOR_UNIT;
    patch_control_point();
    if (whiteboard_cancelled()) return PATCH_CANCELLED;
    if (writing) w->flash.touched=1;
    enum flash_result r=flash_sequence_step(s,li ? &li_media : &eg_media,work);
    w->flash.failures=s->failures; w->flash.verified=s->verified;
    w->job.done=s->verified;
    if (r==FS_DONE) { t->phase=FT_DONE; w->job.step_done=w->job.step_total; return PATCH_OK; }
    if (whiteboard_cancelled()) return PATCH_CANCELLED;
    if (r==FS_MORE) return PATCH_OK;
    return r==FS_MISMATCH ? PATCH_VERIFY : PATCH_IO;
}
int flash_trial_step(struct flash_trial *t,const struct patch_reader *file,uint8_t *stage,uint8_t *work,unsigned capacity) {
    if (t->phase<=FT_VERIFY_FILE) return capture(t,file,stage,work,capacity);
    if (t->phase==FT_PREIMAGE || t->phase==FT_RECHECK) return hash_target(t,stage,work);
    if (t->phase==FT_CONSENT) { start_hash(t,FT_RECHECK); return PATCH_OK; }
    if (t->phase==FT_EXEC) return execute(t,work);
    return PATCH_STATE;
}
#endif
