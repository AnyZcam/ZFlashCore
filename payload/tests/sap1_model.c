/* Include only the external fixture's CDC slots, spies and ctypes ABI.
 * Its reference parser and response builders are excluded by SAP1_EXTERNAL_CODEC. */
#include <stdio.h>
#include "client_framed.h"
#include "whiteboard.h"
#include "probe.h"
struct probe_boot_state probe_boot;
#define sap1_service model_service
#define sap1_init model_init
#include SAP1_FIXTURE_SOURCE
#undef sap1_init
#undef sap1_service

static struct {
    unsigned active, waiting, confirmed, steps;
    struct sap1_stream stream;
    struct sap1_end end;
    uint8_t sha[32];
    char name[256];
} job;
static int record_operands;
static unsigned recorded_len;
static uint8_t recorded_args[291];
void fixture_golden_ops(const char *build,const uint8_t *bits,int record) {
    snprintf(rec.build,sizeof rec.build,"%s",build); memcpy(rec.op_bits,bits,32);
    record_operands=record; recorded_len=UINT32_MAX;
}
unsigned fixture_recorded(void *out) {
    if(recorded_len<=sizeof recorded_args) memcpy(out,recorded_args,recorded_len);
    return recorded_len;
}
void fixture_seed_stream(const struct sap1_stream *s,const struct sap1_end *e) {
    job.stream=*s; job.end=*e;
}
void fixture_golden_flush(void) { stub_cdc_flush_wire_out(); }
void fixture_seed_serial(unsigned n) { whiteboard_writer()->job.job_serial=n; }
void fixture_seed_worker(unsigned waiting,unsigned confirmed) {
    job.active=1; job.waiting=waiting; job.confirmed=confirmed; job.steps=UINT32_MAX;
}
/* Golden responses carry a snapshot rather than a producer event history.
 * Reconstruct the published RAM fields on this little-endian native fixture
 * and run the production serializer. In particular, unit is derived from the
 * operation and worker phase. It is never supplied as an expected byte. */
static int captured_publication;
void fixture_capture_view(unsigned view,const uint8_t *p) {
    struct published_whiteboard *board=whiteboard_writer();
    captured_publication=1;
    if(view==1) {
        memcpy(&board->job,p,sizeof board->job);
        return;
    }
    if(view==2) {
        memcpy(&board->info,p,sizeof board->info);
        memcpy(&board->dev,p+32,sizeof board->dev);
        memcpy(&probe_boot,p+152,sizeof probe_boot);
        return;
    }
    struct patch_whiteboard *j=&board->job;
    board->link=p[1]; j->operation=p[2]; j->activity=p[3];
    board->current_gen=rd_le32(p+4); board->origin_gen=rd_le32(p+8);
    j->job_serial=rd_le32(p+12); board->origin_req=rd_le16(p+16);
    j->archive=p[18]; j->durable_phase=p[19]; j->result=p[20];
    board->latches=(p[22]&15)|((p[23]&3)<<4);
    board->info.mount=p[22]>>4; board->info.mount_reason=p[23]>>2;
    j->error=(int32_t)rd_le32(p+24); j->step_done=rd_le32(p+28); j->step_total=rd_le32(p+32);
    j->done=rd_le32(p+36); j->total=rd_le32(p+40); board->page_errors=rd_le32(p+44);
}
static void sync_view(void) {
    const struct published_whiteboard *p=whiteboard_get();
    if(record_operands!=2) { wb.link=sap1_link(); wb.current_gen=cdc_generation(); }
    if (p->job.job_serial && record_operands!=2) {
        wb.activity=p->job.activity; wb.result=p->job.result; wb.error=p->job.error;
        wb.job_serial=p->job.job_serial; wb.origin_gen=p->origin_gen; wb.origin_req_id=p->origin_req;
        wb.operation=p->job.operation; wb.durable_phase=p->job.durable_phase;
        wb.job_detached=(p->latches&WB_DETACHED)!=0; wb.cancel_req=(p->latches&WB_CANCEL)!=0;
    }
}
/* The test injects arbitrary opaque view bytes, including combinations no
 * actual worker can publish. Use its explicit view source for that test. */
unsigned __real_whiteboard_encode(unsigned v,void *out,unsigned n);
unsigned __wrap_whiteboard_encode(unsigned v,void *out,unsigned n) {
    if(captured_publication) return __real_whiteboard_encode(v,out,n);
    sync_view(); return sap1_encode_view(v,out,n);
}
unsigned cdc_rx_pending(void) { return stub_cdc.rx_count || stub_cdc.rx_have; }
void sap1_transport_pump(void) { stub_cdc_flush_wire_out(); }
void model_init(void) { captured_publication=0; record_operands=0; memset(&job,0,sizeof job); whiteboard_init(); sap1_init(); sync_view(); }
void model_service(void) {
    if(!captured_publication) whiteboard_transport(cdc_generation(),sap1_link(),cdc_lease_diag.held_mask,cdc_lease_diag.quarantine_mask);
    sap1_service(); sync_view();
}
void sap1_on_generation(unsigned gen,unsigned connected) { (void)gen; (void)connected; }
int sap1_ep0_request(uint8_t t,uint8_t r,uint16_t v,uint16_t i,uint16_t n,uint8_t *out,unsigned *len) {
    ++rec.ep0_calls; *len=whiteboard_ep0(stub_cdc.configured,t,r,v,i,n,out);
    if (!*len) { ++rec.ep0_stalls; return -1; } return 0;
}
void sap1_fixture_trace(unsigned event) {
    if (event==1) ++rec.bad_frame_faults;
    if (event==2) ++rec.dropped_pre_hello;
    if (event==3) ++rec.dropped_stale_e;
    if (event==4) ++rec.bad_payload_crcs;
}
const uint8_t *sap1_identity(const char **model,const char **build) {
    static uint8_t policy[3];
    policy[0]=rec.dev_profile; policy[1]=rec.text_shell; policy[2]=rec.mutation_policy;
    *model=rec.model; *build=rec.build; return policy;
}
const uint8_t *sap1_opmap(void) { return rec.op_bits; }
int sap1_worker_active(void) { return job.active; }
int sap1_worker_local(void) { return job.active && job.confirmed && rec.commit_survives_disc; }
static void ended(unsigned result,int error) {
    job.active=0; whiteboard_end(result,error);
}
void sap1_worker_detach(void) { if(job.active && !sap1_worker_local()) ended(WB_CANCELLED,0); }
int sap1_worker_challenge(uint32_t *target) { *target=rec.target_crc32; return job.waiting; }
void sap1_worker_confirm(uint32_t value) {
    ++rec.confirm_calls; job.waiting=0;
    if(value!=rec.target_crc32) { ended(WB_ERROR,-13); return; }
    job.confirmed=1; whiteboard_writer()->job.durable_phase=2;
}
int sap1_worker_stream(struct sap1_stream *d) { *d=job.stream; return d->dir!=0; }
void sap1_worker_end(struct sap1_end *end) { *end=job.end; }
unsigned sap1_execute(unsigned op,uint8_t *p,unsigned n) {
    unsigned id=sap1_request(),prefix=0;
    if(record_operands==1) {
        recorded_len=n; memcpy(recorded_args,p,n); return SAP1_OK;
    }
    if(op==SAP1_OP_VER || op==SAP1_OP_INFO) return SAP1_OK;
    if(op==SAP1_OP_FLASH) return n ? SAP1_BAD_ARGS : SAP1_UNAVAILABLE;
    if(op==SAP1_OP_REVERT || op==SAP1_OP_PATCH_LIST) { if(n) return SAP1_BAD_ARGS; }
    else if(op==SAP1_OP_PATCH_UPLOAD || op==SAP1_OP_CARD_PUSH || op==SAP1_OP_CARD_PULL ||
            op==SAP1_OP_PATCH_APPLY || op==SAP1_OP_PATCH_CHECK) {
        prefix=op==SAP1_OP_PATCH_UPLOAD ? 36 : op==SAP1_OP_CARD_PUSH ? 4 : 0;
        if(n<=prefix || n-prefix>255 || memchr(p+prefix,0,n-prefix)) return SAP1_BAD_ARGS;
        if(prefix && cdc_rx_blocked()) return SAP1_UNAVAILABLE;
        if(prefix==36 && rd_le32(p)<192) return SAP1_BAD_ARGS;
    } else if(op==SAP1_OP_NOR_PULL &&
              (n!=8 || rd_le32(p)>=0x8000000u || rd_le32(p+4)>0x8000000u-rd_le32(p))) return SAP1_BAD_ARGS;
    ++rec.dispatch_calls; ++rec.storage_calls; record_call(op,id,n,0,0,0);
    if(op==SAP1_OP_PATCH_LIST) return SAP1_OK;
    memset(&job,0,sizeof job); whiteboard_begin(op,cdc_generation()); job.active=1;
    job.steps=rec.async_steps_remaining;
    if(op==SAP1_OP_PATCH_APPLY || op==SAP1_OP_REVERT) {
        job.waiting=1; whiteboard_writer()->job.activity=WB_CONSENT;
    } else if(op==SAP1_OP_CARD_PUSH || op==SAP1_OP_PATCH_UPLOAD) {
        uint32_t size=rd_le32(p);
        job.stream=(struct sap1_stream){.dir=1,.format=1,.bytes=size,.requested=size};
        rec.rx_sink_len=rec.rx_sink_crc=0;
        if(prefix==36) { memcpy(job.sha,p+4,32); memcpy(job.name,p+36,n-36);
                         job.end.sha=job.sha; job.end.name=job.name; }
        cdc_rx_begin(size);
    } else if(op==SAP1_OP_CARD_PULL || op==SAP1_OP_NAND_PULL || op==SAP1_OP_NAND_LPULL || op==SAP1_OP_NOR_PULL) {
        unsigned fmt=op==SAP1_OP_NAND_PULL ? 2 : op==SAP1_OP_NAND_LPULL ? 3 : 1;
        unsigned count=fmt==1 ? rec.tx_src_len : fmt==3 ? rd_le32(p+4)-rd_le32(p)+1 : rec.tx_native_pages;
        uint64_t bound=fmt==1 ? rec.tx_src_len : (uint64_t)(fmt==2 ? 2088 : 2064)*count+64*((count+6)/7)+2688;
        job.stream=(struct sap1_stream){.dir=2,.format=fmt,.bytes=bound,.requested=count,
            .native_job=fmt==1 ? 0 : whiteboard_get()->job.job_serial,.nonce=fmt==2 ? rd_le32(p) : 0};
        rec.tx_src_pos=0;
    }
    if(job.stream.dir) whiteboard_writer()->job.activity=WB_TRANSFER;
    return SAP1_ASYNC;
}
void sap1_worker_step(void) {
    if(!job.active) return;
    if(whiteboard_cancelled()) { ended(WB_CANCELLED,0); return; }
    if(job.waiting) return;
    if(job.stream.dir==1) {
        unsigned left=job.stream.requested-rec.rx_sink_len;
        struct cdc_rx_lease lease;
        if(left>=CDC_STREAM_CHUNK && cdc_rx_lend(&lease)) {
            memcpy(rec.rx_sink+rec.rx_sink_len,lease.data,lease.length);
            rec.rx_sink_len+=lease.length;
            if(!cdc_rx_release(&lease,!stub_cdc.rx_fail_retire)) { sap1_fault(); return; }
        } else rec.rx_sink_len+=cdc_read_block(rec.rx_sink+rec.rx_sink_len,left);
        if(rec.rx_sink_len!=job.stream.requested) return;
        cdc_rx_end();
        if(cdc_rx_pending()) { sap1_fault(); return; }
        job.end.extent=job.end.bytes=rec.rx_sink_len;
        job.end.crc=rec.rx_sink_crc=crc32_calc(rec.rx_sink,rec.rx_sink_len);
        job.end.end=1; ended(rec.rx_fail_sink_after ? WB_ERROR : WB_SUCCESS,rec.rx_fail_sink_after ? -5 : 0);
    } else if(job.stream.dir==2) {
        unsigned limit=rec.tx_fail_midstream ? rec.tx_fail_midstream : rec.tx_src_len;
        if(rec.tx_src_pos<limit) {
            uint8_t *p=cdc_tx_reserve(); if(!p) return;
            unsigned n=limit-rec.tx_src_pos; if(n>CDC_STREAM_CHUNK) n=CDC_STREAM_CHUNK;
            memcpy(p,rec.tx_src+rec.tx_src_pos,n); rec.tx_src_pos+=n; cdc_tx_commit(n); return;
        }
        if(!cdc_tx_idle()) return;
        if(rec.tx_fail_midstream) { sap1_fault(); return; }
        job.end.bytes=rec.tx_src_len; job.end.extent=job.stream.format==1 ? rec.tx_src_len : rec.tx_native_pages;
        job.end.errors=rec.tx_native_page_errors; job.end.holes=rec.tx_native_holes;
        job.end.end=rec.tx_native_early_footer ? 2 : 1; job.end.crc=rec.tx_src_crc;
        ended(rec.tx_native_early_footer ? WB_ERROR : WB_SUCCESS,0);
    } else if(!job.steps || !--job.steps) {
        if(job.confirmed) whiteboard_writer()->job.durable_phase=3;
        ended(WB_SUCCESS,0);
    }
}
