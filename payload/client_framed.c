/* SAP1 v1. One foreground, one control frame in flight, no framing inside a body. */
#include "client_framed.h"
#include "whiteboard.h"
#include "client_dispatch.h"
#include "crc32.h"
#include "usb/cdc.h"
#include <string.h>

struct sap1_buffers client_buffers;
#define RX client_buffers.rx
#define TX client_buffers.tx
#define OUT ((uint8_t *)client_buffers.output)
#define PRE (SAP1_HDR_BYTES+SAP1_E_BYTES)
struct link_state {
    uint64_t nonce;
    uint32_t gen, age, challenge;
    uint16_t high, id, read, sent, txlen, text;
    uint8_t header[16], link, op, connected, payload, result, upgrade, optional_lf;
    uint8_t stepping, discard, owns, ready, consent, detach, sealed, phase, bound;
};
static struct link_state s;
enum { NO_CHALLENGE, CHALLENGE_SENT, CHALLENGE_USED };
/* Native conformance fixtures count otherwise silent drops. */
#ifndef SAP1_TRACE
#define SAP1_TRACE(event) ((void)0)
#endif
_Static_assert(sizeof s<=64,"SAP1 control state");
static unsigned lenstr(const char *p) { unsigned n=0; while(p[n]) ++n; return n; }
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static unsigned get16(const uint8_t *p) { return p[0]|(unsigned)p[1]<<8; }
static void put(uint8_t *p,uint64_t v,unsigned n) { while(n--) { *p++=(uint8_t)v; v>>=8; } }
static uint32_t crc(const uint8_t *p,unsigned n) { return ~crc32_update(UINT32_MAX,p,n); }
static void link_to(unsigned state) { s.link=state; whiteboard_writer()->link=state; }
unsigned sap1_link(void) { return s.link; }
unsigned sap1_request(void) { return s.id; }
unsigned sap1_operation(void) { return s.op; }
void sap1_retired(unsigned activity) { if(s.id && whiteboard_get()->origin_req==s.id) s.phase=activity; }
static int same_session(void) { return s.gen==cdc_generation() && s.connected==cdc_connected(); }
static void flush(void) {
    if (!same_session()) return;
    if(s.sent<s.txlen) {
        unsigned written=cdc_write(TX+s.sent,s.txlen-s.sent);
        if(written) s.age=0;
        s.sent+=written;
    }
    if(s.sent==s.txlen) s.sent=s.txlen=0;
}
static void epoch(uint8_t *p) { put(p,s.gen,4); put(p+4,s.nonce,8); }
static void send(unsigned kind,unsigned code,unsigned id,unsigned n) {
    TX[0]=SAP1_MAGIC0; TX[1]=SAP1_MAGIC1; TX[2]=kind; TX[3]=code;
    put(TX+4,id,2); put(TX+6,n+12,2); epoch(TX+16);
    put(TX+8,crc(TX+16,n+12),4); put(TX+12,crc(TX,12),4);
    s.txlen=PRE+n; s.sent=0; flush();
}
static void fin(unsigned id,unsigned code,unsigned op,unsigned phase,int detail,uint32_t job,unsigned n) {
    OUT[0]=op; OUT[1]=phase; put(OUT+2,0,2); put(OUT+4,(uint32_t)detail,4); put(OUT+8,job,4);
    send(SAP1_K_FIN,code,id,SAP1_FIN_COMMON+n);
}
static void reject(unsigned id,unsigned op,unsigned code) {
    OUT[0]=op; OUT[1]=code; send(SAP1_K_RESP,SAP1_R_CONTROL_REJECT,id,2);
}
void sap1_fault(void) {
    if(s.link==SAP1_LINK_FAULT) return;
    SAP1_TRACE(1); s.txlen=s.sent=s.text=0;
    s.detach=s.owns || ((s.id || !s.link) && whiteboard_get()->job.activity);
    link_to(SAP1_LINK_FAULT);
}
void sap1_text_fault(void) { sap1_fault(); }
int sap1_upgrade(const char *line,unsigned crlf) {
    if (!PAYLOAD_TEXT_SHELL) return 0;
    const char *word="api 1";
    while (*word && *word==*line) { ++line; ++word; }
    if (*word || *line) return 0;
    if (cdc_rx_pending()) {
        uint8_t c;
        if (!crlf || !cdc_read(&c) || c!='\n' || cdc_rx_pending()) { sap1_fault(); return 1; }
        crlf=0;
    }
    s.upgrade=1; s.optional_lf=crlf; link_to(SAP1_LINK_AWAIT_HELLO); return 1;
}
static void new_epoch(void) {
    unsigned gen=cdc_generation(), conn=cdc_connected();
    unsigned old=s.link!=SAP1_LINK_TEXT && s.owns;
    uint32_t serial=s.challenge;  /* Challenge numbers are local to this boot. */
    memset(&s,0,sizeof s); s.gen=gen; s.connected=conn; s.detach=old; s.challenge=serial;
    whiteboard_writer()->current_gen=gen;
    link_to(PAYLOAD_TEXT_SHELL ? SAP1_LINK_TEXT : SAP1_LINK_AWAIT_HELLO);
}
void sap1_init(void) { memset(&s,0,sizeof s); new_epoch(); }
void sap1_tick(unsigned us) {
    if(s.link!=SAP1_LINK_FAULT && (s.read || s.payload || s.txlen || (s.ready && !s.sealed))) {
        s.age=us>UINT32_MAX-s.age ? UINT32_MAX : s.age+us;
        if(s.age>=30000000u) sap1_fault();
    }
}
static void emit_text(void) {
    if(s.text) { unsigned n=s.text; s.text=0; send(SAP1_K_TEXT,0,s.id,n); }
}
void sap1_putc(char c) {
    if(s.link!=SAP1_LINK_OPEN || !s.id || s.discard || !same_session()) return;
    /* A worker can print synchronously. Pump the controller, without stepping
     * that worker, when its informational frame spans more than one slice. */
    if(s.text==SAP1_TEXT_MAX) emit_text();
    for(unsigned i=0;s.txlen && i<65536 && same_session();++i) { sap1_transport_pump(); if(same_session()) flush(); }
    if(s.txlen || !same_session()) { sap1_fault(); return; }
    OUT[s.text++]=(uint8_t)c;
}
static void hello(unsigned n) {
    if(n!=12 || !RX[0] || RX[0]>RX[1] || RX[2] || RX[3]) return;
    uint64_t nonce=get32(RX+4)|((uint64_t)get32(RX+8)<<32);
    if(!nonce) return;
    if(s.bound && (s.id || s.nonce!=nonce)) {
        fin(0,s.nonce!=nonce ? SAP1_STALE : SAP1_BUSY,SAP1_OP_HELLO,
            whiteboard_get()->job.activity,0,whiteboard_get()->job.job_serial,0);
        return;
    }
    s.nonce=nonce;
    if(RX[0]>1 || RX[1]<1) {
        link_to(SAP1_LINK_AWAIT_HELLO);
        OUT[0]=OUT[1]=1; send(SAP1_K_FIN,SAP1_VERSION_E,0,2); return;
    }
    const char *model,*build;
    const uint8_t *policy=sap1_identity(&model,&build);
    unsigned m=lenstr(model),b=lenstr(build);
    OUT[0]=1; memcpy(OUT+1,policy,3);
    put(OUT+4,SAP1_MAX_RX,2); put(OUT+6,SAP1_MAX_TX,2);
    memcpy(OUT+8,sap1_opmap(),32);
    OUT[40]=m; OUT[41]=b; memcpy(OUT+42,model,m); memcpy(OUT+42+m,build,b);
    s.bound=1; link_to(SAP1_LINK_OPEN); send(SAP1_K_FIN,SAP1_OK,0,42+m+b);
}
static void control(unsigned op,unsigned id,unsigned n,int fresh) {
    const uint8_t *p=RX+12;
    const struct patch_whiteboard *j=&whiteboard_get()->job;
    unsigned code=SAP1_BAD_ARGS;
    if(op==SAP1_OP_STATUS && n==1) {
        uint8_t *v=OUT+(fresh ? SAP1_FIN_COMMON : 0);
        unsigned bytes=whiteboard_encode(p[0],v+1,SAP1_TEXT_MAX-SAP1_FIN_COMMON-1);
        if(bytes) {
            v[0]=p[0];
            if(fresh) fin(id,SAP1_OK,op,0,0,0,bytes+1);
            else send(SAP1_K_RESP,SAP1_R_STATE,id,bytes+1);
            return;
        }
    } else if(op==SAP1_OP_CANCEL && n==4) {
        code=SAP1_STALE;
        if(whiteboard_cancel(get32(p))) {
            if(fresh) fin(id,SAP1_OK,op,j->activity,0,j->job_serial,0);
            else { put(OUT,j->job_serial,4); send(SAP1_K_RESP,SAP1_R_CANCEL_REQUESTED,id,4); }
            return;
        }
    } else if(op==SAP1_OP_CONFIRM && n==13) {
        code=SAP1_STALE;
        if(!fresh && s.consent==CHALLENGE_SENT && get32(p)==j->job_serial &&
           get32(p+4)==s.challenge && p[8]==s.op) {
            uint32_t target;
            if(sap1_worker_challenge(&target)) {
                uint32_t value=get32(p+9);
                s.consent=CHALLENGE_USED; sap1_worker_confirm(value);
                if(value==target && sap1_worker_active() && !s.text && !s.txlen) {
                    OUT[0]=0;
                    send(SAP1_K_RESP,SAP1_R_STATE,id,1+whiteboard_encode(0,OUT+1,SAP1_TEXT_MAX-1));
                }
                return;
            }
        }
    }
    if(fresh) fin(id,code,op,0,0,code==SAP1_STALE ? j->job_serial : 0,0); else reject(id,op,code);
}
static void frame(unsigned n) {
    unsigned op=s.header[3],id=get16(s.header+4),ok=crc(RX,n)==get32(s.header+8);
    if(op==SAP1_OP_HELLO) { if(ok && !id) hello(n); return; }
    uint8_t e[12]; epoch(e);
    if(s.link!=SAP1_LINK_OPEN) { SAP1_TRACE(2); return; }
    if(n<12 || memcmp(e,RX,12)) { SAP1_TRACE(3); return; }
    int fresh=id>s.high,ctl=op>=2 && op<=4;
    if(fresh) s.high=id;
    if(!ok) {
        SAP1_TRACE(4);
        if(fresh) fin(id,SAP1_BAD_PAYLOAD_CRC,op,0,0,0,0);
        else if(id && ctl && id==s.id) reject(id,op,SAP1_BAD_PAYLOAD_CRC);
    } else if(!id) reject(id,op,SAP1_BAD_ARGS);
    else if(fresh && s.id) fin(id,SAP1_BUSY,op,whiteboard_get()->job.activity,0,whiteboard_get()->job.job_serial,0);
    else if(ctl && (fresh || id==s.id)) control(op,id,n-12,fresh);
    else if(id==s.id) reject(id,op,SAP1_BUSY);
    else if(!fresh) reject(id,op,SAP1_STALE);
    else if(whiteboard_get()->job.activity) fin(id,SAP1_BUSY,op,0,0,0,0);
    else if(!(sap1_opmap()[op>>3]&(1u<<(op&7)))) fin(id,SAP1_UNSUPPORTED,op,0,0,0,0);
    else {
        s.id=id; s.op=op; s.result=SAP1_ASYNC; s.stepping=1;
        uint32_t previous=whiteboard_get()->job.job_serial;
        RX[n]=0; s.result=sap1_execute(op,RX+12,n-12);
        s.owns=previous!=whiteboard_get()->job.job_serial;
        s.stepping=0;
    }
}
static void receive(void) {
    if(s.optional_lf && !s.read) {
        if(!cdc_read(s.header)) return;
        s.optional_lf=0; s.read=(s.header[0]!='\n');
    }
    if(!s.payload) {
        unsigned got=cdc_read_block(s.header+s.read,16-s.read);
        if(got) s.age=0;
        s.read+=got; if(s.read!=16) return;
        if(s.header[0]!=SAP1_MAGIC0 || s.header[1]!=SAP1_MAGIC1 || s.header[2]!=SAP1_K_REQ ||
           get16(s.header+6)>SAP1_MAX_RX || crc(s.header,12)!=get32(s.header+12)) { sap1_fault(); return; }
        s.read=0; s.payload=1;
    }
    unsigned n=get16(s.header+6);
    unsigned got=cdc_read_block(RX+s.read,n-s.read);
    if(got) s.age=0;
    s.read+=got;
    if(s.read==n) { s.payload=s.read=0; frame(n); }
}
static void announce(const struct sap1_stream *d) {
    int raw=d->format==SAP1_FMT_RAW;
    if(d->dir==SAP1_DIR_H2D && cdc_rx_pending()) { sap1_fault(); return; }
    OUT[0]=d->dir; OUT[1]=d->format; OUT[2]=raw ? SAP1_RAW_FLAGS : SAP1_NATIVE_FLAGS; OUT[3]=raw ? 0 : 2;
    put(OUT+4,whiteboard_get()->job.job_serial,4); put(OUT+8,d->bytes,8);
    if(!raw) { put(OUT+16,d->first,4); put(OUT+20,d->requested,4); put(OUT+24,d->native_job,4); put(OUT+28,d->nonce,4); }
    s.ready=1; link_to(d->dir==SAP1_DIR_H2D ? SAP1_LINK_BODY_RX : SAP1_LINK_BODY_TX);
    send(SAP1_K_RESP,SAP1_R_READY_STREAM,s.id,raw ? 16 : 32);
}
static void complete(void) {
    const struct patch_whiteboard *j=&whiteboard_get()->job;
    unsigned result=s.result,extra=0;
    if(result==SAP1_ASYNC)
        result=!s.owns || j->result==WB_RUNNING ? SAP1_ENGINE_ERROR :
               j->result==WB_SUCCESS ? SAP1_OK : j->result==WB_CANCELLED ? SAP1_CANCELLED : SAP1_ENGINE_ERROR;
    if(s.ready) {
        struct sap1_stream d;
        struct sap1_end end={0};
        if(!sap1_worker_stream(&d)) { sap1_fault(); return; }
        sap1_worker_end(&end);
        if(!end.end || (d.format==SAP1_FMT_RAW && end.bytes!=d.bytes)) { sap1_fault(); return; }
        if(!cdc_tx_idle()) return;
        uint8_t *p=OUT+SAP1_FIN_COMMON;
        p[0]=d.format; p[1]=end.end; put(p+2,0,2); put(p+4,d.native_job,4);
        put(p+8,end.bytes,8); put(p+16,d.requested,4); put(p+20,end.extent,4);
        put(p+24,end.errors,4); put(p+28,end.holes,4); extra=32;
        if(result==SAP1_OK && s.op==SAP1_OP_PATCH_UPLOAD) {
            if(!end.sha || !end.name) { sap1_fault(); return; }
            unsigned n=lenstr(end.name); memcpy(p+32,end.sha,32); memcpy(p+64,end.name,n); extra+=32+n;
        } else if(result==SAP1_OK && d.format==SAP1_FMT_RAW) { put(p+32,end.crc,4); extra+=4; }
        link_to(SAP1_LINK_OPEN);
    } else if(result==SAP1_OK && (s.op==SAP1_OP_CARD_HASH || s.op==SAP1_OP_NOR_HASH || s.op==SAP1_OP_NAND_STAGE)) {
        struct sap1_end end={0}; sap1_worker_end(&end);
        put(OUT+12,end.extent,4); put(OUT+16,end.crc,4); extra=8;
    }
#if SAPP_ZR_POWEROFF
    if (s.op==SAP1_OP_POWEROFF && result==SAP1_OK) {
        /* The whole FIN fits the empty control ring and one FS or HS packet.
         * The CDC generation owns it until the ordinary bulk-IN completion. */
        if (!cdc_tx_idle()) return;
        cdc_poweroff_fin_bytes=PRE+SAP1_FIN_COMMON;
    }
#endif
    fin(s.id,result,s.op,s.owns ? s.phase : 0,s.owns ? j->error : 0,s.owns ? j->job_serial : 0,extra);
    s.id=s.op=s.owns=s.ready=s.consent=s.sealed=s.phase=0;
}
static void drive(int nested) {
    flush();
    if(!s.connected || s.txlen || s.link==SAP1_LINK_FAULT) return;
#if SAPP_ZR_POWEROFF
    if (cdc_poweroff_fin_bytes) return;
#endif
    if(s.upgrade) {
        memcpy(TX,"OK API 1\r\n",10); s.txlen=10; s.upgrade=0; flush(); return;
    }
    if(s.text) { emit_text(); return; }
    if(s.link==SAP1_LINK_BODY_RX || s.link==SAP1_LINK_BODY_TX) return;
    if(!nested && s.id) {
        if(s.result!=SAP1_ASYNC || !sap1_worker_active()) { complete(); return; }
        struct sap1_stream d;
        uint32_t target;
        if(!s.ready && sap1_worker_stream(&d)) { announce(&d); return; }
        if(s.consent==NO_CHALLENGE && sap1_worker_challenge(&target)) {
            uint32_t job=whiteboard_get()->job.job_serial;
            if (!++s.challenge) ++s.challenge;
            s.consent=CHALLENGE_SENT;
            put(OUT,job,4); put(OUT+4,s.challenge,4); OUT[8]=s.op; put(OUT+9,target,4);
            send(SAP1_K_RESP,SAP1_R_CHALLENGE,s.id,13); return;
        }
    }
    receive();
}
void sap1_poll(void) {
    if(s.link && same_session() && !s.discard && !s.sealed) drive(1);
}
int sap1_service(void) {
    if(!same_session()) new_epoch();
    if(s.detach) { s.detach=0; sap1_worker_detach(); s.id=s.op=s.owns=0; }
    if(!s.link) return 0;
    if(s.link==SAP1_LINK_FAULT) {
        if(whiteboard_get()->job.activity && sap1_worker_local()) sap1_worker_step();
        return 1;
    }
    drive(0);
    if(s.id && s.result==SAP1_ASYNC && !s.ready && !s.txlen && !s.text && sap1_worker_active()) {
        struct sap1_stream d;
        if(sap1_worker_stream(&d)) announce(&d);
    }
    int body=s.link==SAP1_LINK_BODY_RX || s.link==SAP1_LINK_BODY_TX;
    /* Wait for the complete READY slice, including any control-ring residue,
     * before allowing even a zero-length body to retire. */
    if(body && !s.sealed) {
        if(!s.txlen && cdc_tx_idle()) s.sealed=1;
        else if(s.link==SAP1_LINK_BODY_RX && cdc_rx_pending()) sap1_fault();
    }
    if(s.link==SAP1_LINK_FAULT) return 1;
    int runnable=s.id && s.result==SAP1_ASYNC && !s.txlen && !s.text && (!body || s.sealed);
    if(!s.stepping && (runnable ? sap1_worker_active() :
                        whiteboard_get()->job.activity && sap1_worker_local())) {
        s.stepping=1; s.discard=!s.id || body; sap1_worker_step(); s.discard=0; s.stepping=0;
    }
    if(body && s.link!=SAP1_LINK_FAULT && same_session() && s.sealed && s.id && !sap1_worker_active() && !s.txlen) complete();
    return 1;
}
