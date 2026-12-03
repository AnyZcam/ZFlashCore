/* Bounded, RAM-only output. A report selection never points at live NDR1 data. */
#include "scout.h"
#include "usb/internal.h"
#include <string.h>
struct scout_out { char *p;unsigned n,cap; };
static __attribute__((noinline)) void text(struct scout_out *o,const char *s) {
    while (*s) { if (o->n<o->cap) o->p[o->n]=*s;++o->n;++s; }
}
static __attribute__((noinline)) void number(struct scout_out *o,uint64_t v,unsigned digits) {
    char b[24];unsigned n=0,base=digits ? 16 : 10;
    do { b[n++]="0123456789abcdef"[v%base];v/=base; } while (v || n<digits);
    while (n) { char c[2]={b[--n],0};text(o,c); }
}
static __attribute__((noinline)) void field(struct scout_out *o,const char *key,uint64_t v,unsigned width,unsigned known) {
    text(o," ");text(o,key);text(o,"=");
    if (!known) text(o,"UNKNOWN");
    else { if (width) text(o,"0x");number(o,v,width); }
}
static __attribute__((noinline)) void fd(struct scout_out *o,const char *key,uint64_t v) { field(o,key,v,0,1); }
static __attribute__((noinline)) void fx(struct scout_out *o,const char *key,uint64_t v) { field(o,key,v,8,1); }
static __attribute__((noinline)) void fm(struct scout_out *o,const char *key,uint64_t v,unsigned mask) { field(o,key,v,8,mask!=0); }
#define D(k,v) fd(&o,k,v)
#define X(k,v) fx(&o,k,v)
#define M(k,v,b) fm(&o,k,v,d->measured&(b))
static void session(struct scout_out *o) {
    uint32_t seq=sc.seq;struct scout_control c;
    if (seq&1) { text(o,"SESSION BUSY seq=ODD");return; }
    usb_barrier();memcpy(&c,(const void *)&sc,sizeof c);usb_barrier();
    if (sc.seq!=seq) { text(o,"SESSION BUSY seq=CHANGED");return; }
    text(o,"SESSION");
    fd(o,"owner",c.owner);fd(o,"state",c.state);fx(o,"nonce",c.nonce);
    fd(o,"admitted",c.admitted);fd(o,"published",c.published);fx(o,"used_mask",c.used_mask);
    field(o,"next_index",c.next_index,0,c.next_index!=SCOUT_NONE);
    fd(o,"remaining",c.admitted<=SCOUT_LIMIT ? SCOUT_LIMIT-c.admitted : 0);
    fd(o,"stop_reason",c.stop_reason);fd(o,"terminal_nd_reason",c.terminal_nd_reason);fx(o,"seq",c.seq);
    fd(o,"continuation_allowed",c.owner==SO_SCOUT && c.state==SS_READY && !nd.poison && !nd.quarantined);
    fd(o,"cold_required",c.state>=SS_CONTENT_STOP || (c.owner!=SO_NONE && c.owner!=SO_SCOUT));
}
unsigned scout_report(char *output,unsigned capacity,unsigned line) {
    struct scout_out o={output,0,capacity};
    unsigned selected=ns.scout_slot<SCOUT_LIMIT && ns.owner==SO_SCOUT && sc.owner==SO_SCOUT && ns.scout_slot<sc.admitted;
    const struct scout_record *r=selected ? scout_slot(ns.scout_slot) : 0;
    const struct scout_record_header *h=r ? &r->header : 0;
    unsigned final=selected && h->commit==RC_FINAL;
    if (final && !scout_record_valid(ns.scout_slot)) {
        scout_close(ST_INTEGRITY,ND_HASH);scout_refused(ND_HASH);selected=final=0;r=0;h=0;
        line=0;ns.report_row=1;
    }
    const struct nand_diagnostics *d=final ? (const void *)r->frozen_ndr1_prefix : 0;
    if (line && (!final || ns.scout_reply==SQ_STATUS)) {
        if (line>1 && ns.scout_reply!=SQ_STATUS) return 0;
        if (ns.scout_reply==SQ_STATUS && line>5) return 0;
    } else if (line>10) return 0;
    text(&o,"RAW24_SCOUT ");
    if (!line) {
        static const char *const names[]={"NONE","NEW","REPLAY","RECORD","STATUS","REFUSED","BUSY"};
        text(&o,"REQUEST ");text(&o,ns.scout_reply<=SQ_BUSY ? names[ns.scout_reply] : "UNKNOWN");
        D("request_code",ns.code);
        field(&o,"nonce",ns.scout_nonce,8,selected || (ns.scout_index!=SCOUT_NONE && ns.scout_nonce!=0));
        field(&o,"index",ns.scout_index,0,ns.scout_index!=SCOUT_NONE);
        if (selected) {
            D("slot",ns.scout_slot);D("ordinal",h->ordinal);
            field(&o,"R6_attempted",(h->raw_r_attempted>>5)&1,0,final);
            field(&o,"R6_issued",(h->raw_r_issued>>5)&1,0,final);
            if (!final) text(&o," record=IN_PROGRESS result=UNKNOWN");
        } else text(&o," record=NONE");
    } else if (!final || ns.scout_reply==SQ_STATUS) {
        if (line==1) session(&o);
        else if (ns.owner!=SO_SCOUT || sc.owner!=SO_SCOUT) text(&o,"SLOT NOT_SCOUT");
        else {
            unsigned slot=line-2;text(&o,"SLOT");D("slot",slot);
            if (slot>=sc.admitted) text(&o," commit=EMPTY");
            else {
                const struct scout_record_header *s=&scout_slot(slot)->header;
                X("commit",s->commit);D("ordinal",s->ordinal);D("index",s->candidate_index);X("row",s->row);
                D("valid",scout_record_valid(slot));
                if (s->commit!=RC_FINAL) text(&o," result=UNKNOWN incomplete=1");
            }
        }
    } else if (line==1) {
        text(&o,"RESULT");D("attempt_code",h->attempt_nd_result);
        text(&o," outcome=");text(&o,h->outcome==RO_FF_SUCCESS ? "FF_SUCCESS" : h->outcome==RO_CONTENT_STOP ? "CONTENT_STOP" : "ERROR_STOP");
        text(&o," content=");text(&o,h->content==CONTENT_ALL_FF ? "OBSERVED_FF" : h->content==CONTENT_NON_FF ? "REVIEW_CANDIDATE" : "UNKNOWN");
        X("hints",h->hint_bits);D("block",h->row>>6);D("page",h->row&63);X("row",h->row);
        M("status",d->page.status,NM_STATUS);field(&o,"correction_numeric",(d->page.status>>2)&255,0,d->measured&NM_STATUS);
        D("profile",d->profile);X("page_flags",d->page.flags);
        text(&o," diagnostic_only=1 array_valid=0 full_oob=0 qualification=0");
    } else if (line==2) {
        text(&o,"MEASURE");X("measured",d->measured);M("prefill",d->prefill,NM_PREFILL);
        field(&o,"guard_before_bytes",d->canary_before,0,d->measured&NM_BEFORE);
        field(&o,"guard_after_bytes",d->canary_after,0,d->measured&NM_AFTER);
        field(&o,"changed_bytes",d->page.changed,0,d->measured&NM_EXTENT);
        M("first_offset",d->changed_first,NM_EXTENT);M("last_offset",d->changed_last,NM_EXTENT);M("crc32",d->page.crc,NM_CRC);
        field(&o,"data_ff",d->data_all_ff,0,d->measured&NM_DATA_FF);field(&o,"meta_ff",d->meta_all_ff,0,d->measured&NM_META_FF);
        D("observation_present",h->observation_present);
        unsigned observed=h->observation_present && (d->measured&(NM_RAM|NM_PREFILL))==(NM_RAM|NM_PREFILL);
        field(&o,"observed_full_span_overwrite",d->prefill==0xa5 && d->page.changed==NAND_SPAN &&
            d->changed_first==0 && d->changed_last==NAND_SPAN-1 && !d->canary_before && !d->canary_after &&
            d->data_all_ff==1 && d->meta_all_ff==1 && d->page.crc==0xb4ff076d,0,observed);
    } else if (line==3) {
        text(&o,"STATUS");M("admission",d->admission,NM_ADMIT);M("final",d->page.status,NM_STATUS);
        D("admit_polls",d->page.admit_polls);D("complete_polls",d->page.complete_polls);
        D("retired",d->retired);D("poison",d->poison);D("quarantine",d->quarantined);D("stage",d->stage);
        D("clock_hz",d->clock_hz);D("elapsed_ticks",d->elapsed);
    } else if (line==4) {
        text(&o,"C");X("attempted",h->raw_c_attempted);X("issued",h->raw_c_issued);
        for (unsigned i=0;i<4;++i) { char key[3]={'C',(char)('1'+i),0};field(&o,key,d->raw_c[i],8,h->raw_c_attempted&(1u<<i)); }
        field(&o,"check42c",d->raw_check,8,d->raw_measured&1);X("raw_measured",d->raw_measured);
        field(&o,"pre_C_quiet",d->raw_quiet[0],8,d->raw_measured&2);field(&o,"pre_C_status",d->raw_pre[0],8,d->raw_measured&4);
    } else if (line==5) {
        text(&o,"R");X("attempted",h->raw_r_attempted);X("issued",h->raw_r_issued);
        for (unsigned i=0;i<6;++i) { char key[3]={'R',(char)('1'+i),0};field(&o,key,d->raw_r[i],8,h->raw_r_attempted&(1u<<i)); }
        field(&o,"pre_R_quiet",d->raw_quiet[1],8,d->raw_measured&8);field(&o,"pre_R_status",d->raw_pre[1],8,d->raw_measured&16);
    } else if (line==6) {
        text(&o,"FAULT");X("address",d->fault_address);D("operation",d->fault_operation);X("value",d->fault_value);
        field(&o,"ESR",d->esr,16,1);field(&o,"FAR",d->far,16,1);field(&o,"ELR",d->elr,16,1);
    } else if (line==7) {
        text(&o,"ID build=" NAND_BUILD_ID " input_sha256=");
        for (unsigned i=0;i<32;++i) number(&o,d->build_hash[i],2);
        D("init_generation",d->raw_init_generation);D("configure_generation",d->raw_config_generation);
        D("session_generation",h->session_generation);D("start_tick",d->raw_clock_start);X("tableCRC",SCOUT_TABLE_CRC32);
        text(&o," BIN_SHA256=external_manifest");
    } else if (line==8) {
        text(&o,"BYTES main64_hex=");
        if (h->observation_present) { for (unsigned i=0;i<64;++i) number(&o,r->observation[i],2); }
        else text(&o,"UNKNOWN");
        text(&o," raw_view24_hex=");
        if (h->observation_present) { for (unsigned i=0;i<24;++i) number(&o,r->observation[2048+i],2); }
        else text(&o,"UNKNOWN");
    } else if (line==9) {
        text(&o,"RECORD");field(&o,"CPU",NAND_BASE+SCOUT_RECORDS_OFFSET+ns.scout_slot*SCOUT_RECORD_STRIDE,16,1);
        X("length",SCOUT_RECORD_STRIDE);X("commit",h->commit);X("recordCRC",h->record_crc32);X("diag_prefix_bytes",SCOUT_DIAG_BYTES);
        field(&o,"observation_CPU",NAND_BASE+SCOUT_RECORDS_OFFSET+ns.scout_slot*SCOUT_RECORD_STRIDE+SCOUT_OBSERVATION_OFFSET,16,h->observation_present);
        D("observation_bytes",h->observation_bytes);
    } else if (line==10) session(&o);
    text(&o,"\r\n");return o.n<capacity ? o.n : capacity;
}
