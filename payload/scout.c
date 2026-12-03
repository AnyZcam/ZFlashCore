/* Bounded RAW24 scan. All state/records live in the existing NAND arena. */
#include "scout.h"
#include "nand_ftl.h"
#include "nf_init.h"
#include "probe.h"
#include "shell.h"
#include "nvme_c.h"
#include "usb/internal.h"
#include "crc32.h"
#include <string.h>

static void change_begin(void) { sc.seq|=1;usb_barrier(); }
static void change_end(void) { usb_barrier();++sc.seq; }
static uint32_t changed_generation(void) {
    uint32_t generation=cdc_generation();return generation!=sc.session_generation ? generation : SCOUT_NONE;
}
static unsigned zeros(const void *p,unsigned n) {
    const uint8_t *s=p;unsigned value=0;while (n--) value|=*s++;return !value;
}
unsigned nand_scout_owned(void) { return ns.owner==SO_SCOUT || sc.owner==SO_SCOUT; }
void scout_cold_init(void) {
    sc=(struct scout_control){.magic=SCOUT_CONTROL_MAGIC,.version=1,.bytes=sizeof sc,
        .first_index=SCOUT_NONE,.next_index=SCOUT_NONE,.active_slot=SCOUT_NONE,.last_slot=SCOUT_NONE,
        .profile_install_slot=SCOUT_NONE,.stop_generation=SCOUT_NONE,
        .records_offset=SCOUT_RECORDS_OFFSET,.record_stride=SCOUT_RECORD_STRIDE,.record_capacity=SCOUT_LIMIT,
        .candidate_table_crc32=SCOUT_TABLE_CRC32,.candidate_count=SCOUT_COUNT,.per_boot_limit=SCOUT_LIMIT};
}
void scout_claim_owner(unsigned owner) {
    if (owner==SO_RAW_SINGLE) nand_ftl_invalidate();
    change_begin(); ns.owner=owner; sc.owner=owner; change_end();
}
void scout_profile_attempt(void) { change_begin();sc.profile_install_slot=0;change_end(); }
static unsigned control_valid(void) {
    if (sc.state==SS_IDLE) {
        if (sc.admitted || sc.published || sc.nonce || sc.used_mask || sc.first_index!=SCOUT_NONE ||
            sc.next_index!=SCOUT_NONE || sc.active_slot!=SCOUT_NONE || sc.last_slot!=SCOUT_NONE ||
            sc.profile_install_slot!=SCOUT_NONE || sc.stop_reason || sc.terminal_nd_reason) return 0;
    } else {
        if (!sc.admitted || sc.first_index>=SCOUT_COUNT || sc.first_index+sc.admitted>SCOUT_COUNT || !sc.nonce) return 0;
        if (sc.state==SS_ACTIVE) {
            if (sc.active_slot!=sc.admitted-1 || sc.published!=sc.admitted-1 || sc.next_index!=SCOUT_NONE) return 0;
        } else if (sc.active_slot!=SCOUT_NONE) return 0;
        if (sc.state==SS_READY) {
            if (sc.published!=sc.admitted || sc.admitted>=SCOUT_LIMIT || sc.first_index+sc.admitted>=SCOUT_COUNT ||
                sc.next_index!=sc.first_index+sc.admitted || sc.stop_reason || sc.terminal_nd_reason) return 0;
        } else if (sc.next_index!=SCOUT_NONE) return 0;
        if (sc.last_slot!=(sc.published ? sc.published-1 : SCOUT_NONE)) return 0;
        if ((sc.state==SS_CONTENT_STOP || sc.state==SS_DONE) && sc.published!=sc.admitted) return 0;
    }
    return nd.magic==0x3152444e && nd.bytes==SCOUT_NDR1_BYTES && sc.magic==SCOUT_CONTROL_MAGIC &&
        sc.version==1 && sc.bytes==sizeof sc && !(sc.seq&1) && sc.owner<=SO_SCOUT && sc.state<=SS_STOP &&
        sc.admitted<=SCOUT_LIMIT && sc.published<=sc.admitted && !(sc.used_mask&~0xfu) &&
        sc.records_offset==SCOUT_RECORDS_OFFSET && sc.record_stride==SCOUT_RECORD_STRIDE && sc.record_capacity==SCOUT_LIMIT &&
        sc.candidate_table_crc32==SCOUT_TABLE_CRC32 && sc.candidate_count==SCOUT_COUNT && sc.per_boot_limit==SCOUT_LIMIT &&
        !sc.reserved_6c && zeros((const void *)sc.reserved_74,sizeof sc.reserved_74);
}
uint32_t scout_record_crc(const struct scout_record *r) {
    const uint8_t *p=(const void *)r;const uint32_t zero=0;
    uint32_t crc=crc32_update(UINT32_MAX,p,0x0c);
    crc=crc32_update(crc,&zero,4);crc=crc32_update(crc,p+0x10,0x50);
    crc=crc32_update(crc,&zero,4);return crc32_update(crc,p+0x64,0xf9c)^UINT32_MAX;
}
unsigned __attribute__((section(".scout_validation"))) scout_record_valid(unsigned slot) {
    if (!control_valid() || ns.owner!=SO_SCOUT || sc.owner!=SO_SCOUT || slot>=sc.admitted || slot>=SCOUT_LIMIT) return 0;
    const struct scout_record *r=scout_slot(slot);const struct scout_record_header *h=&r->header;
    const struct nand_diagnostics *d=(const void *)r->frozen_ndr1_prefix;
    if (h->commit!=RC_FINAL || h->magic!=SCOUT_RECORD_MAGIC || h->version!=1 || h->bytes!=SCOUT_RECORD_STRIDE ||
        h->ordinal!=slot+1 || h->candidate_index>=SCOUT_COUNT || h->candidate_index!=sc.first_index+slot ||
        h->row!=(h->candidate_index<<6) || !(sc.used_mask&(1u<<slot)) ||
        h->nonce!=sc.nonce || h->session_generation!=sc.session_generation || h->diag_offset!=SCOUT_DIAG_OFFSET ||
        h->diag_image_bytes!=SCOUT_DIAG_BYTES || h->observation_offset!=SCOUT_OBSERVATION_OFFSET ||
        h->live_ndr1_bytes!=SCOUT_NDR1_BYTES || h->observation_present>1 ||
        h->observation_bytes!=(h->observation_present ? NAND_SPAN : 0) ||
        h->outcome<RO_FF_SUCCESS || h->outcome>RO_ERROR_STOP || h->content>CONTENT_NON_FF || (h->hint_bits&~15u) ||
        h->raw_c_attempted!=d->raw_c_attempted || h->raw_c_issued!=d->raw_c_issued ||
        h->raw_r_attempted!=d->raw_r_attempted || h->raw_r_issued!=d->raw_r_issued ||
        (h->raw_c_attempted&~15u) || (h->raw_c_issued&~h->raw_c_attempted) ||
        (h->raw_r_attempted&~63u) || (h->raw_r_issued&~h->raw_r_attempted) ||
        d->magic!=0x3152444e || d->bytes!=SCOUT_NDR1_BYTES || d->active || d->raw_attempt!=1 ||
        d->raw_nonce!=sc.nonce || d->raw_row!=h->row || d->page.row!=h->row || d->generation!=sc.session_generation ||
        d->raw_init_generation!=sc.init_generation || d->raw_config_generation!=sc.configure_generation ||
        d->qualification || d->candidate_valid || d->pinned || d->qualification_reads || d->discovery_used ||
        (d->page.flags&~NP_GUARD) || d->pre_status || d->first_status || d->prior_status ||
        d->transitions || d->status_samples || d->fresh_seen || (d->measured&(NM_PRE|NM_TRANSITION)) ||
        !zeros(d->qual,sizeof d->qual) ||
        !zeros(h->reserved_68,sizeof h->reserved_68) || !zeros(h->reserved_80,sizeof h->reserved_80) ||
        !zeros(r->reserved_650,sizeof r->reserved_650) || !zeros(r->reserved_f18,sizeof r->reserved_f18)) return 0;
    if (h->observation_present) {
        if ((d->measured&(NM_RAM|NM_PREFILL))!=(NM_RAM|NM_PREFILL)) return 0;
    } else if (!zeros(r->observation,sizeof r->observation)) return 0;
    if (h->outcome==RO_ERROR_STOP) {
        if (!h->attempt_nd_result || h->attempt_nd_result!=d->reason || h->content || h->hint_bits || h->scout_state_after!=SS_STOP ||
            h->stop_reason_after!=ST_ATTEMPT_ERROR || !d->poison || !d->quarantined) return 0;
    } else {
        if (h->attempt_nd_result || !h->observation_present || d->poison || d->quarantined || !d->retired ||
            d->profile!=NPRO_RAW24 || d->page.flags!=NP_GUARD || h->raw_r_issued!=63 ||
            !d->page.changed || d->changed_first!=0 || d->changed_last!=NAND_SPAN-1) return 0;
        if (h->outcome==RO_CONTENT_STOP) {
            if (h->content!=CONTENT_NON_FF || h->scout_state_after!=SS_CONTENT_STOP || h->stop_reason_after!=ST_NONFF) return 0;
        } else if (h->content!=CONTENT_ALL_FF || h->hint_bits ||
            (h->scout_state_after!=SS_READY && h->scout_state_after!=SS_DONE) ||
            (h->scout_state_after==SS_READY && h->stop_reason_after!=ST_NONE) ||
            (h->scout_state_after==SS_DONE && h->stop_reason_after!=(h->candidate_index==SCOUT_COUNT-1 ? ST_TABLE_END : ST_BUDGET))) return 0;
    }
    const uint32_t values[]={2,0x04180400,h->row,NAND_DMA,0,0x40202200};
    for (unsigned i=0;i<6;++i) if ((h->raw_r_attempted&(1u<<i)) && d->raw_r[i]!=values[i]) return 0;
    if (slot && (h->raw_c_attempted || h->raw_c_issued || !zeros(d->raw_c,sizeof d->raw_c))) return 0;
    return h->record_crc32==scout_record_crc(r);
}
void scout_close(unsigned stop,unsigned reason) {
    if (sc.state==SS_CONTENT_STOP || sc.state==SS_DONE || sc.state==SS_STOP) return;
    nand_fail(reason);nd.quarantined=1;
    change_begin();sc.state=SS_STOP;sc.stop_reason=stop;sc.terminal_nd_reason=nd.reason;
    sc.stop_generation=changed_generation();sc.next_index=sc.active_slot=SCOUT_NONE;change_end();
}
/* Rev36 observes binding at the next NEW-request admission, never in flight. */
void scout_session_lost(void) { }
unsigned scout_guard(unsigned *stop) {
    *stop=ST_OWNERSHIP;
    if (ns.owner!=SO_SCOUT || sc.owner!=SO_SCOUT || nd.raw_attempt!=1 ||
        nd.discovery_used || nd.qualification || nd.pinned || nd.candidate_valid || nd.qualification_reads ||
        !zeros((const void *)nd.qual,sizeof nd.qual) ||
        !shell_nand_owner_ok() || !nvme_dma_retired() || cdc_rx_blocked() || cdc_lease_diag.held_mask || cdc_lease_diag.quarantine_mask ||
        shell_diag.io_active || ns.io_active || ns.open_mask || ns.allow_writes || ns.mode || ns.lease_live ||
        nd.sink || nd.job || nd.sink_quarantined || (ns.job_state && ns.job_state!=NAND_REPORT_JOB)) return ND_LEASE;
    *stop=ST_INTEGRITY;
    if (!control_valid() || !sc.admitted || sc.first_index>=SCOUT_COUNT || sc.first_index+sc.admitted>SCOUT_COUNT ||
        sc.used_mask!=((1u<<sc.admitted)-1u) ||
        (nd.profile!=NPRO_RAW24 && !(sc.state==SS_ACTIVE && sc.admitted==1 && nd.profile==NPRO_CONFIGURED)) ||
        (sc.state==SS_READY && (!nd.retired || nd.poison || nd.quarantined))) return ND_ORDER;
    *stop=ST_SESSION;
    if (!cdc_connected() || !usb.configuration || usb_diag.failure || cdc_generation()!=sc.session_generation ||
        (usb.speed ? 8000u : 1000u)!=sc.clock_hz || nf_diag.init_generation!=sc.init_generation ||
        nf_diag.generation!=sc.configure_generation) return ND_SESSION;
    *stop=ST_CONTEXT;
    if (!nf_read_ready()) return ND_CONFIG;
    return nand_context() ? ND_OK : ND_CONTEXT;
}
void nand_scout_monitor(void) { }
static unsigned hints(const uint8_t *p) {
    unsigned h=0;
    if (!memcmp(p,".__ANAND_DEVICE_DRIVER_SIG_TJ__.",33)) h|=H_FTL_PREFIX;
    if (!memcmp(p,"NISI",5)) h|=H_NISI_PREFIX;
    if (!memcmp(p+0x38,"ARMd",4)) h|=H_ARM64_MAGIC;
    if (zeros(p,2048)) h|=H_MAIN_ZERO;
    return h;
}
static unsigned finish(unsigned code) {
    struct scout_record *r=scout_slot(ns.scout_slot);struct scout_record_header *h=&r->header;
    unsigned state=SS_STOP,stop=ST_ATTEMPT_ERROR,outcome=RO_ERROR_STOP,content=CONTENT_UNKNOWN,hint=0;
    if (!code) {
        unsigned ff=1;for (unsigned i=0;i<NAND_SPAN;++i) if (nd_observation[i]!=255) ff=0;
        if ((nd.measured&(NM_RAM|NM_PREFILL))!=(NM_RAM|NM_PREFILL) ||
            !nd.retired || nd.poison || nd.quarantined || nd.page.flags!=NP_GUARD ||
            (ff && (!nd.data_all_ff || !nd.meta_all_ff || nd.page.changed!=2072 || nd.changed_first!=0 ||
                nd.changed_last!=2071 || nd.page.crc!=0xb4ff076d))) code=ND_HASH;
        else if (!ff) { state=SS_CONTENT_STOP;stop=ST_NONFF;outcome=RO_CONTENT_STOP;content=CONTENT_NON_FF;hint=hints(nd_observation); }
        else {
            outcome=RO_FF_SUCCESS;content=CONTENT_ALL_FF;
            if (h->candidate_index==SCOUT_COUNT-1) { state=SS_DONE;stop=ST_TABLE_END; }
            else if (sc.admitted==SCOUT_LIMIT) { state=SS_DONE;stop=ST_BUDGET; }
            else { state=SS_READY;stop=ST_NONE; }
        }
    }
    if (code) { nand_fail(code);nd.quarantined=1;code=nd.reason; }
    nd.active=0;ns.scout_running=0;ns.code=code;
    /* Context/session/ownership were validated at this NEW admission. */
    {
        h->outcome=outcome;h->attempt_nd_result=code;h->content=content;h->hint_bits=hint;
        h->scout_state_after=state;h->stop_reason_after=stop;
        h->raw_r_attempted=nd.raw_r_attempted;h->raw_r_issued=nd.raw_r_issued;
        h->raw_c_attempted=nd.raw_c_attempted;h->raw_c_issued=nd.raw_c_issued;
        memcpy(r->frozen_ndr1_prefix,(const void *)&nd,SCOUT_DIAG_BYTES);
        if ((nd.measured&(NM_RAM|NM_PREFILL))==(NM_RAM|NM_PREFILL) &&
            !nand_private_record(nd_observation+2048)) {
            h->observation_present=1;h->observation_bytes=NAND_SPAN;memcpy(r->observation,nd_observation,NAND_SPAN);
        }
        h->record_crc32=scout_record_crc(r);usb_barrier();
        *(volatile uint32_t *)&h->commit=RC_FINAL; /* Aligned publication store LAST. */
    }
    change_begin();sc.state=state;sc.stop_reason=stop;sc.active_slot=SCOUT_NONE;
    if (h->commit==RC_FINAL) { ++sc.published;sc.last_slot=ns.scout_slot; }
    sc.next_index=state==SS_READY ? h->candidate_index+1 : SCOUT_NONE;
    if (code) { sc.terminal_nd_reason=code;sc.stop_generation=changed_generation(); }
    change_end();return code;
}
unsigned scout_refused(unsigned code) {
    ns.scout_reply=code==ND_BUSY ? SQ_BUSY : SQ_REFUSED;ns.scout_slot=SCOUT_NONE;ns.code=code;return code;
}
static void request_begin(void) {
    ns.scout_nonce=ns.scout_index=ns.scout_slot=SCOUT_NONE;ns.scout_reply=SQ_REFUSED;ns.code=0;
}
static unsigned lookup(unsigned slot,unsigned disposition) {
    ns.scout_slot=slot;
    if (ns.owner!=SO_SCOUT || sc.owner!=SO_SCOUT) return scout_refused(ND_LADDER);
    if (!control_valid()) { scout_close(ST_INTEGRITY,ND_ORDER);return scout_refused(ND_ORDER); }
    if (slot>=sc.admitted) return scout_refused(ND_RANGE);
    ns.scout_nonce=sc.nonce;ns.scout_index=sc.first_index+slot;
    const struct scout_record_header *h=&scout_slot(slot)->header;
    if (h->commit!=RC_FINAL) { ns.scout_reply=SQ_BUSY;ns.code=ND_BUSY;return ND_BUSY; }
    if (!scout_record_valid(slot)) { scout_close(ST_INTEGRITY,ND_HASH);return scout_refused(ND_HASH); }
    ns.scout_nonce=h->nonce;ns.scout_index=h->candidate_index;ns.scout_reply=disposition;return ND_OK;
}
unsigned scout_request(uint32_t nonce,unsigned index,unsigned idle) {
    if (ns.job_state || ns.scout_running) return ND_BUSY; /* Don't overwrite a selected report. */
    request_begin();ns.scout_nonce=nonce;ns.scout_index=index;
    if (!nonce || index>=SCOUT_COUNT) return scout_refused(ND_SYNTAX);
    if (!control_valid()) { if (ns.owner==SO_SCOUT) scout_close(ST_INTEGRITY,ND_ORDER);return scout_refused(ND_ORDER); }
    if (ns.owner!=sc.owner) {
        if (nand_scout_owned()) scout_close(ST_OWNERSHIP,ND_LEASE);
        return scout_refused(ND_LEASE);
    }
    if (ns.owner==SO_SCOUT && sc.owner==SO_SCOUT && nonce==sc.nonce) {
        if (index>=sc.first_index && index-sc.first_index<sc.admitted) {
            return lookup(index-sc.first_index,SQ_REPLAY);
        }
    }
    if (ns.owner!=SO_NONE && ns.owner!=SO_SCOUT) return scout_refused(ND_LADDER);
    if (ns.owner==SO_SCOUT && nonce!=sc.nonce) return scout_refused(ND_LADDER);
    if (sc.state==SS_STOP || nd.poison || nd.quarantined || nd.sink_quarantined) return scout_refused(ND_POISON);
    if (!idle || nd.active) return scout_refused(ND_BUSY);
    if (ns.owner==SO_SCOUT) {
        if (sc.state!=SS_READY) return scout_refused(sc.state==SS_ACTIVE ? ND_BUSY : ND_LADDER);
        if (index!=sc.next_index) return scout_refused(ND_LADDER);
        unsigned stop,code=scout_guard(&stop);
        if (code) { scout_close(stop,code);return scout_refused(code); }
        if (sc.admitted>=SCOUT_LIMIT || sc.published!=sc.admitted) { scout_close(ST_INTEGRITY,ND_ORDER);return scout_refused(ND_ORDER); }
        for (unsigned i=0;i<sc.published;++i) if (!scout_record_valid(i) || scout_slot(i)->header.outcome!=RO_FF_SUCCESS) {
            scout_close(ST_INTEGRITY,ND_HASH);return scout_refused(ND_HASH);
        }
    } else {
        if (sc.owner!=SO_NONE || sc.state!=SS_IDLE || sc.admitted || sc.published || sc.used_mask || nd.raw_attempt ||
            nd.profile!=NPRO_CONFIGURED || nd.reads || nd.discovery_used || nd.candidate_valid || nd.pinned ||
            nd.qualification || nd.qualification_reads || !zeros((const void *)nd.qual,sizeof nd.qual)) return scout_refused(ND_LADDER);
        if (!nf_read_ready() || !nf_diag.init_generation || !nf_diag.generation) return scout_refused(ND_CONFIG);
        if (!shell_nand_owner_ok() || !cdc_connected() || !usb.configuration || usb_diag.failure || !nvme_dma_retired() || cdc_rx_blocked() ||
            cdc_lease_diag.held_mask || cdc_lease_diag.quarantine_mask || shell_diag.io_active || ns.io_active || ns.open_mask ||
            ns.allow_writes || ns.mode || ns.lease_live || nd.sink || nd.job || nd.nonce || nd.frames) return scout_refused(ND_BUSY);
        if (!nand_context()) return scout_refused(ND_CONTEXT);
    }
    unsigned first=ns.owner==SO_NONE,slot=sc.admitted;
    struct scout_record *r=scout_slot(slot);
    change_begin();
    if (first) {
        nand_ftl_invalidate();
        ns.owner=sc.owner=SO_SCOUT;sc.nonce=nonce;sc.first_index=index;sc.session_generation=cdc_generation();
        sc.clock_hz=usb.speed ? 8000 : 1000;sc.init_generation=nf_diag.init_generation;sc.configure_generation=nf_diag.generation;
        nd.retired=1;
    }
    nd.raw_attempt=1;nd.active=1;ns.scout_running=1;ns.scout_slot=slot;ns.scout_reply=SQ_NEW;
    ++sc.admitted;sc.used_mask|=1u<<slot;sc.state=SS_ACTIVE;sc.active_slot=slot;sc.next_index=SCOUT_NONE;
    memset(r,0,sizeof *r);
    r->header=(struct scout_record_header){.magic=SCOUT_RECORD_MAGIC,.version=1,.bytes=SCOUT_RECORD_STRIDE,
        .ordinal=slot+1,.candidate_index=index,.row=index<<6,.nonce=nonce,.session_generation=sc.session_generation,
        .diag_offset=SCOUT_DIAG_OFFSET,.diag_image_bytes=SCOUT_DIAG_BYTES,.observation_offset=SCOUT_OBSERVATION_OFFSET,
        .live_ndr1_bytes=SCOUT_NDR1_BYTES};
    usb_barrier();r->header.commit=RC_IN_PROGRESS;change_end();
    return finish(nand_scout_run(index<<6,nonce,first));
}
unsigned scout_query(unsigned disposition,unsigned slot,unsigned idle) {
    if (ns.job_state || ns.scout_running) return ND_BUSY;
    request_begin();
    if (!idle) return scout_refused(ND_BUSY);
    if (disposition==SQ_RECORD) return slot<SCOUT_LIMIT ? lookup(slot,SQ_RECORD) : scout_refused(ND_SYNTAX);
    if (!control_valid()) return scout_refused(ND_ORDER);
    ns.scout_reply=SQ_STATUS;
    if (ns.owner==SO_SCOUT && sc.owner==SO_SCOUT) for (unsigned i=0;i<sc.admitted;++i)
        if (scout_slot(i)->header.commit==RC_FINAL && !scout_record_valid(i)) {
            scout_close(ST_INTEGRITY,ND_HASH);ns.code=ND_HASH;
        }
    return ns.code;
}
static unsigned equal(const char *a,const char *b) { while (*a && *a==*b) { ++a;++b; }return *a==*b; }
unsigned scout_command(char **a,unsigned n,unsigned idle) {
    if (ns.job_state || ns.scout_running) return ND_BUSY;
    request_begin();
    if (!idle) return scout_refused(ND_BUSY);
    if (n==1 && equal(a[0],"status")) {
        return scout_query(SQ_STATUS,0,idle);
    }
    if (n==2 && equal(a[0],"record")) {
        if (a[1][0]<'0' || a[1][0]>'3' || a[1][1]) return scout_refused(ND_SYNTAX);
        return scout_query(SQ_RECORD,(unsigned)(a[1][0]-'0'),idle);
    }
    if (n!=2) return scout_refused(ND_SYNTAX);
    unsigned index=0,digits=0;
    for (;a[1][digits];++digits) {
        unsigned c=(unsigned char)a[1][digits];
        if (digits==4 || c<'0' || c>'9') return scout_refused(ND_SYNTAX);
        index=index*10+c-'0';
    }
    if (!digits) return scout_refused(ND_SYNTAX);
    uint32_t nonce=0;
    for (unsigned i=0;i<8;++i) {
        unsigned c=(unsigned char)a[0][i],v=c>='0' && c<='9' ? c-'0' : c>='a' && c<='f' ? c-'a'+10 : 16;
        if (v>15) return scout_refused(ND_SYNTAX);
        nonce=(nonce<<4)|v;
    }
    if (a[0][8]) return scout_refused(ND_SYNTAX);
    return scout_request(nonce,index,idle);
}
