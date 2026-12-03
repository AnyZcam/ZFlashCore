#include "client_framed.h"
/* One physical operation per confirmation. File bytes are ordinary main+meta,
 * never a RAW24 observation. No session arm, allocator, retry or recovery. */
#include "nand_write.h"
#include "nand_ftl.h"
#include "nf_init.h"
#include "probe.h"
#include "shell.h"
#include "nvme_c.h"
#include "crc32.h"
#include "usb/internal.h"
#include <string.h>
enum { W_IDLE,W_STAGE,W_CHECK,W_CONFIRM,W_RECHECK,W_EXEC,W_VERIFY,W_ERROR };
struct output { char *p;unsigned n,cap; };
static void text(struct output *o,const char *s) { while (*s) { if (o->n<o->cap) o->p[o->n++]=*s;++s; } }
static void num(struct output *o,uint32_t v,unsigned digits) {
    char b[10];unsigned n=0,base=digits ? 16 : 10;
    do { b[n++]="0123456789abcdef"[v%base];v/=base; } while (v || n<digits);
    while (n) { char s[2]={b[--n],0};text(o,s); }
}
static void field(struct output *o,const char *s,uint32_t v,unsigned digits) { text(o,s);num(o,v,digits); }
static void signed_field(struct output *o,const char *s,int32_t v) {
    text(o,s);if (v<0) text(o,"-");num(o,v<0 ? (uint32_t)-v : (uint32_t)v,0);
}
static uint32_t image_crc(const void *p) { return crc32_update(UINT32_MAX,p,NAND_SPAN)^UINT32_MAX; }
static unsigned length(const char *p) { unsigned n=0;while (p[n]) ++n;return n; }
unsigned nand_hex8(const char *s,uint32_t *value) {
    if (!s || length(s)!=8) return 0;
    uint32_t v=0;
    for (unsigned i=0;i<8;++i) {
        char c=s[i];unsigned d=c>='0' && c<='9' ? c-'0' : c>='a' && c<='f' ? c-'a'+10 : c>='A' && c<='F' ? c-'A'+10 : 16;
        if (d==16) return 0;
        v=(v<<4)|d;
    }
    *value=v;return 1;
}
static unsigned unretired_read(void) {
    if (!nd.quarantined || nd.retired) return 0;
    /* Ordinary capture retains its error diagnostics even for a returned
     * bit-14 completion. Only a sampled, guarded terminal result retired DMA. */
    unsigned flags=NP_GUARD|NP_OBSERVED;
    return nd.profile!=NPRO_ORDINARY || (nd.reason!=ND_ECC && nd.reason!=ND_COMMAND) ||
           !nd.page.complete_polls || nd.page.status==UINT32_MAX || !(nd.page.status&0x4000) ||
           (nd.page.flags&flags)!=flags;
}
static unsigned nand_admit(uint32_t gen, unsigned require_session) {
    if (!nf_read_ready()) return ND_CONFIG;
    if (require_session && (!cdc_connected() || cdc_generation()!=gen || usb_diag.failure)) return ND_SESSION;
    if (!nand_context()) return ND_CONTEXT;
    if (nd.active || nand_active() || shell_diag.io_active || !nvme_dma_retired() || cdc_rx_blocked() ||
        cdc_lease_diag.held_mask || cdc_lease_diag.quarantine_mask || nd.sink_quarantined ||
        unretired_read()) return ND_BUSY;
    if (nd.raw_attempt || (ns.owner!=SO_NONE && ns.owner!=SO_ORDINARY) || sc.owner!=ns.owner) return ND_LADDER;
    return ND_OK;
}
unsigned nand_session_admit(uint32_t gen) { return nand_admit(gen, 1); }
#ifdef PAYLOAD_MILESTONE_N
unsigned nand_check_read_admit(void) { return nand_admit(0, 0); }
#endif
static unsigned admission(void) { return nand_session_admit(nw.generation); }
unsigned nand_write_active(void) { return nw.state!=W_IDLE; }
void nand_write_cancel(void) { nw.state=W_IDLE;nw.ready=0; }
void nand_write_tick(unsigned us) {
    if (nw.state==W_CONFIRM) nw.age=us>UINT32_MAX-nw.age ? UINT32_MAX : nw.age+us;
#if PAYLOAD_SAP1 && PAYLOAD_DEV_EXTRACT
    /* A framed-only reopen never visits the text editor's session cleanup. */
    if (nw.state==W_IDLE && nw.ready && (nw.generation!=cdc_generation() || !cdc_connected()))
        nw.ready=0;
#endif
}
static void prepare_request(unsigned skip_lf) {
    nw.state=W_ERROR;nw.code=ND_SYNTAX;nw.read_code=nw.read_status=nw.read_crc=0;
    nw.crc=UINT32_MAX;
    nw.generation=cdc_generation();nw.age=0;nw.skip_lf=skip_lf;nw.length=nw.bad=0;nw.no_confirm=0;
}
unsigned nand_stage_file(const char *name,unsigned idle,unsigned fs) {
    prepare_request(0);
    if (!idle) { nw.code=ND_BUSY;return 1; }
    nw.ready=0;
    if (!name || length(name)>=sizeof nw.name) return 1;
    if (!fs) { nw.code=ND_IO;return 1; }
    if (nand_storage_blocked() || nand_active() || nand_scout_owned()) { nw.code=ND_BUSY;return 1; }
    memcpy(nw.name,name,length(name)+1);nw.state=W_STAGE;return 1;
}
unsigned nand_write_command(char *args,unsigned idle,unsigned fs,unsigned skip_lf) {
    unsigned len=0;while (args[len] && args[len]!=' ') ++len;
    if (!((len==5 && !memcmp(args,"stage",5)) || (len==5 && !memcmp(args,"write",5)) ||
          (len==5 && !memcmp(args,"erase",5)))) return 0;
    char *a[5];unsigned n=0,no_confirm=0,dup=0;
    for (char *p=args;*p;) {
        while (*p==' ') ++p;
        if (!*p) break;
        char *t=p;while (*p && *p!=' ') ++p;if (*p) *p++=0;
        if (n && length(t)==12 && !memcmp(t,"--no-confirm",12)) { if (no_confirm) dup=1; no_confirm=1; continue; }
        if (n<5) a[n++]=t; else { dup=1; }
    }
    if (args[0]=='s')
        return nand_stage_file(!no_confirm && !dup && n==2 ? a[1] : NULL,idle,fs);
    prepare_request(skip_lf);
    if (!idle) { nw.code=ND_BUSY;return 1; }
    if (dup) return 1;
    uint64_t block,page=0;nw.erase=args[0]=='e';
    if (nw.erase) {
        if ((no_confirm ? n!=2 : n!=3) || !probe_number(a[1],&block) ||
            (!no_confirm && !nand_hex8(a[2],&nw.hash))) return 1;
    } else {
        if (n!=3 || !probe_number(a[1],&block) || !probe_number(a[2],&page)) return 1;
    }
    if (block>=1024 || page>=64) { nw.code=ND_RANGE;return 1; }
#ifdef PAYLOAD_MILESTONE_N
    if (patch_history_occupied()) { nw.code=ND_BUSY;return 1; }
#endif
    nw.block=(uint32_t)block;nw.page=(uint32_t)page;nw.no_confirm=(uint8_t)no_confirm;
    nw.code=admission();if (nw.code) return 1;
    if (!nw.erase && !nw.ready) { nw.code=ND_SHORT;return 1; }
    nw.crc=UINT32_MAX;nw.state=(nw.erase && nw.no_confirm) ? W_EXEC : W_CHECK;return 1;
}
static unsigned read_target(void) {
    unsigned code=nand_read_once(nw.block,nw.page,1);
    nw.read_code=code;nw.read_status=nd.page.status;nw.read_crc=nd.page.crc;
    /* Only the explicitly authorized all-FF ECC exception. Raw input, missing
     * measurement, guard damage and all-ones status cannot authenticate. */
    unsigned measured=(nd.measured&NM_RAM)==NM_RAM && (nd.page.flags&NP_OBSERVED) &&
        !nd.canary_before && !nd.canary_after && (nd.page.flags&NP_GUARD);
    unsigned ff=nd.data_all_ff && nd.meta_all_ff;
    if (!measured || nd.page.status==UINT32_MAX ||
        (code!=ND_OK && !(code==ND_ECC && ff && nd.page.changed==NAND_SPAN))) return code ? code : ND_EXTENT;
    if (!nw.erase && !ff) return ND_HASH;
    return ND_OK;
}
static void confirm(void) {
    uint8_t c;
    for (unsigned i=0;i<64 && cdc_read(&c);++i) {
        if (c==1 && PAYLOAD_SAP1) { sap1_text_fault(); return; }
        if (c=='\n' && nw.skip_lf) { nw.skip_lf=0;continue; }
        nw.skip_lf=c=='\r';
        if (c=='\n' || c=='\r') {
            uint32_t v;nw.line[nw.length]=0;
            if (nw.bad || !nand_hex8(nw.line,&v) || v!=nw.target) { nw.code=ND_HASH;nw.state=W_ERROR; }
            else { nw.crc=UINT32_MAX;if (nw.erase) nw.page=0;nw.state=W_RECHECK; }
            return;
        }
        if (nw.length>=8) nw.bad=1;else nw.line[nw.length++]=(char)c;
    }
}
unsigned nand_write_step(char *out,unsigned cap) {
    struct output o={out,0,cap};
    if (!nw.state) return 0;
    if (nw.state==W_STAGE) {
        nw.code=shell_nand_load(nw.name,nw_image);
        if (!nw.code && nw.generation==cdc_generation() && cdc_connected()) {
            nw.staged_crc=image_crc(nw_image);nw.ready=1;nw.state=W_IDLE;
            field(&o,"NAND STAGED bytes=",NAND_SPAN,0);field(&o," crc32=",nw.staged_crc,8);text(&o,"\r\n");return o.n;
        }
        if (!nw.code) nw.code=ND_SESSION;
        nw.state=W_ERROR;
    }
    if (nw.state!=W_ERROR) {
        nw.code=admission();
        if (!nw.code && nw.state==W_CONFIRM && nw.age>=SHELL_XFER_IDLE_US) nw.code=ND_TIMEOUT;
        if (nw.code) nw.state=W_ERROR;
    }
    if (nw.state==W_CONFIRM) confirm();
    else if (nw.state==W_CHECK || nw.state==W_RECHECK) {
        nw.code=read_target();
        if (nw.code) nw.state=W_ERROR;
        else {
            nw.crc=crc32_update(nw.crc,nd_observation,NAND_SPAN);
            if (!nw.erase || ++nw.page==64) {
                uint32_t sum=nw.crc^UINT32_MAX;
                if ((nw.erase && sum!=nw.hash) || (nw.state==W_RECHECK && sum!=nw.target) ||
                    (!nw.erase && image_crc(nw_image)!=nw.staged_crc)) { nw.code=ND_HASH;nw.state=W_ERROR; }
                else if (nw.state==W_RECHECK || nw.no_confirm) nw.state=W_EXEC;
                else {
                    nw.target=sum;nw.state=W_CONFIRM;nw.age=0;
                    text(&o,nw.erase ? "NAND ERASE" : "NAND WRITE");field(&o," block=",nw.block,0);
                    if (!nw.erase) { field(&o," page=",nw.page,0);field(&o," staged_crc32=",nw.staged_crc,8); }
                    field(&o," target_crc32=",nw.target,8);
                    text(&o,"\r\ntype the target hash again to confirm:\r\n");
                }
            }
        }
    } else if (nw.state==W_EXEC) {
        nand_ftl_media_changed(2);
        nand_array_mutate(nw.erase,(nw.block<<6)|(nw.erase ? 0 : nw.page),nw_image,&nw.result);
        text(&o,nw.erase ? "NAND ERASE" : "NAND WRITE");field(&o," block=",nw.block,0);
        if (!nw.erase) { field(&o," page=",nw.page,0);field(&o," tx_crc32=",nw.staged_crc,8); }
        signed_field(&o," submit=",nw.result.submit);signed_field(&o," completion=",nw.result.completion);
        signed_field(&o," gate_clear=",nw.result.gate_clear);field(&o," status=",nw.result.status,8);
        field(&o," sampled=",nw.result.status_valid,0);field(&o," launched=",nw.result.launched,0);text(&o,"\r\n");
        /* Terminal bit14 errors also get one readback. A timeout/probe fault
         * has no known retirement: do not prefill a possibly owned DMA slot.
         * Return the original result, with an explicit unattempted readback. */
        unsigned terminal=!nw.result.submit && !nw.result.gate_clear &&
            (nw.result.completion==0 || nw.result.completion==-6);
        nw.state=!nw.erase && terminal ? W_VERIFY : W_IDLE;
        if (!nw.erase && !terminal) text(&o,"NAND READBACK not_attempted=1\r\n");
    } else if (nw.state==W_VERIFY) {
        unsigned code=nand_read_once(nw.block,nw.page,1);
        unsigned valid=!code && (nd.page.flags&(NP_VALID|NP_OBSERVED|NP_GUARD))==(NP_VALID|NP_OBSERVED|NP_GUARD);
        field(&o,"NAND READBACK code=",code,0);field(&o," status=",nd.page.status,8);field(&o," crc32=",nd.page.crc,8);
        field(&o," measured=",(nd.measured&NM_RAM)==NM_RAM,0);
        field(&o," match=",valid && !memcmp(nd_observation,nw_image,NAND_SPAN),0);text(&o,"\r\n");nw.state=W_IDLE;
    }
    if (nw.state==W_ERROR) {
        field(&o,"ERR NAND MUTATE code=",nw.code,0);field(&o," read_code=",nw.read_code,0);
        field(&o," status=",nw.read_status,8);field(&o," read_crc32=",nw.read_crc,8);
        field(&o," hash=",nw.crc^UINT32_MAX,8);text(&o,"\r\n");nw.state=W_IDLE;
    }
    return o.n;
}
