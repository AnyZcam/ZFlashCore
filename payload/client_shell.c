#include "whiteboard.h"
#include "client_framed.h"
/* Product text transport. The developer command parser is absent from this image. */
#include "model_profile.h"
#if !PAYLOAD_DEV_EXTRACT
#include "client_dispatch.h"
#include "client_card.h"
#include "shell.h"
#include "patch_job.h"
#include "nvme_c.h"
#include "nor.h"
#include "perf.h"
#include "usb/cdc.h"
#include <string.h>

volatile struct shell_diagnostics shell_diag;
#if !defined(PAYLOAD_NO_NOR) && !defined(PAYLOAD_NOR_READONLY)
_Alignas(4096) uint8_t nor_upload_buffer[NOR_UNIT] __attribute__((section(".nor_upload")));
#endif
static struct {
#if !PAYLOAD_SAP1
    char line[CLIENT_LINE_BYTES], out[1024];
#endif
    unsigned len, invalid, skip_lf, used, sent, gen, connected, fs, prompt;
} term;
#if PAYLOAD_SAP1
#define LINE_BUF client_buffers.line
#define TEXT_BUF client_buffers.output
#else
#define LINE_BUF term.line
#define TEXT_BUF term.out
#endif


void shell_out(const char *s) {
    if (sap1_link()) { while (*s) sap1_putc(*s++); return; }
    while (*s && term.used<sizeof TEXT_BUF) TEXT_BUF[term.used++]=*s++;
}
void shell_hex8(uint32_t n) {
    char s[9]; s[8]=0;
    for (unsigned i=8;i--;) { s[i]="0123456789abcdef"[n&15]; n>>=4; }
    shell_out(s);
}
int shell_hash8(const char *s,uint32_t *v) {
    uint32_t n=0;
    for (unsigned i=0;i<8;++i) {
        unsigned c=(unsigned char)s[i];
        if (c>='0' && c<='9') c-='0';
        else if ((c|32)>='a' && (c|32)<='f') c=(c|32)-'a'+10;
        else return 0;
        n=(n<<4)|c;
    }
    *v=n; return s[8]==0;
}
int shell_patch_active(void) { return !client_card_active() && patch_job_active(); }
int shell_patch_checking(void) { return shell_patch_active() && patch_job_read_only(); }
int shell_patch_committed(void) { return shell_patch_active() && patch_job_confirmed(); }
unsigned shell_fast_active(void) { return client_card_active() || shell_patch_active(); }
unsigned shell_idle(void) { return !shell_fast_active(); }
unsigned shell_nand_owner_ok(void) { return !client_card_active(); }
int shell_storage_writes_allowed(void) { return client_card_writing(); }
void shell_tick(unsigned us) {
    sap1_tick(us);
    if (client_card_active()) client_card_tick(us);
    else if (patch_job_active()) patch_job_tick(us);
}
void shell_init(int fs) {
    sap1_init();
    if (client_card_active()) client_card_cancel();
    else if (patch_job_active()) patch_job_cancel();
    memset(&term,0,sizeof term); term.fs=fs;
    perf_init();
}
int shell_observe_identity(const char *line) {
    struct client_request r={0};
    if (line[0]=='i' && line[1]=='n' && line[2]=='f' && line[3]=='o' && !line[4]) r.op=CLIENT_INFO;
    else if (line[0]=='v' && line[1]=='e' && line[2]=='r' && (!line[3] || line[3]==' ')) {
        r.op=CLIENT_VER;
        if (line[3]) {
            uint32_t nonce; const char *p=line+4;
            if (!shell_hash8(p,&nonce)) { shell_out("ERR usage\r\n"); return 1; }
            r.name=(char *)p;
        }
    } else return 0;
    client_execute(&r,0,0); return 1;
}
static void dispatch(int busy) {
    struct client_request r;
    LINE_BUF[term.len]=0;
    if (!term.invalid && sap1_upgrade(LINE_BUF,term.skip_lf)) { term.len=0; return; }
    if (!term.invalid && patch_job_observe_line(LINE_BUF)) { term.len=0; term.prompt=!busy; return; }
    int parsed=term.invalid ? CLIENT_USAGE : client_parse(LINE_BUF,&r);
    term.len=term.invalid=0; /* The worker copies its name before the first control turn. */
    if (parsed!=CLIENT_VALID) shell_out(parsed==CLIENT_UNSUPPORTED ? "ERR unsupported\r\n" : "ERR usage\r\n");
    else if (r.op==CLIENT_INFO || r.op==CLIENT_VER) client_execute(&r,0,0);
    else if (busy) {
        if (r.mode==CLIENT_STATUS || (r.op==CLIENT_REVERT && r.mode==CLIENT_LIST))
            client_execute(&r,0,0);
        else shell_out("ERR busy\r\n");
    } else client_execute(&r,!term.fs && nvme_is_ready(),term.skip_lf);
    term.prompt=!busy;
}
static void input(int busy) {
    uint8_t c;
    for (unsigned i=0;i<CLIENT_LINE_BYTES && cdc_read(&c);++i) {
        if (c==1 && PAYLOAD_SAP1) { sap1_text_fault(); return; }
        if (term.skip_lf && c=='\n') { term.skip_lf=0; continue; }
        term.skip_lf=c=='\r';
        if (c=='\r' || c=='\n') { dispatch(busy); return; }
        if (term.invalid) continue;
        if (c==127 || c==8) { if (term.len) --term.len; continue; }
        if (c<32 || term.len+1>=CLIENT_LINE_BYTES) term.invalid=1;
        else LINE_BUF[term.len++]=(char)c;
    }
}
static void reset_terminal(unsigned gen, unsigned connected) {
    term.used=term.sent=term.len=term.invalid=term.skip_lf=0;
    term.gen=gen; term.connected=connected;
    if (connected) { shell_out("sappOS " PAYLOAD_MODEL_NAME "\r\n"); term.prompt=1; }
}
static void flush_output(unsigned connected) {
    if (connected && term.sent<term.used)
        term.sent+=cdc_write(TEXT_BUF+term.sent,term.used-term.sent);
    if (term.sent==term.used || !connected) term.used=term.sent=0;
}
void shell_patch_scan_service(unsigned announce) {
    if (!PAYLOAD_TEXT_SHELL || sap1_link()) { sap1_poll(); return; }
    unsigned gen=cdc_generation(), connected=cdc_connected();
    if (gen!=term.gen || connected!=term.connected) {
        reset_terminal(gen,connected);
    }
    if (!connected) return;
    flush_output(1);
    if (term.used) return;
    input(1);
    if (!term.used && announce) patch_job_scan_progress();
    flush_output(1);
}
void shell_service(void) {
    if (sap1_service() || !PAYLOAD_TEXT_SHELL) return;
    unsigned gen=cdc_generation(), connected=cdc_connected();
    int local=shell_patch_checking() || shell_patch_committed();
    if (gen!=term.gen || connected!=term.connected) {
        if (!local) {
            if (client_card_active()) client_card_cancel();
            else if (patch_job_active()) patch_job_cancel();
        }
        reset_terminal(gen,connected);
    }
    flush_output(connected);
    if (local) {
        if (connected && !term.used) input(1);
        unsigned before=term.used;
        patch_job_step(NULL,0);
        if (patch_job_active() && term.used>sizeof TEXT_BUF-180) term.used=before;
        if (!patch_job_active()) term.prompt=1;
        return;
    }
    if (!connected || term.used) return;
    if (client_card_active()) { client_card_step(); return; }
    if (patch_job_active()) {
        if (!patch_job_waiting()) input(1);
        patch_job_step(NULL,0); return;
    }
    if (term.prompt) { term.prompt=0; shell_out("> "); }
    else input(0);
}
#endif
