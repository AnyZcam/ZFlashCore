#include "whiteboard.h"
#include "client_framed.h"
#include "client_dev.h"
#include "model_profile.h"
#if PAYLOAD_DEV_EXTRACT
#include "client_dispatch.h"
#include "client_card.h"
/* Single-threaded shell. Callbacks fill queues; all FatFs calls run here.
 * card push / nor dump open writable files. USB data steps <=16KiB;
 * local NOR capture steps <=16KiB, with cooperative USB service. */
#include "shell.h"
#include "build_version.h"
#include "cpu_zr.h"
#include "model_profile.h"
#include "usb/cdc.h"
#include "ff.h"
#include "blk_c.h"
#include "probe.h"
#include "app_diag.h"
#include "usb/usb.h"
#include "usb/internal.h" /* Read-only endpoint state for retained failures. */
#include "crc32.h"
#include "nor.h"
#ifdef PAYLOAD_SAPPATCH
#include "patch_job.h"
#endif
#include "perf.h"
#include "icache.h"
#ifdef PAYLOAD_MILESTONE_C
#include "platform.h"
#endif

#ifndef PAYLOAD_NO_NVME
const FATFS *app_volume(void);
#endif
#ifndef PAYLOAD_NO_NAND
#include "nf_init.h"
#include "nand.h"
#include "nand_write.h"
#include "nand_ftl.h"
#endif
#include <string.h>
#ifdef PAYLOAD_MILESTONE_N
#define BUILD_ID NAND_BUILD_ID
#elif defined(PAYLOAD_MILESTONE_C)
#ifdef PAYLOAD_MODEL_Z8
#define BUILD_ID "rev43 usb-shell Z8-milestone-C2"
#elif defined(PAYLOAD_MODEL_ZF)
#define BUILD_ID "rev43 usb-shell Zf-milestone-C2"
#elif defined(PAYLOAD_MODEL_Z5II)
#define BUILD_ID "rev43 usb-shell Z5II-milestone-C2"
#elif defined(PAYLOAD_MODEL_Z9)
#define BUILD_ID "rev43 usb-shell Z9-milestone-C2"
#elif defined(PAYLOAD_MODEL_Z50II)
#define BUILD_ID "rev43 usb-shell Z50II-milestone-C2"
#else
#define BUILD_ID "rev43 usb-shell ZR-milestone-C2"
#endif
#else
#define BUILD_ID NAND_BUILD_ID
#endif
#if defined(PAYLOAD_NOR_RW265) && !defined(PAYLOAD_NO_NOR)
#define NOR_SFDP_HELP "nor sfdp [ddr|sdr3|sdr4] (qualification)\r\n"
#else
#define NOR_SFDP_HELP ""
#endif
#if defined(PAYLOAD_SAPPATCH) && defined(PAYLOAD_MILESTONE_N)
#define PATCH_UI __attribute__((section(".patch_ui"),noinline))
#else
#define PATCH_UI
#endif
enum job { IDLE, LIST, CAT, DUMP, PEEK, PROMPT,
           N_READ, N_HASH, N_AUTH, N_CONFIRM, N_RECHECK, N_EXEC,
           ND_CHECK, ND_OPEN, ND_COPY, ND_SYNC, ND_CLOSE, ND_ABORT,
           XF_EOL, XF_CHECK, XF_OPEN,
           XF_RECV, XF_SEND, XF_CRC, XF_SYNC, XF_CLOSE, XF_ABORT, XF_BLOCKED,
           NF_BUSY_JOB, NF_REPORT_JOB, NAND_JOB, NAND_WRITE_JOB, NAND_HELP_JOB, NAND_FTL_JOB, PATCH_JOB };
enum { RECEIVE = 1, SEND, CHECKSUM, NOR_SEND, NOR_RECEIVE };
static struct {
#if !PAYLOAD_SAP1
    char line[CLIENT_LINE_BYTES], output[1024];
#endif
#if PAYLOAD_SAP1
    uint8_t dev_op, dev_running, dev_failed, dev_stream, dev_quiet;
#endif
    unsigned length, bad_line, skip_lf, out_length, out_offset;
    unsigned generation, connected, row, file_open, dir_open;
    uint64_t peek_address;
    unsigned peek_left;
    char path[132];
    unsigned xf_mode, xf_total, xf_left, xf_used, xf_written, xf_age, xf_wire;
    unsigned xf_code, xf_block;
    uint32_t xf_progress;
    uint32_t xf_crc;
    uint32_t n_off, n_len, n_pos, n_hash, n_crc, n_age, n_body_crc;
    unsigned n_op;
    uint8_t n_noconfirm;
    uint8_t n_data[NOR_SHELL_DATA_MAX];
    const char *xf_phase;
    int filesystem_result;
    enum job job;
    FIL file;
    DIR dir;
    FILINFO info;
} sh;
#if PAYLOAD_SAP1
#define LINE_BUF client_buffers.line
#define TEXT_BUF client_buffers.output
#else
#define LINE_BUF sh.line
#define TEXT_BUF sh.output
#endif

volatile struct shell_diagnostics shell_diag;
static uint32_t io_start;
static void io_begin(void) {
    shell_diag.io_job=sh.job; io_start=shell_diag.ticks; shell_diag.io_active=1;
#ifndef PAYLOAD_NO_NAND
    if (whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE) nand_scout_monitor();
#endif
}
static FRESULT io_end(FRESULT result) {
    uint32_t elapsed=shell_diag.ticks-io_start;
    shell_diag.io_last=elapsed;
    if (elapsed>shell_diag.io_max) shell_diag.io_max=elapsed;
    shell_diag.io_result=result; shell_diag.io_active=0; return result;
}
#define IO(call) (io_begin(), io_end(call))
static void endpoint_snapshot(unsigned bank, volatile uint32_t *out) {
    const struct usb_endpoint *ep=&usb.ep[bank];
    out[0]=ep->programmed;
    out[1]=ep->resource|((unsigned)ep->active<<8)|((unsigned)ep->ending<<16)|((unsigned)ep->count<<24);
    volatile uint32_t *trb=usb_trb(bank);
    unsigned last=ep->count && ep->count<=65 ? 4*(ep->count-1) : 0;
    out[2]=trb[2]; out[3]=trb[3]; out[4]=trb[last+2]; out[5]=trb[last+3];
}
static void stopped(unsigned reason, unsigned code) {
    perf_finish(3,sh.xf_mode==RECEIVE ? sh.xf_written : sh.xf_total-sh.xf_left);
    unsigned dump=sh.job>=ND_CHECK && sh.job<=ND_ABORT;
    ++shell_diag.stop_count; shell_diag.stop_reason=reason;
    shell_diag.stop_job=sh.job; shell_diag.stop_code=code;
    shell_diag.stop_generation=sh.generation; shell_diag.stop_new_generation=cdc_generation();
    shell_diag.stop_pos=dump ? sh.n_pos : sh.xf_total-sh.xf_left;
    shell_diag.stop_written=sh.xf_written;
    shell_diag.stop_left=dump ? sh.n_len-sh.n_pos : sh.xf_left;
    shell_diag.stop_age=dump ? sh.n_age : sh.xf_age;
    shell_diag.stop_usb_failure=usb_diag.failure; shell_diag.stop_usb_event=usb_diag.event[0];
    shell_diag.stop_usb_resets=usb_diag.resets; shell_diag.stop_control_value=usb_diag.control_value;
    shell_diag.stop_nvme_error=(uint32_t)nvme_diag.error;
    shell_diag.stop_nvme_status=nvme_diag.status;
    shell_diag.stop_nvme_posted=nvme_diag.posted; shell_diag.stop_nvme_completed=nvme_diag.completed;
    shell_diag.stop_io_last=shell_diag.io_last; shell_diag.stop_io_result=shell_diag.io_result;
    shell_diag.stop_offset=sh.n_off; shell_diag.stop_total=dump ? sh.n_len : sh.xf_total;
    shell_diag.stop_mode=sh.xf_mode;
    shell_diag.stop_rx_partial=sh.xf_used;
    endpoint_snapshot(2,shell_diag.stop_in); endpoint_snapshot(3,shell_diag.stop_out);
    shell_diag.stop_rx_space=cdc_rx_space();
    shell_diag.stop_output_pending=sh.out_length-sh.out_offset;
    shell_diag.tx_bytes=cdc_stream_diag.tx_bytes; shell_diag.rx_bytes=cdc_stream_diag.rx_bytes;
    shell_diag.tx_starts=cdc_stream_diag.tx_starts; shell_diag.rx_starts=cdc_stream_diag.rx_starts;
    shell_diag.tx_waits=cdc_stream_diag.tx_waits; shell_diag.rx_full=cdc_stream_diag.rx_full;
    shell_diag.tx_high=cdc_stream_diag.tx_high; shell_diag.rx_high=cdc_stream_diag.rx_high;
}
/* The transfer buffer stays page-aligned for disk I/O. A patch job owns
 * the same workspace exclusively until its card and flash operations end. */
#ifdef PAYLOAD_SAPPATCH
_Static_assert(SHELL_NOR_DUMP_CHUNK==USB_SHELL_WORK_SIZE,"shell transfer buffer size");
#ifdef USB_HOST_TEST
#define SHELL_WORK_BASE usb.mem.cpu
#else
extern uint8_t __usb_dma_start[];
#define SHELL_WORK_BASE __usb_dma_start
#endif
#define nor_dump_buffer (*(uint8_t (*)[SHELL_NOR_DUMP_CHUNK])(uintptr_t)(SHELL_WORK_BASE+USB_SHELL_WORK_OFF))
#else
_Alignas(4096) static uint8_t nor_dump_buffer[SHELL_NOR_DUMP_CHUNK];
#endif
/* CPU staging, never a USB/NVMe/NAND DMA target. Exactly one full NOR unit;
 * separate from retained NAND evidence and all active transfer queues. */
#if !defined(PAYLOAD_NO_NOR) && !defined(PAYLOAD_NOR_READONLY)
_Alignas(4096) uint8_t nor_upload_buffer[NOR_UNIT] __attribute__((section(".nor_upload")));
#endif
#define STREAM_CODE __attribute__((section(".shell_stream"),noinline))
static void xfer_error(unsigned code, const char *phase);
static int excess_rx(void);
#ifdef USB_HOST_TEST
_Alignas(4096) static uint8_t dump_buffer[4096];
#else
/* Existing, reserved assembly read buffer; no overlapping C/USB DMA arena. */
#define dump_buffer ((uint8_t *)(uintptr_t)UINT64_C(0x800290000))
#endif
static void append(char c) {
#if PAYLOAD_SAP1
    if (sh.dev_quiet) return;
#endif
    if (sap1_link()) { sap1_putc(c); return; }
    if (sh.out_length < sizeof TEXT_BUF) TEXT_BUF[sh.out_length++] = c;
}
static void string(const char *s) { while (*s) append(*s++); }
static void decimal(uint64_t n) {
    char digits[20]; unsigned count = 0;
    do { digits[count++] = (char)('0' + n % 10); n /= 10; } while (n);
    while (count) append(digits[--count]);
}
static void hex(uint64_t n, unsigned digits) {
    while (digits) { --digits; append("0123456789abcdef"[(n >> (4*digits)) & 15]); }
}
/* Publish native errors when the framed frontend owns this worker. */
static void dev_error(int code) {
#if PAYLOAD_SAP1
    if (sh.dev_running) { sh.dev_failed=1; whiteboard_writer()->job.error=code; }
#else
    (void)code;
#endif
}
static void error(const char *s, unsigned code) {
    dev_error((int)code);
    string("ERR "); string(s); string(" ("); decimal(code); string(")\r\n"); sh.job = PROMPT;
}
/* Exported for separate-TU verb glue (inp); shares the bounded queue. */
void shell_out(const char *text) { string(text); }
void shell_hex8(uint32_t value) { hex(value, 8); }
void inp_shell_putc(char c) { append(c); }
void inp_command(char *arg);
int inp_action(unsigned op);
void noc_command(char *arg);
int noc_replay(void);
static void close_job(void) {
    cdc_rx_end();
    if (sh.file_open) { (void)f_close(&sh.file); sh.file_open = 0; }
    if (sh.dir_open) { (void)f_closedir(&sh.dir); sh.dir_open = 0; }
    sh.n_op=0; sh.n_noconfirm=0; sh.job = IDLE;
}
unsigned shell_fast_active(void) { return (sap1_link() && (patch_job_active() || client_card_active())) || (sh.job>=XF_CHECK && sh.job<=XF_CLOSE) || sh.job==NAND_JOB || sh.job==NAND_WRITE_JOB || sh.job==NAND_FTL_JOB || sh.job==PATCH_JOB; }
#ifndef PAYLOAD_NO_NAND
unsigned shell_nand_owner_ok(void) {
    return !sh.file_open && !sh.dir_open && !sh.n_op &&
        (sh.job==IDLE || sh.job==PROMPT || sh.job==PEEK || sh.job==NAND_JOB ||
         sh.job==NF_BUSY_JOB || sh.job==NF_REPORT_JOB || sh.job==NAND_WRITE_JOB || sh.job==NAND_FTL_JOB || sh.job==PATCH_JOB);
}
#endif
void shell_tick(unsigned us) {
    sap1_tick(us);
    shell_diag.ticks+=us;
#ifdef PAYLOAD_SAPPATCH
    if (sh.job==PATCH_JOB || sap1_link()) { if (client_card_active()) client_card_tick(us); else patch_job_tick(us); }
#endif
#ifndef PAYLOAD_NO_NAND
    if (whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE) {
        nand_write_tick(us);
        nand_ftl_tick(us);
    }
#endif
    if (sh.job >= XF_EOL && sh.job <= XF_CLOSE)
        sh.xf_age = us > UINT32_MAX-sh.xf_age ? UINT32_MAX : sh.xf_age+us;
    if (sh.job>=N_READ && sh.job<=N_EXEC)
        sh.n_age=us>UINT32_MAX-sh.n_age ? UINT32_MAX : sh.n_age+us;
    if (sh.job>=ND_CHECK && sh.job<=ND_CLOSE)
        sh.n_age=us>UINT32_MAX-sh.n_age ? UINT32_MAX : sh.n_age+us;
}
int shell_storage_writes_allowed(void) {
#ifdef PAYLOAD_SAPPATCH
    if (sh.job==PATCH_JOB || (sap1_link() && client_card_active())) {
#ifndef PAYLOAD_NO_NAND
        if (nand_storage_blocked()) return 0;
#endif
        return client_card_writing();
    }
#endif
    /* FatFs reads can otherwise flush a dirty shared window left by an error.
     * Permission includes recv cleanup, and never an observer command. */
#ifndef PAYLOAD_NO_NAND
    if (nand_storage_blocked()) return 0;
    return nand_storage_writes_allowed() ||
#else
    return
#endif
           (sh.xf_mode == RECEIVE && sh.job >= XF_OPEN && sh.job <= XF_ABORT) ||
           (sh.job >= ND_OPEN && sh.job <= ND_ABORT);
}
void shell_init(int filesystem_result) {
    sap1_init();
#ifdef PAYLOAD_SAPPATCH
    if (sh.job==PATCH_JOB) { if (client_card_active()) client_card_cancel(); else patch_job_cancel(); }
#endif
#ifndef PAYLOAD_NO_NAND
    if (whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE) {
        nand_write_cancel();
        if (nand_scout_owned()) nand_session_lost();
        if (nand_active()) nand_cancel_job();
    }
    if (whiteboard_get()->info.mount==WB_ARENA_UNAVAILABLE || !nand_active()) perf_init();
#else
    perf_init();
#endif
    memset(&sh, 0, sizeof sh); sh.filesystem_result = filesystem_result;
    memset((void *)&shell_diag,0,sizeof shell_diag);
    shell_diag.magic=0x34445853; shell_diag.bytes=sizeof shell_diag;
    probe_reset();
    sh.generation = cdc_generation();
#ifndef PAYLOAD_NO_NAND
    if (whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE && nand_active()) sh.job=NAND_JOB;
#endif
}
static size_t text_length(const char *p) { size_t n = 0; while (p[n]) ++n; return n; }
static int same(const char *a, const char *b) { while (*a && *a == *b) { ++a; ++b; } return *a == *b; }
static int lba_value(const char *p, uint64_t *result) {
    unsigned base = 10; uint64_t value = 0;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) { p += 2; base = 16; }
    if (!*p) return 0;
    for (; *p; ++p) {
        unsigned digit = *p >= '0' && *p <= '9' ? (unsigned)(*p - '0') :
            *p >= 'a' && *p <= 'f' ? (unsigned)(*p - 'a' + 10) :
            *p >= 'A' && *p <= 'F' ? (unsigned)(*p - 'A' + 10) : 99;
        if (digit >= base || value > (UINT64_MAX - digit) / base) return 0;
        value = value * base + digit;
    }
    *result = value; return 1;
}
static PATCH_UI int root_path(const char *name) {
    size_t n = text_length(name);
    if (!n || n > 127 || name[0] == ' ' || name[n-1] == ' ' || name[n-1] == '.' ||
        same(name,".") || same(name,"..")) return 0;
    for (const unsigned char *p = (const unsigned char *)name; *p; ++p)
        if (*p < 32 || *p > 126 || strchr("/\\:\"*?<>|", *p)) return 0;
    memcpy(sh.path, "0:/", 3); memcpy(sh.path+3, name, n+1); return 1;
}
#ifndef PAYLOAD_NO_NAND
static unsigned nand_load_exact(const char *name,void *image,unsigned want) {
    if (!root_path(name)) return ND_SYNTAX;
    FRESULT r=IO(f_open(&sh.file,sh.path,FA_READ));
    if (r) return ND_IO;
    sh.file_open=1;unsigned code=ND_SHORT;UINT n=0;
    if (f_size(&sh.file)==want) {
        r=IO(f_read(&sh.file,image,want,&n));
        code=r ? ND_IO : n==want ? ND_OK : ND_SHORT;
    }
    r=IO(f_close(&sh.file));sh.file_open=0;
    return r ? ND_IO : code;
}
unsigned shell_nand_load(const char *name,void *image) { return nand_load_exact(name,image,NAND_SPAN); }
unsigned shell_nand_load_logical(const char *name,void *image) { return nand_load_exact(name,image,NAND_FTL_LPAGE_BYTES); }
#endif
enum { N_PROGRAM=1, N_ERASE, N_WRITE, N_UPLOAD, N_STAGED, N_WRITING };
static unsigned hex_digit(char c) {
    return c>='0' && c<='9' ? (unsigned)(c-'0') :
        c>='a' && c<='f' ? (unsigned)(c-'a'+10) :
        c>='A' && c<='F' ? (unsigned)(c-'A'+10) : 99;
}
PATCH_UI int shell_hash8(const char *s, uint32_t *v) {
    if (text_length(s)!=8) return 0;
    *v=0;
    for (unsigned i=0;i<8;++i) { unsigned d=hex_digit(s[i]); if (d>15) return 0; *v=(*v<<4)|d; }
    return 1;
}
#if !defined(PAYLOAD_NO_NOR) && !defined(PAYLOAD_NOR_READONLY)
static int crc_prefix(const char *s) {
    return s && s[0]=='c' && s[1]=='r' && s[2]=='c' && s[3]=='=';
}
#endif
static char *token(char **p) {
    while (**p==' ') ++*p;
    if (!**p) return 0;
    char *s=*p;
    while (**p && **p!=' ') ++*p;
    if (**p) *(*p)++=0;
    return s;
}
#ifndef PAYLOAD_NO_NOR
static int number32(const char *p, uint32_t *v) {
    uint64_t n;
    if (!p || !probe_number(p,&n) || n>UINT32_MAX) return 0;
    *v=(uint32_t)n; return 1;
}
static const char *nor_cause(unsigned r) {
    switch (r) {
    case NOR_BUS: return "bus fault";
    case NOR_TIMEOUT: return "timeout";
    case NOR_CANCEL: return "session cancellation";
    case NOR_VERIFY: return "readback mismatch";
    case NOR_FLASH_ERROR: return "erase status error";
    case NOR_BUSY: return "controller busy";
    default: return "unknown failure";
    }
}
#ifndef PAYLOAD_NOR_READONLY
static int nor_confirm_required(unsigned unit) {
    return nor_danger(unit) || nor_diag.poisoned;
}
#endif
static void nor_poison_cause(void) {
    string(nor_cause(nor_diag.poison_result ? nor_diag.poison_result : nor_diag.poison_cleanup));
    string(" result="); decimal(nor_diag.poison_result);
    string(" cleanup="); decimal(nor_diag.poison_cleanup);
    string(" phase="); decimal(nor_diag.poison_phase);
}
#ifndef PAYLOAD_NOR_READONLY
static void nor_noconfirm_refused(unsigned unit) {
    if (nor_diag.poisoned) {
        string("WARNING NOR poisoned: "); nor_poison_cause();
        string("; all units require confirmation\r\n");
    }
    const char *label=nor_danger_label(unit);
    if (label) {
        string("WARNING "); string(label);
        string(": unit="); decimal(unit); string("\r\n");
    }
    error("danger/poisoned unit requires confirmation",100);
}
#endif
static void nor_error(int r) {
    dev_error(r);
#ifdef PAYLOAD_NOR_READONLY
    unsigned streamed=0;
#else
    unsigned streamed=sh.n_op>=N_UPLOAD && sh.xf_wire;
#endif
    string("ERR NOR "); decimal((unsigned)r);
    string(" phase="); decimal(nor_diag.phase); string(" cleanup="); decimal(nor_diag.cleanup);
    string(" poisoned="); decimal(nor_diag.poisoned);
    if (nor_diag.poisoned) { string(" cause="); nor_poison_cause(); }
    if (r==NOR_VERIFY || r==NOR_NOT_ERASED) {
        string(" mismatch_off=0x"); hex(nor_diag.mismatch,8);
        string(" expected="); hex(nor_diag.expected,2); string(" actual="); hex(nor_diag.actual,2);
#ifndef PAYLOAD_NOR_READONLY
        if (sh.n_op==N_WRITE) string(" WARNING: whole-unit erase attempted; write/readback mismatch");
#endif
    }
    if (streamed && !sap1_link()) string(" RESET_REQUIRED");
    string("\r\n"); sh.n_op=0; sh.job=streamed ? XF_BLOCKED : PROMPT;
}
#ifdef PAYLOAD_NOR_RW265
static PATCH_UI void sfdp_pair(const char *name, const uint32_t words[2]) {
    string(name); hex(words[0],8); append('/'); hex(words[1],8);
}
static PATCH_UI void nor_sfdp_command(const char *form) {
    enum nor_probe_framing framing;
    if (!form || same(form,"ddr")) framing=NOR_PROBE_DDR;
    else if (same(form,"sdr3")) framing=NOR_PROBE_SDR3;
    else if (same(form,"sdr4")) framing=NOR_PROBE_SDR4;
    else { error("use nor sfdp [ddr|sdr3|sdr4]",100); return; }
    struct nor_sfdp_sample s;
    int r=nor_sfdp_probe(framing,&s);
    if (r) { nor_error(r); return; }
    string("SFDP frame="); string(form ? form : "ddr");
    sfdp_pair(" header=",s.header); sfdp_pair(" burst=",s.burst);
    sfdp_pair(" parameter=",s.parameter);
    string(" density="); if (s.density_read) hex(s.density,8); else string("unread");
    string(" vcr0="); hex(s.vcr0,4); string(" id9f="); hex(s.jedec,8);
    string(" mode=");
    string(!s.qualified ? "inconclusive" : framing==NOR_PROBE_DDR ? "octal-ddr" : "extended-spi");
    string("\r\n");
}
#endif
static void nor_identity(void) {
    uint32_t id; int r=nor_id(&id);
    if (r) nor_error(r);
    else { string("JEDEC "); for (unsigned i=0;i<3;++i) { hex((id>>(8*i))&255,2); append(i==2?'\r':':'); } string("\n"); }
}
static void nor_status(void) {
    int r=nor_stat(); if (r) { nor_error(r); return; }
    string("NOR cmd="); hex(nor_diag.last_command,8); string(" transfer="); hex(nor_diag.last_transfer,8);
    string(" geometry="); hex(nor_diag.geometry,8); string(" poisoned="); decimal(nor_diag.poisoned);
    if (nor_diag.poisoned) { string(" cause="); nor_poison_cause(); }
    string(" status05="); hex(nor_diag.status05,8); string(" status70="); hex(nor_diag.status70,8);
    string(" (flash status stale if poisoned)\r\n");
}
static int nor_observation_span(unsigned op,uint32_t off,uint32_t len) {
    return nor_span(off,len) && (op!=SAP1_OP_NOR_READ || len<=1024) &&
           (op!=SAP1_OP_NOR_DUMP || !((off|len)&3));
}
static void nor_observe(unsigned opcode,uint32_t off,uint32_t len,const char *name) {
    sh.n_op=0; sh.n_age=0;
    sh.n_off=off; sh.n_len=len; sh.n_pos=0; sh.n_crc=UINT32_MAX;
    if (opcode==SAP1_OP_NOR_DUMP) {
        if (!root_path(name)) { error("root filename required",FR_INVALID_NAME); return; }
        if (sh.filesystem_result || !blk_is_ready()) { error("filesystem unavailable",sh.filesystem_result); return; }
        sh.xf_written=0; sh.job=ND_CHECK;
    } else if (opcode==SAP1_OP_NOR_PULL) {
        sh.xf_mode=NOR_SEND; sh.xf_total=sh.xf_left=len;
        sh.xf_used=sh.xf_written=sh.xf_age=sh.xf_block=0;
        sh.xf_crc=UINT32_MAX; sh.xf_wire=1; sh.job=XF_SEND;
        perf_begin(NOR_SEND,len);
        if (!sap1_link()) { string("SIZE "); decimal(len); string("\r\n"); }
    } else sh.job=opcode==SAP1_OP_NOR_READ ? N_READ : N_HASH;
}
static void nor_command(char *arg) {
    char *op=token(&arg), *args[4]={0};
    unsigned argc=0;
    int no_confirm=0;
    sh.n_op=0; sh.n_age=0;
    if (!op) { error("NOR syntax; use help",100); return; }
    for (;;) {
        char *t=token(&arg);
        if (!t) break;
        if (same(t,"--no-confirm")) {
            if (no_confirm) { error("NOR syntax; use help",100); return; }
            no_confirm=1; continue;
        }
        if (argc>=4) { error("NOR syntax; use help",100); return; }
        args[argc++]=t;
    }
    char *a=args[0], *b=args[1], *c=args[2], *d=args[3];
#ifdef PAYLOAD_NOR_RW265
    if (same(op,"sfdp") && !no_confirm && !b) { nor_sfdp_command(a); return; }
#endif
    if (same(op,"id") && !no_confirm && !a) { nor_identity(); return; }
    if (same(op,"stat") && !no_confirm && !a) { nor_status(); return; }
    if (same(op,"pull")) {
        if (no_confirm || !number32(a,&sh.n_off) || !number32(b,&sh.n_len) || c || !nor_span(sh.n_off,sh.n_len)) {
            error("use nor pull <off> <len>; valid software span required",100); return;
        }
        nor_observe(SAP1_OP_NOR_PULL,sh.n_off,sh.n_len,NULL); return;
    }
    if (same(op,"read") || same(op,"hash")) {
        unsigned action=same(op,"read") ? SAP1_OP_NOR_READ : SAP1_OP_NOR_HASH;
        if (no_confirm || !number32(a,&sh.n_off) || !number32(b,&sh.n_len) || c ||
            !nor_observation_span(action,sh.n_off,sh.n_len)) {
            error("NOR span; read max1024, hash max128MiB software window",100); return;
        }
        nor_observe(action,sh.n_off,sh.n_len,NULL); return;
    }
    if (same(op,"dump")) {
        sh.n_off=0; sh.n_len=NOR_BOUND;
        if (no_confirm || !a || d || ((b || c) && (!number32(b,&sh.n_off) || !number32(c,&sh.n_len))) ||
            !nor_observation_span(SAP1_OP_NOR_DUMP,sh.n_off,sh.n_len)) {
            error("use nor dump <name> [<off> <len>]; nonzero aligned span",100); return;
        }
        nor_observe(SAP1_OP_NOR_DUMP,sh.n_off,sh.n_len,a); return;
    }
#ifndef PAYLOAD_NOR_READONLY
    int stream_write=same(op,"write") && (no_confirm ? (crc_prefix(c) && !d) : crc_prefix(d));
    if (same(op,"push") || stream_write) {
        char *crc_arg=no_confirm ? c : d;
        if (!number32(a,&sh.n_off) || !number32(b,&sh.n_len) || !crc_arg ||
            (no_confirm ? (d!=0) : (!c || !shell_hash8(c,&sh.n_hash))) ||
            !crc_prefix(crc_arg) || !shell_hash8(crc_arg+4,&sh.n_body_crc) ||
            !nor_span(sh.n_off,sh.n_len) || sh.n_len>NOR_UNIT || ((sh.n_off|sh.n_len)&3) ||
            sh.n_off/NOR_UNIT!=(sh.n_off+sh.n_len-1)/NOR_UNIT ||
            (same(op,"push") && ((sh.n_off&(NOR_UNIT-1)) || sh.n_len!=NOR_UNIT))) {
            error("NOR stream: <off> <len> <hash> crc=<8hex>; push whole unit, write one aligned unit span",100); return;
        }
        if (cdc_rx_blocked()) { error("RX DMA quarantined",106); return; }
        sh.xf_wire=0; sh.n_op=N_UPLOAD;
    } else if (same(op,"erase")) {
        uint32_t unit;
        if (!number32(a,&unit) || unit>=NOR_BOUND/NOR_UNIT || c ||
            (no_confirm ? (b!=0) : (!b || !shell_hash8(b,&sh.n_hash)))) {
            error("use nor erase <unit> <8hex unit hash>",100); return;
        }
        sh.n_off=unit*NOR_UNIT; sh.n_len=NOR_UNIT; sh.n_op=N_ERASE;
    } else if (same(op,"program") || same(op,"write")) {
        int write=same(op,"write"); char *data=write ? c : b, *auth=write ? d : c;
        uint32_t requested=0;
        if (!number32(a,&sh.n_off) || !data || (write && !number32(b,&requested)) || (!write && d)) {
            error("NOR program/write syntax",100); return;
        }
        size_t digits=text_length(data); sh.n_len=(uint32_t)(digits/2);
        if (!digits || (digits&1) || sh.n_len>NOR_SHELL_DATA_MAX || ((sh.n_off|sh.n_len)&3) ||
            !nor_span(sh.n_off,sh.n_len) || sh.n_off/NOR_UNIT!=(sh.n_off+sh.n_len-1)/NOR_UNIT ||
            (write && requested!=sh.n_len)) {
            error("NOR data: 4..32 bytes, aligned, exact len, one unit",100); return;
        }
        for (unsigned i=0;i<sh.n_len;++i) {
            unsigned hi=hex_digit(data[2*i]), lo=hex_digit(data[2*i+1]);
            if (hi>15 || lo>15) { error("hexdata must be contiguous hex pairs",100); return; }
            sh.n_data[i]=(uint8_t)((hi<<4)|lo);
        }
        if (no_confirm) {
            if (auth) { error("NOR program/write syntax",100); return; }
        } else if (!auth || !shell_hash8(auth,&sh.n_hash)) {
            error("current 8-hex unit hash required",100); return;
        }
        sh.n_op=write ? N_WRITE : N_PROGRAM;
    } else { error("unknown nor verb; use help",100); return; }
    sh.n_noconfirm=(uint8_t)no_confirm;
    if (no_confirm) {
        unsigned unit=sh.n_off/NOR_UNIT;
        if (nor_confirm_required(unit)) {
            sh.n_op=0; nor_noconfirm_refused(unit); return;
        }
        if (sh.n_op==N_UPLOAD) {
            sh.xf_mode=NOR_RECEIVE; sh.xf_total=sh.xf_left=sh.n_len;
            sh.xf_used=sh.xf_written=sh.xf_age=sh.xf_wire=sh.xf_block=sh.n_pos=0;
            sh.xf_crc=sh.n_crc=UINT32_MAX;
            sh.job=sh.skip_lf ? XF_EOL : XF_OPEN; return;
        }
        if (sh.n_op==N_WRITE) { string("NOR write erases WHOLE unit "); decimal(unit); string("; bytes outside range become FF\r\n"); }
        sh.job=N_EXEC; return;
    }
    sh.n_pos=0; sh.n_crc=UINT32_MAX;
    sh.job=N_AUTH;
#else
    error("unknown nor verb; use help",100);
#endif
}
/* Shared fast NOR read+CRC burst used by nor pull, nor dump, nor hash and
 * nor auth/recheck. Preserves the 512-byte fault guard and SHELL_NOR_POLL_BYTES
 * USB poll interval inside an I-cache window. Pass dst=NULL to hash only. */
static STREAM_CODE int nor_read_crc_burst(uint32_t off, uint8_t *dst, unsigned len,
                                          uint32_t *crc, unsigned *done_out) {
    unsigned n = 0;
    uint32_t c = *crc;
    while (n < len) {
        int nr = 0;
        uint64_t window = icache_window_open();
        do {
            unsigned part = len - n > 512 ? 512 : len - n;
            nr = nor_stream_crc_read(off + n, dst ? dst + n : nor_dump_buffer, part, &c);
            if (nr) break;
            n += part;
        } while ((n & (SHELL_NOR_POLL_BYTES - 1)) && n < len);
        icache_window_close(window);
        if (done_out) *done_out = n;
        if (nr) return nr;
        shell_storage_poll();
        if (sh.generation != cdc_generation() || !cdc_connected()) return -1;
    }
    *crc = c;
    return 0;
}
static void nor_dump_error(unsigned code, const char *phase) {
    dev_error((int)code);
    stopped(SHELL_STOP_DUMP,code);
    sh.xf_code=code; sh.xf_phase=phase;
    sh.out_length=sh.out_offset=0; sh.job=ND_ABORT;
}
static void nor_dump_step(void) {
    FRESULT r; UINT n=0;
    if (sh.job==ND_CHECK) {
        /* Bound an existing chain before FA_CREATE_ALWAYS truncates it. */
        r=IO(f_stat(sh.path,&sh.info));
        if (r && r!=FR_NO_FILE) nor_dump_error(r,"stat");
        else if (!r && (sh.info.fattrib&AM_DIR)) nor_dump_error(FR_DENIED,"directory");
        else if (!r && sh.info.fsize>NOR_BOUND) nor_dump_error(103,"existing-too-large");
        else { sh.job=ND_OPEN; sh.n_age=0; }
    } else if (sh.job==ND_OPEN) {
        r=IO(f_open(&sh.file,sh.path,FA_WRITE|FA_CREATE_ALWAYS));
        if (r) { nor_dump_error(r,"open"); return; }
        sh.file_open=1; sh.n_age=0; sh.job=ND_COPY;
        string("NOR DUMP off=0x"); hex(sh.n_off,8); string(" len="); decimal(sh.n_len);
        string(" file="); string(sh.path+3); string("\r\n");
    } else if (sh.job==ND_COPY) {
        unsigned want=sh.n_len-sh.n_pos;
        if (want>sizeof nor_dump_buffer) want=sizeof nor_dump_buffer;
        uint32_t crc=sh.n_crc;
        int nr=nor_read_crc_burst(sh.n_off+sh.n_pos,nor_dump_buffer,want,&crc,NULL);
        if (nr<0) return;
        if (nr>0) { nor_dump_error((unsigned)nr,"nor-read"); return; }
        r=IO(f_write(&sh.file,nor_dump_buffer,want,&n)); sh.xf_written+=n;
        if (sh.generation!=cdc_generation() || !cdc_connected()) return;
        if (r || n!=want) { nor_dump_error(r,r ? "write" : "short-write"); return; }
        sh.n_crc=crc;
        sh.n_pos+=want; sh.n_age=0;
        if (!(sh.n_pos&0x3fffff)) {
            string("NOR DUMP off=0x"); hex(sh.n_off+sh.n_pos,8);
            string(" bytes="); decimal(sh.n_pos); string("\r\n");
        }
        if (sh.n_pos==sh.n_len) sh.job=ND_SYNC;
    } else if (sh.job==ND_SYNC) {
        r=IO(f_sync(&sh.file));
        if (r) nor_dump_error(r,"sync"); else { sh.job=ND_CLOSE; sh.n_age=0; }
    } else if (sh.job==ND_CLOSE) {
        r=IO(f_close(&sh.file)); sh.file_open=0;
        if (r) { nor_dump_error(r,"close"); return; }
        if (sh.generation!=cdc_generation() || !cdc_connected()) return;
        string("DONE NOR DUMP bytes="); decimal(sh.n_pos);
        string(" crc32="); hex(sh.n_crc^UINT32_MAX,8);
        string(" file="); string(sh.path+3); string("\r\n"); sh.job=PROMPT;
    } else if (sh.job==ND_ABORT) {
        r=sh.file_open ? IO(f_close(&sh.file)) : FR_OK; sh.file_open=0;
        string("ERR NOR DUMP "); decimal(sh.xf_code); append(' '); string(sh.xf_phase);
        string(" written="); decimal(sh.xf_written); string(" close="); decimal(r);
        string(" (file may be partial)\r\n"); sh.job=PROMPT;
    }
}
#ifndef PAYLOAD_NOR_READONLY
static void nor_confirm_input(void) {
    uint8_t c;
    for (unsigned budget=0;budget<64 && cdc_read(&c);++budget) {
        if (c==1 && PAYLOAD_SAP1) { sap1_text_fault(); return; }
        if (c=='\n' && sh.skip_lf) { sh.skip_lf=0; continue; }
        sh.skip_lf=c=='\r';
        if (c=='\r' || c=='\n') {
            LINE_BUF[sh.length]=0; uint32_t hash;
            if (sh.bad_line || !shell_hash8(LINE_BUF,&hash) || hash!=sh.n_hash) {
                sh.n_op=0; error("NOR confirmation cancelled",100);
            } else { sh.n_pos=0; sh.n_crc=UINT32_MAX; sh.job=N_RECHECK; }
            sh.length=sh.bad_line=0; return;
        }
        /* Direct next-line input: no tokenization, whitespace, editing, or
         * command dispatch. The pending op/data/unit/hash never live in line. */
        if (sh.length>=8 || hex_digit((char)c)>15) sh.bad_line=1;
        else LINE_BUF[sh.length++]=(char)c;
    }
}
#endif
static void nor_step(void) {
#ifndef PAYLOAD_NOR_READONLY
    if (sh.job==N_CONFIRM) { nor_confirm_input(); return; }
    if (sh.job==N_EXEC) {
        if (sh.n_op>=N_STAGED) {
            if (excess_rx()) { xfer_error(101,"excess-data"); return; }
            int r;
            if (sh.n_op==N_STAGED) {
                r=nor_erase(sh.n_off/NOR_UNIT);
                if (!r) { sh.n_op=N_WRITING; sh.n_pos=0; }
            } else {
                unsigned n=sh.n_len-sh.n_pos; if (n>NOR_DATA_MAX) n=NOR_DATA_MAX;
                r=nor_program(sh.n_off+sh.n_pos,nor_upload_buffer+sh.n_pos,n);
                if (!r) sh.n_pos+=n;
            }
            if (sh.generation!=cdc_generation() || !cdc_connected()) return;
            if (r) nor_error(r);
            else if (sh.n_pos==sh.n_len) {
                if (!sap1_link()) { string("DONE "); hex(sh.xf_crc^UINT32_MAX,8); string("\r\n"); }
                sh.n_op=0; sh.job=PROMPT;
            }
            sh.n_age=0; return;
        }
        int r=0;
        if (sh.n_op!=N_PROGRAM) r=nor_erase(sh.n_off/NOR_UNIT);
        if (sh.generation!=cdc_generation() || !cdc_connected()) return;
        if (!r && sh.n_op!=N_ERASE) r=nor_program(sh.n_off,sh.n_data,sh.n_len);
        if (r) nor_error(r);
        else { string("OK NOR verified off=0x"); hex(sh.n_off,8); string(" len="); decimal(sh.n_len); string("\r\n"); sh.n_op=0; sh.job=PROMPT; }
        return;
    }
    unsigned scan=sh.job==N_AUTH || sh.job==N_RECHECK;
#else
    unsigned scan=0;
#endif
    uint32_t length=scan ? NOR_UNIT : sh.n_len;
    uint32_t base=scan ? sh.n_off&~(NOR_UNIT-1) : sh.n_off;
    unsigned n=length-sh.n_pos;
    if (sh.job==N_READ) {
        if (n>16u) n=16u;
        uint8_t bytes[16];
        int r=nor_read(base+sh.n_pos,bytes,n);
        if (r) { nor_error(r); return; }
        hex(base+sh.n_pos,8); string("  ");
        for (unsigned i=0;i<n;++i) { hex(bytes[i],2); append(' '); }
        string("\r\n");
    } else {
        if (n>sizeof nor_dump_buffer) n=sizeof nor_dump_buffer;
        int r=nor_read_crc_burst(base+sh.n_pos,NULL,n,&sh.n_crc,NULL);
        if (r<0) return;
        if (r>0) { nor_error(r); return; }
    }
    sh.n_pos+=n; sh.n_age=0;
    if (sh.n_pos<length) return;
    uint32_t hash=sh.n_crc^UINT32_MAX;
    if (!scan) {
        if (sh.job==N_HASH && !sap1_link()) { string("NOR CRC "); hex(hash,8); string(" off=0x"); hex(base,8); string(" len="); decimal(length); string("\r\n"); }
        sh.job=PROMPT; return;
    }
#ifndef PAYLOAD_NOR_READONLY
    if (hash!=sh.n_hash) {
        if (sh.n_op>=N_UPLOAD && sh.xf_wire) xfer_error(100,"whole-unit-hash-mismatch");
        else { sh.n_op=0; error("whole-unit hash mismatch; no operation",100); }
        return;
    }
    unsigned unit=sh.n_off/NOR_UNIT;
    if (sh.job==N_AUTH && nor_confirm_required(unit)) {
        if (nor_diag.poisoned) {
            string("WARNING NOR poisoned: "); nor_poison_cause();
            string("; all units require confirmation\r\n");
        }
        {
            const char *label=nor_danger_label(unit);
            string("WARNING ");
            string(label ? label : "uncertain NOR state");
        }
        string(": can brick the camera; unit="); decimal(unit); string(" hash="); hex(hash,8);
        if (!sap1_link()) {
            string("\r\ntype the unit hash again to confirm:\r\n");
            sh.length=sh.bad_line=0; sh.job=N_CONFIRM;
            return;
        }
        string("\r\n");
    }
    if (sh.n_op==N_UPLOAD) {
        sh.xf_mode=NOR_RECEIVE; sh.xf_total=sh.xf_left=sh.n_len;
        sh.xf_used=sh.xf_written=sh.xf_age=sh.xf_wire=sh.xf_block=sh.n_pos=0;
        sh.xf_crc=sh.n_crc=UINT32_MAX;
#if PAYLOAD_SAP1
        if (sap1_link()) {
            if (cdc_rx_pending()) { dev_error(101); sh.n_op=0; sh.job=PROMPT; sap1_fault(); return; }
            cdc_rx_begin(sh.xf_total);
            sh.xf_wire=1; sh.job=XF_RECV;
            return;
        }
#endif
        sh.job=sh.skip_lf ? XF_EOL : XF_OPEN;
        return;
    }
    if (sh.n_op==N_WRITE) { string("NOR write erases WHOLE unit "); decimal(unit); string("; bytes outside range become FF\r\n"); }
    sh.job=N_EXEC;
#endif
}
#endif
static void xfer_error(unsigned code, const char *phase) {
    dev_error((int)code);
    stopped(SHELL_STOP_XFER,code);
    sh.xf_block = sh.xf_wire || sh.job == XF_EOL;
    sh.xf_code = code; sh.xf_phase = phase;
    sh.out_length = sh.out_offset = 0; sh.job = XF_ABORT;
}
static void xfer_begin(const char *arg,unsigned mode,unsigned size) {
    if (!root_path(arg)) { error("root filename required", FR_INVALID_NAME); return; }
    if (sh.filesystem_result || !blk_is_ready()) { error("filesystem unavailable", (unsigned)sh.filesystem_result); return; }
    if (mode==RECEIVE && cdc_rx_blocked()) { error("RX DMA quarantined",106); return; }
    sh.xf_mode = mode; sh.xf_total = sh.xf_left = (unsigned)size;
    sh.xf_used = sh.xf_written = sh.xf_age = sh.xf_wire = sh.xf_block = 0;
    sh.xf_crc = UINT32_MAX;
    perf_begin(mode,sh.xf_total);
    sh.job = mode == RECEIVE ? (sh.skip_lf ? XF_EOL : XF_CHECK) : XF_OPEN;
}
static void xfer_start(char *arg, unsigned mode) {
    uint64_t size = 0;
    if (mode == RECEIVE) {
        char *last = 0;
        for (char *p = arg; *p; ++p) if (*p == ' ') last = p;
        if (!last || !last[1]) { error("use card push <name> <decimal size>", 100); return; }
        char *number = last+1;
        for (char *p = number; *p; ++p) if (*p < '0' || *p > '9') {
            error("decimal size required", 100); return;
        }
        if (!lba_value(number, &size) || size > SHELL_XFER_MAX) { error("transfer exceeds 128MiB", 103); return; }
        *last = 0;
        while (last > arg && last[-1] == ' ') *--last = 0;
    }
    xfer_begin(arg,mode,(unsigned)size);
}
static int excess_rx(void) { uint8_t c; return cdc_read(&c); }
/* CRC of one stream chunk already in RAM, inside an I-cache window: the CRC
 * kernel and nothing else. File and USB work stay outside. */
static uint32_t chunk_crc(uint32_t crc, const void *data, unsigned n) {
    uint64_t window=icache_window_open();
    crc=crc32_update(crc,data,n);
    icache_window_close(window);
    return crc;
}
static STREAM_CODE void xfer_step(void) {
    FRESULT r; UINT n = 0;
    if (sh.job == XF_EOL) {
        uint8_t c;
        if (!cdc_read(&c)) return;
        if (c != '\n') { xfer_error(104,"recv-needs-LF"); return; }
        sh.skip_lf = sh.xf_age = 0;
#ifdef PAYLOAD_NOR_READONLY
        sh.job = XF_CHECK;
#else
        sh.job = sh.xf_mode==NOR_RECEIVE ? XF_OPEN : XF_CHECK;
#endif
    } else if (sh.job == XF_CHECK) {
        /* Bound truncation of an existing file too; no unbounded old chain. */
        r = PERF(PF_META,IO(f_stat(sh.path, &sh.info)));
        if (r && r != FR_NO_FILE) xfer_error(r,"stat");
        else if (!r && (sh.info.fattrib & AM_DIR)) xfer_error(FR_DENIED,"directory");
        else if (!r && sh.info.fsize > SHELL_XFER_MAX) xfer_error(103,"existing-too-large");
        else { sh.job = XF_OPEN; sh.xf_age = 0; }
    } else if (sh.job == XF_OPEN) {
#if !defined(PAYLOAD_NO_NOR) && !defined(PAYLOAD_NOR_READONLY)
        if (sh.xf_mode==NOR_RECEIVE) {
            string("READY "); decimal(sh.xf_total); string("\r\n");
            cdc_rx_begin(sh.xf_total); sh.xf_wire=1; sh.skip_lf=0; sh.job=XF_RECV; return;
        }
#endif
        r = PERF(PF_META,IO(f_open(&sh.file, sh.path, sh.xf_mode == RECEIVE ? FA_WRITE|FA_CREATE_ALWAYS : FA_READ)));
        if (r) { xfer_error(r,"open"); return; }
        sh.file_open = 1; sh.xf_age = 0;
        if (sh.xf_mode == RECEIVE) {
            if (!sap1_link()) { string("READY "); decimal(sh.xf_total); string("\r\n"); }
            cdc_rx_begin(sh.xf_total);
            sh.xf_wire = 1; sh.skip_lf = 0; sh.job = XF_RECV;
        } else {
            if (f_size(&sh.file) > SHELL_XFER_MAX) { xfer_error(103,"file-too-large"); return; }
            sh.xf_total = sh.xf_left = (unsigned)f_size(&sh.file);
            perf_total(sh.xf_total);
            if (sh.xf_mode == SEND) {
                if (!sap1_link()) { string("SIZE "); decimal(sh.xf_total); string("\r\n"); }
                sh.xf_wire = 1;
            }
            sh.job = sh.xf_mode == SEND ? XF_SEND : XF_CRC;
        }
    } else if (sh.job == XF_RECV) {
        struct card_rx_chunk chunk;
        uint32_t copy_begin = perf_clock();
        int ready = client_card_rx_acquire(sh.xf_mode == RECEIVE ? &sh.file : NULL,
                                           nor_dump_buffer, &sh.xf_used, sh.xf_left, &chunk);
        if (chunk.lent) {
            perf_rx(1, chunk.length);
        } else {
            perf_add(PF_COPY, copy_begin);
            perf_rx(0, chunk.copied);
            if (chunk.copied) sh.xf_age = 0;
        }
        if (!ready) return;
        unsigned want = chunk.length;
        if (want) {
            sh.xf_crc = PERF(PF_CRC, chunk_crc(sh.xf_crc, chunk.data, want));
            if (sh.generation != cdc_generation() || !cdc_connected()) {
                if (chunk.lent) (void)cdc_rx_release(&chunk.lease, blk_dma_retired());
                return;
            }
#if !defined(PAYLOAD_NO_NOR) && !defined(PAYLOAD_NOR_READONLY)
            if (sh.xf_mode == NOR_RECEIVE) {
                memcpy(nor_upload_buffer + sh.xf_total - sh.xf_left, chunk.data, want);
                n = want; r = FR_OK;
            } else
#endif
            r = PERF(PF_WRITE, IO(client_card_rx_write(&sh.file, &chunk, &n)));
            sh.xf_written += n; sh.xf_left -= want; sh.xf_used = 0;
            if (r || n != want) { xfer_error(r, r ? "write" : "short-write"); return; }
            sh.xf_age = 0;
        }
        /* Storage can pump a reset/reopen. Never consume the new session's
         * first byte as an overrun of this old transfer. Cleanup is next step. */
        if (sh.generation != cdc_generation() || !cdc_connected()) return;
        if (!sh.xf_left) {
            cdc_rx_end();
            if (excess_rx()) xfer_error(101,"excess-data"); else sh.job = XF_SYNC;
        }
    } else if (sh.job == XF_SEND || sh.job == XF_CRC) {
        if (!sh.xf_left) { sh.job = XF_CLOSE; return; }
        unsigned want = sh.xf_left > CDC_STREAM_CHUNK ? CDC_STREAM_CHUNK : sh.xf_left;
        uint8_t *buffer=sh.job==XF_SEND ? cdc_tx_reserve() : nor_dump_buffer;
        if (!buffer) return;
#ifndef PAYLOAD_NO_NOR
        if (sh.xf_mode==NOR_SEND) {
            uint32_t begin=perf_clock(), usb_begin=perf_usb_ticks();
            uint32_t crc=sh.xf_crc;
            int nr=nor_read_crc_burst(sh.n_off+sh.n_pos,buffer,want,&crc,&n);
            perf_nor_end(begin,usb_begin);
            if (nr<0) return;
            if (nr>0) { xfer_error((unsigned)nr,"nor-read"); return; }
            sh.n_pos+=n; sh.xf_crc=crc; r=FR_OK;
        } else
#endif
            r = PERF(PF_READ,IO(f_read(&sh.file, buffer, want, &n)));
        if (sh.generation!=cdc_generation() || !cdc_connected()) return;
        if (r || n != want) { xfer_error(r ? r : 102,"read"); return; }
        if (sh.xf_mode!=NOR_SEND) sh.xf_crc = PERF(PF_CRC,chunk_crc(sh.xf_crc, buffer, n));
        sh.xf_left -= n; sh.xf_age = 0;
        if (sh.job == XF_SEND) cdc_tx_commit(n);
    } else if (sh.job == XF_SYNC) {
        if (excess_rx()) { xfer_error(101,"excess-data"); return; }
#if !defined(PAYLOAD_NO_NOR) && !defined(PAYLOAD_NOR_READONLY)
        if (sh.xf_mode==NOR_RECEIVE) {
            if ((sh.xf_crc^UINT32_MAX)!=sh.n_body_crc) { xfer_error(107,"payload-crc-mismatch"); return; }
            unsigned n=sh.n_len-sh.n_pos; if (n>CDC_STREAM_CHUNK) n=CDC_STREAM_CHUNK;
            sh.n_crc=chunk_crc(sh.n_crc,nor_upload_buffer+sh.n_pos,n);
            sh.n_pos+=n; sh.xf_age=0;
            if (sh.n_pos==sh.n_len) {
                if ((sh.n_crc^UINT32_MAX)!=sh.n_body_crc) { xfer_error(107,"staged-crc-mismatch"); return; }
                sh.n_pos=0; sh.n_crc=UINT32_MAX; sh.n_age=0; sh.n_op=N_STAGED;
                sh.job=sh.n_noconfirm ? N_EXEC : N_RECHECK;
            }
            return;
        }
#endif
        r = PERF(PF_SYNC,IO(f_sync(&sh.file)));
        if (r) xfer_error(r,"sync"); else { sh.job = XF_CLOSE; sh.xf_age = 0; }
    } else if (sh.job == XF_CLOSE) {
        if ((sh.xf_mode==SEND || sh.xf_mode==NOR_SEND) && !cdc_tx_idle()) return;
        if (sh.xf_mode == RECEIVE && excess_rx()) { xfer_error(101,"excess-data"); return; }
        r = sh.file_open ? PERF(PF_CLOSE,IO(f_close(&sh.file))) : FR_OK; sh.file_open = 0;
        if (r) { xfer_error(r,"close"); return; }
        if (sh.generation != cdc_generation() || !cdc_connected()) return;
        if (sh.xf_mode == RECEIVE && excess_rx()) { xfer_error(101,"excess-data"); return; }
        perf_finish(2,sh.xf_total);
        if (sap1_link()) { sh.job=PROMPT; return; }
        if (sh.xf_mode == SEND || sh.xf_mode==NOR_SEND) string("\r\n");
        string(sh.xf_mode == CHECKSUM ? "CRC " : "DONE "); hex(sh.xf_crc ^ UINT32_MAX, 8);
        if (sh.xf_mode == CHECKSUM) { append(' '); decimal(sh.xf_total); }
        string("\r\n"); sh.job = PROMPT;
    } else if (sh.job == XF_ABORT) {
        cdc_rx_end();
#ifndef PAYLOAD_NOR_READONLY
        if (sh.xf_mode==NOR_RECEIVE) sh.n_op=0;
#endif
        r = sh.file_open ? IO(f_close(&sh.file)) : FR_OK; sh.file_open = 0;
        string("ERR "); decimal(sh.xf_code); append(' '); string(sh.xf_phase);
        string(" written="); decimal(sh.xf_written); string(" close="); decimal(r);
        if (sh.xf_block && !sap1_link()) string(" RESET_REQUIRED");
        string("\r\n"); sh.job = sh.xf_block ? XF_BLOCKED : PROMPT;
    } else if (sh.job == XF_BLOCKED) {
        uint8_t c; /* Binary tails, including valid-looking commands, stay data. */
        for (unsigned i = 0; i < 512 && cdc_read(&c); ++i) { }
    }
}
/* Only probe operands are tokenized; cat retains spaces in a root filename. */
static unsigned operands(char *p, char **a, char **b) {
    unsigned count = 0; *a = *b = 0;
    while (*p) {
        if (++count > 2) return count;
        if (count == 1) *a = p; else *b = p;
        while (*p && *p != ' ') ++p;
        if (*p) *p++ = 0;
        while (*p == ' ') ++p;
    }
    return count;
}
static void probe_error(int r, const char *phase) {
    if (r == PROBE_BUS) {
        string("ERR bus error ("); string(phase); string(") ESR=0x"); hex(probe_fault.esr, 16);
        string(" FAR=0x"); hex(probe_fault.far, 16);
        if (probe_fault.esr & (UINT64_C(1) << 10)) string(" [FnV: invalid]");
        string(" ELR=0x"); hex(probe_fault.elr, 16); string("\r\n"); sh.job = PROMPT;
    } else error(r == PROBE_ALIGN ? "unaligned address (need 4 bytes)" :
                 r == PROBE_LENGTH ? "length must be 4..0x400, multiple of 4" :
                 r == PROBE_POLICY ? "probe range denied" : "probe trap unavailable", (unsigned)-r);
}
#if PAYLOAD_SAP1
static int route_present(unsigned op) {
    return (sap1_opmap()[op>>3] & (1u<<(op&7)))!=0;
}
#endif
static void probe_command(char *arg, int write) {
    char *a, *b; unsigned n = operands(arg, &a, &b);
    uint64_t address, value = 0x100;
    if (!n || n > 2 || (write && n != 2) || !probe_number(a, &address) ||
        (b && !probe_number(b, &value)) || (write && value > UINT32_MAX)) {
        error(write ? "use mem write <addr> <u32>" : "use mem read <addr> [len]", 0); return;
    }
    int r = probe_check(address, write ? 4 : value, write);
#if PAYLOAD_SAP1
    if (!r && !route_present(write ? SAP1_OP_MEM_WRITE : SAP1_OP_MEM_READ)) {
        error("unsupported",SAP1_UNSUPPORTED); return;
    }
#endif
    if (!r && !probe_ready) r = PROBE_UNAVAILABLE;
    if (r) { probe_error(r, "policy"); return; }
    if (!write) { sh.peek_address = address; sh.peek_left = (unsigned)value; sh.job = PEEK; return; }
    r = probe_write32(address, (uint32_t)value);
    if (r) { probe_error(r, "write; outcome unknown"); return; }
    uint32_t readback;
    r = probe_read32(address, &readback);
    if (r) { probe_error(r, "readback after write"); return; }
    string(readback == value ? "OK " : "ERR readback mismatch ");
    string("0x"); hex(address, 16); string(" wrote=0x"); hex(value, 8);
    string(" read=0x"); hex(readback, 8); string("\r\n");
}
static void peek_row(void) {
    uint32_t words[4]; unsigned bytes = sh.peek_left > 16 ? 16 : sh.peek_left;
    for (unsigned i = 0; i < bytes/4; ++i) {
        int r = probe_read32(sh.peek_address+4*i, &words[i]);
        if (r) { probe_error(r, "read"); return; }
    }
    hex(sh.peek_address, 16); string("  ");
    for (unsigned i = 0; i < 16; ++i) {
        if (i < bytes) { hex((words[i/4] >> (8*(i%4))) & 255, 2); append(' '); }
        else string("   ");
    }
    append(' ');
    for (unsigned i = 0; i < bytes; ++i) {
        unsigned c = (words[i/4] >> (8*(i%4))) & 255;
        append(c >= 32 && c <= 126 ? (char)c : '.');
    }
    string("\r\n"); sh.peek_address += bytes; sh.peek_left -= bytes;
    if (!sh.peek_left) sh.job = PROMPT;
}
static void list_start(void) {
    if (sh.filesystem_result || !blk_is_ready()) { error("filesystem unavailable", (unsigned)sh.filesystem_result); return; }
    FRESULT r = f_opendir(&sh.dir, "0:/");
    if (r) error("opendir", r);
    else { sh.dir_open = 1; sh.job = LIST; }
}
static void sector_start(uint64_t lba) {
    if (lba>=blk_sector_count()) { error("LBA out of range",0); return; }
    if (!blk_is_ready()) { error("NVMe unavailable", 0); return; }
    int r = blk_read(lba, 1, dump_buffer);
    if (r) { error("read sector", (unsigned)-r); return; }
    string("LBA "); decimal(lba); string("\r\n"); sh.row = 0; sh.job = DUMP;
}
static void text_start(const char *arg) {
    if (sh.filesystem_result || !blk_is_ready()) { error("filesystem unavailable", (unsigned)sh.filesystem_result); return; }
    if (!root_path(arg)) {
        error("root filename required", 0); return;
    }
    FRESULT r = f_open(&sh.file, sh.path, FA_READ);
    if (r) error("open", r);
    else { client_card_read_reset(); sh.peek_address = 0; sh.file_open = 1; sh.job = CAT; }
}
#ifdef USB_HOST_TEST
#define INFO_CODE
#define INFO_C
#define INFO_RO
#else
#define INFO_CODE __attribute__((section(".info_code"),noinline))
#define INFO_C    __attribute__((section(".info_c"),noinline))
#define INFO_RO   __attribute__((section(".info_ro")))
#endif
#define INFO_STRS(X) \
    X(IS_USE, "use info (no args)") \
    X(IS_UNKNOWN, "unknown") \
    X(IS_UNAVAIL, "unavailable") \
    X(IS_MODEL, "model") \
    X(IS_MODEL_VAL, PAYLOAD_MODEL_NAME) \
    X(IS_SERIAL, "serial") \
    X(IS_FW_STOCK, "fw_stock") \
    X(IS_SAPPOS, "sappos") \
    X(IS_SAPPOS_VAL, BUILD_ID) \
    X(IS_BATTERY, "battery") \
    X(IS_BAT_REASON, "battery_reason") \
    X(IS_EX_PARKED, "ex_parked") \
    X(IS_EX_NOINIT, "ex_spi_not_init") \
    X(IS_CARD_STATUS, "card_status") \
    X(IS_UNSUPP, "unsupported") \
    X(IS_MOUNTED, "mounted") \
    X(IS_MOUNT_ERR, "mount_err=") \
    X(IS_CARD_SECTORS, "card_sectors") \
    X(IS_CARD_BYTES, "card_bytes") \
    X(IS_CARD_MODEL, "card_model") \
    X(IS_CARD_SERIAL, "card_serial") \
    X(IS_CARD_FW, "card_fw") \
    X(IS_CARD_FS, "card_fs") \
    X(IS_NONE, "none") \
    X(IS_FAT12, "fat12") \
    X(IS_FAT16, "fat16") \
    X(IS_FAT32, "fat32") \
    X(IS_EXFAT, "exfat") \
    X(IS_CARD_FS_BYTES, "card_fs_bytes") \
    X(IS_CARD_FS_FREE, "card_fs_free_bytes") \
    X(IS_NOR_WIN, "nor_window_bytes") \
    X(IS_NOR_UNIT, "nor_erase_unit") \
    X(IS_NOR_POISON, "nor_poisoned") \
    X(IS_NAND_STATE, "nand_state") \
    X(IS_DISABLED, "disabled") \
    X(IS_NF_UNUSED, "unused") \
    X(IS_NF_RUNNING, "running") \
    X(IS_NF_OBSERVED, "observed") \
    X(IS_NF_POISONED, "poisoned") \
    X(IS_NF_CONFIGURED, "configured") \
    X(IS_FTL_MOUNTED, "ftl_mounted") \
    X(IS_USB_SPEED, "usb_speed") \
    X(IS_FS, "fs") \
    X(IS_HS, "hs") \
    X(IS_SS, "ss") \
    X(IS_STRAP, "strap") \
    X(IS_EL, "el") \
    X(IS_UPTIME, "uptime_ms") \
    X(IS_ACCELE, "ACCELE")
#define INFO_ENUM(id, s) id,
#define INFO_LIT(id, s) s "\0"
enum { INFO_STRS(INFO_ENUM) };
static INFO_RO const char info_strtab[] = INFO_STRS(INFO_LIT);
static INFO_C const char *info_str(unsigned id) {
    const char *p = info_strtab;
    while (id--) { while (*p) ++p; ++p; }
    return p;
}
static INFO_C void info_key(unsigned k) { string(info_str(k)); append('='); }
static INFO_CODE void info_end(void) { append('\r'); append('\n'); }
static INFO_CODE void info_kvs(unsigned k, const char *s) {
    info_key(k); string(s); info_end();
}
static INFO_CODE void info_kv(unsigned k, unsigned v) {
    info_kvs(k, info_str(v));
}
static INFO_CODE void info_kvd(unsigned k, uint64_t v) {
    info_key(k); decimal(v); info_end();
}
#ifndef PAYLOAD_NO_NOR
static INFO_C int info_read_serial(char out[16]) {
    uint8_t acc[8], buf[16];
    if (!probe_ready ||
        nor_read(MODEL_NOR_SERIAL_OFF + 0x100u, acc, 7) != NOR_OK ||
        memcmp(acc, info_str(IS_ACCELE), 7) ||
        nor_read(MODEL_NOR_SERIAL_OFF, buf, 16) != NOR_OK) return 0;
    unsigned n = 0, nz = 0;
    while (n < 16 && buf[n] && buf[n] != ' ' && buf[n] != 0xffu) {
        if ((unsigned)(buf[n] - '0') > 9u) return 0;
        if (buf[n] != '0') nz = 1;
        out[n] = (char)buf[n];
        ++n;
    }
    if (n < 7 || n > 8 || !nz) return 0;
    out[n] = 0;
    return 1;
}
#endif
#if !defined(PAYLOAD_NO_NVME) && !defined(PAYLOAD_STORAGE_SD)
static int boot_ctrl_str(char *dest,unsigned off,unsigned len) {
#ifdef NVME_HOST_TEST
    (void)dest; (void)off; (void)len; return 0;
#else
    const uint8_t *p=(const void *)(uintptr_t)(NVME_ID_CTRL+off);
    while (len && (!p[len-1] || p[len-1]==' ')) --len;
    for (unsigned i=0;i<len;++i) dest[i]=(unsigned)(p[i]-32)<=94 ? (char)p[i] : '?';
    return len!=0;
#endif
}
#endif
void shell_boot_info(int fs_result) {
    struct published_whiteboard *w=whiteboard_writer();
    struct info_dev *d=&w->dev;
    d->fs_result=fs_result; d->probe=!!probe_ready; d->crc_hw=!!crc32_hardware();
    d->known=(1u<<5)|(1u<<12)|(1u<<13);
    if (d->probe) d->known|=1u<<16;
#ifndef PAYLOAD_NO_NOR
    char serial[16];
    if (info_read_serial(serial)) {
        unsigned n=0; while (serial[n]) { w->info.serial[n]=serial[n]; ++n; }
        w->info.known|=2;
    }
    d->nor_poison=!!nor_diag.poisoned; d->known|=1u<<11;
#endif
    uint32_t pdr;
    if (probe_read32(UINT64_C(0x0d15100c),&pdr)==PROBE_OK) {
        d->battery_reason=pdr&4 ? 1 : 2; d->known|=1u<<9;
    }
    if (probe_read32((uint64_t)NOR_STRAP_ADDR,&pdr)==PROBE_OK) {
        d->strap=pdr; d->known|=1u<<4;
    }
#ifndef PAYLOAD_NO_NVME
    d->nvme=!!blk_is_ready(); d->known|=1u<<14;
    if (d->nvme) {
        d->sectors=blk_sector_count(); d->known|=2;
#ifdef PAYLOAD_STORAGE_SD
        if (sd_card_info(d->card_model,d->card_serial,d->card_fw))
            d->known|=(1u<<6)|(1u<<7)|(1u<<8);
#else
        if (boot_ctrl_str(d->card_model,24,40)) d->known|=1u<<6;
        if (boot_ctrl_str(d->card_serial,4,20)) d->known|=1u<<7;
        if (boot_ctrl_str(d->card_fw,64,8)) d->known|=1u<<8;
#endif
        const FATFS *fs=fs_result ? NULL : app_volume();
        if (fs && fs->fs_type>=1 && fs->fs_type<=4 && fs->n_fatent>=2) {
            uint64_t cluster=(uint64_t)fs->csize*BLK_SECTOR;
            d->fs_type=fs->fs_type; d->fs_bytes=(fs->n_fatent-2)*cluster;
            d->known|=(1u<<10)|4;
            if(fs->free_clst<=fs->n_fatent-2) {d->fs_free=fs->free_clst*cluster; d->known|=8;}
        }
    }
#ifdef PAYLOAD_STORAGE_SD
    else if (sd_diag_summary(d->card_model,d->card_serial,d->card_fw)) {
        d->known|=(1u<<6)|(1u<<7)|(1u<<8);
    }
#endif
#endif
#if defined(PAYLOAD_MILESTONE_C) && !defined(USB_HOST_TEST)
    d->sampled_ms=platform_ticks()/PAYLOAD_COUNTER_TICKS_MS; d->known|=1;
#endif
}
static void info_bytes(unsigned field,const char *p,unsigned n,unsigned valid) {
    info_key(field);
    if (!valid) string(info_str(IS_UNKNOWN));
    else while(n-- && *p) append(*p++);
    info_end();
}
static INFO_CODE void info_command(const char *arg) {
    if (*arg) { error(info_str(IS_USE),100); return; }
    const struct published_whiteboard *w=whiteboard_get();
    const struct info_common *i=&w->info;
    const struct info_dev *d=&w->dev;
    info_kv(IS_MODEL,IS_MODEL_VAL);
    info_kvs(IS_SERIAL,i->stale&2 ? "stale" : i->known&2 ? i->serial : "unknown");
    info_kvs(IS_FW_STOCK,i->stale&1 ? "stale" : i->known&1 ? i->fw : "unknown");
    info_kv(IS_SAPPOS,IS_SAPPOS_VAL); info_kv(IS_BATTERY,IS_UNAVAIL);
    info_kv(IS_BAT_REASON,d->battery_reason==1 ? IS_EX_NOINIT : d->battery_reason==2 ? IS_EX_PARKED : IS_UNKNOWN);
    if (i->card==3) {
        info_key(IS_CARD_STATUS); string(info_str(IS_MOUNT_ERR)); decimal(d->fs_result); info_end();
    } else info_kv(IS_CARD_STATUS,i->card==4 ? IS_MOUNTED : i->card==2 ? IS_UNAVAIL : IS_UNKNOWN);
    if (d->nvme) {
        info_kvd(IS_CARD_SECTORS,d->sectors); info_kvd(IS_CARD_BYTES,d->sectors*BLK_SECTOR);
        info_bytes(IS_CARD_MODEL,d->card_model,40,d->known&(1u<<6));
        info_bytes(IS_CARD_SERIAL,d->card_serial,20,d->known&(1u<<7));
        info_bytes(IS_CARD_FW,d->card_fw,8,d->known&(1u<<8));
        info_kv(IS_CARD_FS,d->fs_type ? IS_FAT12+d->fs_type-1 : IS_NONE);
        if(d->known&4) info_kvd(IS_CARD_FS_BYTES,d->fs_bytes);
        if(d->known&8) info_kvd(IS_CARD_FS_FREE,d->fs_free); else info_kv(IS_CARD_FS_FREE,IS_UNKNOWN);
    }
    info_kvd(IS_NOR_WIN,NOR_BOUND);
    if (d->known&16) {
        info_kvd(IS_NOR_UNIT,0x10000+((d->strap<<NOR_STRAP_SHIFT)&0x10000));
        info_key(IS_STRAP); string("0x"); hex(d->strap,8); info_end();
    } else { info_kv(IS_NOR_UNIT,IS_UNKNOWN); info_kv(IS_STRAP,IS_UNKNOWN); }
    info_kvd(IS_NOR_POISON,d->nor_poison);
#ifndef PAYLOAD_NO_NAND
    info_kv(IS_NAND_STATE,(i->known&8) && i->nf<=NF_CONFIGURED ? IS_NF_UNUSED+i->nf : IS_UNKNOWN);
    info_kvd(IS_FTL_MOUNTED,i->mount==WB_READY);
#else
    info_kv(IS_NAND_STATE,IS_DISABLED);
#endif
    info_kv(IS_USB_SPEED,(d->known&(1u<<15)) ? (d->usb_speed >= 2 ? IS_SS : d->usb_speed ? IS_HS : IS_FS) : IS_UNKNOWN);
    if (d->known&(1u<<16)) info_kvd(IS_EL,probe_boot.current_el>>2); else info_kv(IS_EL,IS_UNKNOWN);
    if (d->known&1) info_kvd(IS_UPTIME,d->sampled_ms); else info_kv(IS_UPTIME,IS_UNKNOWN);
#ifdef PAYLOAD_STORAGE_SD
    /* Pure RAM observer (zero MMIO/storage calls): exposes full SDH30 + boot/NF diagnostics. */
    string("sd_diag=err=");
    if (sd_diag.error < 0) { append('-'); decimal((uint64_t)(-(int64_t)sd_diag.error)); }
    else decimal((uint64_t)sd_diag.error);
    string(" st="); decimal(sd_diag.stage);
    string(" rca="); hex(sd_diag.rca, 4);
    string(" ccs="); decimal(sd_diag.ccs);
    string(" hs="); decimal(sd_diag.high_speed);
    string(" bw="); decimal(sd_diag.bus_width);
    string(" khz="); decimal(sd_diag.clock_khz);
    string(" cmd="); hex(sd_diag.last_cmd, 4);
    string(" int="); hex(sd_diag.last_int, 8);
    string(" r1="); hex(sd_diag.last_r1, 8);
    string(" adma="); hex(sd_diag.adma_err, 2);
    string("\r\nsd_regs=pre_hc2="); hex(sd_diag.pre_hc2, 8);
    string(" pre_v114="); hex(sd_diag.pre_v114, 8);
    string(" pre_prs="); hex(sd_diag.pre_present, 8);
    string(" post_prs="); hex(sd_diag.post_present, 8);
    string(" clk="); hex(sd_diag.post_clk, 8);
    string(" pwr="); hex(sd_diag.post_pwr, 8);
    string(" caps0="); hex(sd_diag.caps0, 8);
    string("\r\nboot_diag=probe="); decimal(d->probe);
    string(" mnt="); decimal(i->mount);
    string(" mnt_rsn="); decimal(i->mount_reason);
    string(" fs=");
    if (d->fs_result < 0) { append('-'); decimal((uint64_t)(-(int64_t)d->fs_result)); }
    else decimal((uint64_t)d->fs_result);
    string(" blk_rdy="); decimal(d->nvme);
#ifndef PAYLOAD_NO_NAND
    string(" nf_st="); decimal(nf_diag.state);
    string(" nf_rsn="); decimal(nf_diag.reason);
    string(" nf_stg="); decimal(nf_diag.stage);
#endif
#if defined(PAYLOAD_MODEL_Z5II) || defined(PAYLOAD_MODEL_Z50II)
    string("\r\nusb_diag=row="); decimal(usb_diag.row);
    string(" fail="); decimal(usb_diag.failure);
    string(" pp="); decimal(usb_diag.portparam);
    string(" wait="); decimal(usb_diag.wait_samples);
    string(" spd="); decimal(usb_diag.speed);
    string(" st="); decimal(usb_diag.state);
    string(" conn="); decimal(usb_diag.connects);
    string(" rst="); decimal(usb_diag.resets);
    string(" ev="); decimal(usb_diag.events);
    string(" cfg="); decimal(usb_diag.configured_count);
    string(" reg="); hex((uint32_t)usb_diag.last_register, 8);
    string(" val="); hex(usb_diag.last_value, 8);
#endif
    string("\r\n");
#endif
    string("samples=boot\r\n");
}
#ifndef PAYLOAD_NO_NAND
static unsigned nf_start(unsigned configure) {
    if (sh.job!=IDLE || sh.file_open || sh.dir_open || sh.n_op) return NF_BUSY;
    sh.job=NF_BUSY_JOB;
    sh.xf_code=configure ? nf_configure_run(1) : nf_init_run(1);
#ifdef PAYLOAD_MILESTONE_N
    if (configure && sh.xf_code==NF_OK && whiteboard_get()->info.mount==WB_NF_UNAVAILABLE)
        whiteboard_mount(WB_INVALID,2,0); /* Explicit NF requalification permits a new attach. */
#endif
    sh.row=0; sh.job=NF_REPORT_JOB;
    return sh.xf_code;
}
unsigned shell_nf_start(void) { return nf_start(0); }
unsigned shell_nf_configure_start(void) { return nf_start(1); }
#endif
#ifdef PAYLOAD_SAPPATCH
int shell_patch_active(void) { return (sh.job==PATCH_JOB || patch_job_active()) && !client_card_active(); }
int shell_patch_checking(void) { return shell_patch_active() && patch_job_read_only(); }
int shell_patch_committed(void) { return shell_patch_active() && patch_job_confirmed(); }
static PATCH_UI void service_patch(void) {
    if (client_card_active()) {
        client_card_step();
        if (!client_card_active()) sh.job=PROMPT;
        return;
    }
    unsigned n = patch_job_step(TEXT_BUF, sizeof TEXT_BUF);
    if (n) sh.out_length = n;
    if (!patch_job_active()) sh.job = PROMPT;
}
static PATCH_UI void service_independent_patch(unsigned same_terminal) {
    if (same_terminal && sh.out_offset < sh.out_length)
        sh.out_offset += cdc_write(TEXT_BUF + sh.out_offset, sh.out_length - sh.out_offset);
    if (!same_terminal || sh.out_offset == sh.out_length)
        sh.out_offset = sh.out_length = 0;
    unsigned before = sh.out_length;
    service_patch();
    /* Keep the job running when the host stops reading. Drop complete detail
     * rows as necessary and reserve room for the terminal result. */
    if (sh.job == PATCH_JOB && sh.out_length > sizeof TEXT_BUF - 192) {
        sh.out_length = before;
        ++sh.row;
    } else if (sh.job == PROMPT && sh.row) {
        string("PLUGIN omitted_unit_rows=");
        decimal(sh.row);
        string("\r\n");
    }
}
static void scoped_patch_start(const char *path,unsigned nand,unsigned check,unsigned revert,unsigned skip_lf) {
    enum patch_scope scope=PATCH_BUNDLE;
    if (!revert && check!=PATCH_STATUS) {
        if (check) scope=nand ? PATCH_SINGLE_NAND : PATCH_SINGLE_NOR;
        else scope=nand ? PATCH_BUNDLE_NAND : PATCH_BUNDLE_NOR;
    }
    patch_job_start(path,scope,check,revert,skip_lf);
}
static PATCH_UI int patch_command(const char *cmd, char *arg) {
    unsigned nand = 0;
    if (!same(cmd, "nor")) {
#ifdef PAYLOAD_MILESTONE_N
        if (!same(cmd, "nand"))
            return 0;
        nand = 1;
#else
        return 0;
#endif
    }
    int revert = !nand && same(arg, "revert");
    int status = !nand && same(arg, "patch-status");
    if (!revert && !status && (text_length(arg) < 5 || memcmp(arg, "patch", 5) || (arg[5] && arg[5] != ' ')))
        return 0;
    unsigned check = status ? PATCH_STATUS : PATCH_INSTALL;
    if (!revert && !status) {
        char *tail = arg + 5, *name = token(&tail), *option = token(&tail);
        if (option && same(option, "--check")) {
            check = PATCH_CHECK_RANGES;
            option = token(&tail);
            if (option && same(option, "--full")) {
                check = PATCH_CHECK_FULL;
                option = token(&tail);
            }
        }
        if (!name || option || !root_path(name)) {
            error("use patch FILE [--check [--full]]", 100);
            return 1;
        }
        if (sh.filesystem_result || !blk_is_ready()) {
            error("card unavailable", FR_NOT_READY);
            return 1;
        }
    }
    sh.row = 0;
    sh.job = PATCH_JOB;
    scoped_patch_start(sh.path,nand,check,(unsigned)revert,sh.skip_lf);
    if (!patch_job_active()) sh.job=PROMPT;
    return 1;
}
#endif
static void ver_command(const char *arg) {
        const struct published_whiteboard *w=whiteboard_get();
        uint32_t nonce;
        if (*arg && !shell_hash8(arg,&nonce)) { error("use ver [8hex nonce]",100); return; }
        if (*arg) { string("nonce="); hex(nonce,8); string("\r\n"); }
        string(BUILD_ID " [" SAPP_BUILD_TAG "]\r\nUSB 1209:0001 CDC-ACM; card push writes files; ls/cat/dump read-only; mount=");
        decimal((unsigned)w->dev.fs_result); string("; nvme=");
        string(w->dev.nvme ? "ready\r\n" : "unavailable\r\n");
        string("usb_diag=0x"); hex((uintptr_t)&usb_diag, 16);
        string(" app_diag=0x"); hex((uintptr_t)&app_diag, 16);
        string(" probe_fault=0x"); hex((uintptr_t)&probe_fault, 16);
        string("\r\nshell_diag=0x"); hex((uintptr_t)&shell_diag,16);
        string("\r\nperf_diag=0x"); hex((uintptr_t)&perf_diag,16);
        string("; crc_hw="); decimal(w->dev.crc_hw);
        string("\r\nperf_extra_diag=0x"); hex((uintptr_t)&perf_extra_diag,16);
        string("; cdc_lease_diag=0x"); hex((uintptr_t)&cdc_lease_diag,16);
#ifndef PAYLOAD_NO_NAND
        string("\r\nnf_diag=0x"); hex((uintptr_t)&nf_diag,16);
        string("; nf_state="); decimal(w->info.nf);
#ifdef PAYLOAD_MILESTONE_N
        string("; nf_reason="); decimal(w->info.nf_reason);
#endif
#endif
        string("\r\nprobe="); string(w->dev.probe ? "ready" : "unavailable");
        string(" VBAR=0x"); hex(probe_boot.vbar, 16);
        string(" SCR=0x"); hex(probe_boot.scr, 16);
        string("\r\nEL=0x"); hex(probe_boot.current_el, 2);
        string(" SCTLR=0x"); hex(probe_boot.sctlr, 16);
        string(" SPSel="); decimal(probe_boot.spsel);
        string(" DAIF=0x"); hex(probe_boot.daif, 4);
#ifdef PAYLOAD_MILESTONE_C
#if defined(PAYLOAD_MODEL_Z8) || defined(PAYLOAD_MODEL_Z6III) || defined(PAYLOAD_MODEL_ZF) || defined(PAYLOAD_MODEL_Z5II) || defined(PAYLOAD_MODEL_Z9) || defined(PAYLOAD_MODEL_Z50II)
        string("\r\nscratch=0x0000000840220000 (0x1000 bytes; no address policy)\r\n");
#else
        string("\r\nscratch=0x0000000800220000 (0x1000 bytes; no address policy)\r\n");
#endif
#else
        string("\r\nscratch=0x0000000840220000 (0x1000 bytes)\r\n");
#endif
}
#if PAYLOAD_SAP1
void sap1_dev_identity(int info,const char *echo) {
    if(info) info_command(""); else ver_command(echo ? echo : "");
}
#endif
int shell_observe_identity(const char *line) {
    if (same(line,"info")) { info_command(""); return 1; }
    if (line[0]=='v' && line[1]=='e' && line[2]=='r' && (!line[3] || line[3]==' ')) {
        const char *p=line+3;
        while (*p==' ') ++p;
        ver_command(p);
        return 1;
    }
    return 0;
}
#if PAYLOAD_SAP1
static int first_word(const char *arg,const char *word) {
    while (*word && *word==*arg) { ++word; ++arg; }
    return !*word && (!*arg || *arg==' ');
}
static int fallback_admitted(const char *family,const char *arg) {
    if (same(family,"nor")) {
        if (first_word(arg,"erase")) return route_present(SAP1_OP_NOR_ERASE);
        if (first_word(arg,"program")) return route_present(SAP1_OP_NOR_PROGRAM);
        if (first_word(arg,"push")) return route_present(SAP1_OP_NOR_PUSH);
        if (first_word(arg,"write")) return route_present(SAP1_OP_NOR_WRITE_INLINE) && route_present(SAP1_OP_NOR_WRITE_STREAM);
    } else if (same(family,"nand")) {
        if (first_word(arg,"write")) return route_present(SAP1_OP_NAND_WRITE);
        if (first_word(arg,"erase")) return route_present(SAP1_OP_NAND_ERASE);
        if (first_word(arg,"lwrite")) return route_present(SAP1_OP_NAND_LWRITE);
        if (first_word(arg,"ldiscard")) return route_present(SAP1_OP_NAND_LDISCARD);
    }
    return 1;
}
#endif
static void command(void) {
    ++shell_diag.commands;
    LINE_BUF[sh.length] = 0;
    sh.length=0; /* A named worker may service the next control inline. */
    if (sap1_upgrade(LINE_BUF,sh.skip_lf)) { sh.job=IDLE; return; }
    char *cmd = LINE_BUF;
    while (*cmd == ' ') ++cmd;
    /* Dev ver/info keep their historical diagnostics; new product operations also work here. */
    if (patch_job_observe_line(cmd)) { sh.job=PROMPT; return; }
    size_t cmdlen=text_length(cmd);
    if ((cmdlen>=5 && !memcmp(cmd,"patch",5) && (cmd[5]==0 || cmd[5]==' ')) ||
        (cmdlen>=6 && !memcmp(cmd,"revert",6) && (cmd[6]==0 || cmd[6]==' ')) ||
        (cmdlen>=5 && !memcmp(cmd,"flash",5) && (cmd[5]==0 || cmd[5]==' '))) {
        struct client_request request;
        if (client_parse(cmd,&request)!=CLIENT_VALID) { error("usage",100); return; }
        sh.job=PATCH_JOB;
        client_execute(&request,!sh.filesystem_result && blk_is_ready(),sh.skip_lf);
        if (!client_card_active() && !patch_job_active()) sh.job=PROMPT;
        return;
    }
    char *arg = cmd;
    while (*arg && *arg != ' ') ++arg;
    if (*arg) *arg++ = 0;
    while (*arg == ' ') ++arg;
    size_t end = text_length(arg);
    while (end && arg[end-1] == ' ') arg[--end] = 0;
#if PAYLOAD_SAP1
    if (!fallback_admitted(cmd,arg)) { error("unsupported",SAP1_UNSUPPORTED); return; }
#endif
#ifdef PAYLOAD_SAPPATCH
    if (patch_command(cmd,arg)) return;
#endif
#ifndef PAYLOAD_NO_NAND
    if ((same(cmd,"nand") || same(cmd,"nf")) && whiteboard_get()->info.mount==WB_ARENA_UNAVAILABLE) {
        error("NAND arena unavailable",whiteboard_get()->info.mount_reason); return;
    }
    if (same(cmd,"nand")) {
        unsigned idle=sh.job==IDLE && !sh.file_open && !sh.dir_open && !sh.n_op;
        if (nand_write_command(arg,idle,!sh.filesystem_result && blk_is_ready(),sh.skip_lf)) {
            sh.job=NAND_WRITE_JOB;return;
        }
        if (nand_ftl_command(arg,idle,!sh.filesystem_result && blk_is_ready(),sh.skip_lf)) {
            sh.job=nand_active() ? NAND_JOB : NAND_FTL_JOB;return;
        }
        unsigned result=nand_command(arg,idle,!sh.filesystem_result && blk_is_ready());
        if (nand_active()) sh.job=NAND_JOB;
        else error("NAND busy/quarantined",result);
        return;
    }
    if (same(cmd,"nf")) {
        if (same(arg,"init")) (void)shell_nf_start();
        else if (same(arg,"configure")) (void)shell_nf_configure_start();
        else error("use nf init / nf configure (no operands)",100);
        return;
    }
#endif
    sh.job = PROMPT;
    if (same(cmd, "help") && !*arg) {
        string("help / ver / info / ls / cat <root filename> / dump <lba>\r\n"

#if !PAYLOAD_SAP1
               "mem read <addr> [len] / mem write <addr> <u32>  (hex needs 0x)\r\n"
               "peek/poke aliases\r\n"
#endif
#if ZR_CPU_PROOF
               "cpu info / cpu kick [1|2|3]\r\n"
#endif
#ifndef PAYLOAD_NO_NAND
               "nf init (once/boot)\r\n"
               "nf configure (after init; once/boot)\r\n"
               "nand read <block> <page> / nand pin <block> / nand unpin\r\n"
               "nand raw <nonce8hex> (b1/p0; once/boot)\r\n"
               "nand scan <nonce8hex> [main]\r\n"
               "nand scout {<nonce8hex> <block0..1023>|status|record <slot0..3>}\r\n"
#endif
               "card push <name> <bytes> (overwrite; max128MiB)\r\n"
               "card read <name> (text) / card pull <name> (binary) / card hash <name>\r\n"
               "recv/get/crc aliases\r\n"
#ifndef PAYLOAD_NO_NOR
               "nor read <off> <len> / nor hash <off> <len>\r\n"
               "nor dump <name> [<off> <len>] (overwrite)\r\n"
               "nor pull <off> <len> (binary) / nor id / nor stat\r\n"
#ifdef PAYLOAD_NO_NAND
#ifdef PAYLOAD_SAPPATCH
               "nor patch FILE [--check [--full]] / nor patch-status / nor revert\r\n"
#endif
               NOR_SFDP_HELP
#endif
#if !defined(PAYLOAD_NOR_READONLY) && !PAYLOAD_SAP1
               "nor program <off> <hexdata> <hash>\r\n"
               "nor erase <unit> <hash>\r\n"
               "nor write <off> <len> <hexdata> <hash> (WHOLE unit erased)\r\n"
               "NOR hash: 8 hex digits, whole128KiB unit; data: aligned4..32B\r\n"
#endif
#endif
#if defined(PAYLOAD_MILESTONE_C) && !defined(PAYLOAD_MILESTONE_N)
               "inp init / inp once / inp regs\r\n"
#ifdef PAYLOAD_MODEL_ZR
               "noc replay (bounded fixed init table)\r\n"
#endif
#endif
               "reboot (reset contract UNKNOWN)\r\n"
               "numbers: decimal or 0xhex; a-f implies hex\r\n");
#ifndef PAYLOAD_NO_NAND
        sh.job=NAND_HELP_JOB;
#endif
    } else if (same(cmd, "ver")) {
        ver_command(arg);
    } else if (same(cmd, "info")) {
        info_command(arg);
#if ZR_CPU_PROOF
    } else if (same(cmd, "cpu")) {
        char *op = token(&arg);
        char *core = token(&arg);
        if (op && same(op, "info") && !core) cpu_proof(0);
        else if (op && same(op, "kick") && !token(&arg) &&
                 (!core || (core[0] >= '1' && core[0] <= '3' && !core[1])))
            cpu_proof(core ? (unsigned)(core[0] - '0') : 1);
        else error("use cpu info / cpu kick [1|2|3]", 100);
#endif
#ifndef PAYLOAD_NO_NOR
    } else if (same(cmd,"nor")) {
        nor_command(arg);
#endif
    } else if (same(cmd,"reboot")) {
        /* FACT: loader4009360c is an OFF terminal, not a qualified reset.
         * EX AIRCR resets EX only. UNKNOWN: A64/firststage hard-reset path.
         * Do not turn either candidate into a guessed MMIO operation. */
        error(*arg ? "use reboot (no args)" : "reboot UNKNOWN: no established SoC reset path",106);
    } else if (same(cmd,"card")) {
        char *op=token(&arg);
        while (*arg==' ') ++arg;
        if (op && same(op,"read")) text_start(arg);
        else if (op && (same(op,"push") || same(op,"pull") || same(op,"hash")))
            xfer_start(arg,same(op,"push") ? RECEIVE : same(op,"pull") ? SEND : CHECKSUM);
        else error("use card read, card pull, card push or card hash",100);
    } else if (same(cmd, "mem")) {
        char *op = arg;
        while (*arg && *arg != ' ') ++arg;
        if (*arg) *arg++ = 0;
        while (*arg == ' ') ++arg;
        if (same(op,"read") || same(op,"write")) probe_command(arg, same(op,"write"));
        else error("use mem read or mem write", 0);
    } else if (same(cmd, "peek") || same(cmd, "poke")) {
        probe_command(arg, same(cmd, "poke"));
    } else if (same(cmd,"recv") || same(cmd,"get") || same(cmd,"crc")) {
        xfer_start(arg, same(cmd,"recv") ? RECEIVE : same(cmd,"get") ? SEND : CHECKSUM);
    } else if (same(cmd, "ls") && !*arg) {
        list_start();
    } else if (same(cmd, "cat") && *arg) {
        text_start(arg);
    } else if (same(cmd, "dump") && *arg) {
        uint64_t lba;
        if (!lba_value(arg, &lba)) { error("LBA out of range", 0); return; }
        sector_start(lba);
#if defined(PAYLOAD_MILESTONE_C) && !defined(PAYLOAD_MILESTONE_N)
    } else if (same(cmd,"inp")) {
        inp_command(arg);
#ifdef PAYLOAD_MODEL_ZR
    } else if (same(cmd,"noc")) {
        noc_command(arg);
#endif
#endif
    } else if (*cmd) error("use help", 0);
}
#ifdef PAYLOAD_SAPPATCH
static void poll_patch_input(void) {
    uint8_t c;
    for (unsigned i=0;i<64 && cdc_read(&c);++i) {
        if (c==1 && PAYLOAD_SAP1) { sap1_text_fault(); return; }
        if (sh.skip_lf && c=='\n') { sh.skip_lf=0; continue; }
        sh.skip_lf=c=='\r';
        if (c=='\n' || c=='\r') {
            LINE_BUF[sh.length]=0;
            struct client_request r;
            if (!sh.bad_line && sap1_upgrade(LINE_BUF,sh.skip_lf)) {}
            else if (!sh.bad_line && patch_job_observe_line(LINE_BUF)) {}
            else if (!sh.bad_line && client_parse(LINE_BUF,&r)==CLIENT_VALID &&
                (r.mode==CLIENT_STATUS || (r.op==CLIENT_REVERT && r.mode==CLIENT_LIST)))
                client_execute(&r,0,0);
            else string("ERR busy\r\n");
            sh.length=sh.bad_line=0; return;
        }
        if (c<32 || sh.length+1>=CLIENT_LINE_BYTES) sh.bad_line=1;
        else if (!sh.bad_line) LINE_BUF[sh.length++]=(char)c;
    }
}
void shell_patch_scan_service(unsigned announce) {
    if (!PAYLOAD_TEXT_SHELL || sap1_link()) { sap1_poll(); return; }
    unsigned gen=cdc_generation(), connected=cdc_connected();
    if (gen!=sh.generation || connected!=sh.connected) {
        sh.out_offset=sh.out_length=sh.length=sh.bad_line=sh.skip_lf=0;
        sh.generation=gen; sh.connected=connected;
    }
    if (!connected) return;
    if (sh.out_offset<sh.out_length) {
        sh.out_offset+=cdc_write(TEXT_BUF+sh.out_offset,sh.out_length-sh.out_offset);
        if (sh.out_offset<sh.out_length) return;
    }
    sh.out_offset=sh.out_length=0;
#if PAYLOAD_SAP1
    unsigned quiet=sh.dev_quiet; sh.dev_quiet=0;
#endif
    poll_patch_input();
    if (!sh.out_length && announce) patch_job_scan_progress();
#if PAYLOAD_SAP1
    sh.dev_quiet=quiet;
#endif
    sh.out_offset=cdc_write(TEXT_BUF,sh.out_length);
}
#endif
static void input(void) {
    uint8_t c;
    for (unsigned budget = 0; budget < 64 && cdc_read(&c); ++budget) {
        if (c==1 && PAYLOAD_SAP1) { sap1_text_fault(); return; }
        if (c == '\n' && sh.skip_lf) { sh.skip_lf = 0; continue; }
        sh.skip_lf = c == '\r';
        if (c == '\r' || c == '\n') {
            probe_reset(); /* Includes malformed/oversized commands. */
            if (sh.bad_line) {
                sh.length=sh.bad_line=0;
                error("invalid or oversized line", 0);
            } else command();
            return;
        }
        if (sh.bad_line) continue; /* Never execute a truncated/binary command. */
        if (c == 8 || c == 127) { if (sh.length) --sh.length; continue; }
        if (c < 32 || c > 126 || sh.length + 1 >= CLIENT_LINE_BYTES) { sh.bad_line = 1; continue; }
        LINE_BUF[sh.length++] = (char)c;
    }
}
static PATCH_UI void worker_deadlines(void) {
#ifndef PAYLOAD_NO_NOR
    if (sh.job>=N_READ && sh.job<=N_EXEC && sh.n_age>=SHELL_XFER_IDLE_US) {
#ifndef PAYLOAD_NOR_READONLY
        if (sh.n_op>=N_UPLOAD && sh.xf_wire) xfer_error(105,"idle-timeout");
        else {
#else
        {
#endif
            sh.n_op=0; sh.bad_line=sh.length!=0; sh.length=0;
            sh.out_length=sh.out_offset=0; error("NOR operation/confirmation expired",105);
        }
    }
    if (sh.job>=ND_CHECK && sh.job<=ND_CLOSE && sh.n_age>=SHELL_XFER_IDLE_US)
        nor_dump_error(105,"idle-timeout");
#endif
    uint32_t progress=cdc_stream_diag.tx_bytes+cdc_stream_diag.rx_bytes;
    if (progress!=sh.xf_progress) { sh.xf_progress=progress; sh.xf_age=0; }
    if (sh.job >= XF_EOL && sh.job <= XF_CLOSE && sh.xf_age >= SHELL_XFER_IDLE_US)
        xfer_error(105,"idle-timeout");
}
static PATCH_UI void advance_job(char *out) {
    if (sh.job == LIST) {
        FRESULT r = f_readdir(&sh.dir, &sh.info);
        if (r || !sh.info.fname[0]) {
            close_job(); if (r) error("readdir", r); else sh.job = PROMPT;
        } else {
            append(sh.info.fattrib & AM_DIR ? 'd' : '-'); append(' ');
            decimal(sh.info.fsize); append(' ');
            /* Avoid emitting filesystem control characters to the terminal. */
            for (const unsigned char *p = (const unsigned char *)sh.info.fname; *p; ++p)
                append(*p < 32 || *p == 127 ? '?' : (char)*p);
            string("\r\n");
        }
#ifdef PAYLOAD_SAPPATCH
    } else if (sh.job==PATCH_JOB) {
        service_patch();
#endif
    } else if (sh.job == CAT) {
        uint64_t total = f_size(&sh.file);
        if (sh.peek_address >= total) {
            close_job(); string("\r\n"); sh.job = PROMPT;
        } else {
            uint64_t rem = total - sh.peek_address;
            unsigned want = rem > 512 ? 512 : (unsigned)rem;
            if (client_card_read_at(&sh.file, sh.peek_address, out, want)) {
                close_job(); error("read file", FR_DISK_ERR);
            } else {
                sh.peek_address += want;
                sh.out_length = want;
            }
        }
#ifndef PAYLOAD_NO_NAND
    } else if (sh.job==NAND_JOB) {
        sh.out_length=nand_step(out,SAP1_TEXT_MAX);
        if (!nand_active() && !sh.out_length && cdc_tx_idle()) sh.job=PROMPT;
    } else if (sh.job==NAND_WRITE_JOB) {
        sh.out_length=nand_write_step(out,SAP1_TEXT_MAX);
        if (!nand_write_active() && !sh.out_length && cdc_tx_idle()) sh.job=PROMPT;
    } else if (sh.job==NAND_FTL_JOB) {
        sh.out_length=nand_ftl_step(out,SAP1_TEXT_MAX);
        if (!nand_ftl_active() && !sh.out_length && cdc_tx_idle()) sh.job=PROMPT;
    } else if (sh.job==NAND_HELP_JOB) {
        string("nand dump [b0 p0 b1 p1] / nand pull <nonce8hex> [b0 p0 b1 p1]\r\n"
#if PAYLOAD_SAP1
               "nand stage <file> / nand lstat / nand lread <lpn> / nand lpull <lpn0> <lpn1>\r\n"
#else
               "nand stage <file> / nand write <block> <page> / nand erase <block> <hash8hex>\r\n"
               "nand lstat / nand lread <lpn> / nand lpull <lpn0> <lpn1> / nand lwrite <lpn> <file> / nand ldiscard <lpn>\r\n"
#endif
               NOR_SFDP_HELP
#ifdef PAYLOAD_SAPPATCH
               "nor patch FILE [--check [--full]] / nor patch-status / nor revert\r\n"
#ifdef PAYLOAD_MILESTONE_N
               "nand patch FILE [--check [--full]]\r\n"
#endif
#endif
#if !defined(PAYLOAD_NOR_READONLY) && !PAYLOAD_SAP1
               "nor push <off> <len> <hash> crc=<8hex> (stream; whole unit)\r\n"
               "nor write <off> <len> <hash> crc=<8hex> (stream; one unit span)\r\n"
               "NOR stream: confirm before binary upload if needed; max128KiB\r\n"
#endif
               );sh.job=PROMPT;
    } else if (sh.job==NF_REPORT_JOB) {
        sh.out_length=nf_init_line(sh.row,sh.xf_code,out,SAP1_TEXT_MAX);
        if (sh.out_length) ++sh.row;
        if (!sh.out_length && cdc_tx_idle()) sh.job=PROMPT;
    } else if (sh.job==NF_BUSY_JOB) { /* No reentrant shell parsing. */
#endif
    } else if (sh.job >= XF_EOL) xfer_step();
#ifndef PAYLOAD_NO_NOR
    else if (sh.job>=ND_CHECK && sh.job<=ND_ABORT) nor_dump_step();
    else if (sh.job>=N_READ && sh.job<=N_EXEC) nor_step();
#endif
    else if (sh.job == PEEK) peek_row();
    else if (sh.job == DUMP) {
        unsigned offset = sh.row++ * 16;
        hex(offset, 4); string("  ");
        for (unsigned i = 0; i < 16; ++i) { hex(dump_buffer[offset+i], 2); append(' '); }
        append(' ');
        for (unsigned i = 0; i < 16; ++i) {
            unsigned c = dump_buffer[offset+i]; append(c >= 32 && c <= 126 ? (char)c : '.');
        }
        string("\r\n"); if (sh.row == 32) sh.job = PROMPT;
    }
}
#if PAYLOAD_SAP1
int shell_dev_active(void) { return sh.dev_running; }
int shell_dev_local(void) {
    /* A page-zero sweep completes the acquired sweep even if its reader leaves. */
    return sh.dev_running && sh.dev_op==SAP1_OP_NAND_SCAN &&
        (!sap1_request() || sh.generation!=cdc_generation() || sap1_link()==SAP1_LINK_FAULT);
}

static void dev_finish(unsigned result) {
    whiteboard_end(result,whiteboard_get()->job.error);
    sh.dev_running=0; sh.job=IDLE;
}

void shell_dev_detach(void) {
    if (!sh.dev_running || sh.dev_op==SAP1_OP_NAND_SCAN) return;
#ifndef PAYLOAD_NO_NAND
    if (sh.job==NAND_JOB) nand_cancel_job();
    if (sh.job==NAND_WRITE_JOB) nand_write_cancel();
    if (sh.job==NAND_FTL_JOB) nand_ftl_cancel();
    if (sh.job==NF_REPORT_JOB) nf_init_session_lost();
#endif
    close_job();
    if (whiteboard_get()->job.result==WB_RUNNING) {
        if (!whiteboard_cancelled() && !sh.dev_failed) dev_error(105);
        dev_finish(sh.dev_failed ? WB_ERROR : WB_CANCELLED);
    }
    else { sh.dev_running=0; sh.job=IDLE; }
}

static int file_ready(void) { return !sh.filesystem_result && blk_is_ready(); }

PATCH_UI unsigned shell_dev_start(const struct dev_request *r) {
    unsigned op=r->op;
    const uint32_t *v=r->word;
    if ((sh.job!=IDLE && sh.job!=PROMPT) || sh.file_open || sh.dir_open || sh.n_op) return SAP1_BUSY;
    if (r->name && !root_path(r->name)) return SAP1_BAD_ARGS;
    if (op==SAP1_OP_MEM_READ || op==SAP1_OP_MEM_WRITE) {
        int write=op==SAP1_OP_MEM_WRITE;
        if (probe_check(r->lba,write ? 4u : v[0],write)) return SAP1_BAD_ARGS;
        if (!probe_ready) return SAP1_UNAVAILABLE;
    }
    if (op==SAP1_OP_CARD_PUSH) {
        if (v[0]>SHELL_XFER_MAX) return SAP1_BAD_ARGS;
        if (cdc_rx_blocked()) return SAP1_UNAVAILABLE;
        if (cdc_rx_pending()) { sap1_fault(); return SAP1_BAD_ARGS; }
    }
#ifndef PAYLOAD_NO_NOR
    if ((op==SAP1_OP_NOR_READ || op==SAP1_OP_NOR_HASH || op==SAP1_OP_NOR_PULL || op==SAP1_OP_NOR_DUMP) &&
        !nor_observation_span(op,v[0],v[1])) return SAP1_BAD_ARGS;
#ifndef PAYLOAD_NOR_READONLY
    if (op==SAP1_OP_NOR_ERASE) {
        if (v[0]>=NOR_BOUND/NOR_UNIT) return SAP1_BAD_ARGS;
    } else if (op==SAP1_OP_NOR_PROGRAM || op==SAP1_OP_NOR_WRITE_INLINE) {
        if (!r->data || !v[1] || v[1]>NOR_SHELL_DATA_MAX || ((v[0]|v[1])&3u) ||
            !nor_span(v[0],v[1]) || v[0]/NOR_UNIT!=(v[0]+v[1]-1)/NOR_UNIT) return SAP1_BAD_ARGS;
    } else if (op==SAP1_OP_NOR_PUSH || op==SAP1_OP_NOR_WRITE_STREAM) {
        if (!nor_span(v[0],v[1]) || v[1]>NOR_UNIT || ((v[0]|v[1])&3u) ||
            v[0]/NOR_UNIT!=(v[0]+v[1]-1)/NOR_UNIT ||
            (op==SAP1_OP_NOR_PUSH && ((v[0]&(NOR_UNIT-1)) || v[1]!=NOR_UNIT)))
            return SAP1_BAD_ARGS;
        if (cdc_rx_blocked()) return SAP1_UNAVAILABLE;
        if (cdc_rx_pending()) { sap1_fault(); return SAP1_BAD_ARGS; }
    }
#endif
#endif
#ifndef PAYLOAD_NO_NAND
    if (op>=SAP1_OP_NF_INIT && op<=SAP1_OP_NAND_PATCH_APPLY &&
        whiteboard_get()->info.mount==WB_ARENA_UNAVAILABLE) return SAP1_UNAVAILABLE;
#endif
    sh.generation=cdc_generation(); sh.connected=cdc_connected(); sh.skip_lf=0;
    sh.job=IDLE; sh.row=sh.out_length=sh.out_offset=0;
#ifdef PAYLOAD_SAPPATCH
    if ((op>=SAP1_OP_NOR_PATCH_CHECK && op<=SAP1_OP_NOR_REVERT) ||
        op==SAP1_OP_NAND_PATCH_CHECK || op==SAP1_OP_NAND_PATCH_APPLY) {
        int nand=op==SAP1_OP_NAND_PATCH_CHECK || op==SAP1_OP_NAND_PATCH_APPLY;
        int check=op==SAP1_OP_NOR_PATCH_CHECK || op==SAP1_OP_NAND_PATCH_CHECK;
        if (r->name && !file_ready()) return SAP1_UNAVAILABLE;
#ifdef PAYLOAD_MILESTONE_N
        if (!check && whiteboard_mount_unavailable()) return SAP1_UNAVAILABLE;
#endif
        scoped_patch_start(r->name ? sh.path : NULL,nand,
                           check ? (v[0] ? PATCH_CHECK_FULL : PATCH_CHECK_RANGES) : PATCH_INSTALL,
                           op==SAP1_OP_NOR_REVERT,0);
        return SAP1_ASYNC;
    }
#endif
#if SAPP_ZR_POWEROFF
    if (op==SAP1_OP_POWEROFF) {
        if (!probe_ready || probe_fault.active || probe_context_ready())
            return SAP1_UNAVAILABLE;
        if (cdc_lease_diag.held_mask || cdc_lease_diag.quarantine_mask || !blk_dma_retired())
            return SAP1_BUSY;
        if (blk_sync()!=BLK_OK || !blk_dma_retired()) return SAP1_ENGINE_ERROR;
        string("SHUTDOWN stock=loader-gpio\r\n");
        return SAP1_OK;
    }
#endif
    if (op==SAP1_OP_CARD_ACTIVATE && !file_ready()) return SAP1_UNAVAILABLE;
    sh.dev_op=op; sh.dev_running=1; sh.dev_failed=sh.dev_stream=0;
    sh.xf_wire=sh.xf_used=sh.xf_code=0;
    whiteboard_begin(op,sh.generation);
    unsigned reason=0;
    switch(op) {
    case SAP1_OP_MEM_READ:
        sh.peek_address=r->lba; sh.peek_left=v[0]; sh.job=PEEK;
        break;
    case SAP1_OP_MEM_WRITE: {
        int pr=probe_write32(r->lba,v[0]);
        if (pr) { probe_error(pr,"write; outcome unknown"); break; }
        uint32_t rb=0;
        pr=probe_read32(r->lba,&rb);
        if (pr) { probe_error(pr,"readback after write"); break; }
        string(rb==v[0] ? "OK " : "ERR readback mismatch ");
        string("0x"); hex(r->lba,16); string(" wrote=0x"); hex(v[0],8);
        string(" read=0x"); hex(rb,8); string("\r\n");
        sh.job=PROMPT;
        break;
    }
    case SAP1_OP_CARD_LIST: list_start(); break;
    case SAP1_OP_CARD_ACTIVATE: reason=client_card_activate(r->name); break;
    case SAP1_OP_CARD_READ: text_start(r->name); break;
    case SAP1_OP_CARD_PULL: case SAP1_OP_CARD_PUSH: case SAP1_OP_CARD_HASH:
        whiteboard_writer()->job.activity=WB_TRANSFER;
        xfer_begin(r->name,op==SAP1_OP_CARD_PULL ? SEND : op==SAP1_OP_CARD_PUSH ? RECEIVE : CHECKSUM,v[0]);
        /* Arm the exact count before returning to control ingress. */
        if (op==SAP1_OP_CARD_PUSH && sh.job==XF_CHECK) {
            xfer_step();
            if (cdc_rx_pending()) { dev_error(101); shell_dev_detach(); sap1_fault(); return SAP1_BAD_ARGS; }
            if (sh.job==XF_OPEN) xfer_step();
        }
        break;
    case SAP1_OP_SECTOR_DUMP:
        sector_start(r->lba);
        break;
#ifndef PAYLOAD_NO_NOR
    case SAP1_OP_NOR_ID: nor_identity(); break;
    case SAP1_OP_NOR_STAT: nor_status(); break;
    case SAP1_OP_NOR_READ: case SAP1_OP_NOR_HASH: case SAP1_OP_NOR_PULL: case SAP1_OP_NOR_DUMP:
        whiteboard_writer()->job.activity=WB_TRANSFER;
        nor_observe(op,v[0],v[1],r->name); break;
#ifdef PAYLOAD_NOR_RW265
    case SAP1_OP_NOR_SFDP: nor_sfdp_command(v[0]==0 ? "ddr" : v[0]==1 ? "sdr3" : "sdr4"); break;
#endif
#ifndef PAYLOAD_NOR_READONLY
    case SAP1_OP_NOR_PROGRAM: case SAP1_OP_NOR_ERASE: case SAP1_OP_NOR_WRITE_INLINE:
    case SAP1_OP_NOR_PUSH: case SAP1_OP_NOR_WRITE_STREAM: {
        int noconfirm=(r->flags & SAP1_DEV_FLAG_NOCONFIRM)!=0;
        sh.n_op=0; sh.n_age=0; sh.n_noconfirm=(uint8_t)noconfirm;
        if (op==SAP1_OP_NOR_ERASE) {
            sh.n_off=v[0]*NOR_UNIT; sh.n_len=NOR_UNIT; sh.n_hash=v[1]; sh.n_op=N_ERASE;
        } else if (op==SAP1_OP_NOR_PROGRAM || op==SAP1_OP_NOR_WRITE_INLINE) {
            sh.n_off=v[0]; sh.n_len=v[1]; sh.n_hash=v[2];
            memcpy(sh.n_data,r->data,v[1]);
            sh.n_op=op==SAP1_OP_NOR_WRITE_INLINE ? N_WRITE : N_PROGRAM;
        } else {
            sh.n_off=v[0]; sh.n_len=v[1]; sh.n_hash=v[2]; sh.n_body_crc=v[3];
            sh.xf_total=sh.xf_left=sh.xf_written=0;
            sh.n_op=N_UPLOAD;
            whiteboard_writer()->job.activity=WB_TRANSFER;
        }
        if (noconfirm) {
            unsigned unit=sh.n_off/NOR_UNIT;
            if (nor_confirm_required(unit)) {
                sh.n_op=0; nor_noconfirm_refused(unit);
                break;
            }
            if (sh.n_op==N_UPLOAD) {
                if (cdc_rx_pending()) { dev_error(101); shell_dev_detach(); sap1_fault(); return SAP1_BAD_ARGS; }
                sh.xf_mode=NOR_RECEIVE; sh.xf_total=sh.xf_left=sh.n_len;
                sh.xf_used=sh.xf_written=sh.xf_age=sh.xf_block=sh.n_pos=0;
                sh.xf_crc=sh.n_crc=UINT32_MAX;
                cdc_rx_begin(sh.xf_total);
                sh.xf_wire=1; sh.job=XF_RECV;
                break;
            }
            if (sh.n_op==N_WRITE) {
                string("NOR write erases WHOLE unit "); decimal(unit);
                string("; bytes outside range become FF\r\n");
            }
            sh.job=N_EXEC;
            break;
        }
        sh.n_pos=0; sh.n_crc=UINT32_MAX;
        sh.job=N_AUTH;
        break;
    }
#endif
#endif
#ifndef PAYLOAD_NO_NAND
    case SAP1_OP_NF_INIT: case SAP1_OP_NF_CONFIGURE:
        reason=nf_start(op==SAP1_OP_NF_CONFIGURE); break;
    case SAP1_OP_NAND_STAGE:
        (void)nand_stage_file(r->name,1,file_ready());
        sh.job=NAND_WRITE_JOB; break;
    case SAP1_OP_NAND_LSTAT: case SAP1_OP_NAND_LREAD: case SAP1_OP_NAND_LPULL:
        reason=nand_ftl_observe(op,v[0],v[1],1);
        if (!reason && op==SAP1_OP_NAND_LPULL) { sh.job=NAND_JOB; sh.dev_stream=1; }
        else if (nand_ftl_active()) sh.job=NAND_FTL_JOB;
        break;
    case SAP1_OP_NAND_DUMP: case SAP1_OP_NAND_PULL: case SAP1_OP_NAND_READ: case SAP1_OP_NAND_PIN:
    case SAP1_OP_NAND_UNPIN: case SAP1_OP_NAND_RAW: case SAP1_OP_NAND_SCAN: case SAP1_OP_NAND_SCOUT:
    case SAP1_OP_NAND_SCOUT_RECORD: case SAP1_OP_NAND_SCOUT_STATUS: case SAP1_OP_NAND_VERIFY:
        reason=nand_observe_request(r,1,(op==SAP1_OP_NAND_DUMP || op==SAP1_OP_NAND_VERIFY) && file_ready());
        if (!reason && op==SAP1_OP_NAND_PULL) sh.dev_stream=1;
        if (nand_active()) sh.job=NAND_JOB;
        break;
#endif
#if defined(PAYLOAD_MILESTONE_C) && !defined(PAYLOAD_MILESTONE_N)
    case SAP1_OP_INP_INIT: case SAP1_OP_INP_ONCE: case SAP1_OP_INP_REGS: {
        int result=inp_action(op); if (result) dev_error(result);
        break;
    }
#ifdef PAYLOAD_MODEL_ZR
    case SAP1_OP_NOC_REPLAY: {
        int result=noc_replay(); if (result) dev_error(result);
        break;
    }
#endif
#endif
    default: dev_error(100); break;
    }
    if (reason) dev_error((int)reason);
    if (!reason && (sh.dev_stream || op==SAP1_OP_NAND_DUMP)) whiteboard_writer()->job.activity=WB_TRANSFER;
    if (sh.job==PROMPT || sh.job==IDLE) dev_finish(sh.dev_failed ? WB_ERROR : WB_SUCCESS);
    return SAP1_ASYNC;
}

PATCH_UI void shell_dev_step(void) {
    enum job before=sh.job;
    unsigned op=sh.dev_op;
    if (whiteboard_cancelled() && op!=SAP1_OP_NAND_SCAN) { shell_dev_detach(); return; }
    worker_deadlines();
    /* Diagnostic rows use existing idle workspace. A nested STATUS can use the
     * control TX slice while a worker polls. Binary producers keep their slots. */
    char *row=(char *)nor_dump_buffer;
    sh.out_length=0;
    advance_job(row);
    if (sh.out_length && sap1_link()==SAP1_LINK_OPEN && sap1_request() && sh.generation==cdc_generation())
        for (unsigned i=0;i<sh.out_length && i<SAP1_TEXT_MAX;++i) sap1_putc(row[i]);
    sh.out_length=sh.out_offset=0;
    if (op==SAP1_OP_CARD_PUSH || op==SAP1_OP_CARD_PULL || op==SAP1_OP_CARD_HASH ||
        op==SAP1_OP_NOR_PULL || ((op==SAP1_OP_NOR_PUSH || op==SAP1_OP_NOR_WRITE_STREAM) && sh.xf_wire)) {
        struct patch_whiteboard *j=&whiteboard_writer()->job;
        j->step_total=sh.xf_total; j->step_done=sh.xf_total-sh.xf_left;
    }
#ifndef PAYLOAD_NO_NAND
    if (before==NAND_JOB) {
        if (!sh.dev_failed) nand_job_progress(op);
        if (!nand_active()) {
            unsigned code=sh.dev_failed ? 0 : nand_job_result(op);
            if (code) dev_error(code);
            sh.job=PROMPT;
        }
    } else if (before==NAND_FTL_JOB && !nand_ftl_active()) {
        unsigned code=nand_ftl_result(); if (code) dev_error(code);
        sh.job=PROMPT;
    } else if (before==NAND_WRITE_JOB && !nand_write_active()) {
        if (nw.code || !nw.ready) dev_error(nw.code ? nw.code : ND_SESSION);
        sh.job=PROMPT;
    }
#else
    (void)before;
#endif
    if (sh.job==PROMPT || sh.job==IDLE || sh.job==XF_BLOCKED) dev_finish(sh.dev_failed ? WB_ERROR : WB_SUCCESS);
}
int shell_dev_stream(struct sap1_stream *d) {
    unsigned op=sap1_operation();
    if (op!=sh.dev_op) return 0;
#ifndef PAYLOAD_NO_NAND
    if (sh.dev_stream && (op==SAP1_OP_NAND_PULL || op==SAP1_OP_NAND_LPULL))
        return nand_stream_description(op,d);
#endif
    int h2d=op==SAP1_OP_CARD_PUSH || op==SAP1_OP_NOR_PUSH || op==SAP1_OP_NOR_WRITE_STREAM;
    if (!sh.xf_wire || (!h2d && op!=SAP1_OP_CARD_PULL && op!=SAP1_OP_NOR_PULL)) return 0;
    *d=(struct sap1_stream){.dir=h2d ? SAP1_DIR_H2D : SAP1_DIR_D2H,
        .format=SAP1_FMT_RAW,.bytes=sh.xf_total,.requested=sh.xf_total};
    return 1;
}
PATCH_UI void shell_dev_end(struct sap1_end *e) {
    unsigned op=sap1_operation();
#ifndef PAYLOAD_NO_NAND
    if (op==SAP1_OP_NAND_STAGE) { e->extent=NAND_SPAN; e->crc=nw.staged_crc; return; }
    if (op==SAP1_OP_NAND_PULL || op==SAP1_OP_NAND_LPULL) { nand_stream_result(e); return; }
#endif
    if (op==SAP1_OP_NOR_HASH) { e->extent=sh.n_pos; e->crc=~sh.n_crc; return; }
    int h2d=op==SAP1_OP_CARD_PUSH || op==SAP1_OP_NOR_PUSH || op==SAP1_OP_NOR_WRITE_STREAM;
    e->bytes=sh.xf_total-sh.xf_left;
    e->extent=h2d ? sh.xf_written : (uint32_t)e->bytes;
    e->crc=~sh.xf_crc;
    if (e->bytes==sh.xf_total && !(sh.dev_failed && sh.xf_code==101) &&
        (!h2d || !cdc_rx_pending())) e->end=SAP1_END_FULL;
}
#endif

void shell_service(void) {
    if (sap1_service() || !PAYLOAD_TEXT_SHELL) return;
#if PAYLOAD_SAP1
    /* A framed-origin local worker may outlive a reconnect into text fallback.
     * The new terminal can observe or upgrade. Old worker output stays local. */
    if (whiteboard_get()->origin_req && whiteboard_get()->job.activity && sap1_worker_local()) {
#ifdef PAYLOAD_SAPPATCH
        shell_patch_scan_service(0);
#endif
        if (!sap1_link()) {
            sh.dev_quiet=1; sap1_worker_step(); sh.dev_quiet=0;
        }
        return;
    }
#endif
#ifndef PAYLOAD_NO_NAND
    if (whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE) nand_scout_monitor();
#endif
    unsigned connected = cdc_connected(), generation = cdc_generation();
    shell_diag.job=sh.job; shell_diag.generation=sh.generation; shell_diag.connected=connected;
    shell_diag.output_pending=sh.out_length-sh.out_offset;
    shell_diag.mode=sh.xf_mode; shell_diag.total=sh.xf_total; shell_diag.left=sh.xf_left;
    shell_diag.written=sh.xf_written; shell_diag.nor_offset=sh.n_off;
    shell_diag.rx_partial=sh.xf_used;
    shell_diag.nor_length=sh.n_len; shell_diag.nor_pos=sh.n_pos;
    shell_diag.age=sh.job>=ND_CHECK && sh.job<=ND_CLOSE ? sh.n_age : sh.xf_age;
#ifdef PAYLOAD_SAPPATCH
    if (shell_patch_committed()) {
        if (generation != sh.generation || connected != sh.connected) {
            sh.out_offset = sh.out_length = sh.length = sh.bad_line = sh.skip_lf = 0;
            sh.generation = generation; sh.connected = connected;
            if (connected) patch_job_progress();
        }
        /* The confirmed transaction owns storage until completion. A newly
         * attached reader can observe progress without submitting another job. */
        if (connected && sh.out_offset==sh.out_length) poll_patch_input();
        service_independent_patch(connected);
        return;
    }
    if (shell_patch_checking()) {
        if (connected && sh.out_offset==sh.out_length) poll_patch_input();
        service_independent_patch(connected && sh.connected && generation == sh.generation);
        return;
    }
#endif
    if (generation != sh.generation || connected != sh.connected) {
#ifdef PAYLOAD_SAPPATCH
        if (sh.job==PATCH_JOB) { if (client_card_active()) client_card_cancel(); else patch_job_cancel(); }
#endif
#ifndef PAYLOAD_NO_NAND
        if (whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE && nand_scout_owned()) nand_session_lost();
        if (whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE) nand_write_cancel();
        if (sh.job==NAND_FTL_JOB) nand_ftl_cancel();
        if (sh.job==NAND_JOB) nand_cancel_job();
        else if (sh.job==NAND_WRITE_JOB || sh.job==NAND_FTL_JOB) { /* Pending confirmation is cancelled. */ }
        else if (sh.job==NF_BUSY_JOB || sh.job==NF_REPORT_JOB) nf_init_session_lost();
#endif
#ifndef PAYLOAD_NO_NAND
        else
#endif
        if (sh.job!=IDLE && sh.job!=PROMPT && sh.job!=XF_BLOCKED && sh.job!=XF_ABORT && sh.job!=ND_ABORT)
            stopped(SHELL_STOP_SESSION,0);
        probe_reset();
        close_job(); sh.length = sh.bad_line = sh.skip_lf = sh.out_length = sh.out_offset = 0;
        sh.generation = generation; sh.connected = connected;
        if (connected) { string(PAYLOAD_MODEL_NAME " " BUILD_ID " [" SAPP_BUILD_TAG "] (card push overwrites files)\r\n"); sh.job = PROMPT; }
#ifndef PAYLOAD_NO_NAND
        if (whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE && nand_active()) sh.job=NAND_JOB;
#endif
    }
    if (!connected) return;
    worker_deadlines();
    if (sh.out_offset < sh.out_length) {
        size_t n = cdc_write(TEXT_BUF + sh.out_offset, sh.out_length - sh.out_offset);
        sh.out_offset += n; if (n) { sh.xf_age = 0;
            if (sh.job>=ND_CHECK && sh.job<=ND_CLOSE) sh.n_age=0; }
        return;
    }
    sh.out_offset = sh.out_length = 0;
    if (sh.job == PROMPT) { string("> "); sh.job = IDLE; }
    else if (sh.job == IDLE) input();
    else advance_job(TEXT_BUF);
    /* NVMe's cooperative hook may process a reset while a FatFs call waits.
     * Never enqueue its result into a different host session. */
    if (generation != cdc_generation() || !cdc_connected()) sh.out_length = sh.out_offset = 0;
}

#ifdef PAYLOAD_MILESTONE_C
/* Loop liveness is visible without DTR. Active jobs retain the configured
 * pattern, while a serviced input/prompt state uses three-dot groups. */
unsigned shell_idle(void) {
#if SAPP_ZR_POWEROFF
    if (cdc_poweroff_fin_bytes) return 0;
#endif
    return (!sap1_link() || (!sap1_request() && !client_card_active() && !patch_job_active())) && (sh.job==IDLE || sh.job==PROMPT);
}
#endif

#endif /* PAYLOAD_DEV_EXTRACT */
