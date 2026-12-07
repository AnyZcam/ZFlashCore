#include "client_card.h"
#include "client_update.h"
#include "sappatch.h"
#include "patch_job.h"
#include "perf.h"
#include "whiteboard.h"
#include "shell.h"
#include "crc32.h"
#include "icache.h"
#include "usb/cdc.h"
#include "usb/usb.h"
#include "ff.h"
#include "blk_c.h"
#include <string.h>

enum card_phase {
    CARD_IDLE, LIST, RECEIVE, DRAIN, PACKAGE_OPEN, PACKAGE_CHECK, PACKAGE_REPORT, ACTIVATE,
    CARD_LIST, CARD_READ, CARD_PULL, CARD_PUSH, CARD_HASH
};
static enum card_phase phase;
struct card_work {
    DIR dir;
    FIL file;
    FILINFO info;
    char path[CLIENT_NAME_MAX+4];
    unsigned used, size, received, opened, age;
#if PAYLOAD_SAP1
    unsigned armed, wire;
    uint32_t crc;
    uint64_t read_pos;
    uint8_t stream_dir, excess;
#endif
    uint8_t sha[32];
    union { sha256_ctx sha_ctx; struct update_plan update; };
};
_Static_assert(sizeof(struct card_work)<=USB_SHELL_WORK_SIZE, "upload work area");
#ifdef USB_HOST_TEST
static struct card_work w;
#else
extern uint8_t __usb_dma_start[];
#define w (*(struct card_work *)(void *)(__usb_dma_start+USB_SHELL_WORK_OFF))
#endif

static void make_path(const char *name,char *path) {
    memcpy(path,"0:/",3);
    unsigned i=0; do { path[3+i]=name[i]; } while (name[i++]);
}
/* FatFs resolves short aliases as well as long names. Verify the actual
 * directory name using the same Unicode case table as FatFs. */
static int same_name(const char *a,const char *b) {
    while (*a && *b) {
        uint32_t x=client_codepoint(&a), y=client_codepoint(&b);
        if (x==UINT32_MAX || y==UINT32_MAX || ff_wtoupper(x)!=ff_wtoupper(y)) return 0;
    }
    return *a==*b;
}
/* f_stat can return the caller's case or short alias from its lookup buffer.
 * Readdir returns the spelling actually stored on disk. */
static FRESULT canonical(const char *dir,const char *name,FILINFO *info) {
    DIR d;
    FRESULT r=f_opendir(&d,dir);
    if (r!=FR_OK) return r;
    while ((r=f_readdir(&d,info))==FR_OK && info->fname[0]) {
        patch_control_point();
        if (whiteboard_cancelled()) { r=FR_DENIED; break; }
        if (same_name(name,info->fname)) break;
    }
    FRESULT close=f_closedir(&d);
    return close!=FR_OK ? close : r!=FR_OK ? r : info->fname[0] ? FR_OK : FR_NO_FILE;
}
FRESULT client_card_path(const char *name,char path[CLIENT_NAME_MAX+4],int patch_only) {
    FILINFO info;
    if (!(patch_only ? client_basename(name) : client_package_basename(name))) return FR_INVALID_NAME;
    make_path(name,path);
    FRESULT r=canonical("0:/",path+3,&info);
    if (r!=FR_OK) return r;
    if (info.fattrib&AM_DIR) return FR_DENIED;
    make_path(info.fname,path);
    return FR_OK;
}
int client_card_raw_owned(void) { return phase==RECEIVE || phase==CARD_PUSH || phase==DRAIN; }
int client_card_active(void) { return phase!=CARD_IDLE; }
int client_card_writing(void) {
#if PAYLOAD_SAP1
    if (phase==ACTIVATE || phase==CARD_PUSH) return 1;
#endif
    return phase==RECEIVE;
}

#if PAYLOAD_SAP1
static const char active_path[]="0:/SAPPLED.BIN";
static int boot_prefix(const char *name) {
    for (const char *p="SAPP"; *p; ++p)
        if (!*name || ff_wtoupper(client_codepoint(&name))!=(unsigned char)*p) return 0;
    return 1;
}
static int has_bin_suffix(const char *s) {
    unsigned n=0;
    while (s[n]) ++n;
    return n>=4 && s[n-4]=='.' && (s[n-3]|32)=='b' && (s[n-2]|32)=='i' && (s[n-1]|32)=='n';
}
static void make_park_path(unsigned n,char out[32]) {
    memcpy(out,"0:/PARK",7);
    char *p=out+7;
    if (n) {
        char tmp[10];
        unsigned k=0;
        do { tmp[k++]=(char)('0'+n%10); n/=10; } while (n);
        while (k) *p++=tmp[--k];
    }
    memcpy(p,".BIN",5);
}
static FRESULT park_file(const char *src,unsigned *seq,char dst[32]) {
    for (;;) {
        patch_control_point();
        if (whiteboard_cancelled()) return FR_DENIED;
        make_park_path(*seq,dst);
        FRESULT r=f_rename(src,dst);
        if (r==FR_OK) { ++(*seq); return FR_OK; }
        if (r!=FR_EXIST) return r;
        if (++(*seq)==0) return FR_EXIST;
    }
}
/* Find one SAPP-prefixed .bin root file other than the requested source.
 * Re-scans cleanly after each rename so FatFs never mutates an open DIR. */
static FRESULT next_stray(const char *source_name,char out[CLIENT_NAME_MAX+4],int *found) {
    DIR dir;
    FILINFO info;
    *found=0;
    FRESULT r=f_opendir(&dir,"0:/");
    if (r!=FR_OK) return r;
    while ((r=f_readdir(&dir,&info))==FR_OK && info.fname[0]) {
        patch_control_point();
        if (whiteboard_cancelled()) { r=FR_DENIED; break; }
        if ((info.fattrib&AM_DIR) || !boot_prefix(info.fname) || !has_bin_suffix(info.fname)) continue;
        if (same_name(info.fname,source_name)) continue;
        make_path(info.fname,out);
        *found=1;
        break;
    }
    FRESULT close=f_closedir(&dir);
    return r!=FR_OK ? r : close;
}

FRESULT client_card_activate(const char *name) {
    char source[CLIENT_NAME_MAX+4], stray[CLIENT_NAME_MAX+4];
    char dst[32], active_parked[32]="", last_parked[32]="";
    if (phase!=CARD_IDLE) return FR_LOCKED;
    if (!client_package_basename(name) || !has_bin_suffix(name)) return FR_INVALID_NAME;
    FRESULT r=client_card_path(name,source,0);
    if (r!=FR_OK) return r;
    FILINFO active_info;
    FRESULT ar=canonical("0:/",active_path+3,&active_info);
    if (ar==FR_OK && (active_info.fattrib&AM_DIR)) return FR_DENIED;
    if (ar!=FR_OK && ar!=FR_NO_FILE) return ar;

    unsigned park_seq=0;
    phase=ACTIVATE;
    for (;;) {
        int found=0;
        r=next_stray(source+3,stray,&found);
        if (r!=FR_OK || !found) break;
        r=park_file(stray,&park_seq,dst);
        if (r!=FR_OK) break;
        shell_out("ACTIVATE parked="); shell_out(stray+3);
        shell_out(" -> "); shell_out(dst+3); shell_out("\r\n");
        memcpy(last_parked,dst,sizeof last_parked);
        if (same_name(stray+3,active_path+3)) memcpy(active_parked,dst,sizeof active_parked);
    }
    if (r==FR_OK && !same_name(source+3,active_path+3))
        r=f_rename(source,active_path);
    if (r!=FR_OK && active_parked[0]) {
        FRESULT undo=f_rename(active_parked,active_path);
        if (undo!=FR_OK) {
            shell_out("ACTIVATE rollback_failed parked="); shell_out(active_parked+3);
            shell_out(" error="); shell_hex8(undo); shell_out("\r\n");
        }
    }
    phase=CARD_IDLE;
    if (r==FR_OK) {
        const char *parked=active_parked[0] ? active_parked+3 : last_parked[0] ? last_parked+3 : "none";
        shell_out("ACTIVE SAPPLED.BIN parked="); shell_out(parked); shell_out("\r\n");
    }
    return r;
}
#endif
static void card_close(void) {
    if (phase==LIST || phase==CARD_LIST) (void)f_closedir(&w.dir);
    if (phase==RECEIVE || phase==CARD_PUSH) cdc_rx_end();
    if (w.opened) { (void)f_close(&w.file); w.opened=0; }
#if PERF_FL0
    if (perf_verify.status==1) perf_finish(3,w.update.position);
#endif
    phase=CARD_IDLE;
}
void client_card_cancel(void) {
    /* Transport teardown retires everything still owned by the old session. */
    if (phase==CARD_IDLE) return;
    int draining=phase==DRAIN;
    card_close();
    if (!draining) whiteboard_end(WB_CANCELLED,PATCH_CANCELLED);
}
static void cancel_request(void) {
    int drain=client_card_raw_owned();
    client_card_cancel();
    if (drain) phase=DRAIN;
    shell_out("CANCELLED\r\n");
}
void client_card_tick(unsigned us) {
    if (phase==RECEIVE || phase==CARD_PUSH || phase==CARD_PULL)
        w.age=us>UINT32_MAX-w.age ? UINT32_MAX : w.age+us;
}
static void error(const char *reason, unsigned drain, int detail) {
    if (whiteboard_cancelled()) { cancel_request(); return; }
    card_close();
    whiteboard_end(WB_ERROR,detail);
    if (drain) phase=DRAIN;
    shell_out("ERR "); shell_out(reason); shell_out("\r\n");
}
void client_card_list(void) {
    whiteboard_begin(0x12,cdc_generation());
    if (f_opendir(&w.dir,"0:/")!=FR_OK) { error("card",0,PATCH_IO); return; }
    phase=LIST;
}
/* Only the framed list inspects file contents. FatFs can return "?" when
 * an exFAT name cannot be represented in FILINFO's UTF-8 name buffer. */
static const char *list_kind(void) {
    /* A directory LFN may start with spaces. Keep them in the opened path. */
    const char *name=w.info.fname;
    while (*name==' ') ++name;
    if (!client_package_basename(name)) return "unknown";
    _Static_assert(sizeof w.info.fname+3<=sizeof w.path,"root listing path capacity");
    make_path(w.info.fname,w.path);
    if (f_open(&w.file,w.path,FA_READ)!=FR_OK) return NULL;
    uint8_t head[32];
    UINT got;
    FRESULT read=f_read(&w.file,head,sizeof head,&got);
    FRESULT close=f_close(&w.file);
    if (read!=FR_OK || close!=FR_OK || got!=(w.info.fsize<sizeof head ? w.info.fsize : sizeof head)) return NULL;
    if (got>=8 && !memcmp(head,PATCH_MAGIC,8)) {
        const char *ext=client_patch_extension(w.info.fname);
        return ext ? ext : "zplugin";
    }
    if (got>=8 && !memcmp(head,"\x42\x06\x01\xf5\x7f\x69\x30\x8e",8)) return "image";
    return "data";
}
/* File and RAM offsets have the same alignment. FatFs can therefore pass a
 * whole sector range directly to diskio, even for a non-aligned member.
 * Two 32 KiB LRU slots keep alternating table/literal streams resident inside
 * the existing 64 KiB .card_read budget without single-window thrashing. */
enum { FILE_WINDOW = 32768, FILE_SLOTS = 2, FILE_SLICE = 16384 };
static _Alignas(4096) uint8_t file_window[FILE_SLOTS][FILE_WINDOW] __attribute__((section(".card_read")));
static struct { FIL *file; uint64_t base; unsigned size; } window_slot[FILE_SLOTS];
static unsigned window_mru, consumed;
static int reading_file;
static uint8_t edge[16]; /* A CRC or package trailer can straddle the window. */

void client_card_read_reset(void) {
    window_slot[0].file=window_slot[1].file=NULL;
    window_mru=0;
    consumed=0;
}

int client_card_file_io(void) { return reading_file; }

static int window_find(FIL *f,uint64_t at) {
    for (unsigned s=0;s<FILE_SLOTS;++s) {
        if (window_slot[s].file==f && at>=window_slot[s].base &&
            at-window_slot[s].base<window_slot[s].size) return (int)s;
    }
    return -1;
}

/* Advance a sequential stream in its own slot so a 32 KiB boundary crossing
 * does not evict the companion stream (e.g. table vs literal in .zplugin). */
static unsigned window_victim(const FIL *f,uint64_t at) {
    uint64_t base=at-at%FILE_WINDOW;
    for (unsigned s=0;s<FILE_SLOTS;++s) {
        if (window_slot[s].file && (!f || window_slot[s].file==f) &&
            window_slot[s].base+FILE_WINDOW==base) return s;
    }
    for (unsigned s=0;s<FILE_SLOTS;++s) {
        if (!window_slot[s].file) return s;
    }
    return window_mru^1u;
}

static int fill_window(unsigned slot,FIL *f,uint64_t at) {
    window_slot[slot].file=NULL; /* A partial read must never become a hit. */
    uint64_t base=at-at%FILE_WINDOW;
    uint64_t left=f_size(f)-base;
    unsigned size=left<FILE_WINDOW ? (unsigned)left : FILE_WINDOW;
    for (unsigned done=0;done<size;) {
        unsigned take=size-done;
        if (take>FILE_SLICE) take=FILE_SLICE;
        patch_control_point();
        if (whiteboard_cancelled()) return 1;
        reading_file=1;
        UINT got=0;
        FRESULT r=FR_OK;
        /* A waiting NVMe command can call the observer inside f_read. */
        uint32_t begin=verify_start(), control=verify_control_ticks();
        if (!done && f_tell(f)!=base) r=f_lseek(f,base);
        if (r==FR_OK) r=f_read(f,file_window[slot]+done,take,&got);
        verify_elapsed(PF_READ,begin,verify_control_ticks()-control);
        reading_file=0;
        if (r!=FR_OK || got!=take || whiteboard_cancelled()) return 1;
        done+=take;
    }
    window_slot[slot].file=f;
    window_slot[slot].base=base;
    window_slot[slot].size=size;
    window_mru=slot;
    consumed=0;
    return 0;
}

int client_card_read_at(void *ctx,uint64_t at,void *dst,unsigned n) {
    FIL *f=ctx;
    uint8_t *out=dst;
    if (whiteboard_cancelled() || at>f_size(f) || n>f_size(f)-at) return 1;
    /* Large 4 KiB-aligned whole-sector reads (e.g. 128 KiB EG units, FF_SCAN
     * into nor_upload_buffer, or batched LI reads) DMA directly into dst
     * without double-copying through file_window. */
    if (n>=FILE_WINDOW && !((uintptr_t)out & (BLK_PAGE-1u)) && !(at & (BLK_SECTOR-1u)) &&
        ((uintptr_t)out+n <= (uintptr_t)file_window || (uintptr_t)out >= (uintptr_t)file_window+sizeof file_window)) {
        unsigned bulk=n & ~(BLK_PAGE-1u);
        patch_control_point();
        if (whiteboard_cancelled()) return 1;
        reading_file=1;
        UINT got=0;
        uint32_t begin=verify_start(), control=verify_control_ticks();
        FRESULT r=f_tell(f)!=at ? f_lseek(f,at) : FR_OK;
        if (r==FR_OK) r=f_read(f,out,bulk,&got);
        verify_elapsed(PF_READ,begin,verify_control_ticks()-control);
        reading_file=0;
        if (r!=FR_OK || got!=bulk || whiteboard_cancelled()) return 1;
        out+=bulk; at+=bulk; n-=bulk;
    }
    while (n) {
        int found=window_find(f,at);
        unsigned slot;
        if (found>=0) {
            slot=(unsigned)found;
            window_mru=slot;
        } else {
            slot=window_victim(f,at);
            if (fill_window(slot,f,at)) return 1;
        }
        unsigned off=(unsigned)(at-window_slot[slot].base), take=window_slot[slot].size-off;
        /* Package steps consume at most one slice in place and already return
         * to the worker's observer turn. Small copying readers yield here. */
        if (out==file_window[slot]+off && n<=take) return 0;
        if (consumed==FILE_SLICE) {
            patch_control_point();
            if (whiteboard_cancelled()) return 1;
            consumed=0;
        }
        if (take>FILE_SLICE-consumed) take=FILE_SLICE-consumed;
        if (take>n) take=n;
        uint32_t begin=verify_start();
        memcpy(out,file_window[slot]+off,take);
        verify_elapsed(PF_COPY,begin,0);
        out+=take; at+=take; n-=take; consumed+=take;
    }
    return 0;
}

/* Most package CRCs run in place. Use the small separate buffer only when
 * fewer than 16 bytes remain and the parser could read a split trailer. */
uint8_t *client_card_scan_buffer(uint64_t at,unsigned *capacity) {
    unsigned off=(unsigned)(at%FILE_WINDOW), left=FILE_WINDOW-off;
    if (left<sizeof edge) { *capacity=sizeof edge; return edge; }
    *capacity=left<FILE_SLICE ? left : FILE_SLICE;
    for (unsigned s=0;s<FILE_SLOTS;++s) {
        if (window_slot[s].file && at>=window_slot[s].base &&
            at-window_slot[s].base<window_slot[s].size)
            return file_window[s]+off;
    }
    return file_window[window_victim(NULL,at)]+off;
}

int client_card_rx_acquire(FIL *file,uint8_t *stage,unsigned *used,unsigned left,
                           struct card_rx_chunk *out) {
    unsigned want=left>CDC_STREAM_CHUNK ? CDC_STREAM_CHUNK : left;
    *out=(struct card_rx_chunk){0};
    if (!want) return 1;
    if (file && want==CDC_STREAM_CHUNK && !*used &&
        !(f_tell(file)&(BLK_PAGE-1u)) && cdc_rx_lend(&out->lease)) {
        out->data=out->lease.data;
        out->length=want;
        out->lent=1;
        return 1;
    }
    unsigned got=cdc_read_block(stage+*used,want-*used);
    out->copied=got;
    *used+=got;
    if (*used<want) return 0;
    out->data=stage;
    out->length=want;
    return 1;
}

FRESULT client_card_rx_write(FIL *file,const struct card_rx_chunk *chunk,UINT *written) {
    UINT n=0;
    FRESULT r=chunk->length ? f_write(file,chunk->data,chunk->length,&n) : FR_OK;
    if (chunk->lent) {
        /* Failures quarantine first. Only explicit all-queue retirement may
         * release them; an uncertain timeout cannot recycle DMA. */
        if (r!=FR_OK || n!=chunk->length) (void)cdc_rx_release(&chunk->lease,0);
        unsigned retired=blk_dma_retired();
        (void)cdc_rx_release(&chunk->lease,retired);
        if (!retired && r==FR_OK) r=FR_DISK_ERR;
    }
    if (written) *written=n;
    return r;
}

void client_card_upload(const char *name,uint32_t size,const uint8_t sha[32]) {
    whiteboard_begin(0x13,cdc_generation());
    whiteboard_writer()->job.activity=WB_TRANSFER;
    memset(&w,0,sizeof w);
    make_path(name,w.path);
    memcpy(w.sha,sha,sizeof w.sha);
    sha256_init(&w.sha_ctx);
    w.size=size;
    phase=RECEIVE;
    whiteboard_writer()->job.step_total=w.size;
    FRESULT r=f_stat(w.path,&w.info);
    if (r==FR_OK) {
        if (canonical("0:/",w.path+3,&w.info)!=FR_OK || (w.info.fattrib&AM_DIR)) {
            error("name_conflict",0,PATCH_STATE); return;
        }
        make_path(w.info.fname,w.path);
    } else if (r!=FR_NO_FILE) { error("card",0,PATCH_IO); return; }
    FRESULT or=f_open(&w.file,w.path,FA_CREATE_ALWAYS|FA_WRITE);
    if (or!=FR_OK) {
        error(or==FR_DENIED ? "name_conflict" : "card",0,or==FR_DENIED ? PATCH_STATE : PATCH_IO);
        return;
    }
    w.opened=1;
    client_card_read_reset();
    cdc_rx_begin(w.size);
#if PAYLOAD_SAP1
    w.armed=1;
#endif
}
#if defined(PAYLOAD_MODEL_ZR) || defined(PAYLOAD_MODEL_Z8) || defined(PAYLOAD_MODEL_Z6III) || defined(PAYLOAD_MODEL_ZF) || defined(PAYLOAD_MODEL_Z5II) || defined(PAYLOAD_MODEL_Z9) || defined(PAYLOAD_MODEL_Z50II)
static void print_size(unsigned n) {
    char s[11], *p=s+sizeof s-1;
    *p=0;
    do { *--p=(char)('0'+n%10); n/=10; } while (n);
    shell_out(p);
}
void client_card_verify_package(const char *name) {
    whiteboard_begin(SAP1_OP_FLASH,cdc_generation());
    whiteboard_writer()->job.activity=WB_VERIFY;
    memset(&w,0,sizeof w);
    make_path(name,w.path);
    phase=PACKAGE_OPEN;
}
static void print_crc16(uint16_t crc) {
    char hex[5];
    for (int i=3;i>=0;--i) { hex[i]="0123456789abcdef"[crc&15u]; crc>>=4; }
    hex[4]=0; shell_out(hex);
}
static void package_report(void) {
    static const char *const roles[UPDATE_ROLES]={"VR","TOUCH","LI","EX","EG","GPS"};
    const struct update_plan *p=&w.update;
    while (w.used<UPDATE_ROLES) {
        unsigned role=w.used++;
        const struct update_member *m=&p->member[role];
        if (!m->name[0]) continue;
        shell_out("PLAN "); shell_out(roles[role]); shell_out(" "); shell_out(m->name);
        shell_out(" file_offset="); print_size(p->origin+m->offset);
        shell_out(" bytes="); print_size(m->bytes);
        shell_out(" crc16="); print_crc16(m->crc); shell_out("\r\n");
        return;
    }
#if PERF_FL0
    if (w.used==UPDATE_ROLES) {
        ++w.used;
        shell_out("PERF FL0 hz="); print_size(perf_verify.tick_hz);
        shell_out(" elapsed="); print_size(perf_verify.elapsed);
        shell_out(" card="); print_size(perf_verify.ticks[PF_READ]);
        shell_out(" control="); print_size(perf_verify.ticks[PF_META]);
        shell_out(" crc16="); print_size(perf_verify.ticks[PF_CRC]);
        shell_out(" copy="); print_size(perf_verify.ticks[PF_COPY]);
        shell_out(" usb_inclusive="); print_size(perf_verify.ticks[PF_USB]);
        shell_out(" reads="); print_size(perf_verify.calls[PF_READ]);
        shell_out(" controls="); print_size(perf_verify.calls[PF_META]);
        shell_out(" crcs="); print_size(perf_verify.calls[PF_CRC]);
        shell_out(" copies="); print_size(perf_verify.calls[PF_COPY]);
        shell_out(" flags="); print_size(perf_verify.flags); shell_out("\r\n");
        return;
    }
#endif
    shell_out("DONE FLASH VERIFY members="); print_size(p->count);
    shell_out(" aggregate_crc16="); print_crc16(p->aggregate);
    shell_out(" stock_digest=unchecked eligibility=unchecked\r\n");
    phase=CARD_IDLE; whiteboard_end(WB_SUCCESS,0);
}
static void package_step(void) {
    if (phase==PACKAGE_REPORT) { package_report(); return; }
    struct update_plan *p=&w.update;
    enum update_result result;
    if (phase==PACKAGE_OPEN) {
        FRESULT open_r=f_open(&w.file,w.path,FA_READ);
        if (open_r!=FR_OK) {
            if (whiteboard_cancelled()) { cancel_request(); return; }
            card_close(); whiteboard_end(WB_ERROR,PATCH_IO);
            shell_out("ERR package_open fr="); shell_hex8(open_r); shell_out("\r\n");
            return;
        }
        w.opened=1;
        client_card_read_reset();
#if PERF_FL0
        perf_begin(PERF_VERIFY_MODE,(unsigned)f_size(&w.file));
#endif
    }
    struct patch_reader file={&w.file,client_card_read_at,f_size(&w.file)};
    if (phase==PACKAGE_OPEN) {
#ifdef PAYLOAD_MODEL_ZR
        result=update_plan_open(p,&file,UPDATE_ZR);
#elif defined(PAYLOAD_MODEL_Z8)
        result=update_plan_open(p,&file,UPDATE_Z8);
#elif defined(PAYLOAD_MODEL_ZF)
        result=update_plan_open(p,&file,UPDATE_ZF);
#elif defined(PAYLOAD_MODEL_Z5II)
        result=update_plan_open(p,&file,UPDATE_Z5II);
#elif defined(PAYLOAD_MODEL_Z9)
        result=update_plan_open(p,&file,UPDATE_Z9);
#elif defined(PAYLOAD_MODEL_Z50II)
        result=update_plan_open(p,&file,UPDATE_Z50II);
#else
        result=update_plan_open(p,&file,UPDATE_Z6III);
#endif
        phase=PACKAGE_CHECK;
        whiteboard_writer()->job.step_total=p->body_bytes;
    } else {
        unsigned cap;
        uint8_t *buf=client_card_scan_buffer((uint64_t)p->origin+p->position,&cap);
        result=update_plan_step(p,&file,buf,cap);
    }
    whiteboard_writer()->job.step_done=p->position;
    if (whiteboard_cancelled()) { cancel_request(); return; }
    if (result==UPDATE_MORE) return;
    FRESULT close=f_close(&w.file); w.opened=0;
#if PERF_FL0
    perf_finish(result==UPDATE_DONE && close==FR_OK ? 2 : 3,p->position);
#endif
    if (result==UPDATE_DONE && close==FR_OK) { phase=PACKAGE_REPORT; return; }
    phase=CARD_IDLE;
    if (close!=FR_OK && result==UPDATE_DONE) result=UPDATE_IO;
    static const char *const reasons[]={"","","io","directory","component","padding","member_crc16","aggregate_crc16"};
    shell_out("ERR flash_verify "); shell_out(reasons[result]);
    if (result==UPDATE_MEMBER_CRC) { shell_out(" "); shell_out(p->member[p->order[p->index]].name); }
    shell_out("\r\n");
    whiteboard_end(WB_ERROR,result==UPDATE_IO ? PATCH_IO :
                   result==UPDATE_MEMBER_CRC || result==UPDATE_AGGREGATE_CRC ? PATCH_FILE_HASH : PATCH_FORMAT);
}
#endif
#if PAYLOAD_SAP1
int client_card_stream(struct sap1_stream *d) {
    if (!w.armed) return 0;
    *d=(struct sap1_stream){.bytes=w.size,.requested=w.size,
        .dir=w.stream_dir ? w.stream_dir : SAP1_DIR_H2D,.format=SAP1_FMT_RAW};
    return 1;
}
void client_card_stream_end(struct sap1_end *e) {
    e->bytes=w.wire; e->extent=w.received;
    e->end=(w.wire==w.size && !w.excess) ? SAP1_END_FULL : 0;
    e->crc=w.crc^UINT32_MAX;
    e->sha=w.sha; e->name=w.path+3;
}
#if !PAYLOAD_DEV_EXTRACT
static uint32_t card_chunk_crc(uint32_t crc,const void *data,unsigned n) {
    uint64_t win=icache_window_open();
    crc=crc32_update(crc,data,n);
    icache_window_close(win);
    return crc;
}
static void print_u64(uint64_t n) {
    char num[21], *p=num+sizeof num-1; *p=0;
    do { *--p=(char)('0'+n%10u); n/=10u; } while (n);
    shell_out(p);
}
void client_card_raw_list(void) {
    whiteboard_begin(SAP1_OP_CARD_LIST,cdc_generation());
    memset(&w,0,sizeof w);
    FRESULT r=f_opendir(&w.dir,"0:/");
    if (r!=FR_OK) { error("opendir",0,(int)r); return; }
    phase=CARD_LIST;
}
void client_card_read_file(const char *name) {
    whiteboard_begin(SAP1_OP_CARD_READ,cdc_generation());
    memset(&w,0,sizeof w);
    make_path(name,w.path);
    FRESULT r=f_open(&w.file,w.path,FA_READ);
    if (r!=FR_OK) { error("open",0,(int)r); return; }
    w.opened=1;
    client_card_read_reset();
    phase=CARD_READ;
}
void client_card_pull(const char *name) {
    whiteboard_begin(SAP1_OP_CARD_PULL,cdc_generation());
    whiteboard_writer()->job.activity=WB_TRANSFER;
    memset(&w,0,sizeof w);
    make_path(name,w.path);
    FRESULT r=f_open(&w.file,w.path,FA_READ);
    if (r!=FR_OK) { error("open",0,(int)r); return; }
    uint64_t fsz=f_size(&w.file);
    if (fsz>SHELL_XFER_MAX) { (void)f_close(&w.file); error("file-too-large",0,103); return; }
    w.opened=1; w.size=(unsigned)fsz; w.crc=UINT32_MAX;
    w.armed=1; w.stream_dir=SAP1_DIR_D2H;
    whiteboard_writer()->job.step_total=w.size;
    phase=CARD_PULL;
}
void client_card_push(const char *name,uint32_t size) {
    whiteboard_begin(SAP1_OP_CARD_PUSH,cdc_generation());
    whiteboard_writer()->job.activity=WB_TRANSFER;
    memset(&w,0,sizeof w);
    make_path(name,w.path);
    w.size=size; w.crc=UINT32_MAX; w.stream_dir=SAP1_DIR_H2D;
    whiteboard_writer()->job.step_total=w.size;
    FRESULT r=f_stat(w.path,&w.info);
    if (r!=FR_OK && r!=FR_NO_FILE) { error("stat",0,(int)r); return; }
    if (r==FR_OK && (w.info.fattrib&AM_DIR)) { error("directory",0,FR_DENIED); return; }
    if (r==FR_OK && w.info.fsize>SHELL_XFER_MAX) { error("existing-too-large",0,103); return; }
    phase=CARD_PUSH;
    r=f_open(&w.file,w.path,FA_CREATE_ALWAYS|FA_WRITE);
    if (r!=FR_OK) { phase=CARD_IDLE; error("open",0,(int)r); return; }
    w.opened=1;
    client_card_read_reset();
    cdc_rx_begin(w.size);
    w.armed=1;
}
void client_card_hash(const char *name) {
    whiteboard_begin(SAP1_OP_CARD_HASH,cdc_generation());
    whiteboard_writer()->job.activity=WB_TRANSFER;
    memset(&w,0,sizeof w);
    make_path(name,w.path);
    FRESULT r=f_open(&w.file,w.path,FA_READ);
    if (r!=FR_OK) { error("open",0,(int)r); return; }
    uint64_t fsz=f_size(&w.file);
    if (fsz>SHELL_XFER_MAX) { (void)f_close(&w.file); error("file-too-large",0,103); return; }
    w.opened=1; w.size=(unsigned)fsz; w.crc=UINT32_MAX;
    whiteboard_writer()->job.step_total=w.size;
    client_card_read_reset();
    phase=CARD_HASH;
}
#endif
#endif
void client_card_step(void) {
    uint8_t c;
    if (phase!=DRAIN && whiteboard_cancelled()) { cancel_request(); return; }
#if defined(PAYLOAD_MODEL_ZR) || defined(PAYLOAD_MODEL_Z8) || defined(PAYLOAD_MODEL_Z6III) || defined(PAYLOAD_MODEL_ZF) || defined(PAYLOAD_MODEL_Z5II) || defined(PAYLOAD_MODEL_Z9) || defined(PAYLOAD_MODEL_Z50II)
    if (phase>=PACKAGE_OPEN && phase<=PACKAGE_REPORT) {
        patch_control_point();
        if (!cdc_connected() || cdc_generation()!=whiteboard_get()->origin_gen) { client_card_cancel(); return; }
        if (whiteboard_cancelled()) { cancel_request(); return; }
        package_step(); return;
    }
#endif
#if PAYLOAD_SAP1
    if (phase==DRAIN && sap1_link()) { sap1_fault(); return; }
#endif
    if (phase==DRAIN) { for (unsigned i=0;i<128 && cdc_read(&c);++i) {} return; }
    if (phase==LIST) {
        patch_control_point();
        if (f_readdir(&w.dir,&w.info)!=FR_OK) { error("card",0,PATCH_IO); return; }
        if (!w.info.fname[0]) { card_close(); whiteboard_end(WB_SUCCESS,0); shell_out("DONE LIST\r\n"); return; }
        unsigned framed=sap1_request()!=0;
        if (!(w.info.fattrib&AM_DIR) && (framed || client_basename(w.info.fname))) {
            const char *kind=framed ? list_kind() : NULL;
            if (framed && !kind) { error("card",0,PATCH_IO); return; }
            shell_out("FILE name=\""); shell_out(w.info.fname); shell_out("\" bytes=");
            /* exFAT root entries may exceed 4 GiB. */
            char num[21], *p=num+sizeof num-1; uint64_t n=w.info.fsize; *p=0;
            do { *--p=(char)('0'+n%10); n/=10; } while(n);
            shell_out(p);
            if (kind) { shell_out(" kind="); shell_out(kind); }
            shell_out("\r\n");
        }
#if PAYLOAD_SAP1 && !PAYLOAD_DEV_EXTRACT
    } else if (phase==CARD_LIST) {
        patch_control_point();
        FRESULT r=f_readdir(&w.dir,&w.info);
        if (r!=FR_OK) { error("readdir",0,(int)r); return; }
        if (!w.info.fname[0]) { card_close(); whiteboard_end(WB_SUCCESS,0); return; }
        shell_out((w.info.fattrib&AM_DIR) ? "d " : "- ");
        print_u64(w.info.fsize);
        shell_out(" ");
        for (const unsigned char *p=(const unsigned char *)w.info.fname; *p; ++p)
            sap1_putc(*p<32 || *p==127 ? '?' : (char)*p);
        shell_out("\r\n");
    } else if (phase==CARD_READ) {
        patch_control_point();
        if (!cdc_connected() || cdc_generation()!=whiteboard_get()->origin_gen) { client_card_cancel(); return; }
        uint64_t total=f_size(&w.file);
        if (w.read_pos>=total) {
            FRESULT close=f_close(&w.file); w.opened=0; phase=CARD_IDLE;
            if (close!=FR_OK) { error("close",0,(int)close); return; }
            shell_out("\r\n"); whiteboard_end(WB_SUCCESS,0); return;
        }
        uint64_t rem=total-w.read_pos;
        unsigned want=rem>512u ? 512u : (unsigned)rem;
        uint8_t buf[512];
        if (client_card_read_at(&w.file,w.read_pos,buf,want)) { error("read file",0,FR_DISK_ERR); return; }
        for (unsigned i=0;i<want;++i) sap1_putc((char)buf[i]);
        w.read_pos+=want;
    } else if (phase==CARD_HASH) {
        patch_control_point();
        if (!cdc_connected() || cdc_generation()!=whiteboard_get()->origin_gen) { client_card_cancel(); return; }
        if (w.received==w.size) {
            FRESULT close=f_close(&w.file); w.opened=0; phase=CARD_IDLE;
            if (close!=FR_OK) { error("close",0,(int)close); return; }
            whiteboard_end(WB_SUCCESS,0); return;
        }
        unsigned want=w.size-w.received;
        if (want>FILE_WINDOW) want=FILE_WINDOW;
        UINT got=0;
        FRESULT r=f_read(&w.file,file_window[0],want,&got);
        if (!cdc_connected() || cdc_generation()!=whiteboard_get()->origin_gen) { client_card_cancel(); return; }
        if (r!=FR_OK || got!=want) { error("read",0,r ? (int)r : 102); return; }
        w.crc=card_chunk_crc(w.crc,file_window[0],got);
        w.received+=got; whiteboard_writer()->job.step_done=w.received;
    } else if (phase==CARD_PULL) {
        if (w.age>=SHELL_XFER_IDLE_US) { card_close(); whiteboard_end(WB_ERROR,105); sap1_fault(); return; }
        if (!cdc_connected() || cdc_generation()!=whiteboard_get()->origin_gen) { client_card_cancel(); return; }
        if (w.received==w.size) {
            if (!cdc_tx_idle()) return;
            FRESULT close=f_close(&w.file); w.opened=0; phase=CARD_IDLE;
            if (close!=FR_OK) { whiteboard_end(WB_ERROR,(int)close); return; }
            whiteboard_end(WB_SUCCESS,0); return;
        }
        uint8_t *buf=cdc_tx_reserve();
        if (!buf) return;
        unsigned want=w.size-w.received;
        if (want>CDC_STREAM_CHUNK) want=CDC_STREAM_CHUNK;
        UINT got=0;
        FRESULT r=f_read(&w.file,buf,want,&got);
        if (!cdc_connected() || cdc_generation()!=whiteboard_get()->origin_gen) { client_card_cancel(); return; }
        if (r!=FR_OK || got!=want) { card_close(); whiteboard_end(WB_ERROR,r ? (int)r : 102); return; }
        w.crc=card_chunk_crc(w.crc,buf,got);
        cdc_tx_commit(got);
        w.received+=got; w.wire+=got; whiteboard_writer()->job.step_done=w.received;
        w.age=0;
    } else if (w.age>=SHELL_XFER_IDLE_US && phase==CARD_PUSH) {
        error("idle-timeout",1,105);
    } else if (phase==CARD_PUSH) {
        unsigned left=w.size-w.received;
        struct card_rx_chunk chunk;
        int ready=client_card_rx_acquire(&w.file,file_window[0],&w.used,left,&chunk);
        if (chunk.copied || ready) w.age=0;
        if (!ready) return;
        if (chunk.length) {
            w.crc=card_chunk_crc(w.crc,chunk.data,chunk.length);
            if (!cdc_connected() || cdc_generation()!=whiteboard_get()->origin_gen) {
                if (chunk.lent) (void)cdc_rx_release(&chunk.lease,blk_dma_retired());
                client_card_cancel(); return;
            }
            UINT written=0;
            w.wire+=chunk.length;
            FRESULT r=client_card_rx_write(&w.file,&chunk,&written);
            w.used=0;
            if (r!=FR_OK || written!=chunk.length) {
                error("write",chunk.length!=left || cdc_read(&c),r ? (int)r : PATCH_IO); return;
            }
            w.received+=chunk.length; whiteboard_writer()->job.step_done=w.received;
            w.age=0;
        }
        if (!cdc_connected() || cdc_generation()!=whiteboard_get()->origin_gen) {
            client_card_cancel(); return;
        }
        if (w.received==w.size) {
            if (cdc_read(&c)) { w.excess=1; error("excess-data",1,101); return; }
            cdc_rx_end();
            FRESULT r=f_sync(&w.file), close=f_close(&w.file);
            w.opened=0;
            if (r!=FR_OK || close!=FR_OK) { phase=CARD_IDLE; whiteboard_end(WB_ERROR,r ? (int)r : (int)close); return; }
            phase=CARD_IDLE; whiteboard_end(WB_SUCCESS,0);
        }
#endif
    } else if (w.age>=SHELL_XFER_IDLE_US && phase==RECEIVE) {
        error("upload_timeout",1,PATCH_IO);
    } else if (phase==RECEIVE) {
        unsigned left=w.size-w.received;
        struct card_rx_chunk chunk;
        int ready=client_card_rx_acquire(&w.file,file_window[0],&w.used,left,&chunk);
        if (chunk.copied || ready) w.age=0;
        if (!ready) return;
        if (chunk.length) {
            sha256_update(&w.sha_ctx,chunk.data,chunk.length);
            if (!cdc_connected() || cdc_generation()!=whiteboard_get()->origin_gen) {
                if (chunk.lent) (void)cdc_rx_release(&chunk.lease,blk_dma_retired());
                client_card_cancel(); return;
            }
            UINT written=0;
#if PAYLOAD_SAP1
            w.wire+=chunk.length;
#endif
            FRESULT r=client_card_rx_write(&w.file,&chunk,&written);
            w.used=0;
            if (r!=FR_OK || written!=chunk.length) {
                error("card",!sap1_link() || chunk.length!=left || cdc_read(&c),PATCH_IO); return;
            }
            w.received+=chunk.length; whiteboard_writer()->job.step_done=w.received;
            w.age=0;
        }
        if (!cdc_connected() || cdc_generation()!=whiteboard_get()->origin_gen) {
            client_card_cancel(); return;
        }
        if (w.received==w.size) {
            if (cdc_read(&c)) { error("excess_input",1,PATCH_IO); return; }
            cdc_rx_end();
            FRESULT r=f_sync(&w.file), close=f_close(&w.file);
            w.opened=0;
            if (r!=FR_OK || close!=FR_OK) { error("card",0,PATCH_IO); return; }
            uint8_t hash[32];
            sha256_final(&w.sha_ctx,hash);
            if (memcmp(hash,w.sha,32)) { error("upload_integrity",0,PATCH_FILE_HASH); return; }
            phase=CARD_IDLE; whiteboard_end(WB_SUCCESS,0);
        }
    }
}
