/* Product dispatcher, FatFs and diskio. The model presents a partition image
 * at absolute LBA 2048. CDC and patch targets are offline fixtures. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shell.h"
#include "whiteboard.h"
#include "client_card.h"
#include "ff.h"
#include "nvme_c.h"
#include "crc32.h"
#include "nor.h"
#include "sappatch.h"
#include "patch_job.h"
#ifdef PAYLOAD_MILESTONE_N
#include "nand_history.h"
#include "nf_init.h"
#endif
#include "usb/cdc.h"
static FATFS fs;
static FILE *image;
static unsigned generation, connected;
enum { PARTITION_LBA = 2048 };
static uint8_t mbr[NVME_SECTOR];
static u64 sectors;
static uint8_t rx[262144];
static unsigned rd,available,out_at;
static char output[262144];
static _Alignas(4096) uint8_t rx_dma[CDC_STREAM_CHUNK];
#if PAYLOAD_SAP1
static _Alignas(4096) uint8_t tx_dma[CDC_STREAM_CHUNK];
#endif
static unsigned rx_lease_held;
unsigned card_reads,card_writes,target_reads,content_opens,publish_calls,fail_publish,fail_verify,fail_open_write,blackhole;
unsigned rx_leases,rx_lease_releases,max_write_sectors,fixture_no_lease;
unsigned cancel_during_file_read, sectors_after_cancel;
int probe_ready;
unsigned identity_fixture, identity_reads, readiness_queries;
int nvme_is_ready(void) { ++readiness_queries; return image != NULL; }
int nvme_dma_retired(void) { return image != NULL; }
unsigned nand_storage_blocked(void) { return 0; }
void perf_init(void) {}
void shell_storage_poll(void) {}
u64 blk_sector_count(void) { return PARTITION_LBA + sectors; }
int blk_read(u64 lba, u32 count, void *buffer) {
    if (!count || count>NVME_MAX_SECTORS || ((uintptr_t)buffer & (NVME_PAGE-1u))) abort();
    ++card_reads;
    if (cancel_during_file_read && lba>=fs.database && client_card_file_io()) {
        if (cancel_during_file_read==1) {
            if (!whiteboard_cancel(whiteboard_get()->job.job_serial)) abort();
            cancel_during_file_read=2;
        }
        sectors_after_cancel+=count;
    }
    if (lba < PARTITION_LBA) {
        unsigned prefix = PARTITION_LBA - (unsigned)lba;
        if (prefix > count) prefix = count;
        memset(buffer, 0, prefix * NVME_SECTOR);
        if (lba == 0) memcpy(buffer, mbr, sizeof mbr);
        buffer = (uint8_t *)buffer + prefix * NVME_SECTOR;
        lba += prefix;
        count -= prefix;
        if (!count) return 0;
    }
    return fseeko(image, (off_t)(lba - PARTITION_LBA) * NVME_SECTOR, SEEK_SET) ||
           fread(buffer,NVME_SECTOR,count,image) != count;
}
int blk_write(u64 lba, u32 count, const void *buffer) {
    /* Fail the test on any change outside the partition, including the MBR. */
    if (!count || count>NVME_MAX_SECTORS || ((uintptr_t)buffer & (NVME_PAGE-1u))) abort();
    if (lba < PARTITION_LBA || lba + count > blk_sector_count()) abort();
    ++card_writes;
    if (count > max_write_sectors) max_write_sectors = count;
    return fseeko(image,(off_t)(lba - PARTITION_LBA) * NVME_SECTOR,SEEK_SET) ||
           fwrite(buffer,NVME_SECTOR,count,image) != count;
}
int blk_sync(void) { return fflush(image); }
/* Fixture provisioning is the only non-shell writer. Production FatFs calls
 * still pass through the real diskio permission and transfer geometry. */
static int provision;
int __real_shell_storage_writes_allowed(void);
int __wrap_shell_storage_writes_allowed(void) {
    return provision || __real_shell_storage_writes_allowed();
}
FRESULT __real_f_open(FIL *,const TCHAR *,BYTE);
unsigned head_reads, head_max, fail_head_read;
FRESULT __real_f_read(FIL *,void *,UINT,UINT *);
FRESULT __wrap_f_read(FIL *f,void *p,UINT bytes,UINT *got) {
    ++head_reads;
    if (bytes>head_max) head_max=bytes;
    if (fail_head_read && bytes==32) { fail_head_read=0; return FR_DISK_ERR; }
    return __real_f_read(f,p,bytes,got);
}
FRESULT __wrap_f_open(FIL *f,const TCHAR *p,BYTE mode) {
    ++content_opens;
    if (fail_open_write && !provision && (mode & FA_WRITE)) return FR_DISK_ERR;
    if (fail_verify && mode==FA_READ && !strcmp(p,"0:/SAPPSTG/INCOMING.TMP")) return FR_DISK_ERR;
    return __real_f_open(f,p,mode);
}
FRESULT __real_f_rename(const TCHAR *,const TCHAR *);
/* Bit 0 injects failure on this rename, bit 1 on the next, etc. */
unsigned rename_faults;
FRESULT __wrap_f_rename(const TCHAR *a,const TCHAR *b) {
    ++publish_calls;
    unsigned fail=rename_faults&1;
    rename_faults>>=1;
    return fail_publish || fail ? FR_DISK_ERR : __real_f_rename(a,b);
}
static struct patch_region fake_eg;
static uint8_t full_eg[NOR_UNIT];
const struct patch_region *__real_patch_find_region(uint32_t,uint32_t);
#ifdef PAYLOAD_MILESTONE_N
volatile struct nf_diagnostics nf_diag;
static uint8_t *history[HISTORY_END-HISTORY_FIRST];
static uint64_t sequence;
unsigned cut_usb, mutations;
#if PAYLOAD_FLASH_SCRATCH_TRIAL
#include "client_flash_trial.h"
static uint8_t scratch[NOR_UNIT];
static uint8_t logical_page[2048];
unsigned trial_mapped, trial_writes, trial_erases, trial_programs, trial_read_faults;
void fixture_trial_archive(unsigned state) { whiteboard_writer()->job.archive=state; }
void fixture_trial_seed_li(const uint8_t *data,unsigned len) {
    if (len!=sizeof logical_page) abort();
    memcpy(logical_page,data,len); trial_mapped=1;
}
void fixture_trial_change(unsigned at,unsigned byte) {
    if (at>=NOR_UNIT) abort();
    scratch[at]=byte;
}
#else
static struct patch_region fake_nisi;
static uint8_t full_nisi[2 * 2048];
static unsigned nisi_mapped[2];
#endif
unsigned fail_target_program, history_reads;
void fixture_full_eg(void) {
    memset(full_eg,255,sizeof full_eg);
    fake_eg.length=sizeof full_eg;
    patch_digest(full_eg,sizeof full_eg,fake_eg.stock);
}
void fixture_large_eg(uint32_t length) {
    fake_eg.length=length;
    sha256_ctx ctx;
    uint8_t block[512];
    memset(block,255,sizeof block);
    sha256_init(&ctx);
    uint32_t left=length;
    while (left) {
        unsigned n=left>sizeof block ? sizeof block : left;
        sha256_update(&ctx,block,n);
        left-=n;
    }
    sha256_final(&ctx,fake_eg.stock);
}
void fixture_damage_root(unsigned copy) {
    uint8_t *page=history[copy ? HISTORY_END-HISTORY_FIRST-1 : 0];
    if (!page) abort();
    page[0]^=1;
}
void fixture_copy_root(unsigned copy,const uint8_t page[HISTORY_PAGE]) {
    uint8_t **p=&history[copy ? HISTORY_END-HISTORY_FIRST-1 : 0];
    if (!*p) *p=malloc(HISTORY_PAGE);
    if (!*p) abort();
    memcpy(*p,page,HISTORY_PAGE);
}
void fixture_targets_reset(void) {
    for (unsigned i=0;i<HISTORY_END-HISTORY_FIRST;++i) { free(history[i]); history[i]=NULL; }
    memset(full_eg,255,sizeof full_eg);
    fake_eg=*__real_patch_find_region(PATCH_EG,0x1000a);
    fake_eg.length=sizeof full_eg; patch_digest(full_eg,sizeof full_eg,fake_eg.stock);
    mutations=cut_usb=fail_target_program=0; sequence=1;
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    memset(scratch,255,sizeof scratch);
    trial_mapped=trial_writes=trial_erases=trial_programs=trial_read_faults=0;
    memset(logical_page,255,sizeof logical_page);
#else
    memset(full_nisi,0,sizeof full_nisi);
    nisi_mapped[0]=nisi_mapped[1]=1;
    fake_nisi=*__real_patch_find_region(PATCH_NISI,0x1000a);
    fake_nisi.length=sizeof full_nisi; patch_digest(full_nisi,sizeof full_nisi,fake_nisi.stock);
#endif
}
static uint8_t *target(uint32_t at,unsigned n) {
    unsigned unit=at/NOR_UNIT,off=at%NOR_UNIT;
    if (n>NOR_UNIT-off) abort();
    if (fake_eg.length<=sizeof full_eg && unit==fake_eg.base/NOR_UNIT) return full_eg+off;
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    if (unit==885) return scratch+off;
#endif
    return NULL;
}
int nor_stream_read(uint32_t at,void *dst,uint32_t n) {
    ++target_reads;
    uint8_t *p=target(at,n);
    if (p) memcpy(dst,p,n);
    else if (at>=fake_eg.base && at-fake_eg.base<=fake_eg.length && n<=fake_eg.length-(at-fake_eg.base))
        memset(dst,255,n);
    else return 1;
    return 0;
}
int nor_program(uint32_t at,const uint8_t *p,uint32_t n) {
    uint8_t *dst=target(at,n); if (!dst || !shell_patch_committed()) abort();
    if (fail_target_program) { fail_target_program=0; return 1; }
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    if (at/NOR_UNIT!=885 || n!=256 || at%256) abort();
    for (unsigned i=0;i<n;++i) if (p[i] & ~dst[i]) abort();
    ++trial_programs;
#endif
    memcpy(dst,p,n); ++mutations;
    if (cut_usb) { cut_usb=0; connected=0; ++generation; }
    return 0;
}
#ifdef EG_BATCH_BYTES
int nor_eg_program(uint32_t offset,const uint8_t *p,uint32_t n) {
    if (n!=EG_BATCH_BYTES || offset>NOR_UNIT-n || offset%EG_BATCH_BYTES) abort();
    for (unsigned pos=0;pos<n;pos+=FLASH_NOR_PAGE) {
        int rc=nor_program(FLASH_SCRATCH_UNIT*NOR_UNIT+offset+pos,p+pos,FLASH_NOR_PAGE);
        if (rc) return rc;
    }
    return 0;
}
#endif
int nor_erase(uint32_t unit) {
    uint8_t *p=target(unit*NOR_UNIT,NOR_UNIT); if (!p || !shell_patch_committed()) abort();
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    if (unit!=885) abort();
    ++trial_erases;
#endif
    ++mutations; memset(p,255,NOR_UNIT); return 0;
}
static int span_all_ff(const uint8_t *p,unsigned n) {
    for (unsigned i=0;i<n;++i) if (p[i]!=0xff) return 0;
    return 1;
}
int nor_flash_erase(uint32_t unit) { return nor_erase(unit); }
int nor_flash_program(uint32_t unit,const uint8_t *p,uint32_t n) {
    if (n!=NOR_UNIT) abort();
    for (unsigned pos=0;pos<n;pos+=256u) {
        if (!span_all_ff(p+pos,256u)) {
            int rc=nor_program(unit*NOR_UNIT+pos,p+pos,256u);
            if (rc) return rc;
        }
        patch_control_point();
    }
    return 0;
}
unsigned nand_ftl_patch_open(uint32_t n) { return n>HISTORY_END; }
unsigned nand_ftl_patch_page(uint32_t lpn,uint8_t *p,unsigned *mapped) {
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    if (lpn!=FLASH_SCRATCH_LPN) abort();
    *mapped=trial_mapped;
    if (*mapped && p) {
        memcpy(p,logical_page,sizeof logical_page);
        if (trial_read_faults) { --trial_read_faults; p[2047]^=1; }
    } else if (p) memset(p,0,sizeof logical_page);
    return 0;
#else
    if (lpn>=2u) return 1;
    *mapped=nisi_mapped[lpn];
    if (*mapped && p) memcpy(p,full_nisi+lpn*2048u,2048u);
    else if (p) memset(p,0,2048u);
    return 0;
#endif
}
int nand_nisi_write(uint32_t lpn,uint32_t pages,const uint8_t *p) {
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    if (!shell_patch_committed() || lpn!=FLASH_SCRATCH_LPN || pages!=FLASH_SCRATCH_LPN+1 || !p) abort();
    memcpy(logical_page,p,sizeof logical_page);
    trial_mapped=1; ++trial_writes; ++mutations;
    return 0;
#else
    if (!shell_patch_committed() || lpn>=2u || pages>2u) abort();
    if (p) { memcpy(full_nisi+lpn*2048u,p,2048u); nisi_mapped[lpn]=1; }
    else { memset(full_nisi+lpn*2048u,0,2048u); nisi_mapped[lpn]=0; }
    ++mutations;
    return 0;
#endif
}
int nand_nisi_write_batch(uint32_t lpn,uint32_t pages,const uint8_t *p,unsigned flush) {
    (void)flush;
    return nand_nisi_write(lpn,pages,p);
}
uint64_t nand_history_sequence(void) { return sequence; }
uint32_t nand_history_mapped(void) {
    unsigned sum=0; for (unsigned i=0;i<HISTORY_END-HISTORY_FIRST;++i) sum+=history[i]!=NULL;
    return sum;
}
int nand_history_mount(void *unused) { (void)unused; return 0; }
int nand_history_read(void *unused,uint32_t lpn,uint8_t *data,unsigned *mapped) {
    (void)unused; if (!history_lpn(lpn)) abort();
    ++history_reads;
    uint8_t *p=history[lpn-HISTORY_FIRST]; *mapped=!!p;
    if (p && data) memcpy(data,p,HISTORY_PAGE);
    return 0;
}
int nand_history_write(void *unused,uint32_t lpn,const uint8_t *data) {
    (void)unused; if (!history_lpn(lpn) || !shell_patch_committed()) abort();
    uint8_t **p=&history[lpn-HISTORY_FIRST];
    if (data) {
        if (!*p) *p=malloc(HISTORY_PAGE);
        if (!*p) abort();
        memcpy(*p,data,HISTORY_PAGE);
    } else { free(*p); *p=NULL; }
    ++sequence; return 0;
}
int nand_history_write_batch(void *unused,uint32_t lpn,const uint8_t *data,unsigned flush) {
    (void)flush;
    return nand_history_write(unused,lpn,data);
}
unsigned fixture_pixel(void) { return full_eg[12]; }
#else
int nor_stream_read(uint32_t at,void *dst,uint32_t n) {
    ++target_reads;
    if (at<NOR_BOOT_END || at-NOR_BOOT_END>NOR_UNIT || n>NOR_UNIT-(at-NOR_BOOT_END)) return 1;
    memset(dst,255,n); return 0;
}
#endif
const struct patch_region *__wrap_patch_find_region(uint32_t id,uint32_t fw) {
    if (!fake_eg.firmware) {
        const struct patch_region *real_eg=__real_patch_find_region(PATCH_EG,0x1000a);
        if (real_eg) {
            memset(full_eg,255,sizeof full_eg);
            fake_eg=*real_eg; fake_eg.length=sizeof full_eg;
            patch_digest(full_eg,sizeof full_eg,fake_eg.stock);
        }
    }
    if (id==PATCH_EG && fake_eg.firmware==fw) return &fake_eg;
#if defined(PAYLOAD_MILESTONE_N) && !PAYLOAD_FLASH_SCRATCH_TRIAL
    if (id==PATCH_NISI && fake_nisi.firmware==fw) return &fake_nisi;
#endif
    return __real_patch_find_region(id,fw);
}
int nor_read(uint32_t at,void *dst,uint32_t n) {
    if (!identity_fixture) return nor_stream_read(at,dst,n);
    ++identity_reads; memset(dst,0,n);
    if (at==0x1680a8 && n==32) {
        uint64_t pointers[]={0x40168000,0,0,identity_fixture==2 ? 7 : 0x40200000};
        memcpy(dst,pointers,32); return 0;
    }
    if (at<0x200000 || at>=0x208000 || n!=512) abort();
    if (identity_fixture==4) return NOR_BUS;
    static const uint8_t version[]="Engine %s - %d\0Ver.01.11.00";
    if (identity_fixture==1) for(unsigned i=0;i<n;++i) {
        unsigned j=at+i-(0x200000+63*512-12);
        if(j<sizeof version) ((uint8_t *)dst)[i]=version[j];
    }
    return 0;
}
void fixture_identity(unsigned mode) {
    identity_fixture=mode; identity_reads=0; probe_ready=mode!=0;
    whiteboard_init(); client_boot_identity(0);
}

int nor_stream_crc_read(uint32_t at,void *dst,uint32_t n,uint32_t *crc) {
    if (nor_stream_read(at,dst,n)) return 1;
    *crc=crc32_update(*crc,dst,n); return 0;
}
int nor_flash_read(uint32_t at,void *dst,uint32_t n) {
    uint8_t *p=dst;
    while (n) {
        patch_control_point();
        if (whiteboard_cancelled() && (!shell_patch_committed() || whiteboard_flash_cancelled()))
            return NOR_CANCEL;
        uint32_t take=n>NOR_DATA_MAX ? NOR_DATA_MAX : n;
        int rc=nor_stream_read(at,p,take);
        if (rc) return rc;
        at+=take; p+=take; n-=take;
    }
    return NOR_OK;
}
int nor_flash_crc_read(uint32_t at,void *dst,uint32_t n,uint32_t *crc) {
    uint8_t *p=dst;
    while (n) {
        patch_control_point();
        if (whiteboard_cancelled() && (!shell_patch_committed() || whiteboard_flash_cancelled()))
            return NOR_CANCEL;
        uint32_t take=n>NOR_DATA_MAX ? NOR_DATA_MAX : n;
        int rc=nor_stream_crc_read(at,p,take,crc);
        if (rc) return rc;
        at+=take; p+=take; n-=take;
    }
    return NOR_OK;
}
unsigned cdc_connected(void) { return connected; }
unsigned cdc_generation(void) { return generation; }
unsigned cdc_read_block(void *dst,unsigned n) {
    if (n>available-rd) n=available-rd;
    memcpy(dst,rx+rd,n); rd+=n; return n;
}
int cdc_read(uint8_t *b) { return cdc_read_block(b,1); }
size_t cdc_write(const void *src,size_t n) {
    if (blackhole) return 0;
    if (out_at+n>=sizeof output) abort();
    memcpy(output+out_at,src,n); out_at+=n; output[out_at]=0; return n;
}
#if PAYLOAD_SAP1
unsigned cdc_rx_pending(void) { return available!=rd; }
unsigned cdc_rx_blocked(void) { return 0; }
unsigned fixture_tx_in_flight;
int cdc_tx_idle(void) { return !blackhole && !fixture_tx_in_flight; }
uint8_t *cdc_tx_reserve(void) { return blackhole ? NULL : tx_dma; }
void cdc_tx_commit(unsigned length) {
    if (length>sizeof tx_dma || out_at+length>=sizeof output) abort();
    memcpy(output+out_at,tx_dma,length); out_at+=length; output[out_at]=0;
}
unsigned fixture_out_size(void) { return out_at; }
#endif
void cdc_rx_begin(unsigned n) { (void)n; }
void cdc_rx_end(void) {}
int cdc_rx_lend(struct cdc_rx_lease *lease) {
    if (fixture_no_lease || rx_lease_held || available-rd<CDC_STREAM_CHUNK) return 0;
    memcpy(rx_dma,rx+rd,CDC_STREAM_CHUNK);
    rd+=CDC_STREAM_CHUNK;
    rx_lease_held=1;
    ++rx_leases;
    *lease=(struct cdc_rx_lease){.data=rx_dma,.length=CDC_STREAM_CHUNK,.slot=0,.generation=generation,.token=rx_leases};
    return 1;
}
int cdc_rx_release(const struct cdc_rx_lease *lease,unsigned retired) {
    (void)lease; (void)retired;
    if (!rx_lease_held) abort();
    rx_lease_held=0;
    ++rx_lease_releases;
    return 0;
}
void fixture_unmount(void) {
    if (image) {
        if (f_mount(NULL,"0:",0) || fclose(image)) abort();
        image=NULL;
    }
}
int fixture_mount(const char *p, unsigned partition_type) {
    fixture_unmount();
    image=fopen(p,"r+b");
    if (!image || fseeko(image,0,SEEK_END)) return 0;
    sectors=(u64)ftello(image)/NVME_SECTOR;
    uint32_t start=PARTITION_LBA, size=(uint32_t)sectors;
    mbr[446+4]=(uint8_t)partition_type;
    memcpy(mbr+446+8,&start,4); memcpy(mbr+446+12,&size,4);
    mbr[510]=0x55; mbr[511]=0xaa;
    connected=1; ++generation; rd=available=0; blackhole=fail_verify=fail_publish=fail_open_write=rename_faults=0;
    rx_lease_held=rx_leases=rx_lease_releases=max_write_sectors=fixture_no_lease=0;
    int result=f_mount(&fs,"0:",1); whiteboard_init(); shell_init(result); client_boot_identity(result);
    return result || fs.volbase != PARTITION_LBA ? 0 : fs.fs_type;
}
unsigned fixture_cluster_bytes(void) { return fs.csize * NVME_SECTOR; }
unsigned fixture_file_cluster(const char *path, unsigned offset) {
    FIL file;
    if (f_open(&file,path,FA_READ) || f_lseek(&file,offset+1u)) abort();
    unsigned cluster=file.clust;
    if (f_close(&file)) abort();
    return cluster;
}
int fixture_get(const char *path, void *out, unsigned size) {
    FIL file;
    if (f_open(&file,path,FA_READ) != FR_OK) return 0;
    UINT got=0;
    int ok=f_size(&file)==size && f_read(&file,out,size,&got)==FR_OK && got==size;
    return f_close(&file)==FR_OK && ok;
}
void fixture_link(unsigned up) { connected=up; ++generation; rd=available=0; shell_service(); }
const char *fixture_request(const void *p,unsigned n) {
    if (n>sizeof rx || rd!=available) abort();
    memcpy(rx,p,n); rd=0; available=n; out_at=0; output[0]=0;
    for (unsigned i=0;i<80;++i) shell_service();
    return output;
}
void fixture_put(const char *p,const void *data,unsigned n) {
    provision=1; FIL f; UINT written=0;
    if (f_open(&f,p,FA_CREATE_ALWAYS|FA_WRITE) || f_write(&f,data,n,&written) ||
        n!=written || f_close(&f)) abort();
    provision=0;
}
void fixture_dir(const char *p) { provision=1; if (f_mkdir(p)) abort(); provision=0; }
void fixture_size(const char *p, uint64_t size) {
    FIL file;
    provision=1;
    if (f_open(&file,p,FA_CREATE_ALWAYS|FA_WRITE) || f_lseek(&file,size) ||
        f_size(&file)!=size || f_close(&file)) abort();
    provision=0;
}
