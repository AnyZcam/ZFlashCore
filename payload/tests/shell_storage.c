/* Synthetic NVMe/FAT32 model adapted from tests/offline.c. No device I/O. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nvme_c.h"
#include "ff.h"
#include "diskio.h"
#include "nand.h"
#include "perf.h"

static unsigned char qram[0x4000] __attribute__((aligned(4096)));
static unsigned char qs[0x30] __attribute__((aligned(8)));
static unsigned char ns[4096] __attribute__((aligned(4096)));
static unsigned char ctrl[4096] __attribute__((aligned(4096)));
static unsigned char *media;
static const u32 part=2048;
static u32 sectors=72048, fatsz=540, volsectors=70000, cluster_sectors=1;
static u32 root_status, auto_complete, hw_head[2], hw_phase[2], sq_slot[2];
static u32 posted[2], acked[2], last_sq_db[2], last_cq_db[2], flushes;
static u32 intmc, intms, barriers, root_on_sq, root_on_cq;
static u64 ticks;
static u32 bad_status, bad_cid, bad_sqid, transfer_count, transfer_sizes[256];
static u32 read_cmds, write_cmds, pair_cmds;
static unsigned write_permitted, fail_opcode;
static unsigned char protected_records[0x58*512];
unsigned shell_fixture_usb_enabled;

static u32 rd32(const void *p) { const unsigned char *b=p;return b[0]|(u32)b[1]<<8|(u32)b[2]<<16|(u32)b[3]<<24; }
static u64 rd64(const void *p) { const unsigned char *b=p;return rd32(b)|(u64)rd32(b+4)<<32; }
static void wr16(void *p,u32 x) { unsigned char *b=p;b[0]=x;b[1]=x>>8; }
static void wr32(void *p,u32 x) { unsigned char *b=p;for(unsigned i=0;i<4;i++)b[i]=x>>(8*i); }
static void wr64(void *p,u64 x) { unsigned char *b=p;wr32(b,(u32)x);wr32(b+4,(u32)(x>>32)); }
static unsigned char *ram(u64 a,unsigned n) {
    if(a>=NVME_AQSQ && a+n<=NVME_AQSQ+sizeof qram)return qram+(a-NVME_AQSQ);
    if(a>=NVME_QSTATE && a+n<=NVME_QSTATE+sizeof qs)return qs+(a-NVME_QSTATE);
    if(a>=NVME_ID_NS && a+n<=NVME_ID_NS+sizeof ns)return ns+(a-NVME_ID_NS);
    if(a>=NVME_ID_CTRL && a+n<=NVME_ID_CTRL+sizeof ctrl)return ctrl+(a-NVME_ID_CTRL);
    fprintf(stderr,"unexpected synthetic RAM access %llx/%u\n",(unsigned long long)a,n);abort();
}
u32 nvme_test_read32(u64 a) {
    assert(!(a&3));
    if(a==NVME_ROOT)return root_status;
    return rd32(ram(a,4));
}
uint16_t nvme_test_read16(u64 a) { assert(!(a&1));unsigned char *p=ram(a,2);return p[0]|(u32)p[1]<<8; }
u64 nvme_test_read64(u64 a) { assert(!(a&7));return rd64(ram(a,8)); }
void nvme_test_write64(u64 a,u64 v) { assert(!(a&7));wr64(ram(a,8),v); }
u64 nvme_test_ticks(void) { return ticks; }
void nvme_test_barrier(void) { barriers++; }

static void finish(unsigned q,int execute) {
    unsigned char *s=qram+(q?0x2000:0)+sq_slot[q]*64;
    u32 opc=rd32(s)&255,cid=rd32(s)>>16;
    unsigned failed = q && fail_opcode == opc+1;
    if (failed) { fail_opcode = 0; execute = 0; }
    if(execute && q) {
        if(opc==0) { assert(write_permitted); ++flushes; }
        else {
            assert(opc==2 || (write_permitted && opc==1)); assert(rd32(s+4)==1);
            u64 lba=rd32(s+0x28)|(u64)rd32(s+0x2c)<<32;
            u32 n=(rd32(s+0x30)&0xffff)+1;
            u64 p1=rd64(s+0x18),p2=rd64(s+0x20);
            u32 pages=(n+7)/8;
            assert(n<=NVME_MAX_SECTORS && lba+n<=sectors && p1 && !(p1&4095));
            if(pages==1)assert(p2==0);
            else if(pages==2)assert(p2==p1+4096);
            else assert(p2 && !(p2&4095));
            transfer_sizes[transfer_count++%256]=n;
            if(n>8)pair_cmds++;
            if(opc==1) { assert(lba>=NVME_WRITE_FLOOR);write_cmds++; }
            else read_cmds++;
            const u64 *plist=pages>2?(const u64 *)(uintptr_t)p2:0;
            for(u32 i=0;i<n;i++) {
                u32 pg=i/8;
                u64 pa=pg==0?p1:(pages==2?p2:plist[pg-1]);
                assert(pa && !(pa&4095));
                unsigned char *host=(unsigned char *)(uintptr_t)(pa+(i%8)*512);
                if(opc==1)memcpy(media+(lba+i)*512,host,512);
                else memcpy(host,media+(lba+i)*512,512);
            }
        }
    }
    unsigned char *c=qram+(q?0x3000:0x1000)+hw_head[q]*16;
    memset(c,0,16);wr16(c+8,sq_slot[q]^1);wr16(c+10,bad_sqid?3:q);
    wr16(c+12,bad_cid?(cid^1):cid);wr16(c+14,hw_phase[q]|bad_status|(failed ? 2 : 0));
    hw_head[q]^=1;if(!hw_head[q])hw_phase[q]^=1;
}
void nvme_test_write32(u64 a,u32 v) {
    assert(!(a&3));
    if(a==NVME_BAR+0x10) { assert(v==UINT32_MAX);intmc++;return; }
    if(a==NVME_BAR+0xc) { assert(v==UINT32_MAX);intms++;return; }
    u32 stride=rd32(qs+0x20);
    for(unsigned q=0;q<2;q++) {
        if(a==NVME_BAR+0x1000+2*q*stride) {
            assert(v<2);sq_slot[q]=v^1;last_sq_db[q]=v;posted[q]++;
            assert(barriers && intmc);
            if(auto_complete)finish(q,1);
            if(root_on_sq)root_status=1u<<14;
            return;
        }
        if(a==NVME_BAR+0x1000+(2*q+1)*stride) {
            assert(v<2);last_cq_db[q]=v;acked[q]++;
            assert(intms && barriers);
            if(root_on_cq)root_status=1u<<14;
            return;
        }
    }
    wr32(ram(a,4),v);
}

static void reset(void) {
    memset(qram,0,sizeof qram);memset(qs,0,sizeof qs);memset(ns,0,sizeof ns);memset(ctrl,0,sizeof ctrl);
    memset((void *)&nvme_diag,0,sizeof nvme_diag);
    wr32(qs+0x18,4); /* Four asm admin commands, two complete CQ wraps. */
    wr32(qs+0x20,4);wr64(qs+0x28,0x8002800a0);
    wr64(ns,sectors);wr32(ns+0x80,9u<<16);
    for(unsigned q=0;q<2;q++) {hw_head[q]=sq_slot[q]=posted[q]=acked[q]=0;hw_phase[q]=1;}
    root_status=auto_complete=root_on_sq=root_on_cq=0;ticks=0;
    bad_status=bad_cid=bad_sqid=transfer_count=read_cmds=write_cmds=pair_cmds=0;
    intmc=intms=barriers=flushes=0;
    assert(nvme_init_after_asm()==0);
    assert(rd32(qs+0x18)==4 && rd64(qs+0x28)==0x8002800a0);
}
static void make_fat32(void) {
    memset(media,0,(size_t)sectors*512);
    unsigned char *m=media,*b=media+(size_t)part*512;
    m[446+4]=0x0c;wr32(m+446+8,part);wr32(m+446+12,volsectors);wr16(m+510,0xaa55);
    for(unsigned l=0x40;l<0x58;l++)memset(media+(size_t)l*512,(unsigned char)(l^0xa5),512);
    b[0]=0xeb;b[1]=0x58;b[2]=0x90;memcpy(b+3,"MSDOS5.0",8);
    wr16(b+11,512);b[13]=(unsigned char)cluster_sectors;wr16(b+14,32);b[16]=2;b[21]=0xf8;
    wr16(b+24,63);wr16(b+26,255);wr32(b+28,part);wr32(b+32,volsectors);
    wr32(b+36,fatsz);wr32(b+44,2);wr16(b+48,1);wr16(b+50,6);
    b[64]=0x80;b[66]=0x29;wr32(b+67,0x20261106);
    memcpy(b+71,"Z6III TEST ",11);memcpy(b+82,"FAT32   ",8);wr16(b+510,0xaa55);
    unsigned char *fi=b+512;wr32(fi,0x41615252);wr32(fi+484,0x61417272);
    wr32(fi+488,(volsectors-32-2*fatsz)/cluster_sectors-1);wr32(fi+492,2);wr32(fi+508,0xaa550000);
    memcpy(b+6*512,b,512);memcpy(b+7*512,fi,512);
    for(unsigned f=0;f<2;f++) {
        unsigned char *fat=b+(32+f*fatsz)*512;
        wr32(fat,0x0ffffff8);wr32(fat+4,0x0fffffff);wr32(fat+8,0x0fffffff);
    }
}

static unsigned hook_calls, deferred;
extern void shell_fixture_usb_poll(void);
void shell_storage_poll(void) {
    uint32_t begin=perf_clock();
    ++hook_calls;
    if (shell_fixture_usb_enabled) shell_fixture_usb_poll();
    if (deferred) { deferred = 0; finish(1, 1); }
    nand_usb_account(begin);
}
void shell_fixture_delay(void) { auto_complete = 0; deferred = 1; }
void shell_fixture_stall(void) { auto_complete = deferred = 0; }
unsigned shell_fixture_hooks(void) { return hook_calls; }
unsigned shell_fixture_reads(void) { return read_cmds; }
unsigned shell_fixture_writes(void) { return write_cmds; }
unsigned shell_fixture_flushes(void) { return flushes; }
void shell_fixture_allow_write(void) { write_permitted = 1; }
void shell_fixture_fail_opcode(unsigned opcode) { fail_opcode = opcode+1; }
void shell_fixture_protected(void) { assert(!memcmp(media,protected_records,sizeof protected_records)); }
void shell_fixture_auto(void) { auto_complete = 1; }
void shell_fixture_init(void) {
    sectors=72048; fatsz=540; volsectors=70000; cluster_sectors=1;
    write_permitted = fail_opcode = shell_fixture_usb_enabled = 0;
    if (!media) { media = malloc((size_t)sectors*512); assert(media); }
    make_fat32(); reset(); auto_complete = 1;
    unsigned char *root = media+(part+32+2*fatsz)*512;
    memcpy(root, "ZLOG    TXT", 11); root[11] = 0x20;
    wr16(root+26, 3); wr32(root+28, 13);
    memcpy(root+512, "rev16 alive\r\n", 13);
    memcpy(root+32, "BIG     TXT", 11); root[43] = 0x20;
    wr16(root+58, 4); wr32(root+60, 8192);
    /* Oversized metadata fixture: must be rejected before data traversal/truncation. */
    memcpy(root+64, "HUGE    BIN", 11); root[75] = 0x20; wr32(root+92, 0x08000001);
    for (unsigned i = 0; i < 8192; ++i) root[1024+i] = (unsigned char)i;
    for (unsigned f = 0; f < 2; ++f) {
        unsigned char *fat = media+(part+32+f*fatsz)*512;
        wr32(fat+12, 0x0fffffff);
        for (unsigned cl = 4; cl < 20; ++cl) wr32(fat+4*cl, cl == 19 ? 0x0fffffff : cl+1);
    }
    memcpy(protected_records,media,sizeof protected_records);
}
void shell_fixture_destroy(void) { free(media); media = 0; }
void shell_fixture_large(void) {
    /* Synthetic FAT32 volume large enough for a full128MiB NOR capture.
     * Eight sectors/cluster keeps the test finite without changing FatFs. */
    shell_fixture_destroy(); sectors=602048; fatsz=600; volsectors=600000; cluster_sectors=8;
    write_permitted=fail_opcode=shell_fixture_usb_enabled=0;
    media=malloc((size_t)sectors*512); assert(media);
    make_fat32(); reset(); auto_complete=1;
    memcpy(protected_records,media,sizeof protected_records);
}
