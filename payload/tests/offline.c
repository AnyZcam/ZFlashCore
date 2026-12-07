/* Native fixtures: fake registers/queues and a malloc-backed FAT32 volume.
 * Never opens a file, block device, card, camera or network endpoint. Does not
 * execute any AArch64 assembly. Uses the actual C core, diskio, FatFs and app.
 */
#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nvme_c.h"
#include "ff.h"
#include "diskio.h"
#include "platform.h"

static unsigned char qram[0x4000] __attribute__((aligned(4096)));
static unsigned char qs[0x30] __attribute__((aligned(8)));
static unsigned char ns[4096] __attribute__((aligned(4096)));
static unsigned char ctrl[4096] __attribute__((aligned(4096)));
static unsigned char data[260*512+4096] __attribute__((aligned(4096)));
static unsigned char *media;
static const u32 part=2048, sectors=72048, fatsz=540, volsectors=70000;
static u32 root_status, auto_complete, hw_head[2], hw_phase[2], sq_slot[2];
static u32 posted[2], acked[2], last_sq_db[2], last_cq_db[2], flushes;
static u32 intmc, intms, barriers, root_on_sq, root_on_cq;
static u64 ticks;
static u32 bad_status, bad_cid, bad_sqid, transfer_count, transfer_sizes[256];
static u32 read_cmds, write_cmds, pair_cmds, list_cmds;
static jmp_buf app_return;
static unsigned app_failed, app_dots;
extern int payload_main(void);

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
    if(execute && q) {
        if(opc==0) { assert(rd32(s+4)==1);flushes++; }
        else {
            assert(opc==1||opc==2);assert(rd32(s+4)==1);
            u64 lba=rd32(s+0x28)|(u64)rd32(s+0x2c)<<32;
            u32 n=(rd32(s+0x30)&0xffff)+1;
            u64 p1=rd64(s+0x18),p2=rd64(s+0x20);
            u32 pages=(n+7)/8;
            assert(n<=NVME_MAX_SECTORS && lba+n<=sectors && p1 && !(p1&4095));
            if(pages==1)assert(p2==0);
            else if(pages==2)assert(p2==p1+4096);
            else { assert(p2 && !(p2&4095)); list_cmds++; }
            assert(transfer_count<256);transfer_sizes[transfer_count++]=n;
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
    wr16(c+12,bad_cid?(cid^1):cid);wr16(c+14,hw_phase[q]|bad_status);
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
    bad_status=bad_cid=bad_sqid=transfer_count=read_cmds=write_cmds=pair_cmds=list_cmds=0;
    intmc=intms=barriers=flushes=0;
    assert(nvme_init_after_asm()==0);
    assert(rd32(qs+0x18)==4 && rd64(qs+0x28)==0x8002800a0);
}
static void queue_tests(void) {
    reset();wr32(qs+0x1c,0x1234);
    struct cmdrec c={1,2,0x11223344,0x55667788,0x99aabbcc,0x12345678,0x12345000,0x12346000};
    assert(nvme_post(1,&c)==0);
    unsigned char expected[64]={0};
    wr32(expected,0x12340002);wr32(expected+4,0x11223344);
    wr64(expected+24,0x12345000);wr64(expected+32,0x12346000);
    wr32(expected+40,0x55667788);wr32(expected+44,0x99aabbcc);wr32(expected+48,0x12345678);
    assert(!memcmp(qram+0x2000,expected,64));
    assert(last_sq_db[1]==1 && rd32(qs+4)==1);
    c.cdw10=0;assert(!memcmp(qram+0x2000,expected,64)); /* caller record not retained */
    assert(nvme_post(1,&c)==NVME_E_BUSY);
    assert(nvme_complete(1,0)==NVME_AGAIN && acked[1]==0);
    finish(1,0);assert(nvme_complete(1,1)==0);
    assert(rd32(qs+12)==1 && rd32(qs+20)==0 && rd32(qs+28)==0x1235);
    assert(last_cq_db[1]==1 && acked[1]==1);
    assert(nvme_complete(1,0)==NVME_E_PARAM);
    for(unsigned i=0;i<7;i++) {
        assert(nvme_post(1,&c)==0);finish(1,0);assert(nvme_complete(1,0)==0);
        unsigned done=i+2;
        assert(rd32(qs+12)==(done&1) && rd32(qs+20)==((done/2)&1));
    }
    wr32(qs+28,0xffff);assert(nvme_post(1,&c)==0);finish(1,0);assert(!nvme_complete(1,1));
    assert(nvme_post(1,&c)==0);
    assert(rd32(qram+0x2000+sq_slot[1]*64)==2);finish(1,0);assert(!nvme_complete(1,1));
    reset();wr32(qs+32,32);
    c.qid=0;assert(!nvme_post(0,&c));c.qid=1;assert(!nvme_post(1,&c));
    finish(1,0);assert(!nvme_complete(1,0));finish(0,0);assert(!nvme_complete(0,0));
    assert(acked[0]==1 && acked[1]==1);
    assert(nvme_post(-1,&c)==NVME_E_PARAM);assert(nvme_post(2,&c)==NVME_E_PARAM);
    c.prp1++;assert(nvme_post(1,&c)==NVME_E_PARAM);
    puts("PASS queue: SQE bytes, two-slot/phase/CID wrap, ownership, busy, two queues, stride");
}
static void fault_tests(void) {
    struct cmdrec c={1,0,1,0,0,0,0,0};
    reset();assert(!nvme_post(1,&c));bad_status=2;finish(1,0);
    assert(nvme_complete(1,1)==NVME_E_STATUS && !nvme_is_ready());
    assert(acked[1]==0 && nvme_post(1,&c)==NVME_E_NOT_READY);
    reset();assert(!nvme_post(1,&c));bad_cid=1;finish(1,0);
    assert(nvme_complete(1,1)==NVME_E_COMPLETION);
    reset();assert(!nvme_post(1,&c));bad_sqid=1;finish(1,0);
    assert(nvme_complete(1,1)==NVME_E_COMPLETION);
    reset();root_on_sq=1;assert(nvme_post(1,&c)==NVME_E_ROOT && !nvme_is_ready());
    reset();assert(!nvme_post(1,&c));finish(1,0);root_on_cq=1;
    assert(nvme_complete(1,1)==NVME_E_ROOT && !nvme_is_ready());
    reset();assert(!nvme_post(1,&c));assert(nvme_complete(1,4)==NVME_AGAIN);
    ticks=NVME_TIMEOUT_TICKS;assert(nvme_complete(1,0)==NVME_E_TIMEOUT);
    reset();assert(!nvme_post(1,&c));
    assert(nvme_complete(1,NVME_POLL_CAP-1)==NVME_AGAIN);
    assert(nvme_complete(1,0)==NVME_E_POLL_CAP);
    reset();ticks=UINT64_MAX-3;assert(!nvme_post(1,&c));ticks=3;
    assert(nvme_complete(1,0)==NVME_AGAIN);finish(1,0);assert(!nvme_complete(1,0));
    reset();wr32(ns+0x80,12u<<16);assert(nvme_init_after_asm()==NVME_E_GEOMETRY);
    reset();wr32(ns+0x80,(9u<<16)|8);assert(nvme_init_after_asm()==NVME_E_GEOMETRY);
    reset();wr32(qs+32,3);assert(nvme_init_after_asm()==NVME_E_GEOMETRY);
    reset();wr64(ns,UINT64_C(0x100000000));assert(!nvme_init_after_asm());
    assert(disk_initialize(0)&STA_NOINIT);
    puts("PASS faults: status/CID/SQID/root, cumulative timeout/cap, counter wrap, geometry");
}
static void disk_tests(void) {
    reset();auto_complete=1;assert(!disk_initialize(0));assert(disk_initialize(1)&STA_NOINIT);
    /* Full PRP-list transfer (256 sectors = 128 KiB, plus 33-sector 5-page PRP list). */
    for(unsigned i=0;i<260*512;i++)data[i]=(unsigned char)(i*31+7);
    assert(disk_write(0,data,100,256)==RES_OK);
    assert(transfer_count==1 && transfer_sizes[0]==256 && list_cmds==1);
    memset(data,0,256*512);assert(disk_read(0,data,100,256)==RES_OK);
    for(unsigned i=0;i<256*512;i++)assert(data[i]==(unsigned char)(i*31+7));
    transfer_count=0;
    assert(disk_read(0,data,100,260)==RES_OK);
    assert(transfer_count==2 && transfer_sizes[0]==256 && transfer_sizes[1]==4);
    for(unsigned i=0;i<256*512;i++)assert(data[i]==(unsigned char)(i*31+7));
    /* MDTS=1 (8 KiB controller limit): 33 sectors splits into 16+16+1 with direct PRP2 only. */
    reset();ctrl[0x4d]=1;assert(!nvme_init_after_asm());auto_complete=1;assert(!disk_initialize(0));
    for(unsigned i=0;i<33*512;i++)data[i]=(unsigned char)(i*29+5);
    assert(disk_write(0,data,100,33)==RES_OK);
    assert(transfer_count==3 && transfer_sizes[0]==16 && transfer_sizes[1]==16 && transfer_sizes[2]==1 && list_cmds==0);
    memset(data,0,33*512);assert(disk_read(0,data,100,33)==RES_OK);
    for(unsigned i=0;i<33*512;i++)assert(data[i]==(unsigned char)(i*29+5));
    /* MDTS=2 (16 KiB = 32 sectors): 65 sectors splits into 32+32+1 via 4-page PRP list. */
    reset();ctrl[0x4d]=2;assert(!nvme_init_after_asm());auto_complete=1;assert(!disk_initialize(0));
    for(unsigned i=0;i<65*512;i++)data[i]=(unsigned char)(i*19+11);
    assert(disk_write(0,data,300,65)==RES_OK);
    assert(transfer_count==3 && transfer_sizes[0]==32 && transfer_sizes[1]==32 && transfer_sizes[2]==1 && list_cmds==2);
    memset(data,0,65*512);assert(disk_read(0,data,300,65)==RES_OK);
    for(unsigned i=0;i<65*512;i++)assert(data[i]==(unsigned char)(i*19+11));
    /* Unaligned bounce path stays 8-sector (4 KiB) per command. */
    reset();auto_complete=1;assert(!disk_initialize(0));
    for(unsigned i=0;i<33*512;i++)data[i+1]=(unsigned char)(i*13+3);
    assert(disk_write(0,data+1,200,33)==RES_OK);
    assert(transfer_count==5 && transfer_sizes[0]==8 && transfer_sizes[4]==1 && list_cmds==0);
    memset(data+1,0,33*512);assert(disk_read(0,data+1,200,33)==RES_OK);
    for(unsigned i=0;i<33*512;i++)assert(data[i+1]==(unsigned char)(i*13+3));
    unsigned before=posted[1];
    assert(disk_write(0,data,0x40,8)==RES_WRPRT);
    assert(disk_write(0,data,0x57,2)==RES_WRPRT);
    assert(blk_write(0,1,data)==NVME_E_PROTECTED);
    assert(disk_read(0,data,0,0)==RES_PARERR);
    assert(disk_read(0,0,0,1)==RES_PARERR);
    assert(disk_read(0,data,sectors-1,2)==RES_PARERR);
    assert(blk_read(0,NVME_MAX_SECTORS+1,data)==NVME_E_PARAM && posted[1]==before);
    unsigned char unaligned[16];
    assert(disk_ioctl(0,GET_SECTOR_COUNT,unaligned+1)==RES_OK && rd32(unaligned+1)==sectors);
    assert(disk_ioctl(0,GET_SECTOR_SIZE,unaligned+1)==RES_OK && unaligned[2]==2);
    assert(disk_ioctl(0,CTRL_TRIM,unaligned)==RES_PARERR);
    assert(disk_ioctl(0,CTRL_SYNC,0)==RES_OK && flushes==1);
    puts("PASS diskio: 256-sector PRP list, MDTS clamping, 8-sector bounce, limits, low-LBA guard, FLUSH");
}
static void make_fat32(void) {
    memset(media,0,(size_t)sectors*512);
    unsigned char *m=media,*b=media+(size_t)part*512;
    m[446+4]=0x0c;wr32(m+446+8,part);wr32(m+446+12,volsectors);wr16(m+510,0xaa55);
    for(unsigned l=0x40;l<0x58;l++)memset(media+(size_t)l*512,(unsigned char)(l^0xa5),512);
    b[0]=0xeb;b[1]=0x58;b[2]=0x90;memcpy(b+3,"MSDOS5.0",8);
    wr16(b+11,512);b[13]=1;wr16(b+14,32);b[16]=2;b[21]=0xf8;
    wr16(b+24,63);wr16(b+26,255);wr32(b+28,part);wr32(b+32,volsectors);
    wr32(b+36,fatsz);wr32(b+44,2);wr16(b+48,1);wr16(b+50,6);
    b[64]=0x80;b[66]=0x29;wr32(b+67,0x20261106);
    memcpy(b+71,"Z6III TEST ",11);memcpy(b+82,"FAT32   ",8);wr16(b+510,0xaa55);
    unsigned char *fi=b+512;wr32(fi,0x41615252);wr32(fi+484,0x61417272);
    wr32(fi+488,volsectors-32-2*fatsz-1);wr32(fi+492,2);wr32(fi+508,0xaa550000);
    memcpy(b+6*512,b,512);memcpy(b+7*512,fi,512);
    for(unsigned f=0;f<2;f++) {
        unsigned char *fat=b+(32+f*fatsz)*512;
        wr32(fat,0x0ffffff8);wr32(fat+4,0x0fffffff);wr32(fat+8,0x0fffffff);
    }
}
void platform_dots(unsigned n) { app_dots+=n; }
_Noreturn void platform_success(void) { longjmp(app_return,2); }
_Noreturn void platform_failure(unsigned n) { app_failed=n;longjmp(app_return,1); }
static void app_test(void) {
    make_fat32();reset();auto_complete=1;
    unsigned char preserved[0x58*512];memcpy(preserved,media,sizeof preserved);
    int verdict=setjmp(app_return);
    if(!verdict) { payload_main();abort(); }
    if(verdict!=2)fprintf(stderr,"app failure stage %u nvme %d\n",app_failed,nvme_diag.error);
    assert(verdict==2 && app_dots==1 && flushes>=2);
    assert(!memcmp(preserved,media,sizeof preserved));
    unsigned char *root=media+(part+32+2*fatsz)*512,*dir=0;
    for(unsigned i=0;i<512;i+=32)if(!memcmp(root+i,"ZLOG    TXT",11))dir=root+i;
    assert(dir && rd32(dir+28)==13);
    u32 cluster=(dir[20]|(u32)dir[21]<<8)<<16 | dir[26] | (u32)dir[27]<<8;
    unsigned char *content=media+(part+32+2*fatsz+cluster-2)*512;
    assert(!memcmp(content,"rev16 alive\r\n",13));
    assert((rd32(media+(part+32)*512+cluster*4)&0x0fffffff)>=0x0ffffff8);
    assert(!memcmp(media+(part+32)*512,media+(part+32+fatsz)*512,(size_t)fatsz*512));
    printf("PASS actual app + FatFs: FAT32 MBR mount, ZLOG.TXT=13 bytes, reopen/compare, %u flushes, mirrored FATs and raw records intact\n",flushes);
}
int main(void) {
    media=calloc(sectors,512);assert(media);
    queue_tests();fault_tests();disk_tests();app_test();free(media);
    puts("ALL OFFLINE FIXTURES PASS (synthetic memory only; no hardware or AArch64 execution)");
    return 0;
}
