/* Included by the native USB fixture. All endpoints and media are RAM-backed. */
#include "client_framed.h"
#include "nand_ftl.h"
#include "sappatch.h"
#include "crc32.h"

#ifdef PAYLOAD_MILESTONE_N
/* These pre-USB timer leaves share the fixture's existing synthetic time. */
uint64_t platform_ticks(void) { return (nm.virtual_us + nf_virtual_us)*PAYLOAD_COUNTER_TICKS_US; }
void platform_delay_us(unsigned us) { nf_virtual_us+=us; }
#endif
static unsigned sid, cursor;
static uint8_t epoch_bytes[12];
static uint32_t le_word(const uint8_t *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static void dev_le(void *dst,uint32_t word,unsigned width) {
    uint8_t *p=dst;
    for (unsigned i=0;i<width;++i) { p[i]=(uint8_t)word; word>>=8; }
}
static uint32_t wire_crc(const void *p,unsigned n) { return ~crc32_update(UINT32_MAX,p,n); }

static void dev_request_frame_steps(unsigned op,const void *args,unsigned len,int same_id,unsigned steps) {
    uint8_t frame[16+SAP1_MAX_RX]={1,0xf1,1};
    unsigned prefix=op==SAP1_OP_HELLO ? 0 : sizeof epoch_bytes;
    if (prefix) { if (!same_id) ++sid; memcpy(frame+16,epoch_bytes,prefix); }
    frame[3]=(uint8_t)op;
    dev_le(frame+4,sid,2); dev_le(frame+6,prefix+len,2);
    assert(prefix+len<=SAP1_MAX_RX);
    if (len) memcpy(frame+16+prefix,args,len);
    dev_le(frame+8,wire_crc(frame+16,prefix+len),4); dev_le(frame+12,wire_crc(frame,12),4);
    cursor=captured_length=0;
    input_bytes(frame,9);
    input_bytes(frame+9,7+prefix+len);
    drive(steps);
}
static void dev_request_frame(unsigned op,const void *args,unsigned len,int same_id) {
    dev_request_frame_steps(op,args,len,same_id,200);
}
static void dev_send(unsigned op,const void *args,unsigned len) {
    dev_request_frame(op,args,len,0);
}
static const uint8_t *dev_frame(unsigned kind,unsigned code,unsigned *length) {
    uint8_t *p=(uint8_t *)captured+cursor;
    assert(captured_length>=cursor+28);
    unsigned n=p[6]+((unsigned)p[7]<<8);
    if (p[2]!=kind || p[3]!=code)
        fprintf(stderr,"id=%u expected %02x/%02x got %02x/%02x, op=%02x detail=%d mount=%u archive=%u\n",
            sid,kind,code,p[2],p[3],whiteboard_get()->job.operation,whiteboard_get()->job.error,
            whiteboard_get()->info.mount,whiteboard_get()->job.archive);
    assert(p[0]==1 && p[1]==0xf1 && p[2]==kind && p[3]==code);
    assert(p[4]+((unsigned)p[5]<<8)==sid && n>=12 && n<=SAP1_MAX_TX);
    assert(cursor+16+n<=captured_length && wire_crc(p,12)==le_word(p+12));
    assert(wire_crc(p+16,n)==le_word(p+8) && !memcmp(p+16,epoch_bytes,12));
    cursor+=16+n; *length=n-12; return p+28;
}
static void dev_hello(void) {
    const uint8_t hello[]={1,1,0,0,8,7,6,5,4,3,2,1};
    dev_le(epoch_bytes,cdc_generation(),4); memcpy(epoch_bytes+4,hello+4,8);
    sid=0; dev_send(SAP1_OP_HELLO,hello,sizeof hello);
    unsigned n; const uint8_t *p=dev_frame(SAP1_K_FIN,SAP1_OK,&n);
    assert(n>=42 && p[0]==1 && p[1]==1 && !memcmp(p+8,sap1_opmap(),32));
    assert(cursor==captured_length);
}
static const uint8_t *dev_fin(unsigned op,unsigned code,unsigned extra) {
    unsigned n;
    while (cursor+28<=captured_length && (uint8_t)captured[cursor+2]==SAP1_K_TEXT)
        (void)dev_frame(SAP1_K_TEXT,0,&n);
    const uint8_t *p=dev_frame(SAP1_K_FIN,code,&n);
    assert(n==SAP1_FIN_COMMON+extra && p[0]==op && !p[2] && !p[3]);
    assert(cursor==captured_length); return p+12;
}
static const uint8_t *dev_ready(unsigned dir,unsigned fmt,unsigned bytes) {
    unsigned n; const uint8_t *p=dev_frame(SAP1_K_RESP,SAP1_R_READY_STREAM,&n);
    assert(n==(fmt==1 ? 16 : 32) && p[0]==dir && p[1]==fmt);
    assert(p[2]==(fmt==1 ? SAP1_RAW_FLAGS : SAP1_NATIVE_FLAGS) && p[3]==(fmt==1 ? 0 : 2));
    assert(le_word(p+4) && le_word(p+8)==bytes && !le_word(p+12)); return p;
}
static const uint8_t *raw_fin(unsigned op,unsigned count,uint32_t crc) {
    unsigned extra=36;
#ifdef PERF_PULL_BYTES
    if (op==SAP1_OP_CARD_PULL) extra+=PERF_PULL_BYTES;
#endif
    const uint8_t *p=dev_fin(op,SAP1_OK,extra);
    assert(p[0]==1 && p[1]==SAP1_END_FULL && !le_word(p+4) && le_word(p+8)==count && !le_word(p+12));
    assert(le_word(p+16)==count && le_word(p+20)==count && !le_word(p+24) && !le_word(p+28) && le_word(p+32)==crc);
#ifdef PERF_PULL_BYTES
    if (op==SAP1_OP_CARD_PULL) {
        const uint8_t *e=p+36;
        unsigned chunks=(count+CDC_STREAM_CHUNK-1)/CDC_STREAM_CHUNK;
        assert(!memcmp(e,"PUL1",4) && le_word(e+4)==(usb.speed ? 8000u : 1000u));
        assert(!(le_word(e+12)&~PF_NO_CLOCK) && !le_word(e+28));
        assert(le_word(e+60)==chunks && le_word(e+68)==chunks);
        assert(le_word(e+80)==chunks && le_word(e+84)==count && le_word(e+88)==crc32_hardware());
        assert(le_word(e+76)<=2 && ((le_word(e+76)!=0)==(count!=0)));
    }
#endif
    return p+36;
}
static void dev_push(const char *name,const uint8_t *data,unsigned n) {
    uint8_t arg[132]; dev_le(arg,n,4); memcpy(arg+4,name,strlen(name));
    dev_send(SAP1_OP_CARD_PUSH,arg,4+strlen(name)); dev_ready(1,1,n);
    if (n) { assert(cursor==captured_length); input_bytes(data,n); drive(200); }
    raw_fin(SAP1_OP_CARD_PUSH,n,wire_crc(data,n));
}
#ifdef PERF_PULL_BYTES
static void dev_timed_card_pulls(void) {
    static uint8_t data[5*CDC_STREAM_CHUNK+517];
    const char name[]="TIMED.BIN";
    for (unsigned i=0;i<sizeof data;++i) data[i]=(uint8_t)(i*37);
    dev_push(name,data,sizeof data);
    uint32_t crc=wire_crc(data,sizeof data);
    const unsigned pacing[]={1,6,1};
    for (unsigned run=0;run<3;++run) {
        pull_turn=0;
        /* Cross a SOF wrap on the first read. */
        put(DSTS,(get(DSTS)&~(0x3fffu<<3))|(0x3fd0u<<3));
        pull_complete_every=pacing[run];
        bulk_in_start_ticks=1;
        dev_send(SAP1_OP_CARD_PULL,name,sizeof name-1);
        bulk_in_start_ticks=0;
        pull_complete_every=0;
        dev_ready(2,1,sizeof data);
        assert(cursor+sizeof data<=captured_length && !memcmp(captured+cursor,data,sizeof data));
        cursor+=sizeof data;
        const uint8_t *e=raw_fin(SAP1_OP_CARD_PULL,sizeof data,crc);
        unsigned elapsed=le_word(e+8), card=le_word(e+16), nested=le_word(e+20), crc_ticks=le_word(e+24);
        unsigned wait=le_word(e+32), queue=le_word(e+36), dma=le_word(e+44), drain=le_word(e+48);
        unsigned misses=le_word(e+72);
        assert(le_word(e+12)==0 && card==nested+5*6 && nested==2*le_word(e+64) && nested>0);
        assert(le_word(e+40)==6*1 && dma+le_word(e+40)<=elapsed);
        assert(crc_ticks==3*6 && elapsed>=card+crc_ticks+wait+drain+le_word(e+56));
        assert((wait>0)==(pacing[run]>1) && (misses>0)==(wait>0));
        if (wait) assert(queue && dma && drain && le_word(e+76)==2);
        printf("PUL1 complete_every=%u bytes=%zu crc32=%08x reads=6 elapsed=%u card=%u card_usb=%u crc=%u "
               "slot_copy=0 wait=%u misses=%u queue=%u submit=%u dma=%u drain=%u max_slots=%u flags=0\n",
               pacing[run],sizeof data,crc,elapsed,card,nested,crc_ticks,wait,misses,queue,le_word(e+40),dma,drain,le_word(e+76));
    }
}
#endif
static void dev_cards(void) {
    static uint8_t data[3*CDC_STREAM_CHUNK+1]; const char name[]="STREAM.BIN";
    for (unsigned i=0;i<sizeof data;++i) data[i]=i*13u+10u;
    data[1]=1; data[2]=0xf1; data[3]=0;
    const unsigned sizes[]={0,512,CDC_STREAM_CHUNK,CDC_STREAM_CHUNK+1,sizeof data,2071,2073,2072};
    for (unsigned k=0;k<sizeof sizes/sizeof sizes[0];++k) {
        unsigned n=sizes[k];
        dev_push(name,data,n);
        dev_send(SAP1_OP_CARD_PULL,name,sizeof name-1); dev_ready(2,1,n);
        assert(cursor+n<=captured_length && !memcmp(captured+cursor,data,n)); cursor+=n;
        raw_fin(SAP1_OP_CARD_PULL,n,wire_crc(data,n));
        dev_send(SAP1_OP_CARD_HASH,name,sizeof name-1);
        const uint8_t *p=dev_fin(SAP1_OP_CARD_HASH,SAP1_OK,8);
        assert(le_word(p)==n && le_word(p+4)==wire_crc(data,n));
        if (n>=2071 && n<=2073) {
            dev_send(SAP1_OP_NAND_STAGE,name,sizeof name-1);
            p=dev_fin(SAP1_OP_NAND_STAGE,n==2072 ? SAP1_OK : SAP1_ENGINE_ERROR,n==2072 ? 8 : 0);
            if (n==2072) assert(le_word(p)==2072 && le_word(p+4)==wire_crc(data,n));
        }
    }
    assert(cdc_lease_diag.loans>0 && cdc_lease_diag.loans==cdc_lease_diag.releases && !cdc_lease_diag.quarantine_mask);
    dev_send(SAP1_OP_CARD_READ,"missing",7); (void)dev_fin(SAP1_OP_CARD_READ,SAP1_ENGINE_ERROR,0);
    dev_send(SAP1_OP_CARD_LIST,NULL,0); (void)dev_fin(SAP1_OP_CARD_LIST,SAP1_OK,0);
    dev_send(SAP1_OP_CARD_PULL,"../file",7); (void)dev_fin(SAP1_OP_CARD_PULL,SAP1_BAD_ARGS,0);
    dev_send(SAP1_OP_CARD_HASH,"a\0b",3); (void)dev_fin(SAP1_OP_CARD_HASH,SAP1_BAD_ARGS,0);
    const uint32_t span[]={NOR_UNIT*8,CDC_STREAM_CHUNK+1};
    memcpy(nor_flash+span[0],data,span[1]);
    dev_send(SAP1_OP_NOR_PULL,span,sizeof span); dev_ready(2,1,span[1]);
    assert(!memcmp(captured+cursor,data,span[1])); cursor+=span[1];
    raw_fin(SAP1_OP_NOR_PULL,span[1],wire_crc(data,span[1]));
    dev_send(SAP1_OP_NOR_HASH,span,sizeof span); drive(200);
    const uint8_t *p=dev_fin(SAP1_OP_NOR_HASH,SAP1_OK,8);
    assert(le_word(p)==span[1] && le_word(p+4)==wire_crc(data,span[1]));
    assert(!model_mutations);
}

/* The native NOR is ordinary RAM. Count bytes through the shared reader too,
 * so a separate hash implementation cannot pass just because the model is RAM. */
static unsigned nor_crc_bytes;
int __real_nor_stream_crc_read(uint32_t,void *,uint32_t,uint32_t *);
int __wrap_nor_stream_crc_read(uint32_t off,void *dst,uint32_t len,uint32_t *crc) {
    int rc=__real_nor_stream_crc_read(off,dst,len,crc);
    if (!rc) nor_crc_bytes+=len;
    return rc;
}
static void check_nor_hash_and_pull(uint32_t off,uint32_t len,uint32_t expected) {
    const uint32_t span[]={off,len};
    nor_crc_bytes=0;
    dev_send(SAP1_OP_NOR_HASH,span,sizeof span); drive(400);
    const uint8_t *tail=dev_fin(SAP1_OP_NOR_HASH,SAP1_OK,8);
    assert(le_word(tail)==len && le_word(tail+4)==expected);
    assert(nor_crc_bytes==len);

    nor_crc_bytes=0;
    dev_send(SAP1_OP_NOR_PULL,span,sizeof span); drive(400);
    dev_ready(2,1,len);
    assert(cursor+len<=captured_length && !memcmp(captured+cursor,nor_flash+off,len));
    assert(wire_crc(captured+cursor,len)==expected); cursor+=len;
    raw_fin(SAP1_OP_NOR_PULL,len,expected);
    assert(nor_crc_bytes==len);
}
static void dev_nor_unit_hash(void) {
    const uint32_t off=14*NOR_UNIT;
    const unsigned writes=model_mutations;
    uint8_t *unit=nor_flash+off;
    /* Independent zlib golden values. Both full-unit FF cases have FF edges. */
    memset(unit,0,NOR_UNIT);
    check_nor_hash_and_pull(off,NOR_UNIT,0x7ee8cdcd);
    memset(unit,255,NOR_UNIT);
    check_nor_hash_and_pull(off,NOR_UNIT,0x154803cc);
    for (unsigned i=0;i<128;++i) unit[NOR_UNIT/2+i]=(uint8_t)i;
    check_nor_hash_and_pull(off,NOR_UNIT,0x54fca3a6);
    check_nor_hash_and_pull(off+65535,513,0x76467101);
    check_nor_hash_and_pull(off+65539,3,0xe90156c0);
    const uint32_t whole[]={off,NOR_UNIT};
    model_fail_address=NOR_BASE+off+NOR_UNIT/2;
    dev_send(SAP1_OP_NOR_HASH,whole,sizeof whole); drive(400);
    dev_fin(SAP1_OP_NOR_HASH,SAP1_ENGINE_ERROR,0);
    assert(whiteboard_get()->job.error==NOR_BUS && model_fail_seen==1);
    model_fail_address=0;
    check_nor_hash_and_pull(off,NOR_UNIT,0x54fca3a6);
    assert(model_mutations==writes);
    puts("PASS SAP1 NOR hash/pull: zero, erased, 128 nonuniform interior bytes, unaligned ranges, mid-unit fault and fresh hash");
}

static void dev_nor_push_stream(void) {
    const uint32_t unit=14u, off=unit*NOR_UNIT;
    static uint8_t img[NOR_UNIT];
    for (unsigned i=0;i<NOR_UNIT;++i) img[i]=(uint8_t)((i*41u+0x37u)&0xffu);
    uint32_t old_crc=wire_crc(nor_flash+off,NOR_UNIT);
    uint32_t new_crc=wire_crc(img,NOR_UNIT);
    /* dev_nor_unit_hash() left nor_diag.poisoned=1: verify --no-confirm refuses even ordinary unit 14,
     * while live-CRC push emits WARNING NOR poisoned as SAP1_K_TEXT before READY_STREAM and succeeds. */
    assert(nor_diag.poisoned);
    unsigned mut_before=model_mutations;
    uint8_t nc_push[17];
    const uint32_t ord_nc[]={off,NOR_UNIT,0u,new_crc};
    memcpy(nc_push,ord_nc,16); nc_push[16]=SAP1_DEV_FLAG_NOCONFIRM;
    dev_send(SAP1_OP_NOR_PUSH,nc_push,sizeof nc_push); drive(400);
    dev_fin(SAP1_OP_NOR_PUSH,SAP1_ENGINE_ERROR,0);
    assert(whiteboard_get()->job.error==100 && model_mutations==mut_before);
    const uint32_t push_args[]={off,NOR_UNIT,old_crc,new_crc};
    dev_send(SAP1_OP_NOR_PUSH,push_args,sizeof push_args); drive(400);
    unsigned tn=0;
    const uint8_t *tp=dev_frame(SAP1_K_TEXT,0,&tn);
    assert(tn>20 && memcmp(tp,"WARNING NOR poisoned",20)==0);
    dev_ready(1,1,NOR_UNIT);
    assert(cursor==captured_length);
    input_bytes(img,NOR_UNIT);
    drive(2000);
    raw_fin(SAP1_OP_NOR_PUSH,NOR_UNIT,new_crc);
    assert(!memcmp(nor_flash+off,img,NOR_UNIT));
    /* Clear poison and test unpoisoned ordinary + boot/tail protection. */
    nor_model_attach();
    memcpy(nor_flash+off,img,NOR_UNIT);
    /* Repeat with stale old_crc: refused pre-stream with detail=100. */
    dev_send(SAP1_OP_NOR_PUSH,push_args,sizeof push_args); drive(400);
    dev_fin(SAP1_OP_NOR_PUSH,SAP1_ENGINE_ERROR,0);
    assert(whiteboard_get()->job.error==100);
    /* --no-confirm on protected boot (unit 0) and calibration/identity tail (NOR_EG_END) refused pre-stream. */
    mut_before=model_mutations;
    const uint32_t boot_nc[]={0u,NOR_UNIT,0u,new_crc};
    memcpy(nc_push,boot_nc,16); nc_push[16]=SAP1_DEV_FLAG_NOCONFIRM;
    dev_send(SAP1_OP_NOR_PUSH,nc_push,sizeof nc_push); drive(400);
    dev_fin(SAP1_OP_NOR_PUSH,SAP1_ENGINE_ERROR,0);
    assert(whiteboard_get()->job.error==100 && model_mutations==mut_before);
    const uint32_t tail_nc[]={NOR_EG_END,NOR_UNIT,0u,new_crc};
    memcpy(nc_push,tail_nc,16); nc_push[16]=SAP1_DEV_FLAG_NOCONFIRM;
    dev_send(SAP1_OP_NOR_PUSH,nc_push,sizeof nc_push); drive(400);
    dev_fin(SAP1_OP_NOR_PUSH,SAP1_ENGINE_ERROR,0);
    assert(whiteboard_get()->job.error==100 && model_mutations==mut_before);
    uint8_t nc_erase[9];
    const uint32_t tail_e[]={NOR_EG_END/NOR_UNIT,0u};
    memcpy(nc_erase,tail_e,8); nc_erase[8]=SAP1_DEV_FLAG_NOCONFIRM;
    dev_send(SAP1_OP_NOR_ERASE,nc_erase,sizeof nc_erase); drive(400);
    dev_fin(SAP1_OP_NOR_ERASE,SAP1_ENGINE_ERROR,0);
    assert(whiteboard_get()->job.error==100 && model_mutations==mut_before);
    /* Ranged nor-write-stream (0x3b) over real CDC/DWC3 slots (unpoisoned, zero leading text). */
    static uint8_t span_data[4096];
    for (unsigned i=0;i<sizeof span_data;++i) span_data[i]=(uint8_t)((i*17u+3u)&0xffu);
    uint32_t span_crc=wire_crc(span_data,sizeof span_data);
    const uint32_t ws_args[]={off+0x1004u,sizeof span_data,new_crc,span_crc};
    dev_send(SAP1_OP_NOR_WRITE_STREAM,ws_args,sizeof ws_args); drive(400);
    dev_ready(1,1,sizeof span_data);
    assert(cursor==captured_length);
    input_bytes(span_data,sizeof span_data);
    drive(2000);
    raw_fin(SAP1_OP_NOR_WRITE_STREAM,sizeof span_data,span_crc);
    assert(!memcmp(nor_flash+off+0x1004u,span_data,sizeof span_data));
    assert(nor_flash[off]==0xffu && nor_flash[off+0x1000u]==0xffu);
    /* Restore unit 14 via --no-confirm on unpoisoned ordinary unit. */
    memcpy(nc_push,ord_nc,16); nc_push[16]=SAP1_DEV_FLAG_NOCONFIRM;
    dev_send(SAP1_OP_NOR_PUSH,nc_push,sizeof nc_push); drive(400);
    dev_ready(1,1,NOR_UNIT);
    input_bytes(img,NOR_UNIT); drive(2000);
    raw_fin(SAP1_OP_NOR_PUSH,NOR_UNIT,new_crc);
    assert(!memcmp(nor_flash+off,img,NOR_UNIT));
    puts("PASS SAP1 NOR push/write-stream over real DWC3/CDC: poisoned escalation, boot+tail --no-confirm refusal, ordinary --no-confirm, ranged stream");
}

static void dev_card_activate(void) {
    const unsigned op=SAP1_OP_CARD_ACTIVATE;
    assert(sap1_opmap()[op/8]&(1u<<(op%8)));
    dev_push("IMG-X.BIN",(const uint8_t *)"old",3);
    dev_send(op,"IMG-X.BIN",9); dev_fin(op,SAP1_OK,0);
    dev_push("IMG-Y.BIN",(const uint8_t *)"new",3);
    dev_send(op,"img-y.bin",9); dev_fin(op,SAP1_OK,0);
    dev_send(SAP1_OP_CARD_HASH,"SAPPLED.BIN",11);
    assert(le_word(dev_fin(SAP1_OP_CARD_HASH,SAP1_OK,8)+4)==wire_crc("new",3));
    dev_send(SAP1_OP_CARD_HASH,"PARK.BIN",8);
    assert(le_word(dev_fin(SAP1_OP_CARD_HASH,SAP1_OK,8)+4)==wire_crc("old",3));
    dev_send(op,"sappled.bin",11); dev_fin(op,SAP1_OK,0);
    dev_send(op,"SAPPLED.txt",11); dev_fin(op,SAP1_ENGINE_ERROR,0);
    assert(whiteboard_get()->job.error==FR_INVALID_NAME);
    dev_send(op,NULL,0); dev_fin(op,SAP1_BAD_ARGS,0);
    dev_send(op,"X\0Y",3); dev_fin(op,SAP1_BAD_ARGS,0);
    puts("PASS SAP1 card activate: upload -> canonical boot file, parked bytes, invalid names");
}

/* Feed the same synthetic checkpoint/map-vector rows as the independent FTL
 * fixture through the NAND controller model, including actual page admission. */
static struct { uint32_t row; uint8_t observation[NAND_SPAN]; } media_rows[192];
static uint8_t blank_page[NAND_SPAN];
static unsigned media_count, damaged_row=UINT32_MAX;
static void logical_page(uint32_t row) {
    nm.observation=blank_page;
    for (unsigned i=0;i<media_count;++i)
        if (media_rows[i].row==row) { nm.observation=media_rows[i].observation; break; }
    nm.completion=row==damaged_row ? 0xc002 : 0x8000;
}
static void dev_nand(int logical) {
    const unsigned count=8, fmt=logical ? 3 : 2, stride=logical ? 2064 : 2088;
    const unsigned op=logical ? SAP1_OP_NAND_LPULL : SAP1_OP_NAND_PULL;
    const unsigned total=4*64+2560+count*stride;
    uint32_t args[5]={0xbeada551,0,0,0,count-1};
    if (logical) {
        FILE *f=fopen("build-shell/tests/sap1-ftl-pages.bin","rb"); assert(f);
        media_count=fread(media_rows,sizeof media_rows[0],192,f);
        assert(media_count>0 && media_count<192 && feof(f)); assert(!fclose(f));
        memset(blank_page,255,sizeof blank_page); nm.row_source=logical_page;
        args[0]=0; args[1]=count-1;
#ifdef PAYLOAD_MILESTONE_N
        nand_ftl_boot_mount(0);
        assert(whiteboard_get()->info.mount==WB_READY);
#endif
        /* Inject a physical error on the data page for LPN 2 after mount. */
        dev_send(SAP1_OP_NAND_LSTAT,NULL,0); drive(400); (void)dev_fin(SAP1_OP_NAND_LSTAT,SAP1_OK,0);
        for (unsigned i=0;i<media_count;++i) {
            const uint8_t *tag=media_rows[i].observation+2048;
            if (tag[0]==255 && tag[1]==2 && le_word(tag+4)==2) damaged_row=media_rows[i].row;
        }
        assert(damaged_row!=UINT32_MAX);
    } else { open_kind=1; nm.page_hook=open_page; }
    dev_send(op,args,logical ? 8 : 20); drive(500);
    const uint8_t *ready=dev_ready(2,fmt,total);
    const uint32_t job=le_word(ready+24), nonce=le_word(ready+28);
    assert(le_word(ready+16)==0 && le_word(ready+20)==count && job && nonce==(logical ? 0 : args[0]));
    unsigned end=cursor+total, emitted=0;
    for (unsigned seq=0;seq<4;++seq) {
        const uint8_t *p=(const uint8_t *)captured+cursor; unsigned bytes=le_word(p+32),pages=le_word(p+24);
        assert(cursor+64+bytes<=captured_length && !memcmp(p,"NDP2",4));
        assert(le_word(p+4)==(seq==0 ? 1u : seq==3 ? 3u : 2u) && le_word(p+8)==seq);
        assert(le_word(p+12)==cdc_generation() && le_word(p+16)==nonce && le_word(p+56)==job);
        assert(le_word(p+36)==wire_crc(p+64,bytes) && le_word(p+60)==wire_crc(p,60));
        if (seq==1 || seq==2) {
            assert(le_word(p+28)==stride && bytes==pages*stride && pages==(seq==1 ? 7u : 1u));
            for (unsigned i=0;i<pages;++i) {
                struct nand_record rec; const uint8_t *r=p+64+i*stride;
                memcpy(&rec,r,16);
                if (!logical) assert(!(rec.flags&NP_VALID) && (rec.flags>>8)==ND_ECC);
                else if (emitted==1) assert((rec.flags&NP_VALID) && r[16]==0x5a);
                else if (emitted==2) assert(!(rec.flags&(NP_VALID|NP_UNMAPPED)));
                else assert((rec.flags&NP_UNMAPPED) && rec.row==UINT32_MAX && !r[16]);
                ++emitted;
            }
        }
        cursor+=64+bytes;
    }
    assert(cursor==end && emitted==count);
    const uint8_t *tail=dev_fin(op,SAP1_OK,32);
    assert(tail[0]==fmt && tail[1]==SAP1_END_FULL && le_word(tail+4)==job && le_word(tail+8)==total);
    assert(le_word(tail+16)==count && le_word(tail+20)==count && le_word(tail+24)==(logical ? 1 : count));
    assert(le_word(tail+28)==(logical ? count-2 : 0));
}
/* Verify SAP1 dev patch check/apply preimage refusal against catalogued PATCH_EG
 * (unit 11 = 0x160000, inside the 24-unit synthetic NOR array). */
static void dev_consent(void) {
    unsigned writes=model_mutations, nand_writes=nm.programs, erases=nm.erases;
    uint8_t file[512];
    FILE *f=fopen("build-shell/tests/sap1-scratch.spt","rb"); assert(f);
    unsigned size=fread(file,1,sizeof file,f); assert(size && size<sizeof file && feof(f)); assert(!fclose(f));
    dev_push("SCRATCH.SPT",file,size);
    const char check[]="\0SCRATCH.SPT";
    dev_send(SAP1_OP_NOR_PATCH_CHECK,check,sizeof check-1); drive(1000);
    (void)dev_fin(SAP1_OP_NOR_PATCH_CHECK,SAP1_OK,0);
    dev_send(SAP1_OP_NAND_PATCH_APPLY,check+1,sizeof check-2); drive(1000);
    (void)dev_fin(SAP1_OP_NAND_PATCH_APPLY,SAP1_ENGINE_ERROR,0);

    /* Patch apply has no consent challenge: target-region preimage mismatch
     * aborts directly with PATCH_PREIMAGE and zero mutations (and zero CHALLENGE frames). */
    assert(size > sizeof(struct patch_header) + sizeof(struct patch_record));
    file[sizeof(struct patch_header) + offsetof(struct patch_record, original_crc32)] ^= 1u;
    patch_digest(file + sizeof(struct patch_header), size - sizeof(struct patch_header),
                 file + offsetof(struct patch_header, body));
    dev_push("DRIFT.SPT",file,size);
    dev_send(SAP1_OP_NOR_PATCH_APPLY,"DRIFT.SPT",9); drive(1000);
    (void)dev_fin(SAP1_OP_NOR_PATCH_APPLY,SAP1_ENGINE_ERROR,0);
    assert(whiteboard_get()->job.error==PATCH_PREIMAGE && model_mutations==writes && nm.programs==nand_writes && nm.erases==erases);
}
#ifdef PAYLOAD_MILESTONE_N
static uint8_t *dev_rw_nand;
static void dev_rw_row(uint32_t row) {
    assert(row < 65536u && dev_rw_nand);
    const uint8_t *p = dev_rw_nand + (size_t)row * NAND_SPAN;
    nm.observation = p;
    unsigned ff = 1u;
    for (unsigned i = 0; i < NAND_SPAN; ++i) if (p[i] != 0xffu) { ff = 0; break; }
    nm.completion = ff ? 0xc002u : 0x8000u;
}
static void dev_rw_mutate(unsigned erase, uint32_t row, const uint8_t *data) {
    assert(row < 65536u && dev_rw_nand);
    if (erase) {
        assert((row & 63u) == 0);
        memset(dev_rw_nand + (size_t)row * NAND_SPAN, 0xff, 64u * NAND_SPAN);
    } else {
        memcpy(dev_rw_nand + (size_t)row * NAND_SPAN, data, NAND_SPAN);
    }
}
static unsigned dev_make_patch_and_revert_reads(unsigned nrec, uint32_t eg_base,
                                                const uint8_t *stock_u0, uint8_t *expected_patched,
                                                unsigned *out_accesses) {
    memcpy(nor_flash + eg_base, stock_u0, NOR_UNIT);
    memcpy(expected_patched, stock_u0, NOR_UNIT);

    const uint32_t body_len = nrec * (uint32_t)sizeof(struct patch_record) + nrec * 4u;
    const uint32_t file_len = (uint32_t)sizeof(struct patch_header) + body_len;
    uint8_t *zplugin = calloc(1, file_len);
    assert(zplugin);
    struct patch_header *h = (struct patch_header *)(void *)zplugin;
    memcpy(h->magic, PATCH_MAGIC, 8);
    h->version = PATCH_FORMAT_V6;
    h->header_bytes = sizeof *h;
    h->record_bytes = sizeof(struct patch_record);
    h->count = nrec;
    h->region = PATCH_EG;
    h->firmware = 0x1000au;
    memcpy(h->vendor, PAYLOAD_VENDOR_NAME, sizeof PAYLOAD_VENDOR_NAME);
    memcpy(h->model, PAYLOAD_MODEL_NAME, sizeof PAYLOAD_MODEL_NAME);
    const struct patch_region *reg = patch_find_region(PATCH_EG, 0x1000au);
    assert(reg && reg->base == eg_base);
    h->region_bytes = reg->length;
    h->table = sizeof *h;
    h->data = sizeof *h + nrec * sizeof(struct patch_record);
    h->file_bytes = file_len;

    struct patch_record *recs = (struct patch_record *)(void *)(zplugin + h->table);
    uint8_t *lits = zplugin + h->data;
    for (unsigned i = 0; i < nrec; ++i) {
        uint32_t off = i * 256u + 4u;
        uint8_t rep[4] = { (uint8_t)(i ^ 0x5au), (uint8_t)(i + 3u), 0xc3u, 0x3cu };
        recs[i].region = PATCH_EG;
        recs[i].length = 4u;
        recs[i].offset = off;
        recs[i].data = h->data + i * 4u;
        recs[i].original_crc32 = crc32_update(UINT32_MAX, stock_u0 + off, 4u) ^ UINT32_MAX;
        recs[i].result_crc32 = crc32_update(UINT32_MAX, rep, 4u) ^ UINT32_MAX;
        memcpy(lits + i * 4u, rep, 4u);
        memcpy(expected_patched + off, rep, 4u);
    }
    patch_digest(zplugin + h->table, body_len, h->body);
    dev_push("DEVREV.SPT", zplugin, file_len);
    free(zplugin);

    dev_send(SAP1_OP_PATCH_APPLY, "DEVREV.SPT", 10);
    drive(4000);
    (void)dev_fin(SAP1_OP_PATCH_APPLY, SAP1_OK, 0);
    assert(!memcmp(nor_flash + eg_base, expected_patched, NOR_UNIT));
    assert(whiteboard_get()->job.archive == WB_PRESENT);
    assert(whiteboard_get()->job.durable_phase == HIST_ACTIVE);

    unsigned reads_before = nd.reads, acc_before = nm.accesses;
    dev_send(SAP1_OP_REVERT, NULL, 0);
    drive(4000);
    (void)dev_fin(SAP1_OP_REVERT, SAP1_OK, 0);
    unsigned revert_reads = nd.reads - reads_before;
    *out_accesses = nm.accesses - acc_before;
    assert(!memcmp(nor_flash + eg_base, stock_u0, NOR_UNIT));
    assert(whiteboard_get()->job.archive == WB_EMPTY);
    return revert_reads;
}
static void dev_patch_apply_and_revert(void) {
    /* Full end-to-end SAP1_OP_PATCH_APPLY + SAP1_OP_REVERT on PAYLOAD_DEV_EXTRACT=1
     * (real shell.c + client_framed.c + patch_job.c + history_mixed.c + nand_ftl.c +
     * nand.c + nand_write_hw.c + nor.c + dwc3/ep0/cdc) comparing 4 vs 256 extents. */
    const uint32_t eg_base = 0x160000u; /* Physical NOR unit 11 (within 24-unit nor_model). */
    assert(eg_base + NOR_UNIT <= MODEL_FLASH_BYTES);
    dev_rw_nand = malloc((size_t)65536u * NAND_SPAN);
    assert(dev_rw_nand);
    memset(dev_rw_nand, 0xff, (size_t)65536u * NAND_SPAN);
    for (unsigned i = 0; i < media_count; ++i)
        memcpy(dev_rw_nand + (size_t)media_rows[i].row * NAND_SPAN, media_rows[i].observation, NAND_SPAN);
    nm.row_source = dev_rw_row;
    nm.mutate_hook = dev_rw_mutate;
    nm.mutate_completion = 0x8000u;
    nm.completion = 0x8000u;
    damaged_row = UINT32_MAX;
    nand_ftl_invalidate();
    whiteboard_writer()->info.known &= ~16u;
    whiteboard_writer()->info.card = 4u;
    nand_ftl_boot_mount(0);
    assert(whiteboard_get()->info.mount == WB_READY && !nd.poison);

    static uint8_t stock_u0[NOR_UNIT], expected_patched[NOR_UNIT];
    for (unsigned i = 0; i < NOR_UNIT; ++i) stock_u0[i] = (uint8_t)((i * 37u + 11u) & 0xffu);

    /* 1. Differential O(pages) vs O(extents) + fast-lane (nand_capture ~8-9 MMIO/read, not
     *    legacy nand_read_once ~25+ MMIO/read) check across 4 vs 256 extents. */
    unsigned acc4 = 0, acc256 = 0;
    unsigned r4 = dev_make_patch_and_revert_reads(4u, eg_base, stock_u0, expected_patched, &acc4);
    unsigned r256 = dev_make_patch_and_revert_reads(256u, eg_base, stock_u0, expected_patched, &acc256);
    /* Uncached precheck+write would add ~4 * 252 = +1008 reads; cached fast lane adds only ~pages (<80). */
    assert(r256 < r4 + 80u);
    /* Zero publish/cleanup cold remounts + erased_mask keep 1-unit revert well under 250 physical reads. */
    assert(r256 < 250u);
    /* Every physical read during revert uses nand_capture (~8-9 MMIO accesses/page, well below 14). */
    assert(r256 > 0 && acc256 < r256 * 14u);

    /* 2. Re-apply 256 extents, then verify uncommitted epoch reset mid-REVERT answers HELLO
     *    immediately without wedging or mutating NOR. */
    dev_send(SAP1_OP_PATCH_APPLY, "DEVREV.SPT", 10);
    drive(4000);
    (void)dev_fin(SAP1_OP_PATCH_APPLY, SAP1_OK, 0);
    unsigned muts_before = model_mutations;
    /* Deliver SAP1_OP_REVERT and step just until the job is active in uncommitted precheck. */
    dev_request_frame_steps(SAP1_OP_REVERT, NULL, 0, 0, 1);
    for (unsigned i = 0; i < 64 && !patch_job_active(); ++i) drive(1);
    assert(patch_job_active() && !patch_job_confirmed());
    fresh_session();
    drive(20);
    assert(!patch_job_active());
    dev_hello();
    assert(model_mutations == muts_before);
    assert(!memcmp(nor_flash + eg_base, expected_patched, NOR_UNIT));
    /* Finish clean revert after reconnect. */
    dev_send(SAP1_OP_REVERT, NULL, 0);
    drive(4000);
    (void)dev_fin(SAP1_OP_REVERT, SAP1_OK, 0);
    assert(!memcmp(nor_flash + eg_base, stock_u0, NOR_UNIT));

    /* 3. Bug A (read_phys_fast splice/private leak), Bug C (pre-start WB_TRANSFER),
     *    and SAP1_OP_HISTORY subop SAP1_HISTORY_PURGE (discard archive without NOR touch). */
    dev_send(SAP1_OP_PATCH_APPLY, "DEVREV.SPT", 10);
    drive(4000);
    (void)dev_fin(SAP1_OP_PATCH_APPLY, SAP1_OK, 0);
    assert(whiteboard_get()->job.archive == WB_PRESENT);
    /* Plant stale erased-page residue from boot mount, then run SAP1_OP_HISTORY (read_phys_fast). */
    nd.page.row = 755u; nd.page.status = 0x0000c002u;
    nd.page.flags = NP_GUARD | NP_OBSERVED; nd.stage = 730u; nd.measured |= NM_META;
    dev_send(SAP1_OP_HISTORY, NULL, 0);
    drive(400);
    (void)dev_fin(SAP1_OP_HISTORY, SAP1_OK, 0);
    assert(!(nd.page.flags & NP_VALID) && !(nd.measured & NM_META));

    /* Refused nand-dump while occupied: ND_BUSY, not WB_TRANSFER, no private ROOT_B tag leak. */
    const uint32_t dump_range[] = {0, 1, 0, 2};
    dev_send(SAP1_OP_NAND_DUMP, dump_range, sizeof dump_range);
    drive(400);
    char diag_text[2048];
    unsigned diag_len = 0, fn = 0;
    while (cursor + 28 <= captured_length && (uint8_t)captured[cursor + 2] == SAP1_K_TEXT) {
        const uint8_t *t = dev_frame(SAP1_K_TEXT, 0, &fn);
        unsigned take = diag_len + fn < sizeof diag_text - 1 ? fn : (sizeof diag_text - 1 - diag_len);
        if (take) { memcpy(diag_text + diag_len, t, take); diag_len += take; }
    }
    diag_text[diag_len] = 0;
    const uint8_t *fin = dev_frame(SAP1_K_FIN, SAP1_ENGINE_ERROR, &fn);
    assert(fn == SAP1_FIN_COMMON && fin[0] == SAP1_OP_NAND_DUMP && fin[1] != WB_TRANSFER);
    assert(whiteboard_get()->job.error == ND_BUSY);
    assert(strstr(diag_text, "retained_meta24=unmeasured") != NULL);
    assert(strstr(diag_text, "3fd70000") == NULL);

    /* History purge clears NAND archive to WB_EMPTY without touching NOR. */
    muts_before = model_mutations;
    const uint8_t purge_sub = SAP1_HISTORY_PURGE;
    dev_send(SAP1_OP_HISTORY, &purge_sub, 1);
    drive(4000);
    (void)dev_fin(SAP1_OP_HISTORY, SAP1_OK, 0);
    assert(model_mutations == muts_before);
    assert(!memcmp(nor_flash + eg_base, expected_patched, NOR_UNIT));
    assert(whiteboard_get()->job.archive == WB_EMPTY && nand_history_mapped() == 0);
    /* Second purge on empty archive is an idempotent no-op. */
    dev_send(SAP1_OP_HISTORY, &purge_sub, 1);
    drive(400);
    (void)dev_fin(SAP1_OP_HISTORY, SAP1_OK, 0);
    assert(whiteboard_get()->job.archive == WB_EMPTY && nand_history_mapped() == 0);

    /* 4. Bug B: repeated nand-dump + nand-verify on mounted FTL without WB_UNSEEN lockout. */
    dev_send(SAP1_OP_NAND_DUMP, dump_range, sizeof dump_range);
    drive(400);
    (void)dev_fin(SAP1_OP_NAND_DUMP, SAP1_OK, 0);
    assert(whiteboard_get()->job.archive == WB_EMPTY);
    dev_send(SAP1_OP_NAND_VERIFY, NULL, 0);
    drive(400);
    (void)dev_fin(SAP1_OP_NAND_VERIFY, SAP1_OK, 0);
    dev_send(SAP1_OP_NAND_DUMP, dump_range, sizeof dump_range);
    drive(400);
    (void)dev_fin(SAP1_OP_NAND_DUMP, SAP1_OK, 0);
    assert(whiteboard_get()->job.archive == WB_EMPTY);

    nm.mutate_hook = NULL;
    nm.row_source = logical_page;
    free(dev_rw_nand);
    dev_rw_nand = NULL;
}
#endif
static void dev_failed_streams(void) {
    uint8_t limit[]={0,0,0,0,'L','.','B','I','N'};
    unsigned writes=shell_fixture_writes();
    dev_le(limit,134217729,4);
    dev_send(SAP1_OP_CARD_PUSH,limit,sizeof limit);
    (void)dev_fin(SAP1_OP_CARD_PUSH,SAP1_BAD_ARGS,0);
    assert(shell_fixture_writes()==writes);
    dev_le(limit,134217728,4);
    dev_send(SAP1_OP_CARD_PUSH,limit,sizeof limit);
    dev_ready(1,1,134217728);
    fresh_session(); dev_hello();

    const uint8_t arg[]={64,0,0,0,'T','.','B','I','N'};
    uint8_t data[65]={10,1,0xf1};
    dev_send(SAP1_OP_CARD_PUSH,arg,sizeof arg); dev_ready(1,1,64);
    uint8_t summary[SAP1_VIEW0_BYTES];
    assert(whiteboard_encode(0,summary,sizeof summary)==sizeof summary && summary[1]==SAP1_LINK_BODY_RX);
    setup(0xc0,0x53,1,0,sizeof summary);
    assert(usb.state==EP0_DATA_IN && !memcmp((void *)(memory.cpu+USB_CTRL_OFF),summary,sizeof summary));
    read_status();
    close_failure=1; input_bytes(data,64); drive(80);
    const uint8_t *p=dev_fin(SAP1_OP_CARD_PUSH,SAP1_ENGINE_ERROR,32);
    assert(p[1]==SAP1_END_FULL && le_word(p+20)==64 && whiteboard_get()->job.error==FR_DISK_ERR);

    dev_send(SAP1_OP_CARD_PUSH,arg,sizeof arg); dev_ready(1,1,64);
    input_bytes(data,65); drive(80);
    assert(sap1_link()==SAP1_LINK_FAULT && cursor==captured_length && whiteboard_get()->job.result==WB_ERROR);
    fresh_session(); dev_hello();
    dev_send(SAP1_OP_CARD_PUSH,arg,sizeof arg); dev_ready(1,1,64);
    input_bytes(data,7); drive(4); shell_tick(SHELL_XFER_IDLE_US); drive(60);
    assert(sap1_link()==SAP1_LINK_FAULT && cursor==captured_length && whiteboard_get()->job.result==WB_ERROR);
    fresh_session(); dev_hello();
    dev_push("T.BIN",data,64);
    read_failure=1;
    dev_send(SAP1_OP_CARD_PULL,"T.BIN",5); dev_ready(2,1,64);
    assert(sap1_link()==SAP1_LINK_FAULT && cursor==captured_length && whiteboard_get()->job.result==WB_ERROR);
}

#if SAPP_ZR_POWEROFF
/* The USB fixture runs the real FIN completion and card flush. The linked
 * image fixture executes the terminal GPIO instructions themselves. */
#include <setjmp.h>
static const uint8_t poweroff_selector=SAP1_POWER_OFF;
static jmp_buf terminal_observed;
static unsigned terminal_count;

_Noreturn void zr_loader_power_exit(void) {
    assert(!cdc_poweroff_fin_bytes && !usb.ep[2].active && !usb_diag.failure);
    ++terminal_count;
    longjmp(terminal_observed,1);
}

static void poweroff_fin_in_flight(unsigned fs) {
    whiteboard_init(); start_xfer_fixture(fs); probe_init(); dev_hello();
    unsigned flushes=shell_fixture_flushes();
    hold_tx=1;
    dev_send(SAP1_OP_POWEROFF,&poweroff_selector,1);
    assert(shell_fixture_flushes()==flushes+1 && !cdc_poweroff_fin_bytes);
    assert(usb.ep[2].active && !usb.ep[2].stream);
    uint8_t *tx=(uint8_t *)(uintptr_t)(memory.cpu+usb.ep[2].buffer_offset);
    static const char notice[]="SHUTDOWN stock=loader-gpio\r\n";
    unsigned length=sizeof notice-1;
    assert(tx[2]==SAP1_K_TEXT && usb.ep[2].programmed>=length);
    assert(!memcmp(tx+usb.ep[2].programmed-length,notice,length));
    bulk_complete(2,0);
    drive(10);
    assert(cdc_poweroff_fin_bytes==40 && usb.ep[2].active && usb.ep[2].programmed==40);
    assert(!usb.ep[2].stream && usb.ep[2].count==1);
    memcpy(captured,tx,40); cursor=0; captured_length=40;
    (void)dev_fin(SAP1_OP_POWEROFF,SAP1_OK,0);
    unsigned starts_before=starts[2];
    drive(30);
    assert(starts[2]==starts_before && terminal_count==0 && cdc_poweroff_fin_bytes==40);
}

static void poweroff_qualification(void) {
    terminal_count=0;
    whiteboard_init(); start_xfer_fixture(0); probe_init(); dev_hello();
    unsigned flushes=shell_fixture_flushes();
    dev_send(SAP1_OP_POWEROFF,NULL,0); (void)dev_fin(SAP1_OP_POWEROFF,SAP1_UNAVAILABLE,0);
    dev_send(SAP1_OP_POWEROFF,"xx",2); (void)dev_fin(SAP1_OP_POWEROFF,SAP1_BAD_ARGS,0);
    dev_send(SAP1_OP_POWEROFF,"x",1); (void)dev_fin(SAP1_OP_POWEROFF,SAP1_BAD_ARGS,0);
    cdc_lease_diag.held_mask=1;
    dev_send(SAP1_OP_POWEROFF,&poweroff_selector,1); (void)dev_fin(SAP1_OP_POWEROFF,SAP1_BUSY,0);
    assert(shell_fixture_flushes()==flushes && !cdc_poweroff_fin_bytes);
    cdc_lease_diag.held_mask=0; shell_fixture_fail_opcode(0);
    dev_send(SAP1_OP_POWEROFF,&poweroff_selector,1); (void)dev_fin(SAP1_OP_POWEROFF,SAP1_ENGINE_ERROR,0);
    assert(!terminal_count && !cdc_poweroff_fin_bytes);
    end_xfer_fixture();
    for (unsigned c=0;c<7;++c) {
        poweroff_fin_in_flight(c&1);
        if (c==0) {
            setup(0x21,0x22,0,0,0); no_data_status(); assert(!cdc_service());
            assert(!cdc_poweroff_fin_bytes && usb.ep[2].ending); end_event(2);
        } else if (c==1) {
            device(1); assert(!cdc_poweroff_fin_bytes && usb.ep[2].ending); end_event(2);
        } else if (c==2) {
            assert(!usb_data_halt(2,1) && !cdc_poweroff_fin_bytes);
            end_event(2);
        } else if (c==3 || c==4) {
            if (c==3) { usb_trb(2)[3]&=~1u; usb_trb(2)[2]=1; }
            push_word((2<<1)|(1<<6));
            assert(usb_pump()==-USB_E_TRANSFER); /* residual or HWO */
        } else {
            if (!setjmp(terminal_observed)) {
                bulk_complete(2,0);
                assert(0 && "retired FIN must reach the stock GPIO sequence");
            }
            assert(terminal_count==1); terminal_count=0;
        }
        assert(!terminal_count);
        end_xfer_fixture();
    }
    puts("PASS shutdown: valid 40-byte FIN on FS/HS before stock GPIO tail; "
         "backpressure, DTR loss, bus reset, halt, short/owned DMA, "
         "invalid arguments, held lease and failed media flush");
}

#endif

static void sap1_dev_tests(void) {
#if SAPP_ZR_POWEROFF
    poweroff_qualification();
#endif
    whiteboard_init(); nand_setup(0); nor_model_attach(); trace_enabled=0; dev_hello();
    dev_cards();
    dev_nor_unit_hash();
    dev_nor_push_stream();
    dev_card_activate();
#ifdef PERF_PULL_BYTES
    dev_timed_card_pulls();
#endif
    puts("PASS SAP1 real USB slots, card upload/download/hash, file-backed NAND staging and NOR pull/hash");
#ifdef PAYLOAD_MILESTONE_N
    const uint32_t test_range[]={1,0,0,0,7};
    unsigned before=nm.commands;
    dev_send(SAP1_OP_NAND_PULL,test_range,sizeof test_range);
    (void)dev_fin(SAP1_OP_NAND_PULL,SAP1_ENGINE_ERROR,0);
    assert(whiteboard_get()->job.error==ND_BUSY && nm.commands==before);
    whiteboard_writer()->job.archive=WB_EMPTY; /* Discovery result for this synthetic blank archive. */
#endif
    uint32_t last[]={1023,63}, outside[]={1024,0}, dump[]={0,1,0,2};
    dev_send(SAP1_OP_NAND_READ,last,sizeof last); (void)dev_fin(SAP1_OP_NAND_READ,SAP1_OK,0);
    dev_send(SAP1_OP_NAND_READ,outside,sizeof outside); (void)dev_fin(SAP1_OP_NAND_READ,SAP1_ENGINE_ERROR,0);
    assert(whiteboard_get()->job.error==ND_RANGE);
    dev_send(SAP1_OP_NAND_DUMP,dump,sizeof dump); drive(250); (void)dev_fin(SAP1_OP_NAND_DUMP,SAP1_OK,0);
    dev_send(SAP1_OP_NAND_VERIFY,NULL,0); drive(250); (void)dev_fin(SAP1_OP_NAND_VERIFY,SAP1_OK,0);
    assert(nd.verified==2);
    dev_nand(0);
    puts("PASS SAP1 physical NDP2 header, two data batches, eight page errors, footer and one FIN");
    assert(nw.ready); fresh_session(); dev_hello(); assert(!nw.ready);
    nand_end(); whiteboard_init(); nand_setup(0); dev_hello();
    dev_nand(1);
    puts("PASS SAP1 logical NDP2 plus real FTL lookup, six holes, one error and one mapped page");
    damaged_row=UINT32_MAX; nm.completion=0x8000; whiteboard_writer()->job.archive=WB_EMPTY;
    dev_consent();
    puts("PASS SAP1 scoped check, cross-medium refusal, direct precheck preimage mismatch blocks target without challenge");
#ifdef PAYLOAD_MILESTONE_N
    dev_patch_apply_and_revert();
    puts("PASS SAP1 dev-extract end-to-end 256-extent apply + fast-lane revert + uncommitted epoch-reset HELLO recovery");
#endif
    nand_end();
    whiteboard_init(); start_xfer_fixture(0); dev_hello(); dev_failed_streams(); end_xfer_fixture();
    puts("PASS SAP1 EP0 during RX, failed close with full extent, short/excess RX and cut TX without FIN, fresh epoch recovery");
}
