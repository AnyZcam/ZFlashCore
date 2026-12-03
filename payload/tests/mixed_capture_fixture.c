/* Synthetic target bytes over a RAM copy of each stock FTL capture. */
#include "history_mixed.h"
#include "nand_ftl.h"
#include <string.h>
extern void hist_fixture_consent(unsigned);
extern int hist_media_mount(void *);
static struct patch_region regions[2];
static struct patch_identity capture_identity;
static struct mixed_store store;
static struct patch_bundle bundle;
static uint8_t unit[131072], *nor;
static unsigned nor_unit, cut_event;
extern void hist_cut_upper_data(void);
extern void hist_traffic(uint32_t out[5]);
static uint32_t root_before[5], intent_cost[2][5];

void mixed_intent_cost(unsigned copy,uint32_t out[5]) {
    memcpy(out,intent_cost[copy],sizeof intent_cost[copy]);
}
static void verified_root(const struct mixed_store *s) {
    if (s->root.phase!=HIST_INTENT || !s->copies) return;
    uint32_t now[5];
    hist_traffic(now);
    for (unsigned i=0;i<5;++i) intent_cost[s->copies-1][i]=now[i]-root_before[i];
}

const struct patch_identity *patch_device_identity(void) {
    return &capture_identity;
}
const struct patch_region *patch_find_region(uint32_t region,uint32_t fw) {
    if (region<1 || region>2 || regions[region-1].firmware!=fw) return NULL;
    return &regions[region-1];
}
static int mem_read(void *p,uint64_t off,void *dst,unsigned n) { memcpy(dst,(uint8_t *)p+off,n); return 0; }
static int read_unit(const struct patch_region *r,uint32_t i,uint8_t *p,unsigned *mapped) {
    if (r->id==PATCH_NISI) return nand_ftl_patch_page(i,p,mapped);
    memcpy(p,nor+i*nor_unit,nor_unit); *mapped=1; return 0;
}
static int write_unit(const struct patch_region *r,uint32_t i,const uint8_t *p,unsigned mapped) {
    if (r->id==PATCH_NISI) return nand_nisi_write_batch(i,2,mapped ? p : NULL,0);
    memcpy(nor+i*nor_unit,p,nor_unit); return 0;
}
void mixed_capture_cut(unsigned event) {
    cut_event=event;
    if (event==1) hist_cut_upper_data();
}
static int history_write_with_cut_batch(void *ctx,uint32_t lpn,const uint8_t *data,unsigned flush) {
    if (data && store.root.phase==HIST_INTENT && (lpn==HISTORY_FIRST || lpn==HISTORY_END-1))
        hist_traffic(root_before);
    int e=nand_history_write_batch(ctx,lpn,data,flush);
    if (e) return e;
    if (lpn!=HISTORY_FIRST && lpn!=HISTORY_END-1) return 0;
    int cut=(cut_event==2 && data && lpn==HISTORY_FIRST && store.root.phase==HIST_INTENT) ||
            (cut_event==3 && data && lpn==HISTORY_FIRST && store.root.inflight!=HISTORY_NONE) ||
            (cut_event==4 && !data && lpn==HISTORY_END-1) ||
            (cut_event==5 && !data && lpn==HISTORY_FIRST);
    if (cut) { cut_event=0; return ND_IO; }
    return 0;
}
static int history_write_with_cut(void *ctx,uint32_t lpn,const uint8_t *data) {
    return history_write_with_cut_batch(ctx,lpn,data,1u);
}
static void reset_archive_reader(void) {
    memset(&store,0,sizeof store);
    store.published=verified_root;
    store.io=(struct mixed_io){{NULL,nand_history_read,history_write_with_cut,nand_history_mount,1,history_write_with_cut_batch},nand_history_mapped,read_unit,write_unit};
}
int mixed_capture_recover(unsigned *result) {
    cut_event=0;
    if(hist_media_mount(NULL)) return PATCH_IO;
    reset_archive_reader();
    int e=mixed_open(&store); if (e) return e;
    result[0]=store.copies; result[1]=store.root.phase; result[2]=store.root.inflight;
    if(!store.copies) return nand_history_mapped()==0 ? PATCH_OK : PATCH_STATE;
    if ((e=mixed_restore_check(&store,unit)) || (e=mixed_restore_begin(&store,unit))) return e;
    while(store.root.phase==HIST_REVERTING)
        if ((e=mixed_restore_step(&store,unit))) return e;
    return mixed_cleanup(&store);
}
int mixed_capture_seed(void) {
    hist_fixture_consent(1);
    uint8_t zero[HISTORY_PAGE]={0};
    return nand_nisi_write(0,2,zero) || nand_nisi_write(1,2,NULL) || hist_media_mount(NULL);
}
int mixed_capture_run(const uint8_t *data,unsigned bytes,uint8_t *flash,unsigned length,unsigned block) {
    memset(intent_cost,0,sizeof intent_cost);
    if (bytes<sizeof(struct patch_envelope)+2*sizeof(struct patch_entry) || block>sizeof unit || length<block)
        return PATCH_FORMAT;
    const struct patch_reader file={(void *)data,mem_read,bytes};
    nor=flash; nor_unit=block;
    for (unsigned i=0;i<2;++i) {
        struct patch_entry ent; struct patch_header h;
        memcpy(&ent,data+sizeof(struct patch_envelope)+i*sizeof ent,sizeof ent);
        if (ent.offset>bytes || sizeof h>bytes-ent.offset) return PATCH_FORMAT;
        memcpy(&h,data+ent.offset,sizeof h);
        regions[i]=(struct patch_region){.id=i+1,.firmware=h.firmware,
            .length=i ? HISTORY_PAGE*2 : length,.unit=i ? HISTORY_PAGE : block};
        memcpy(regions[i].vendor,h.vendor,sizeof regions[i].vendor);
        memcpy(regions[i].model,h.model,sizeof regions[i].model);
        memcpy(regions[i].stock,h.original,32); memcpy(regions[i].package,h.package,32);
        if (!i) {
            memset(&capture_identity,0,sizeof capture_identity);
            memcpy(capture_identity.vendor,h.vendor,sizeof capture_identity.vendor);
            memcpy(capture_identity.model,h.model,sizeof capture_identity.model);
            capture_identity.firmware=h.firmware;
        }
    }
    reset_archive_reader();
    int e=patch_bundle_open(&bundle,&file);
    if (e || (e=mixed_plan(&store,&bundle,&file,"test.zplugin",nand_history_sequence())) ||
        (e=mixed_stage(&store,&bundle,unit))) return e;
    while (store.root.phase==HIST_PREPARED)
        if ((e=mixed_apply_step(&store,&bundle,unit))) return e;
    if (store.root.phase!=HIST_ACTIVE) return PATCH_STATE;
    if (hist_media_mount(NULL) || (e=mixed_open(&store)) || (e=mixed_restore_begin(&store,unit))) return e ? e : PATCH_IO;
    while (store.root.phase==HIST_REVERTING)
        if ((e=mixed_restore_step(&store,unit))) return e;
    return mixed_cleanup(&store);
}
