/* Run the qualification adapter with production storage primitives and their
 * existing synthetic NOR controller and NAND page/journal models. */
#define FTL_FIXTURE_CONTROL_HOOK 1
#define main original_ftl_test_main
#include "../../host/ftl_host_test.c"
#undef main
#include "client_flash_trial.h"
#include "nor_model.h"
#ifdef EG_BATCH_BYTES
#include "eg_perf.h"
static unsigned cut_after_words=UINT32_MAX;
#endif

static unsigned cut_after_physical=UINT32_MAX;
void patch_control_point(void) {
#ifdef EG_BATCH_BYTES
    if (model_array_writes>=cut_after_words) {
        cut_after_words=UINT32_MAX;
        assert(whiteboard_cancel(whiteboard_get()->job.job_serial));
    }
#endif
    if (writes_cnt+erases_cnt < cut_after_physical) return;
    cut_after_physical=UINT32_MAX;
    assert(whiteboard_cancel(whiteboard_get()->job.job_serial));
}
static void cancel_after_first_sector(void) {
    if (!model_mutations) return;
    model_pause_hook=NULL;
    assert(whiteboard_cancel(whiteboard_get()->job.job_serial));
}
static void qualify_nor(void) {
    enum { start=885*NOR_UNIT };
    _Alignas(8) uint8_t source[315], work[2048];
    _Static_assert(MODEL_FLASH_BYTES>=start+2*NOR_UNIT,"back both neighbors");
    nor_model_reset(); whiteboard_init(); patch_committed=0;
    memset(nor_flash,0x5a,MODEL_FLASH_BYTES);
    for (unsigned i=0;i<sizeof source;++i) source[i]=(uint8_t)(13*i);
    struct flash_trial trial={.role=UPDATE_EG,.phase=FT_PREIMAGE,.target_crc=UINT32_MAX};
    trial.package.member[UPDATE_EG].bytes=sizeof source;
    trial.required_crc=crc32_update(UINT32_MAX,nor_flash+start,NOR_UNIT)^UINT32_MAX;
    trial.stage_crc=crc32_update(UINT32_MAX,source,sizeof source);
    whiteboard_begin(SAP1_OP_FLASH,cur_gen);
    for (unsigned i=0;i<256;++i) assert(flash_trial_step(&trial,NULL,source,work,sizeof work)==PATCH_OK);
    assert(trial.phase==FT_CONSENT && !model_mutations);
    patch_committed=1;
    unsigned program_reads=0, compare_reads=0, program_pauses=0;
    for (unsigned i=0;i<2048 && trial.phase!=FT_DONE;++i) {
        enum trial_phase before=trial.phase;
        enum flash_phase phase=trial.seq.phase;
        unsigned reads=model_array_reads, pauses=model_pauses;
        assert(flash_trial_step(&trial,NULL,source,work,sizeof work)==PATCH_OK);
        if (before==FT_EXEC && phase==FS_PROGRAM) {
            program_reads+=model_array_reads-reads;
            program_pauses+=model_pauses-pauses;
        }
        if (before==FT_EXEC && phase==FS_COMPARE) compare_reads+=model_array_reads-reads;
    }
    assert(trial.phase==FT_DONE && trial.seq.verified==1 && !trial.seq.failures);
    assert(model_array_writes==NOR_UNIT/4 && model_mutations==1+model_array_writes);
    assert(compare_reads==NOR_UNIT/4);
#ifdef EG_BATCH_BYTES
    assert(eg_times.batches==NOR_UNIT/EG_BATCH_BYTES && eg_times.pages==NOR_UNIT/FLASH_NOR_PAGE);
    assert(program_reads==(EG_BATCH_BYTES==FLASH_NOR_PAGE ? 2*NOR_UNIT/4 : 0));
    printf("EG batch=%u pages=%u sessions=%u program_array_reads=%u group_compare_reads=%u "
           "array_stores=%u program_pause_hooks=%u done_polls=%u full_busy_slices=%u\n",
           EG_BATCH_BYTES,eg_times.pages,eg_times.batches,program_reads,compare_reads,
           model_array_writes,program_pauses,eg_times.samples,eg_times.slow_polls);
#else
    (void)program_pauses;
    assert(program_reads==2*NOR_UNIT/4);
#endif
    assert(!memcmp(nor_flash+start,source,sizeof source));
    for (unsigned i=0;i<MODEL_FLASH_BYTES;++i) {
        if (i<start || i>=start+NOR_UNIT) assert(nor_flash[i]==0x5a);
        else if (i>=start+sizeof source) assert(nor_flash[i]==0xff);
    }
    puts("PASS production NOR controller sequence, full FF tail and all surrounding units");
    /* One software group can cover two physical sectors. Latch cancel after
     * the first erase issues and verify that the second sector survives. */
    nor_model_reset(); model_geometry=NOR_UNIT/2;
    memset(nor_flash+start,0,NOR_UNIT);
    whiteboard_begin(SAP1_OP_FLASH,cur_gen); whiteboard_writer()->flash.kind=1;
    trial.phase=FT_EXEC;
    assert(flash_eg_begin(&trial.seq,1,source,sizeof source)==FS_MORE);
    model_pause_hook=cancel_after_first_sector;
    assert(flash_trial_step(&trial,NULL,source,work,sizeof work)==PATCH_CANCELLED);
    assert(model_mutations==1 && !model_array_writes);
    for (unsigned i=0;i<NOR_UNIT;++i) assert(nor_flash[start+i]==(i<model_geometry ? 255 : 0));
    puts("PASS cancellation between two physical NOR sectors in one software group");
}

#ifdef EG_BATCH_BYTES
static void qualify_eg_errors(void) {
    const uint32_t start=FLASH_SCRATCH_UNIT*NOR_UNIT;
    _Alignas(8) uint8_t block[EG_BATCH_BYTES], work[FLASH_LPAGE];
    for (unsigned i=0;i<sizeof block;++i) block[i]=(uint8_t)(i*13+7);
    nor_model_reset();
    patch_committed=0;
    eg_times=(struct eg_times){.active=1};
    assert(nor_eg_program(0,block,sizeof block)==NOR_ARGUMENT);
    patch_committed=1;
    assert(nor_eg_program(1,block,sizeof block)==NOR_ARGUMENT);
    assert(nor_eg_program(NOR_UNIT,block,sizeof block)==NOR_ARGUMENT);
    assert(nor_eg_program(0,block,sizeof block-4)==NOR_ARGUMENT && !model_mutations);
    eg_times.active=0;
    assert(nor_eg_program(0,block,sizeof block)==NOR_ARGUMENT);
    eg_times.active=1;
    whiteboard_begin(SAP1_OP_FLASH,cur_gen); whiteboard_writer()->flash.kind=1;
    model_program_busy=65;
    connected=0;  /* Confirmed physical work is independent of the observer. */
    assert(nor_eg_program(0,block,sizeof block)==NOR_OK);
    assert(eg_times.pages==sizeof block/256 && eg_times.slow_polls==2*eg_times.pages);
    assert(!memcmp(nor_flash+start,block,sizeof block));
    /* Public raw writes keep the ordinary blank check and 512-byte cap. */
    unsigned old_writes=model_array_writes;
    assert(nor_program(start,block,256)==NOR_NOT_ERASED);
    assert(nor_program(start+4096,block,NOR_DATA_MAX+4)==NOR_ARGUMENT);
    assert(model_array_writes==old_writes);
    connected=1;
    nor_model_reset();
    eg_times=(struct eg_times){.active=1};
    model_fail_write=1; model_fail_occurrence=1;
    model_fail_address=NOR_BASE+start+12;
    assert(nor_eg_program(0,block,sizeof block)==NOR_BUS && nor_diag.poisoned);
    assert(eg_times.pages==0 && model_array_writes==3 && nor_flash[start+12]==255);

    nor_model_reset();
    whiteboard_begin(SAP1_OP_FLASH,cur_gen); whiteboard_writer()->flash.kind=1;
    eg_times=(struct eg_times){.active=1};
    struct flash_trial t={.role=UPDATE_EG,.phase=FT_EXEC};
    assert(flash_eg_begin(&t.seq,1,block,sizeof block)==FS_MORE);
    model_bad_program=1;
    int rc=PATCH_OK;
    for (unsigned turn=0;turn<15000 && rc==PATCH_OK && t.phase!=FT_DONE;++turn)
        rc=flash_trial_step(&t,NULL,block,work,sizeof work);
    assert((rc==PATCH_VERIFY || rc==PATCH_IO) && !t.seq.verified && t.seq.attempt==6 && t.seq.failures==6);
    assert(t.phase!=FT_DONE);
    if (EG_BATCH_BYTES>FLASH_NOR_PAGE) {
        nor_model_reset();
        whiteboard_begin(SAP1_OP_FLASH,cur_gen); whiteboard_writer()->flash.kind=1;
        eg_times=(struct eg_times){.active=1};
        cut_after_words=FLASH_NOR_PAGE/4;
        assert(nor_eg_program(0,block,sizeof block)==NOR_CANCEL);
        assert(eg_times.pages==1 && model_array_writes==FLASH_NOR_PAGE/4 && nor_flash[start+256]==255);
    }
    puts("PASS EG bounds and ownership, detached page completion, prolonged busy, bus fault, corrupt data retry cap, physical page cancellation");
}
#endif

static uint32_t checked_li_row(uint32_t lpn,const uint8_t *expected) {
    _Alignas(8) uint8_t page[FLASH_LPAGE];
    struct nand_record record;
    uint32_t crc=UINT32_MAX;
    assert(nand_ftl_lpull_page(lpn,page,&crc,&record)==crc_lpage(expected));
    assert((record.flags & NP_VALID) && record.row!=UNMAPPED_ROW);
    assert(!memcmp(page,expected,sizeof page));
    return record.row;
}

int main(void) {
    qualify_nor();
#ifdef EG_BATCH_BYTES
    qualify_eg_errors();
#endif
    enum { pin=FLASH_SCRATCH_LPN, end=pin+1 };
    _Alignas(8) uint8_t source[2048], work[2048], neighbor[2048], original[2048];
    flash_main=malloc(65536u*2048);
    flash_meta=malloc(65536u*24);
    assert(flash_main && flash_meta);
    init_synthetic_flash(); clean_erased_reads=1;
    nand_ftl_boot_mount(0);
    assert(whiteboard_get()->info.mount==WB_READY);
    for (unsigned i=0;i<sizeof source;++i) {
        neighbor[i]=(uint8_t)(i+37); source[i]=(uint8_t)(i^(i>>4));
        original[i]=(uint8_t)(i*3+1);
    }
    patch_committed=1;
    assert(nand_ftl_patch_open(end)==ND_OK);
    assert(nand_nisi_write(pin-1,end,neighbor)==ND_OK);
    assert(nand_nisi_write(pin,end,original)==ND_OK);
    uint32_t neighbor_row=checked_li_row(pin-1,neighbor);
    uint32_t rows[3]={checked_li_row(pin,original)};
    uint8_t *pages[]={original,source,original};
    struct flash_trial trial;
    for (unsigned pass=0;pass<2;++pass) {
        uint8_t *current=pages[pass], *next=pages[pass+1];
        unsigned writes_before=writes_cnt, erases_before=erases_cnt;
        connected=1; patch_committed=0;
        trial=(struct flash_trial){.role=UPDATE_LI,.phase=FT_PREIMAGE,.target_crc=UINT32_MAX};
        trial.package.member[UPDATE_LI].bytes=sizeof source;
        trial.required_crc=crc_lpage(current);
        trial.stage_crc=crc32_update(UINT32_MAX,next,sizeof source);
        whiteboard_begin(SAP1_OP_FLASH,cur_gen);
        assert(flash_trial_step(&trial,NULL,next,work,sizeof work)==PATCH_OK && trial.phase==FT_CONSENT);
        assert(!memcmp(work,current,sizeof work) && writes_cnt==writes_before && erases_cnt==erases_before);
        patch_committed=1; connected=0; ++cur_gen;  /* The confirmed worker may finish detached. */
        for (unsigned step=0;step<8 && trial.phase!=FT_DONE;++step)
            assert(flash_trial_step(&trial,NULL,next,work,sizeof work)==PATCH_OK);
        assert(trial.phase==FT_DONE && trial.seq.verified==1 && !trial.seq.failures && writes_cnt>writes_before);
        assert(mount_ftl(ftl_ptr())==ND_OK);
        rows[pass+1]=checked_li_row(pin,next);
        assert(rows[pass+1]!=rows[pass] && checked_li_row(pin-1,neighbor)==neighbor_row);
    }
    printf("PASS mapped LPN %u write and restore after remount: rows %u -> %u -> %u, neighbor row %u unchanged\n",
           pin,rows[0],rows[1],rows[2],neighbor_row);
    /* Force a checkpoint with multiple physical operations. Deliver a real
     * latch at the first retired operation and check the existing invalidation. */
    init_synthetic_flash(); clean_erased_reads=1; nand_ftl_boot_mount(0);
    struct nand_ftl *f=ftl_ptr();
    for (unsigned i=0;i<OVL_CAP;++i) assert(ovl_put(f,i,UNMAPPED_ROW)==ND_OK);
    whiteboard_begin(SAP1_OP_FLASH,cur_gen); whiteboard_writer()->flash.kind=2;
    patch_committed=1; trial.phase=FT_EXEC;
    assert(flash_li_begin(&trial.seq,pin,source,sizeof source)==FS_MORE);
    cut_after_physical=1;
    assert(flash_trial_step(&trial,NULL,source,work,sizeof work)==PATCH_CANCELLED);
    assert(writes_cnt+erases_cnt==1 && !f->mounted && whiteboard_get()->info.mount==WB_INVALID);
    puts("PASS cancellation after one retired FTL physical op during checkpoint");
    free(flash_main); free(flash_meta);
    return 0;
}
