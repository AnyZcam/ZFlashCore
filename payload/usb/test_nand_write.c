/* Physical mutation fixtures: real shell/FatFs/CDC and scalar probe call sites;
 * synthetic NF/media only. No host device is opened. */
#include "nand_write.h"
static uint8_t nw_media[64*NAND_SPAN],nw_bytes[NAND_SPAN];
static void write_setup(unsigned fs) {
    nand_setup(fs);memset(nw_media,255,sizeof nw_media);
    nm.media=nw_media;nm.media_block=1023;nm.media_ff_ecc=1;
    for (unsigned i=0;i<NAND_SPAN;++i) nw_bytes[i]=(uint8_t)(i*37+19);
}
static void write_upload(unsigned size) {
    char cmd[80];snprintf(cmd,sizeof cmd,"card push PAGE.BIN %u\n",size);run_command(cmd);
    assert(strstr(captured,"READY "));input_bytes(nw_bytes,size);drive(300);
    assert(strstr(captured,"DONE "));run_command("nand stage PAGE.BIN\n");
}
static void write_confirm(uint32_t hash) {
    char cmd[16];snprintf(cmd,sizeof cmd,"%08x\r\n",hash);run_command(cmd);
    for (unsigned i=0;nand_write_active() && i<2000;++i) drive(1);
    assert(!nand_write_active());drive(20);
}
static void mutation_stores(unsigned erase,unsigned row) {
    const uint32_t a[]={0x17801000,0x17800400,0x17800404,0x17800004,0x17800008,0x1780000c,0x17800000,0x17801000};
    const uint32_t v[]={0x24680001,2,0x04180400,row,NAND_DMA,0,0x40202100,0x81680000};
    unsigned n=0,last_write=0,first_poll=UINT32_MAX;
    for (unsigned i=0;i<nm.mutate_trace_count && i<128;++i) {
        unsigned addr=nm.mutate_trace[i].address,value=nm.mutate_trace[i].value;
        if (nm.mutate_trace[i].operation==2) {
            if (erase) { assert(n<4 && addr==a[n+3]);assert(value==(n==0 ? row : n==3 ? 0x40001000 : 0)); }
            else { assert(n<8 && addr==a[n] && value==v[n]); }
            ++n;last_write=i;
        }
        if (nm.mutate_trace[i].operation==1 && addr==0x17800014 && first_poll==UINT32_MAX) first_poll=i;
    }
    assert(n==(erase ? 4u : 8u) && last_write<first_poll);
    if (!erase) assert(nm.mutate_trace[0].operation==3 && !memcmp(nm.clean_bytes,nw_bytes,NAND_SPAN));
}
static void nand_write_tests(void) {
    for (unsigned fs=0;fs<2;++fs) {
        write_setup(fs);write_upload(NAND_SPAN);
        assert(nw.ready && strstr(captured,"NAND STAGED bytes=2072") && !memcmp(nw_image,nw_bytes,NAND_SPAN));
        assert(!nm.programs && !nm.erases && !nm.commands);
        run_command("nand write 1023 63\r\n");
        assert(strstr(captured,"type the target hash again") && !nm.programs && nw.read_code==ND_ECC);
        uint32_t target=crc32_update(UINT32_MAX,nw_media,NAND_SPAN)^UINT32_MAX;
        write_confirm(target);
        if (nm.programs!=1 || !strstr(captured,"match=1"))
            fprintf(stderr,"programs=%u retired=%u quarantine=%u transcript=%s\n",nm.programs,nd.retired,nd.quarantined,captured);
        assert(nm.programs==1 && strstr(captured,"completion=0") && strstr(captured,"match=1"));
        mutation_stores(0,65535);assert(!memcmp(nw_media+63*NAND_SPAN,nw_bytes,NAND_SPAN));
        run_command("nand write 1023 63\n");assert(strstr(captured,"ERR NAND MUTATE") && nm.programs==1);
        unsigned before=nm.commands;run_command("nand erase 1023 00000000\n");
        assert(strstr(captured,"ERR NAND MUTATE") && !nm.erases && nm.commands==before+64);
        uint32_t sum=crc32_update(UINT32_MAX,nw_media,sizeof nw_media)^UINT32_MAX;
        char cmd[80];snprintf(cmd,sizeof cmd,"nand erase 1023 %08x\n",sum);run_command(cmd);
        assert(strstr(captured,"type the target hash again") && !nm.erases);write_confirm(sum);
        assert(nm.erases==1 && strstr(captured,"completion=0"));mutation_stores(1,65472);
        for (unsigned i=0;i<sizeof nw_media;++i) assert(nw_media[i]==255);
        const char *bad[]={"nand write 1024 0\n","nand write 0 64\n","nand erase 1024 12345678\n",
            "nand erase 0\n","nand erase 0 0x12345678\n","nand write 0 0 extra\n","nand write -1 0\n"};
        before=nm.accesses;
        for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) { run_command(bad[i]);assert(strstr(captured,"ERR") && nm.accesses==before); }
        run_command("nand write 1023 0\n");write_confirm(target^1);assert(nm.programs==1 && strstr(captured,"ERR"));
        run_command("nand write 1023 0\n");nw_media[0]=0;write_confirm(target);assert(nm.programs==1 && strstr(captured,"ERR"));nw_media[0]=255;
        run_command("nand write 1023 0\n");nw_image[0]^=1;write_confirm(target);assert(nm.programs==1 && strstr(captured,"ERR"));nw_image[0]^=1;
        run_command("nand write 1023 0\n");shell_tick(SHELL_XFER_IDLE_US);drive(30);assert(strstr(captured,"ERR") && !nand_write_active());
        run_command("nand write 1023 0\n");fresh_session();assert(!nw.ready && !nand_write_active() && nm.programs==1);
        run_command("nand write 1023 0\n");assert(strstr(captured,"ERR") && nm.programs==1);
        write_upload(NAND_SPAN-1);assert(!nw.ready && strstr(captured,"ERR"));
        write_upload(NAND_SPAN);nf_test_cold_boot();before=nm.accesses;run_command("nand write 0 0\n");assert(strstr(captured,"code=2") && nm.accesses==before);
        nand_end();
    }
    /* Returned PROGRAM failures still get exactly one readback, not a retry. */
    for (unsigned which=0;which<2;++which) {
        write_setup(0);write_upload(NAND_SPAN);nm.mutate_completion=which ? 0xc000 : 0xc002;
        run_command("nand write 1023 0\n");unsigned reads=nm.commands;
        write_confirm(nw.target);
        assert(nm.programs==1 && nm.commands==reads+2 && strstr(captured,"completion=-6") && strstr(captured,"NAND READBACK"));
        assert(strstr(captured,"match=0") && nw_media[0]==255);nand_end();
    }
    for (unsigned which=0;which<3;++which) {
        write_setup(0);write_upload(NAND_SPAN);
        if (which==0) nm.mutate_never=1;
        if (which==1) nm.mutate_admission=100000;
        if (which==2) nm.mutate_fail_at=10; /* P7 read after returned launch. */
        run_command("nand write 1023 0\n");
        unsigned reads=nm.commands;write_confirm(nw.target);
        assert(nm.commands==reads+1 && strstr(captured,"NAND READBACK not_attempted=1"));
        assert(nm.programs==(which==1 ? 0u : 1u));nand_end();
    }
    /* File staging uses exact length, and must not admit stale bytes on an IO
     * error. Session cancellation also invalidates a previously staged image. */
    write_setup(0);write_upload(NAND_SPAN);read_failure=1;run_command("nand stage PAGE.BIN\n");
    assert(!nw.ready && strstr(captured,"code=19"));
    run_command("nand stage ../PAGE.BIN\n");assert(!nw.ready && strstr(captured,"code=23"));
    run_command("nand stage PAGE.BIN\n");assert(nw.ready);fresh_session();assert(!nw.ready);
    run_command("help\n");assert(strstr(captured,"nand stage <file>") && strstr(captured,"numbers: decimal"));nand_end();
    /* Permission to treat erased/ECC as erased does not extend to other errors,
     * to unmeasured data, or to a damaged guard around otherwise FF data. */
    for (unsigned which=0;which<6;++which) {
        write_setup(0);write_upload(NAND_SPAN);nm.media_ff_ecc=0;
        if (which==0) nm.completion=0xc000;
        if (which==1) nm.completion=UINT32_MAX;
        if (which==2) nm.guard_after=1;
        if (which==3) nm.stale=1;
        if (which==4) { nm.never=1;nm.access_us=2000; }
        if (which==5) { nm.completion=0xc002;nw_media[2048]=0; }
        run_command("nand write 1023 0\n");assert(strstr(captured,"ERR") && !nm.programs && !nand_write_active());nand_end();
    }
    for (unsigned erase=0;erase<2;++erase) for (unsigned which=0;which<7;++which) {
        write_setup(0);nm.media_ff_ecc=0;assert(nand_read_once(0,0,1)==ND_OK);
        nm.mutate_busy=which==1 ? 3 : 0;
        if (which==2) nm.mutate_completion=0xc002;
        if (which==3) { nm.mutate_never=1;nm.access_us=2000; }
        if (which==4) { nm.mutate_never=1;nm.clock_frozen=1; }
        if (which==5) { nm.mutate_admission=100000;nm.access_us=2000; }
        if (which==6) { nm.mutate_admission=100000;nm.clock_frozen=1; }
        struct nand_write_result r;nand_array_mutate(erase,0,nw_bytes,&r);
        assert(!r.gate_clear);
        if (which>=5) {
            assert(r.submit==-7 && r.completion==1 && !r.launched && !r.status_valid);
            unsigned writes=0;
            for (unsigned i=0;i<nm.mutate_trace_count && i<128;++i) if (nm.mutate_trace[i].operation==2) ++writes;
            assert(erase ? writes==0 : writes==1); /* P7 is after the truncated busy trace. */
        } else {
            assert(!r.submit && r.launched && r.status_valid);
            assert(r.completion==(which>=3 ? -7 : which==2 ? -6 : 0));
            assert(r.status==(which>=3 ? 0u : which==2 ? 0xc002u : 0x8000u));
            if (which<3) mutation_stores(erase,0);
            if (which==4) assert(r.complete_polls==100000);
        }
        if (which==6) assert(r.admit_polls==100000);
        nand_end();
    }
    /* --no-confirm on physical NAND write/erase: skips confirm+recheck while keeping
     * blank-page check on write and rejecting invalid/non-sticky usage. */
    write_setup(0);write_upload(NAND_SPAN);
    unsigned progs=nm.programs;
    run_command("nand stage --no-confirm PAGE.BIN\n");assert(!nw.ready && strstr(captured,"ERR"));
    run_command("nand stage PAGE.BIN\n");assert(nw.ready);
    run_command("nand write --no-confirm 1023 0\n");
    assert(!strstr(captured,"type the target hash") && strstr(captured,"NAND READBACK code=0") && strstr(captured,"match=1"));
    assert(nm.programs==progs+1);
    /* Non-sticky: next default nand write still requires confirmation. */
    memset(nw_media,255,sizeof nw_media);
    run_command("nand write 1023 0\n");
    assert(strstr(captured,"type the target hash") && nm.programs==progs+1);
    write_confirm(nw.target);assert(nm.programs==progs+2);
    /* nand erase --no-confirm omits block_crc32 and skips 64-page scan + confirm. */
    unsigned erases=nm.erases, reads_before=nm.commands;
    run_command("nand erase --no-confirm 1023 00000000\n");assert(strstr(captured,"ERR") && nm.erases==erases);
    run_command("nand erase --no-confirm 1023\n");
    assert(!strstr(captured,"type the target hash") && strstr(captured,"NAND ERASE block=1023") && nm.erases==erases+1);
    assert(nm.commands==reads_before); /* Skipped 64-page W_CHECK scan. */
    nand_end();
    FILE *f=fopen("build-shell/nand-write-fixtures.json","w");assert(f);
    fputs("{\"status\":\"PASS\",\"hs_fs_shell\":true,\"store_order\":true,\"meta_staging\":24,\"bounds\":true,\"all_ff_ecc_exception\":true,\"hash_recheck\":true,\"cancel_session_timeout\":true,\"stock_poll\":true,\"frozen_clock_cap\":100000}\n",f);
    assert(!fclose(f));puts("PASS NAND write/erase: exact P0-P7/E1-E4, staged2072, actual card-push transport, uniform confirm+recheck, FF ECC exception, refusals, stock status and bounded waits");
}
