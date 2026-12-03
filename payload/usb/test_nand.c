/* Real guarded reader + shell/FatFs/CDC, with synthetic NF DMA only. */
#include "nand.h"
#include "nand_ftl.h"
#include "tests/nand_model.h"
static void nand_boot_hook(unsigned write,uint32_t address,uint32_t *value) {
    nf_hook(write,address,value);
    static const uint32_t a[]={0x17800808,0x1780080c,0x17800424,0x17800818,0x17800428,0x17800814,0x1780081c,0x17801008};
    static const uint32_t v[]={0x00aa002c,0x40000101,0x00100040,0x800,0x00800800,0x003f0018,2,0};
    if (!write) for (unsigned i=0;i<8;++i) if (a[i]==address) *value=v[i];
}
static void nand_setup(unsigned fs) {
    nand_model_end();nand_cold_init();start_xfer_fixture(fs);nf_setup(fs,1);
    probe_model_nf_hook=nand_boot_hook;assert(nf_init_run(1)==NF_OK);
    probe_model_nf_configure();probe_model_nf_hook=nand_boot_hook;assert(nf_configure_run(1)==NF_OK);
    assert(nf_read_ready());nand_model_begin();
}
static void nand_end(void) { nand_model_end();nand_cold_init();end_xfer_fixture(); }
static void nand_ladder(void) {
    assert(nand_read_once(1,0,1)==ND_OK && nand_diag.qualification==0);
    assert(nand_pin(1,1)==ND_OK && nand_diag.qualification==1);
    assert(nand_read_once(1,0,1)==ND_OK && nand_diag.qualification==2);
    assert(nand_read_once(1,1,1)==ND_OK && nand_diag.qualification==3);
    assert(nand_diag.page.flags&NP_VALID);
    assert(nand_diag.qual[0].page.crc==nand_diag.qual[1].page.crc);
    assert(nm.commands==3 && nm.profile_writes==4);
}
static void nand_peer_setup(void) { nand_setup(0);nand_ladder(); }
static uint32_t nand_verify_file(const char *name,unsigned first,unsigned pages,unsigned metadata) {
    FIL f;assert(!f_open(&f,name,FA_READ));unsigned unit=metadata ? 24 : 2048;
    assert(f_size(&f)==(first+pages)*unit);assert(!f_lseek(&f,first*unit));
    uint8_t b[2048];uint32_t crc=UINT32_MAX;
    for (unsigned row=first;row<first+pages;++row) {
        UINT n=0;assert(!__real_f_read(&f,b,unit,&n) && n==unit);
        for (unsigned i=0;i<unit;++i) assert(b[i]==nand_model_byte(row,i+(metadata ? 2048 : 0)));
        crc=crc32_update(crc,b,unit);
    }
    assert(!f_close(&f));return crc^UINT32_MAX;
}
/* NAND44 status file: 2048-byte header, 16-byte records, 512-byte footer. */
static void nand_status_check(unsigned first,unsigned pages,unsigned errors) {
    FIL f;assert(!f_open(&f,"0:/nand-status.bin",FA_READ));assert(f_size(&f)==2048+pages*16+512);
    static uint8_t b[2048];UINT n=0;uint32_t crc=UINT32_MAX;unsigned bad=0;
    assert(!__real_f_read(&f,b,2048,&n) && n==2048 && !memcmp(b,"NAND44 fastdump schema; build=",30));
    crc=crc32_update(crc,b,2048);
    FIL m,s;assert(!f_open(&m,"0:/nand-main.bin",FA_READ) && !f_open(&s,"0:/nand-meta24.bin",FA_READ));
    assert(!f_lseek(&m,first*2048) && !f_lseek(&s,first*24));
    for (unsigned row=first;row<first+pages;++row) {
        struct nand_record r;uint8_t page[NAND_SPAN];
        assert(!__real_f_read(&f,&r,16,&n) && n==16);crc=crc32_update(crc,&r,16);
        assert(!__real_f_read(&m,page,2048,&n) && n==2048 && !__real_f_read(&s,page+2048,24,&n) && n==24);
        unsigned reason=r.flags>>NP_REASON_SHIFT;
        assert(r.row==row && !(r.flags&~(NP_VALID|NP_GUARD|NP_OBSERVED|NP_ADMIT_WAIT|NP_REASON_MASK)));
        assert(!(r.flags&NP_VALID)==!!reason);
        if (r.flags&NP_OBSERVED) assert(r.crc==(crc32_update(UINT32_MAX,page,NAND_SPAN)^UINT32_MAX));
        else { assert(!r.crc && reason);for (unsigned i=0;i<NAND_SPAN;++i) assert(page[i]==0xa5); }
        if (r.flags&NP_VALID) {
            assert((r.flags&(NP_GUARD|NP_OBSERVED))==(NP_GUARD|NP_OBSERVED) && (r.status&0xc000)==0x8000 && r.polls);
            for (unsigned i=0;i<NAND_SPAN;++i) assert(page[i]==nand_model_byte(row,i));
        } else ++bad;
    }
    assert(bad==errors && !f_close(&m) && !f_close(&s));
    assert(!__real_f_read(&f,b,512,&n) && n==512 && !memcmp(b,"END first=",10));
    char want[64];snprintf(want,sizeof want,"status_prefix=%08x ",crc^UINT32_MAX);assert(strstr((char *)b+128,want));
    crc=crc32_update(crc,b,512);assert((crc^UINT32_MAX)==nand_diag.crc[2]);assert(!f_close(&f));
}
static void nand_wait_done(void) {
    unsigned i=0;
    while (nand_active() && i++<2000000) drive(1);
    assert(!nand_active());drive(20);
}
static void nand_wire(const char *path,const char *command) {
    nand_wire_capture=fopen(path,"wb");assert(nand_wire_capture);
    run_command(command);nand_wait_done();
    assert(!fclose(nand_wire_capture));nand_wire_capture=0;
}
extern void shell_fixture_large(void);
extern void shell_fixture_stall(void);
static void nand_snapshot_check(unsigned measured) {
    assert((nand_diag.measured&NM_RAM)==(measured ? NM_RAM : 0));
    if (!measured) return;
    const uint8_t *observation=nand_arena+0xc600;
    assert(!memcmp(observation,nand_data(),NAND_SPAN));
    unsigned before=0,after=0,changed=0,first=UINT32_MAX,last=UINT32_MAX,data_ff=1,meta_ff=1;
    for (unsigned i=0;i<4096;++i) {
        if (i<0x40) before+=nand_arena[i]!=0xc3;
        else if (i>=0x858) after+=nand_arena[i]!=0xc3;
        else {
            unsigned j=i-0x40;uint8_t b=observation[j];
            if (b!=255) { if (j<2048) data_ff=0;else meta_ff=0; }
            if (b!=0xa5) { if (!changed) first=j;last=j;++changed; }
        }
    }
    assert(nand_diag.canary_before==before && nand_diag.canary_after==after);
    assert(nand_diag.page.changed==changed && nand_diag.changed_first==first && nand_diag.changed_last==last);
    assert(nand_diag.data_all_ff==data_ff && nand_diag.meta_all_ff==meta_ff);
    assert(nand_diag.page.crc==(crc32_update(UINT32_MAX,observation,NAND_SPAN)^UINT32_MAX));
}
static void nand_discovery_tests(void) {
    for (unsigned fs=0;fs<2;++fs) {
        nand_setup(fs);
        const unsigned invalid[][2]={{1024,0},{2047,63},{0,64},{1023,64}};
        for (unsigned i=0;i<4;++i) assert(nand_read_once(invalid[i][0],invalid[i][1],1)==ND_RANGE && !nm.accesses);
        const unsigned rows[]={0,63,64,65,576,896,1984,65472,65535,0,64};
        for (unsigned i=0;i<sizeof rows/sizeof rows[0];++i) {
            assert(nand_read_once(rows[i]>>6,rows[i]&63,1)==ND_OK && (nand_diag.page.flags&NP_VALID));
            nand_snapshot_check(1);
        }
        assert(!nand_diag.qualification && nm.profile_writes==4);
        assert(nand_pin(1,1)==ND_OK); /* Optional comparisons never restrict range. */
        assert(nand_read_once(1023,63,1)==ND_OK && nand_diag.qualification==1);
        assert(nand_read_once(1,0,1)==ND_OK && nand_diag.qualification==2);
        assert(nand_read_once(1,1,1)==ND_OK && nand_diag.qualification==3);
        assert(nand_read_once(0,0,1)==ND_OK);nand_end();

        /* All-FF has no automatic structured classification. Host pin is the
         * only attestation; scalar flags never promote an error to valid. */
        for (unsigned which=0;which<4;++which) {
            nand_setup(fs);nm.completion=0xc002;nm.data_ff=which&1;nm.meta_ff=which>>1;
            assert(nand_read_once(1,0,1)==ND_ECC);nand_snapshot_check(1);
            assert(nand_diag.data_all_ff==(which&1) && nand_diag.meta_all_ff==(which>>1));
            assert(nand_diag.transitions==0 && nand_diag.first_status==0 && nand_diag.prior_status==0);
            assert(nand_diag.status_samples==0 && !nand_diag.fresh_seen && (nand_diag.page.flags&NP_OBSERVED));
            assert(nand_diag.poison && nand_diag.retired && !nand_diag.quarantined && !(nand_diag.page.flags&NP_VALID));
            assert(nand_session_admit(cdc_generation())==ND_OK);
            for (unsigned i=nand_diag.trace_count;i<NAND_TRACE;++i) {
                const volatile struct nand_sample *s=&nand_diag.trace[i];
                assert(!s->serial && !s->stage && !s->address && !s->value && !s->operation);
            }
            unsigned accesses=nm.accesses;
            assert(nand_pin(1,1)==ND_POISON && nand_unpin(1)==ND_POISON);
            nm.completion=0x8000;
            assert(nand_read_once(0,63,1)==ND_OK && nm.accesses>accesses && (nand_diag.page.flags&NP_VALID));
            nand_end();
        }
        nand_setup(fs);nm.all_ff=1;nm.busy=2;nm.completion=0xc002;assert(nand_read_once(1,0,1)==ND_ECC);
        assert(nand_diag.page.crc==0xb4ff076d && nand_diag.page.changed==2072 && nand_diag.changed_first==0 && nand_diag.changed_last==2071);
        assert(nand_diag.page.complete_polls==3 && nand_diag.status_samples==0 && nand_diag.transitions==0);
        nand_end();
        nand_setup(fs);nm.zero_crc=1;nm.completion=0xc000;assert(nand_read_once(1,0,1)==ND_COMMAND);
        assert(nand_diag.retired && !nand_diag.quarantined);
        nand_snapshot_check(1);assert(nand_diag.page.crc==0 && (nand_diag.measured&NM_CRC));nand_end();
        nand_setup(fs);nm.busy=0;nm.completion=0xc002;assert(nand_read_once(1,0,1)==ND_ECC);
        nand_snapshot_check(1);assert(!nand_diag.fresh_seen && !(nand_diag.measured&NM_TRANSITION));nand_end();
        for (unsigned guard=1;guard<=4;++guard) {
            nand_setup(fs);nm.completion=0xc002;
            if (guard<=2) nm.guard_before=guard;else nm.guard_after=guard-2;
            assert(nand_read_once(1,0,1)==ND_ECC && nand_diag.reason==ND_ECC);nand_snapshot_check(1);
            assert(!nand_diag.retired && nand_diag.quarantined && nand_session_admit(cdc_generation())==ND_BUSY);
            assert(nand_diag.canary_before+nand_diag.canary_after==1 && !(nand_diag.page.flags&NP_GUARD));nand_end();
        }
        nand_setup(fs);run_command("nand read 1 0\n");unsigned calls=nm.commands;
        run_command("nand pin 1\n");assert(nand_diag.qualification==1 && nm.commands==calls);
        run_command("nand unpin\n");assert(!nand_diag.qualification && nand_diag.discovery_used==1);
        const char *bad[]={"nand pin 1 0\n","nand pin -1\n","nand unpin 1\n","nand read 1 0 0\n",
            "nand read 1 0 0x40202200\n","nand read 1 0 0x80250040\n","nand configure\n"};
        for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) run_command(bad[i]);
        assert(nm.commands==calls && !nand_diag.qualification && nand_diag.discovery_used==1);nand_end();
    }
    FILE *f=fopen("build-shell/nand-discovery-fixtures.json","w");assert(f);
    fputs("{\"status\":\"PASS\",\"hs_fs\":true,\"discovery_rows\":1024,\"errors_retried_next_read\":true,\"domain_blocks\":1024,\"pin_unpin\":true,\"error_sink_valid\":false,\"separate_FF\":true,\"measured_zero_crc\":true,\"full_guards\":true,\"managed_bounds\":true}\n",f);
    assert(!fclose(f));puts("PASS NAND discovery: open managed domain, optional pin, error observations, next-read admission");
}
#include "test_nand_raw.c"
#include "test_nand_scout.c"
static void nand_tests(void) {
    nand_scout_tests();
    nand_raw_tests();
    nand_discovery_tests();
    unsigned faults=0,guards=0,statuses=0,sessions=0,contexts=0;
    for (unsigned fs=0;fs<2;++fs) {
        nand_setup(fs);
        assert(nand_read_once(1024,0,1)==ND_RANGE && !nm.accesses);
        assert(nand_admit_dump(65536,1,1)==ND_RANGE && !nm.accesses);
        assert(nand_read_once(1,0,0)==ND_BUSY && !nm.accesses);
        nand_ladder();
        const unsigned rows[]={0,1,63,65535};
        for (unsigned i=0;i<4;++i) { assert(nand_read_once(rows[i]/64,rows[i]%64,1)==ND_OK);assert(nm.row_last==rows[i]); }
        unsigned old=nm.accesses;
        assert(nand_read_once(1024,0,1)==ND_RANGE && nand_read_once(0,64,1)==ND_RANGE &&
            nand_read_once(UINT64_MAX,0,1)==ND_RANGE && nm.accesses==old);
        assert(nand_status(2)==NR_BUSY && nand_status(0x8002)==NR_COMPLETE);
        assert(nand_status(0xc002)==NR_ECC && nand_status(0xc000)==NR_ERROR && nand_status(UINT32_MAX)==NR_INVALID);
        nand_end();
        nand_setup(fs);assert(nand_read_once(1,0,1)==ND_OK);unsigned total=nm.accesses;nand_end();
        for (unsigned i=1;i<=total;++i) {
            nand_setup(fs);nm.fail_at=i;assert(nand_read_once(1,0,1)==ND_FAULT);
            assert(nand_diag.poison && nand_diag.far==nand_diag.fault_address && nm.accesses==i);
            nand_snapshot_check(0);
            nm.fail_at=0;unsigned retry=nand_read_once(1,0,1);assert((retry==ND_OK || retry==ND_PREFLIGHT) && nm.accesses>i);++faults;nand_end();
        }
        for (unsigned i=1;i<=total;++i) {
            nand_setup(fs);nm.session_at=i;assert(nand_read_once(1,0,1)==ND_SESSION);
            assert(nand_diag.poison && nm.accesses>=i);nand_snapshot_check(!!(nand_diag.measured&NM_RAM));++sessions;nand_end();
            nand_setup(fs);nm.context_at=i;assert(nand_read_once(1,0,1)==ND_CONTEXT);
            assert(nand_diag.poison && nm.accesses>=i);nand_snapshot_check(!!(nand_diag.measured&NM_RAM));++contexts;nand_end();
        }
        nand_setup(fs);nm.admission_busy=65;nand_ladder();assert(nand_diag.page.admit_polls==66);nand_end();
        nand_setup(fs);nm.never=1;assert(nand_read_once(1,0,1)==ND_TIMEOUT);
        assert(nand_diag.page.complete_polls==100000 && nand_diag.quarantined);nand_end();
        nand_setup(fs);nm.admission_busy=100001;assert(nand_read_once(1,0,1)==ND_TIMEOUT);
        assert(!nm.commands && nand_diag.page.admit_polls==100000);nand_end();
        nand_setup(fs);nm.clock_frozen=1;assert(nand_read_once(1,0,1)==ND_CLOCK && !nm.writes);nand_end();
        nand_setup(fs);assert(nand_read_once(1,0,1)==ND_OK);nm.clock_frozen=1;
        assert(nand_pin(1,1)==ND_OK);unsigned clock_stopped=nm.accesses;assert(nand_read_once(1,0,1)==ND_CLOCK && nm.accesses==clock_stopped);nand_end();
        nand_setup(fs);nm.never=1;nm.access_us=2000;assert(nand_read_once(1,0,1)==ND_TIMEOUT);
        assert(nm.commands==1 && !nand_diag.retired && nand_diag.quarantined && nand_session_admit(cdc_generation())==ND_BUSY);
        assert(nand_diag.page.complete_polls<=2501);nand_end();
        for (unsigned i=0;i<2;++i) {
            nand_setup(fs);nm.guard_before=i==0;nm.guard_after=i==1;
            assert(nand_read_once(1,0,1)==ND_GUARD && nand_diag.quarantined);++guards;nand_end();
        }
        nand_setup(fs);nm.stale=1;assert(nand_read_once(1,0,1)==ND_EXTENT && nand_diag.quarantined);nand_end();
        /* Constant A5 is an observation, not proof of complete overwrite. A
         * repeated identical partial DMA can pass the ordinary comparator. */
        nand_setup(fs);nm.dma_bytes=1000;assert(nand_read_once(1,0,1)==ND_OK);
        assert(nand_pin(1,1)==ND_OK);nm.dma_bytes=999;
        assert(nand_read_once(1,0,1)==ND_OK && nand_diag.qualification==1);nand_end();
        nand_setup(fs);nm.dma_bytes=1000;nand_ladder();nand_end();
        for (unsigned endpoint=0;endpoint<2;++endpoint) {
            uint8_t obs[NAND_SPAN];memset(obs,0x5a,sizeof obs);obs[endpoint ? NAND_SPAN-1 : 0]=0xa5;
            nand_setup(fs);nm.observation=obs;nm.busy=0;nand_ladder();
            assert(nand_diag.page.changed==NAND_SPAN-1 && (nand_diag.page.flags&NP_OBSERVED));nand_end();
        }
        nand_setup(fs);nm.busy=0;assert(nand_read_once(1,0,1)==ND_OK && (nand_diag.page.flags&NP_OBSERVED) && !nand_diag.fresh_seen);nand_end();
        nand_setup(fs);nm.all_ff=1;nand_ladder();assert(nand_diag.page.flags&NP_ALL_FF);assert(nand_diag.page.flags&NP_EQUAL_NEIGHBOR);nand_end();
        for (unsigned i=0;i<5;++i) {
            nand_setup(fs);nm.completion=(unsigned[]){0x4000,0x4002,0xc000,0xc002,UINT32_MAX}[i];
            unsigned result=nand_read_once(1,0,1);
            assert(result==(i==4 ? ND_ECC : i&1 ? ND_ECC : ND_COMMAND));nand_snapshot_check(1);++statuses;nand_end();
        }
        nand_setup(fs);nm.completion=0x8000|(255u<<2);nand_ladder();assert(nand_diag.page.flags&NP_WEAK);nand_end();
        nand_setup(fs);nand_ladder();run_command("nand read 1023 63\n");
        assert(strstr(captured,"NAND READ code=0") && strstr(captured,"record_row=65535"));
        run_command("nand verify\n");assert(strstr(captured,"NAND READ code=4") && !nand_active()); /* nothing to verify yet */
        run_command("nand dump 0 0 1 6\n");drive(4000);
        /* Capture completes without the readback pass: 71 pages are 2 groups. */
        assert(strstr(captured,"DONE NAND DUMP") && strstr(captured,"verify=deferred") && nand_diag.verified==0 && nand_diag.error==0);
        assert(nand_diag.acquired==71 && nand_diag.emitted==71 && !ns.page_errors && nm.commands==75); /* ladder 3 + read + 71 */
        assert(nand_verify_file("0:/nand-main.bin",0,71,0)==nand_diag.crc[0]);
        assert(nand_verify_file("0:/nand-meta24.bin",0,71,1)==nand_diag.crc[1]);
        nand_status_check(0,71,0);
        assert(!nand_storage_writes_allowed());unsigned verify_accesses=nm.accesses;
        run_command("nand verify\n");nand_wait_done();
        assert(strstr(captured,"DONE NAND VERIFY verified=71") && nand_diag.verified==71 && !nand_diag.error && nm.accesses==verify_accesses);
        assert(nand_diag.hash[0]==nand_diag.crc[0] && nand_diag.hash[1]==nand_diag.crc[1] && nand_diag.hash[2]==nand_diag.crc[2]);
        run_command("nand verify\n");nand_wait_done();assert(strstr(captured,"DONE NAND VERIFY verified=71")); /* repeatable */
        nand_corrupt_read=1;run_command("nand verify\n");nand_wait_done();
        assert(strstr(captured,"FAILED NAND VERIFY") && nand_diag.error==ND_HASH && !nand_diag.verified && !nand_storage_blocked());
        run_command("nand read 0 0\n");assert(strstr(captured,"NAND READ code=0") && !nand_diag.poison);
        assert(!nand_storage_writes_allowed());nand_end();
        nand_setup(fs);nand_ladder();nm.fail_row_enabled=1;nm.fail_row=20;
        run_command("nand dump 0 0 1 6\n");nand_wait_done();
        assert(!nand_diag.error && nand_diag.acquired==71 && nand_diag.emitted==71 && ns.page_errors==1);
        assert(nm.commands==74 && !nand_diag.poison);
        assert(nand_verify_file("0:/nand-main.bin",0,71,0)==nand_diag.crc[0]);
        nand_status_check(0,71,1);run_command("nand verify\n");nand_wait_done();assert(nand_diag.verified==71);
        unsigned stopped=nm.accesses;shell_init(0);drive(20);fresh_session();
        run_command("nand read 0 0\n");assert(nm.accesses>stopped && !nand_diag.poison);nand_end();
        for (unsigned failure=0;failure<3;++failure) {
            /* A 64-page group is one step: arm the sink fault before the job. */
            nand_setup(fs);nand_ladder();
            if (failure==0) short_write=1;
            if (failure==1) close_failure=1;
            if (failure==2) shell_fixture_stall();
            run_command("nand dump 0 0 1 6\n");nand_wait_done();
            assert(nand_diag.error && nand_diag.poison && !nand_diag.verified && strstr(captured,"PARTIAL NAND DUMP"));
            if (failure==0) assert(nand_diag.error==ND_SHORT && !nand_diag.emitted && nand_diag.file_bytes[2]==7);
            if (failure==1 || failure==2) assert(nand_storage_blocked());
            if (failure==0) { run_command("nand verify\n");assert(strstr(captured,"NAND READ code=4") && !nand_active()); }
            shell_fixture_auto();nand_end();
        }
        nand_setup(fs);nand_ladder();run_command("nand dump 1 2 1 9\n");nand_wait_done();
        assert(nand_diag.emitted==8 && !nand_diag.error);nand_status_check(66,8,0);
        run_command("nand verify\n");nand_wait_done();
        assert(nand_diag.verified==8 && !nand_diag.error);
        assert(nand_verify_file("0:/nand-main.bin",66,8,0)==nand_diag.crc[0]);
        assert(nand_verify_file("0:/nand-meta24.bin",66,8,1)==nand_diag.crc[1]);nand_end();
        for (unsigned fault=1;fault<=5;++fault) {
            nand_setup(fs);nand_ladder();nm.lease_fault=fault;
            run_command("nand pull 12345678 0 0 1 0\n");drive(200);
            assert(nand_diag.error==ND_LEASE && nand_diag.stale_leases==1 && nand_diag.poison && !nand_diag.frames);
            assert(nm.commands==3);nand_end();
        }
        nand_setup(fs);nand_ladder();nm.weak=1;
        nand_wire(fs ? "build-shell/nand-short-fs.bin" : "build-shell/nand-short-hs.bin","nand pull 12345678 0 0 1 6\n");
        assert(!nand_diag.error && nand_diag.emitted==71 && nm.commands==74);nand_end();
    }
    nand_setup(0);nand_ladder();nm.fail_row_enabled=1;nm.fail_row=20;
    nand_wire("build-shell/nand-mixed.bin","nand pull 12345678 0 0 1 6\n");
    assert(!nand_diag.error && nand_diag.emitted==71 && ns.page_errors==1);nand_end();
    nand_setup(0);nand_ladder();
    nand_wire("build-shell/nand-subrange.bin","nand pull 12345678 1 2 1 9\n");
    assert(!nand_diag.error && nand_diag.emitted==8);nand_end();
    nand_setup(0);nand_ladder();nm.fail_row_enabled=1;nm.fail_row=66;
    nand_wire("build-shell/nand-first-error.bin","nand pull 12345678 1 2 1 9\n");
    assert(!nand_diag.error && nand_diag.emitted==8 && ns.page_errors==1);nand_end();
    nand_setup(0);nf_test_cold_boot();assert(nand_read_once(1,0,1)==ND_CONFIG && !nm.accesses);nand_end();
    nand_setup(0);nand_ladder();assert(!f_mount(0,"0:",0));shell_fixture_large();
    assert(!f_mount(&xfer_volume,"0:",1));shell_fixture_allow_write();
    uint64_t model_start=nm.virtual_us;
    run_command("nand dump\n");nand_wait_done();
    assert(nand_diag.acquired==NAND_MANAGED_PAGES && nand_diag.emitted==NAND_MANAGED_PAGES && !nand_diag.verified && !nand_diag.error);
    assert(nm.commands==NAND_MANAGED_PAGES+3 && nm.row_last==NAND_MANAGED_PAGES-1 && !nand_diag.host_roundtrips);
    unsigned full_writes=dump_write_calls;
    nand_status_check(0,NAND_MANAGED_PAGES,0);
    run_command("nand verify\n");nand_wait_done();
    assert(nand_diag.verified==NAND_MANAGED_PAGES && !nand_diag.error && dump_write_calls==full_writes);
    assert(nand_verify_file("0:/nand-main.bin",0,NAND_MANAGED_PAGES,0)==nand_diag.crc[0]);
    assert(nand_verify_file("0:/nand-meta24.bin",0,NAND_MANAGED_PAGES,1)==nand_diag.crc[1]);
    uint64_t model_full_us=nm.virtual_us-model_start;unsigned writes=dump_write_calls;
    nand_end();
    nand_setup(0);nand_ladder();nm.weak=1;
    nand_wire("build-shell/nand-full.bin","nand pull 12345678\n");
    assert(nand_diag.emitted==NAND_MANAGED_PAGES && nand_diag.verified==NAND_MANAGED_PAGES && !nand_diag.error && !nand_diag.host_roundtrips);
    assert(nm.commands==NAND_MANAGED_PAGES+3 && nm.row_last==NAND_MANAGED_PAGES-1);nand_end();
    FILE *f=fopen("build-shell/nand-fixtures.json","w");assert(f);
    fprintf(f,"{\"status\":\"PASS\",\"scope\":\"Synthetic NF only\",\"fault_cases\":%u,\"guard_cases\":%u,\"status_cases\":%u,\"session_cases\":%u,\"context_cases\":%u,\"hs_fs\":true,\"full_pages\":65536,\"full_card\":true,\"full_pull\":true,\"host_roundtrips\":0,\"model_full_us\":%llu,\"card_write_calls\":%u}\n",faults,guards,statuses,sessions,contexts,(unsigned long long)model_full_us,writes);
    printf("NAND44 full-domain model: %llu us virtual, %u card writes\n",(unsigned long long)model_full_us,writes);assert(!fclose(f));
    puts("PASS NAND reader/jobs: HS/FS six-store profile, qualification/poison/observed-witness/guards/bounds/ECC, batched card files and independent readback");
}
