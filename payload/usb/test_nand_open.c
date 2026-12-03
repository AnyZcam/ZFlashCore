/* Rev40 configured-domain reads and complete ranges containing error records. */
static unsigned open_kind;
static void open_page(uint32_t row) {
    nm.completion=0x8000;nm.never=nm.stale=nm.guard_before=nm.guard_after=nm.fail_at=0;
    nm.dma_bytes=NAND_SPAN;nm.access_us=1;
    unsigned k=open_kind==1 ? 1 : open_kind==2 ? 6 : row%8;
    if (k==1) nm.completion=0xc002;
    if (k==3) nm.completion=0xc000;
    if (k==4) nm.stale=1;
    if (k==5) nm.guard_after=1;
    if (k==6) { nm.never=1;nm.access_us=2000; }
    if (k==7) nm.fail_at=nm.accesses+1;
}
static void open_export(unsigned fs,unsigned kind,unsigned file) {
    const char *names[]={"main.bin","meta24.bin","status.bin"};char card[80],path[120];
    snprintf(card,sizeof card,"0:/nand-%s",names[file]);
    snprintf(path,sizeof path,"build-shell/open-card-%u-%u-%s",fs,kind,names[file]);
    FIL f;assert(!f_open(&f,card,FA_READ));FILE *out=fopen(path,"wb");assert(out);
    uint8_t b[4096];UINT n;
    do { assert(!__real_f_read(&f,b,sizeof b,&n));assert(fwrite(b,1,n,out)==n); } while(n);
    assert(!f_close(&f) && !fclose(out));
}
static void nand_open_tests(void) {
    for (unsigned fs=0;fs<2;++fs) {
        nand_setup(fs);nf_test_cold_boot();
        assert(nand_read_once(0,0,1)==ND_CONFIG && nand_admit_dump(0,64,1)==ND_CONFIG && !nm.accesses);nand_end();
        nand_setup(fs);
        const unsigned row[]={0,63,65472,65535,64,65,0};
        for (unsigned i=0;i<sizeof row/sizeof row[0];++i) {
            assert(nand_read_once(row[i]>>6,row[i]&63,1)==ND_OK && (nd.page.flags&NP_VALID));
        }
        unsigned before=nm.accesses;
        assert(nand_read_once(1024,0,1)==ND_RANGE && nand_read_once(0,64,1)==ND_RANGE);
        assert(nand_admit_dump(65536,1,1)==ND_RANGE && nand_admit_dump(65535,2,1)==ND_RANGE && nm.accesses==before);nand_end();
        for (unsigned kind=0;kind<3;++kind) for (unsigned pull=0;pull<2;++pull) {
            nand_setup(fs);open_kind=kind;nm.page_hook=open_page;
            if (pull) {
                char path[100];snprintf(path,sizeof path,"build-shell/open-pull-%u-%u.bin",fs,kind);
                nand_wire(path,"nand pull 12345678 0 0 0 63\n");
            } else {
                run_command("nand dump 0 0 0 63\n");nand_wait_done();
                assert(strstr(captured,"DONE NAND DUMP") && !strstr(captured,"PARTIAL NAND DUMP"));
                for (unsigned i=0;i<3;++i) open_export(fs,kind,i);
            }
            assert(nd.acquired==64 && nd.emitted==64 && nd.verified==(pull ? 64u : 0u) && !nd.error);
            assert(ns.page_errors==(kind ? 64u : 48u) && !nd.qualification && !nd.pinned && nm.profile_writes==4);
            nm.page_hook=0;nm.never=nm.stale=nm.guard_after=nm.fail_at=0;nm.completion=0x8000;nm.access_us=1;
            assert(nand_read_once(1023,63,1)==ND_OK && (nd.page.flags&NP_VALID));nand_end();
        }
    }
    FILE *f=fopen("build-shell/nand-open-fixtures.json","w");assert(f);
    fputs("{\"status\":\"PASS\",\"hs_fs\":true,\"jobs\":12,\"pages_per_job\":64,\"mixed_errors\":48,\"all_errors\":64,\"all_timeout\":true,\"error_codes\":[8,11,13,14,16,17],\"card_pull\":true,\"unqualified\":true,\"next_read\":true,\"domain_pages\":65536}\n",f);
    assert(!fclose(f));puts("PASS NAND open: configured full domain, boundaries, 12 card/pull error-data jobs including all-timeout, next read without recovery");
}
