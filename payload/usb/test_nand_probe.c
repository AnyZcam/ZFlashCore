/* Dev memory access with synthetic NAND register values. */
static const struct { uint64_t base; unsigned bytes; } nand_apertures[] = {
    {0x17800014,4},{0x17800118,4},{0x17800120,4},{0x17800424,8},
    {0x17800808,8},{0x17800814,12},{0x17801008,4}
};
static void nand_read_check(uint64_t base,unsigned bytes) {
    char cmd[80],prefix[80];
    probe_model_reset();
    snprintf(cmd,sizeof cmd,"mem read 0x%llx %u\n",(unsigned long long)base,bytes);
    run_command(cmd);
    assert(!strstr(captured,"ERR") && probe_model_accesses()==bytes/4 && !probe_model_writes());
    assert(probe_model_nand_reads()==bytes/4);
    unsigned at=(unsigned)snprintf(prefix,sizeof prefix,"%016llx  ",(unsigned long long)base);
    for(unsigned i=0;i<bytes;++i) {
        uint32_t word=(uint32_t)(base+(i&~3u))^0x41424344;
        at+=(unsigned)snprintf(prefix+at,sizeof prefix-at,"%02x ",(word>>(8*(i&3)))&255);
    }
    assert(!strncmp(captured,prefix,at));
    for(unsigned i=0;i<bytes/4;++i)assert(probe_model_nand_address(i)==base+4*i);
    /* One bounded hex row; no subsequent address/data row or extra bytes. */
    unsigned crlf=0;for(unsigned i=0;i+1<captured_length;++i)if(captured[i]=='\r' && captured[i+1]=='\n')++crlf;
    assert(crlf==1 && !strcmp(captured+captured_length-2,"> "));
}
static void nand_probe_tests(void) {
    for(uint64_t a=0x17800000;a<0x17810000;a+=4) {
        assert(probe_check(a,4,0)==PROBE_OK && probe_check(a,4,1)==PROBE_OK);
    }
    for(unsigned fs=0;fs<2;++fs) {
        shell_fixture_init();acm_ready(fs);shell_init(0);drive(20);
        for(unsigned i=0;i<sizeof nand_apertures/sizeof nand_apertures[0];++i) {
            uint64_t base=nand_apertures[i].base;unsigned n=nand_apertures[i].bytes;
            assert(!probe_check(base,n,0));
            assert(probe_check(base-4,4,0)==PROBE_OK && probe_check(base+n,4,0)==PROBE_OK);
            assert(probe_check(base,n+4,0)==PROBE_OK && probe_check(base+4,n,0)==PROBE_OK);
            for(unsigned len=0;len<4;++len)assert(probe_check(base,len,0)==PROBE_LENGTH);
            assert(probe_check(base+1,4,0)==PROBE_ALIGN);
            nand_read_check(base,n);
            /* Required staged protocol uses scalar words inside wider intervals. */
            for(unsigned off=0;off<n;off+=4)nand_read_check(base+off,4);
            char cmd[96];
            for(unsigned bad=0;bad<3;++bad) {
                probe_model_reset();
                snprintf(cmd,sizeof cmd,"mem read 0x%llx %u\n",
                         (unsigned long long)(base+(bad==2)),bad==0 ? 3u : bad==1 ? 0u : 4u);
                run_command(cmd);assert(strstr(captured,"ERR") && !probe_model_accesses());
            }
            probe_model_reset();probe_model_abort(1,0);
            snprintf(cmd,sizeof cmd,"mem read 0x%llx %u\n",(unsigned long long)base,n);run_command(cmd);
            assert(strstr(captured,"ERR bus error (read)") && probe_model_accesses()==1 && !probe_model_writes());
            assert(probe_model_nand_reads()==1 && probe_model_nand_address(0)==base);
        }
        probe_model_reset();probe_ready=0;run_command("mem read 0x17800808 4\n");
        assert(strstr(captured,"trap unavailable") && !probe_model_accesses());probe_ready=1;
        run_command("ver\n");assert(strstr(captured,"rev43 usb-shell nor-stream") && cdc_connected());
        shell_fixture_destroy();
    }
    puts("PASS dev NAND probe: aligned aperture and adjacent access, HS/FS scalar reads, length, alignment and fault handling");
}
