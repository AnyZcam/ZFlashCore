/* Real NOR read API + shell + FatFs/NVMe on synthetic flash/card/USB only. */
extern void shell_fixture_large(void);
static uint32_t dump_verify_file(const char *name, uint32_t off, uint32_t length, int pattern) {
    FIL f; assert(!f_open(&f,name,FA_READ) && f_size(&f)==length);
    uint32_t crc=UINT32_MAX; unsigned char b[SHELL_NOR_DUMP_CHUNK];
    for (uint32_t pos=0;pos<length;) {
        UINT n=0,want=length-pos; if (want>sizeof b) want=sizeof b;
        assert(!__real_f_read(&f,b,want,&n) && n==want);
        if (pattern) {
            for (UINT i=0;i<n;i+=4) {
                uint32_t expected=((off+pos+i)/4)*UINT32_C(2654435761)^UINT32_C(0xa5c35a3c);
                for (unsigned j=0;j<4;++j) assert(b[i+j]==(uint8_t)(expected>>(8*j)));
            }
        } else assert(!memcmp(b,nor_flash+off+pos,n));
        crc=crc32_update(crc,b,n); pos+=n;
    }
    assert(!f_close(&f)); return crc^UINT32_MAX;
}
static void dump_done(uint32_t size,uint32_t crc,const char *name) {
    char expected[160];
    snprintf(expected,sizeof expected,"DONE NOR DUMP bytes=%u crc32=%08x file=%s\r\n> ",size,crc,name);
    assert(strstr(captured,expected));
}
static void nor_dump_tests(void) {
    for (unsigned fs=0;fs<2;++fs) {
        start_xfer_fixture(fs); nor_model_attach();
        for (unsigned i=0;i<MODEL_FLASH_BYTES;++i) nor_flash[i]=(uint8_t)(i*19+3);
        /* Zero/FF runs and command-looking bytes survive without interpretation. */
        memset(nor_flash+32,0,200);memset(nor_flash+1024,255,1024);
        memcpy(nor_flash+4096,"\nreboot\nhelp\n",13);
        uint32_t len=2*SHELL_NOR_DUMP_CHUNK+4;
        unsigned hooks=shell_fixture_hooks(),calls=dump_write_calls;
        run_command("nor dump RANGE.BIN 4 0x8004\n");
        uint32_t crc=dump_verify_file("0:/RANGE.BIN",4,len,0);dump_done(len,crc,"RANGE.BIN");
        assert(dump_write_calls-calls==3 && shell_fixture_hooks()>hooks);
        assert(model_array_reads==len/4 && !model_reg_writes && !model_mutations && !model_array_writes);
        run_command("card hash RANGE.BIN\n");
        char expected[64];snprintf(expected,sizeof expected,"CRC %08x %u",crc,len);assert(strstr(captured,expected));
        run_command("card pull RANGE.BIN\n");
        assert(strstr(captured,"SIZE 32772\r\n") && !memcmp(captured+12,nor_flash+4,len));
        run_command("nor dump RANGE.BIN 8 4\n");
        crc=dump_verify_file("0:/RANGE.BIN",8,4,0);dump_done(4,crc,"RANGE.BIN");
        unsigned writes=shell_fixture_writes(),reads=model_array_reads;
        const char *bad[]={"nor dump\n","nor dump ../bad\n","nor dump bad:thing\n",
            "nor dump X.BIN 0\n","nor dump X.BIN 0 0\n","nor dump X.BIN 1 4\n",
            "nor dump X.BIN 4 3\n","nor dump X.BIN 0x7fffffc 8\n",
            "nor dump X.BIN 0x8000000 4\n","nor dump X.BIN 0 0x8000004\n",
            "nor dump X.BIN -4 4\n","nor dump X.BIN 0 0x100000000\n",
            "nor dump X.BIN 0 4 extra\n","nor dump X.BIN 0 4 extra more\n"};
        for(unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {run_command(bad[i]);assert(strstr(captured,"ERR"));}
        run_command("nor dump HUGE.BIN\n");assert(strstr(captured,"existing-too-large"));
        assert(writes==shell_fixture_writes() && reads==model_array_reads);
        unsigned probes=probe_model_accesses();
        run_command("reboot\n");assert(strstr(captured,"ERR reboot UNKNOWN") && cdc_connected());
        run_command("reboot now\n");assert(strstr(captured,"use reboot (no args)"));
        assert(probes==probe_model_accesses() && writes==shell_fixture_writes() && !model_reg_writes);
        /* Guarded array fault aborts before writing the failing chunk. */
        model_fail_address=NOR_BASE+SHELL_NOR_DUMP_CHUNK;model_fail_seen=0;
        run_command("nor dump READERR.BIN 0 0x8000\n");
        assert(strstr(captured,"ERR NOR DUMP 2 nor-read written=16384") && !strstr(captured,"DONE"));
        model_fail_address=0;dump_verify_file("0:/READERR.BIN",0,SHELL_NOR_DUMP_CHUNK,0);
        xfer_volume.free_clst=0;
        run_command("nor dump FULL.BIN 0 0x4000\n");
        assert(strstr(captured,"short-write written=0") && !strstr(captured,"DONE"));
        xfer_volume.free_clst=UINT32_MAX;
        short_write=1;run_command("nor dump SHORT.BIN 0 0x4000\n");
        assert(strstr(captured,"short-write written=7") && !strstr(captured,"DONE"));
        dump_verify_file("0:/SHORT.BIN",0,7,0);
        close_failure=1;run_command("nor dump CLOSE.BIN 0 4\n");
        assert(strstr(captured,"ERR NOR DUMP 1 close") && !strstr(captured,"DONE"));
        captured_length=0;captured[0]=0;
        input_bytes("nor dump TIME.BIN 0 0x100000\n",29);drive(12);
        shell_tick(SHELL_XFER_IDLE_US);drive(30);
        assert(strstr(captured,"idle-timeout") && !strstr(captured,"DONE"));
        /* Old write completes/cleans up; never resumes after USB generation change. */
        dump_reset_on_write=2;run_command("nor dump REOPEN.BIN 0 0x8000\n");drive(100);
        assert(cdc_connected() && strstr(captured,"mem read <addr>") && !strstr(captured,"DONE NOR DUMP"));
        dump_verify_file("0:/REOPEN.BIN",0,SHELL_NOR_DUMP_CHUNK,0);
        /* Read admission includes the final word and never crosses the bound. */
        model_full_read_pattern=1;
        run_command("nor dump LAST.BIN 0x7fffffc 4\n");
        crc=dump_verify_file("0:/LAST.BIN",NOR_BOUND-4,4,1);dump_done(4,crc,"LAST.BIN");
        assert(!model_reg_writes && !model_mutations && !model_array_writes);
        assert(!shell_storage_writes_allowed());
        end_xfer_fixture();
    }
    for (unsigned fault=0;fault<2;++fault) {
        start_xfer_fixture(0);nor_model_attach();
        if (fault) dump_fail_write=1;else dump_fail_sync=1;
        run_command("nor dump IOERR.BIN 0 0x4000\n");
        assert(strstr(captured,fault ? "ERR NOR DUMP 1 write" : "ERR NOR DUMP 1 sync"));
        assert(!strstr(captured,"DONE") && !nvme_is_ready() && cdc_connected());
        assert(!model_reg_writes && !model_mutations);end_xfer_fixture();
    }
    /* Full-chip default, on a larger synthetic FAT32 volume. */
    shell_fixture_large(); assert(!f_mount(&xfer_volume,"0:",1));shell_fixture_allow_write();
    acm_ready(0);shell_init(0);drive(20);nor_model_attach();model_full_read_pattern=1;
    dump_write_calls=0;
    run_command("nor dump WHOLE.BIN\n");drive(12000);
    uint32_t crc=dump_verify_file("0:/WHOLE.BIN",0,NOR_BOUND,1);dump_done(NOR_BOUND,crc,"WHOLE.BIN");
    assert(dump_write_calls==NOR_BOUND/SHELL_NOR_DUMP_CHUNK && model_array_reads==NOR_BOUND/4);
    unsigned progress=0;const char *p=captured;
    while ((p=strstr(p,"NOR DUMP off=0x"))) {++progress;++p;}
    assert(progress==33 && strstr(captured,"NOR DUMP off=0x08000000 bytes=134217728"));
    blob_save("build-shell/nor-dump-session.txt",(const volatile uint8_t *)captured,captured_length);
    run_command("card hash WHOLE.BIN\n");drive(280000);
    char expected[64];snprintf(expected,sizeof expected,"CRC %08x 134217728",crc);assert(strstr(captured,expected));
    /* Read path accepts128MiB; stop this diagnostic download via normal session reset. */
    captured_length=0;input_bytes("card pull WHOLE.BIN\n",20);drive(8);assert(!memcmp(captured,"SIZE 134217728\r\n",16));
    fresh_session();assert(!model_reg_writes && !model_mutations && !model_array_writes);
    FILE *f=fopen("build-shell/nor-dump-fixture.json","w");assert(f);
    fprintf(f,"{\"status\":\"PASS\",\"bytes\":%u,\"crc32\":\"%08x\",\"chunks\":%u,\"progress_lines\":%u,\"nor_writes\":0,\"scope\":\"Synthetic full-chip NOR to real FatFs on RAM card, not live\"}\n",NOR_BOUND,crc,dump_write_calls,progress);
    assert(!fclose(f));end_xfer_fixture();
    puts("PASS NOR dump: full128MiB default and file CRC/bytes; HS/FS ranges/tail/overwrite; admission; zero NOR stores/commands; disk-full/short/NOR/write/flush/close failures; timeout; reset inside write; read/hash128MiB; reboot UNKNOWN/no MMIO");
}
