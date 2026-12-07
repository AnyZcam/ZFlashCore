/* Included in the production USB/CDC/shell fixture. All NOR bytes are RAM. */
#include "tests/nor_model.h"
#include "crc32.h"
static FILE *nor_session;
static unsigned nor_reset_at;
static int nor_connected(void) { return cdc_connected()!=0; }
static void nor_usb_pause(void) {
    if (nor_reset_at && model_pauses==nor_reset_at) { reset_in_storage=2; nor_reset_at=0; }
    shell_fixture_usb_poll(); shell_tick(99); assert(!usb_tick(99));
}
static void nor_model_attach(void) {
    nor_model_reset(); model_pause_hook=nor_usb_pause;
    model_epoch_hook=cdc_generation; model_connected_hook=nor_connected; nor_reset_at=0;
}
static void run_nor(const char *cmd) {
    run_command(cmd); drive(700);
    if (nor_session) fprintf(nor_session,"HOST: %sDEVICE:\n%s\n",cmd,captured);
}
static uint32_t unit_hash(unsigned unit) { return crc32_update(UINT32_MAX,nor_flash+unit*NOR_UNIT,NOR_UNIT)^UINT32_MAX; }
static void expect_confirmation(unsigned unit,const char *verb) {
    char cmd[128];
    if (!strcmp(verb,"erase")) snprintf(cmd,sizeof cmd,"nor erase %u %08x\r\n",unit,unit_hash(unit));
    else if (!strcmp(verb,"program")) snprintf(cmd,sizeof cmd,"nor program 0x%x aabbccdd %08x\n",unit*NOR_UNIT,unit_hash(unit));
    else snprintf(cmd,sizeof cmd,"nor write 0x%x 4 11223344 %08x\n",unit*NOR_UNIT,unit_hash(unit));
    unsigned mutations=model_mutations; run_nor(cmd);
    assert(strstr(captured,"can brick the camera") && strstr(captured,"type the unit hash again to confirm:\r\n"));
    assert(!strstr(captured,"> ") && model_mutations==mutations);
    if (unit==7) assert(strstr(captured,"boot parameters"));
    if (!unit) assert(strstr(captured,"firststage"));
    if (nor_diag.poisoned) assert(strstr(captured,"WARNING NOR poisoned: timeout") && strstr(captured,"all units require confirmation"));
}
static void nor_no_confirm_tests(void) {
    char cmd[128];
    nor_model_attach();
    /* Ordinary unit 11: --no-confirm skips N_AUTH hash read and executes directly. */
    memset(nor_flash+11*NOR_UNIT,0xff,NOR_UNIT);
    unsigned reads_before=model_array_reads;
    run_nor("nor program --no-confirm 0x160000 aabbccdd\n");
    assert(strstr(captured,"OK NOR verified") && !strstr(captured,"confirm:"));
    assert(!memcmp(nor_flash+11*NOR_UNIT,"\xaa\xbb\xcc\xdd",4));
    /* Only nor_program's internal 4-byte pre/post checks ran (no 128 KiB N_AUTH scan!). */
    assert(model_array_reads-reads_before<16);

    /* Non-sticky: omitting --no-confirm still requires unit hash on the next command. */
    unsigned mut_before=model_mutations;
    run_nor("nor program 0x160004 11223344\n");
    assert(strstr(captured,"unit hash required") && model_mutations==mut_before);

    /* Inline write & erase with --no-confirm on ordinary unit 11. */
    run_nor("nor write --no-confirm 0x160004 4 11223344\n");
    assert(strstr(captured,"OK NOR verified") && !memcmp(nor_flash+11*NOR_UNIT+4,"\x11\x22\x33\x44",4));
    assert(nor_flash[11*NOR_UNIT]==0xff);
    run_nor("nor erase --no-confirm 11\n");
    assert(strstr(captured,"OK NOR verified") && nor_flash[11*NOR_UNIT+4]==0xff);

    /* Danger/loader units (0 and 7) AND calibration/identity tail units
     * (NOR_EG_END/NOR_UNIT..NOR_BOUND/NOR_UNIT-1) REFUSE --no-confirm with zero mutations. */
    mut_before=model_mutations;
    run_nor("nor erase --no-confirm 7\n");
    assert(strstr(captured,"danger/poisoned unit requires confirmation") && model_mutations==mut_before);
    run_nor("nor program --no-confirm 0x0 aabbccdd\n");
    assert(strstr(captured,"danger/poisoned unit requires confirmation") && model_mutations==mut_before);
    run_nor("nor write --no-confirm 0xe0000 4 11223344\n");
    assert(strstr(captured,"danger/poisoned unit requires confirmation") && model_mutations==mut_before);
    snprintf(cmd,sizeof cmd,"nor erase --no-confirm %u\n",NOR_EG_END/NOR_UNIT); run_nor(cmd);
    assert(strstr(captured,"danger/poisoned unit requires confirmation") && model_mutations==mut_before);
    snprintf(cmd,sizeof cmd,"nor program --no-confirm 0x%x aabbccdd\n",NOR_EG_END); run_nor(cmd);
    assert(strstr(captured,"danger/poisoned unit requires confirmation") && model_mutations==mut_before);
    snprintf(cmd,sizeof cmd,"nor write --no-confirm 0x%x 4 11223344\n",NOR_BOUND-NOR_UNIT); run_nor(cmd);
    assert(strstr(captured,"danger/poisoned unit requires confirmation") && model_mutations==mut_before);
    /* Interactive tail write prompts with table-driven calibration/identity tail label. */
    {
        uint32_t ff_crc=crc32_update(UINT32_MAX,nor_flash+11*NOR_UNIT,NOR_UNIT)^UINT32_MAX;
        snprintf(cmd,sizeof cmd,"nor erase %u %08x\n",NOR_EG_END/NOR_UNIT,ff_crc); run_nor(cmd);
        assert(strstr(captured,"WARNING calibration/identity tail") &&
               strstr(captured,"type the unit hash again to confirm:") &&
               model_mutations==mut_before);
        run_nor("help\n");
        assert(strstr(captured,"confirmation cancelled") && model_mutations==mut_before);
    }

    /* Malformed/contradictory --no-confirm forms refused with zero mutations. */
    const char *bad[]={"nor read --no-confirm 0 4\n","nor id --no-confirm\n",
        "nor erase --no-confirm 11 154803cc\n","nor erase --no-confirm --no-confirm 11\n",
        "nor program --no-confirm 0x160000 aabbccdd 154803cc\n"};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        run_nor(bad[i]); assert(strstr(captured,"ERR") && model_mutations==mut_before);
    }

    /* Poisoned controller REFUSES --no-confirm even on ordinary unit 11. */
    model_cmd_busy=0; model_fail_command=0x9eb30401;
    run_nor("nor id\n"); assert(nor_diag.poisoned);
    model_fail_command=0;
    mut_before=model_mutations;
    run_nor("nor erase --no-confirm 11\n");
    assert(strstr(captured,"danger/poisoned unit requires confirmation") && model_mutations==mut_before);
    /* Default confirmed path still works on unit 11 when poisoned. */
    snprintf(cmd,sizeof cmd,"nor erase 11 %08x\n",unit_hash(11)); run_nor(cmd);
    assert(strstr(captured,"type the unit hash again"));
    snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(11)); run_nor(cmd);
    assert(strstr(captured,"OK NOR verified") && model_mutations>mut_before);
}
static void nor_latch_tests(void) {
    char cmd[128];
    nor_model_attach();
    /* Reproduce the motivating case: successful danger erase, failed next
     * operation, then a program-back in the SAME latched driver instance. */
    memcpy(nor_flash+7*NOR_UNIT,"\xaa\xbb\xcc\xdd",4);
    expect_confirmation(7,"erase");
    snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(7)); run_nor(cmd);
    assert(strstr(captured,"OK NOR verified") && !nor_diag.poisoned);
    model_cmd_busy=0; model_fail_command=0x9eb30401;
    run_nor("nor id\n"); assert(strstr(captured,"ERR NOR 3") && nor_diag.poison_result==NOR_TIMEOUT);
    model_fail_command=0; /* Transient fixture fault ends; latch NOT reset. */
    unsigned before=model_mutations;
    run_nor("nor stat\nnor id\nnor read 0xe0000 4\nnor hash 0xe0000 0x20000\n");
    assert(strstr(captured,"cause=timeout result=3 cleanup=0 phase=1") && strstr(captured,"flash status stale"));
    assert(strstr(captured,"JEDEC 12:34:56") && strstr(captured,"000e0000  ff ff ff ff") && strstr(captured,"NOR CRC 154803cc"));
    assert(before==model_mutations && nor_diag.poisoned && nor_diag.poison_result==NOR_TIMEOUT);
    expect_confirmation(7,"program");
    snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(7)); run_nor(cmd);
    assert(strstr(captured,"OK NOR verified") && !memcmp(nor_flash+7*NOR_UNIT,"\xaa\xbb\xcc\xdd",4));
    assert(nor_diag.poisoned && nor_diag.poison_result==NOR_TIMEOUT && !nor_diag.result);
    expect_confirmation(7,"erase");
    snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(7)); run_nor(cmd);
    assert(strstr(captured,"OK NOR verified") && nor_flash[7*NOR_UNIT]==255 && nor_diag.poisoned);
    expect_confirmation(7,"program");
    snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(7)); run_nor(cmd);
    assert(strstr(captured,"OK NOR verified") && !memcmp(nor_flash+7*NOR_UNIT,"\xaa\xbb\xcc\xdd",4) && nor_diag.poisoned);
    /* Ordinary units now require the same operand AND prompt on all verbs. */
    before=model_mutations;
    run_nor("nor program 0x160000 aabbccdd\n");
    assert(strstr(captured,"unit hash required") && before==model_mutations);
    const char *verbs[]={"program","erase","write"};
    for (unsigned i=0;i<3;++i) {
        expect_confirmation(11,verbs[i]);
        snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(11)^1); run_nor(cmd);
        assert(strstr(captured,"confirmation cancelled") && before==model_mutations);
        expect_confirmation(11,verbs[i]); shell_tick(SHELL_XFER_IDLE_US); drive(20);
        assert(strstr(captured,"expired"));
        snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(11)); run_nor(cmd);
        assert(strstr(captured,"use help") && before==model_mutations);
        expect_confirmation(11,verbs[i]); fresh_session(); run_nor(cmd);
        assert(strstr(captured,"use help") && before==model_mutations && nor_diag.poisoned);
        expect_confirmation(11,verbs[i]);
        snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(11)); nor_flash[12*NOR_UNIT-1]^=1;
        run_nor(cmd); assert(strstr(captured,"whole-unit hash mismatch") && before==model_mutations);
        nor_flash[12*NOR_UNIT-1]^=1;
    }
    expect_confirmation(11,"program");
    snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(11)); run_nor(cmd);
    assert(strstr(captured,"OK NOR verified") && !memcmp(nor_flash+11*NOR_UNIT,"\xaa\xbb\xcc\xdd",4));
    before=model_mutations;
    snprintf(cmd,sizeof cmd,"nor program 0x160000 ffffffff %08x\n",unit_hash(11)); run_nor(cmd);
    assert(strstr(captured,"type the unit hash again"));
    snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(11)); run_nor(cmd);
    assert(strstr(captured,"ERR NOR 6") && before==model_mutations);
    expect_confirmation(11,"erase");
    snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(11)); run_nor(cmd);
    assert(strstr(captured,"OK NOR verified") && nor_flash[11*NOR_UNIT]==255);
    expect_confirmation(11,"write");
    snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(11)); run_nor(cmd);
    assert(strstr(captured,"OK NOR verified") && !memcmp(nor_flash+11*NOR_UNIT,"\x11\x22\x33\x44",4));
    run_nor("nor stat\n"); assert(strstr(captured,"cause=timeout result=3 cleanup=0 phase=1"));
}
#ifdef PAYLOAD_SAPPATCH
#include "sappatch.h"
#ifdef PATCH_SCHEDULER_FIXTURE
/* Exercise the production CDC rings and shell scheduler with a confirmed,
 * slow worker. Actual transaction I/O and the token are tested by test_sappatch. */
static unsigned scheduler_owned, scheduler_steps;
unsigned __real_patch_job_confirmed(void);
unsigned __real_patch_job_step(char *, unsigned);
unsigned __wrap_patch_job_confirmed(void) { return scheduler_owned || __real_patch_job_confirmed(); }
unsigned __wrap_patch_job_step(char *out, unsigned cap) {
    if (scheduler_owned && scheduler_steps) {
        --scheduler_steps;
        shell_out("PLUGIN unit progress from a confirmed worker whose terminal can stop reading\r\n");
        return 0;
    }
    return __real_patch_job_step(out,cap);
}
#endif
/* One identity edit in EG, on the RAM card. Only that erase unit is backed
 * by the fixture; a whole-region walk would run off the modeled flash. */
static void patch_transport_test(void) {
#if defined(PAYLOAD_MODEL_ZR)
    unsigned fw = 0x1000a;
#elif defined(PAYLOAD_MODEL_Z8)
    unsigned fw = 0x3000b;
#else
    unsigned fw = 0x20000;
#endif
    const struct patch_region *eg = patch_find_region(PATCH_EG, fw);
    struct { struct patch_header h; struct patch_record r; uint8_t byte; } p = {0};
    p.h = (struct patch_header){.magic=PATCH_MAGIC, .version=PATCH_FORMAT_V6, .header_bytes=sizeof p.h,
        .record_bytes=sizeof p.r, .count=1, .region=PATCH_EG, .firmware=fw,
        .region_bytes=eg->length, .table=sizeof p.h, .data=sizeof p.h+sizeof p.r};
    memcpy(p.h.vendor, eg->vendor, sizeof p.h.vendor);
    memcpy(p.h.model, eg->model, sizeof p.h.model);
    p.h.file_bytes = p.h.data + 1;
    memcpy(p.h.package, eg->package, 32);
    memcpy(p.h.original, eg->stock, 32);
    memcpy(p.h.result, eg->stock, 32);
    p.byte = nor_flash[eg->base];
    p.r = (struct patch_record){.region=PATCH_EG, .length=1, .data=p.h.data};
    p.r.original_crc32 = crc32_update(UINT32_MAX, &p.byte, 1) ^ UINT32_MAX;
    p.r.result_crc32 = p.r.original_crc32;
    patch_digest(&p.r, sizeof p.r+1, p.h.body);
    receive_file("SPARSE.SPT", &p, p.h.file_bytes, "\n");
    unsigned hooks = shell_fixture_hooks(), writes = shell_fixture_writes();
    const char *cmd = "nor patch SPARSE.SPT --check\n";

    for (unsigned disconnect=0; disconnect<2; ++disconnect) {
        unsigned reads = model_array_reads;
        input_bytes(cmd, strlen(cmd));
        drive(1);
        assert(shell_patch_checking());
        if (disconnect) {
            device(1);
            assert(!cdc_connected());
        } else {
            static const char filler[4096] = { [0 ... 4095]='.' };
            hold_tx=1;
            while (cdc_write(filler, sizeof filler)) {}
            assert(!cdc_service());
            while (cdc_write(filler, sizeof filler)) {}
        }
        drive(10);
        assert(!shell_patch_active() && model_array_reads-reads == NOR_UNIT/4);
        assert(shell_fixture_hooks()>hooks && shell_fixture_writes()==writes && !model_mutations);
        if (disconnect) {
            fresh_session();
        } else {
            hold_tx=0;
            drive(80);
            assert(strstr(captured,"declared_region_sha256=") && strstr(captured,"DONE PLUGIN CHECK"));
        }
    }
#ifdef PATCH_SCHEDULER_FIXTURE
    for (unsigned reattach=0; reattach<2; ++reattach) {
        input_bytes(cmd,strlen(cmd));
        drive(1);
        assert(shell_patch_checking());
        scheduler_steps=40; scheduler_owned=1;
        if (reattach) {
            device(1);
        } else {
            static const char blocked[4096] = { [0 ... 4095]='.' };
            hold_tx=1;
            while (cdc_write(blocked,sizeof blocked)) {}
            assert(!cdc_service());
            while (cdc_write(blocked,sizeof blocked)) {}
        }
        drive(30);
        assert(shell_patch_committed() && scheduler_steps==10);
        if (reattach) {
            for (unsigned i=0;i<=4;++i) if (usb.ep[i].ending) end_event(i);
            device(2); configured(); open_acm();
        }
        drive(20);
        assert(!scheduler_steps && !shell_patch_active());
        scheduler_owned=0; hold_tx=0; drive(80);
        assert(strstr(captured,"DONE PLUGIN CHECK"));
        if (reattach) assert(strstr(captured,"STATUS operation=plugin") && strstr(captured,"result=pending"));
    }
    puts("PASS confirmed worker advances with full TX and across CDC reset and reconnect");
#endif
}
static void patch_check_shell_test(void) {
    uint8_t invalid_header[sizeof(struct patch_header)]={0};
    receive_file("CHECK.SPT",invalid_header,sizeof invalid_header,"\n");
    unsigned card_writes=shell_fixture_writes(),flash_writes=model_mutations;
    run_nor("nor patch CHECK.SPT --check\r\n");
    assert(strstr(captured,"ERR PLUGIN format") && strstr(captured,"> "));
    run_nor("nor patch CHECK.SPT --check --full\n");
    assert(strstr(captured,"ERR PLUGIN format"));
    run_nor("nor patch CHECK.SPT --full\n");
    assert(strstr(captured,"use patch FILE"));
    run_nor("nor patch CHECK.SPT --invalid\n");
    assert(strstr(captured,"use patch FILE"));
    assert(shell_fixture_writes()==card_writes && model_mutations==flash_writes);
    patch_transport_test();
}
#endif
static void nor_shell_tests(void) {
    char cmd[128];
    nor_session=fopen("build-shell/nor-session.txt","w"); assert(nor_session);
    for (unsigned fs=0;fs<2;++fs) {
        start_xfer_fixture(fs); nor_model_attach();
#ifdef PAYLOAD_SAPPATCH
        patch_check_shell_test();
#endif
        run_nor("help\n"); assert(strstr(captured,"nor write <off>") && strstr(captured,"card push") && strstr(captured,"numbers: decimal or 0xhex; a-f implies hex\r\n"));
#ifdef PAYLOAD_NOR_RW265
        run_nor("nor sfdp\n");
        assert(strstr(captured,"header=50444653/ff010106 burst=50444653/ff010106") &&
               strstr(captured,"density=3fffffff vcr0=e7e7 id9f=101b5b2c mode=octal-ddr"));
        run_nor("nor sfdp sdr3\n");
        assert(strstr(captured,"density=unread") && strstr(captured,"mode=inconclusive"));
        unsigned commands_before=model_reg_writes;
        run_nor("nor sfdp bad\n");
        assert(strstr(captured,"use nor sfdp") && model_reg_writes==commands_before);
#endif
        run_nor("nor id\nnor stat\nnor read 1 5\n");
        assert(strstr(captured,"JEDEC 12:34:56") && strstr(captured,"geometry=00020000") && strstr(captured,"00000001  ff ff ff ff ff"));
        assert(!model_mutations);
        run_nor("nor hash 0 0x20000\n"); snprintf(cmd,sizeof cmd,"NOR CRC %08x",unit_hash(0)); assert(strstr(captured,cmd));
        run_nor("card push CANON.BIN 4\n"); assert(strstr(captured,"READY 4"));
        input_bytes("a\0\r\n",4); drive(80); assert(strstr(captured,"DONE"));
        run_nor("card hash CANON.BIN\n"); assert(strstr(captured,"CRC "));
        run_nor("card pull CANON.BIN\n"); assert(!memcmp(captured,"SIZE 4\r\na\0\r\n\r\nDONE ",19));
        check_get("CANON.BIN","a\0\r\n",4); /* Legacy get still works. */
        unsigned before=model_mutations;
        run_nor("nor program 0x160000 01020304\n");
        assert(strstr(captured,"unit hash required") && before==model_mutations);
        snprintf(cmd,sizeof cmd,"nor program 0x160000 01020304 %08x\n",unit_hash(11)); run_nor(cmd);
        assert(strstr(captured,"OK NOR verified") && !memcmp(nor_flash+11*NOR_UNIT,"\1\2\3\4",4));
        snprintf(cmd,sizeof cmd,"nor program 0x160000 00000000 %08x\n",unit_hash(11)); run_nor(cmd);
        assert(strstr(captured,"OK NOR verified") && !memcmp(nor_flash+11*NOR_UNIT,"\0\0\0\0",4));
        unsigned writes=model_reg_writes;
        snprintf(cmd,sizeof cmd,"nor program 0x160000 ff000000 %08x\n",unit_hash(11)); run_nor(cmd);
        assert(strstr(captured,"ERR NOR 6") && model_reg_writes==writes);
        snprintf(cmd,sizeof cmd,"nor erase 11 %08x\n",unit_hash(11)^1);
        run_nor(cmd); assert(strstr(captured,"whole-unit hash mismatch") && model_reg_writes==writes);
        memset(nor_flash+11*NOR_UNIT,0x55,NOR_UNIT);
        uint32_t old=unit_hash(11); nor_flash[12*NOR_UNIT-1]^=1;
        snprintf(cmd,sizeof cmd,"nor write 0x160004 4 11223344 %08x\n",old);
        run_nor(cmd); assert(strstr(captured,"whole-unit hash mismatch") && model_reg_writes==writes); /* Outside write range still covered. */
        snprintf(cmd,sizeof cmd,"nor write 0x160004 4 11223344 %08x\n",unit_hash(11));
        run_nor(cmd); assert(strstr(captured,"OK NOR verified") && !strstr(captured,"confirm:"));
        assert(!memcmp(nor_flash+11*NOR_UNIT+4,"\x11\x22\x33\x44",4));
        for (unsigned i=0;i<NOR_UNIT;++i) if (i<4 || i>=8) assert(nor_flash[11*NOR_UNIT+i]==255);
        snprintf(cmd,sizeof cmd,"nor erase 11 %08x\n",unit_hash(11)); run_nor(cmd);
        assert(strstr(captured,"OK NOR verified") && !strstr(captured,"confirm:"));
        const char *bad[]={"nor program 0 01020304\n","nor program 0x160000 01020304 00000000\n",
            "nor program 0x160001 01020304\n","nor program 0x17fffc 0011223344556677\n",
            "nor program 0x160000 00000z00\n","nor write 0x160000 8 01020304 00000000\n",
            "nor erase 1024 00000000\n","nor erase -1 00000000\n","nor erase 7 0x12345678\n",
            "nor erase 11 00000000 extra\n","nor read 0x8000000 4\n","nor read 0 1025\n",
            "nor hash 0x7ffffff 2\n","nor hash 0 0\n","nor hash 0x100000000 4\n",
            "nor rd 0 4\n","nor wr 0 1\n","nor confirm 00000000\n","card wr X 0\n","card pull ../X\n"};
        writes=model_reg_writes;
        for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) { run_nor(bad[i]); assert(strstr(captured,"ERR")); }
        assert(model_reg_writes==writes);
        for (unsigned unit=0;unit<11;++unit) {
            expect_confirmation(unit,"erase"); unsigned before=model_mutations;
            run_nor("help\n"); assert(strstr(captured,"confirmation cancelled") && !strstr(captured,"card push") && model_mutations==before);
        }
        /* Unit7 is explicitly allowed with double authorization. */
        expect_confirmation(7,"erase"); before=model_mutations;
        snprintf(cmd,sizeof cmd,"%08x\r\n",unit_hash(7)); run_nor(cmd);
        assert(strstr(captured,"OK NOR verified") && model_mutations==before+1);
        run_nor(cmd); assert(strstr(captured,"use help") && model_mutations==before+1); /* one-shot */
        expect_confirmation(0,"program");
        snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(0)); run_nor(cmd);
        assert(strstr(captured,"OK NOR verified") && !memcmp(nor_flash,"\xaa\xbb\xcc\xdd",4));
        expect_confirmation(0,"write");
        snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(0)); run_nor(cmd);
        assert(strstr(captured,"OK NOR verified") && !memcmp(nor_flash,"\x11\x22\x33\x44",4));
        expect_confirmation(7,"erase"); before=model_mutations;
        snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(7)^1); run_nor(cmd);
        assert(strstr(captured,"confirmation cancelled") && before==model_mutations);
        expect_confirmation(7,"erase");
        snprintf(cmd,sizeof cmd,"nor erase 0 %08x\n",unit_hash(0)); run_nor(cmd);
        assert(strstr(captured,"confirmation cancelled") && before==model_mutations);
        expect_confirmation(7,"erase");
        snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(7)); nor_flash[8*NOR_UNIT-1]=0;
        run_nor(cmd); assert(strstr(captured,"whole-unit hash mismatch") && before==model_mutations);
        expect_confirmation(7,"erase"); shell_tick(SHELL_XFER_IDLE_US); drive(20);
        assert(strstr(captured,"expired")); snprintf(cmd,sizeof cmd,"%08x\n",unit_hash(7)); run_nor(cmd);
        assert(strstr(captured,"use help") && before==model_mutations);
        expect_confirmation(7,"erase"); fresh_session();
        run_nor(cmd); assert(strstr(captured,"use help") && before==model_mutations);
        run_nor("help\n"); assert(strstr(captured,"nor program"));
        /* Reset and reopen while erase is already posted: finish that bounded
         * boundary/cleanup, never start write's subsequent programming stage. */
        nor_model_attach(); memset(nor_flash+11*NOR_UNIT,0,NOR_UNIT);
        nor_reset_at=4;
        snprintf(cmd,sizeof cmd,"nor write 0x160000 4 01020304 %08x\n",unit_hash(11)); run_nor(cmd);
        assert(model_mutations==1 && !model_array_writes && nor_diag.poisoned);
        assert(strstr(captured,"rev43") && strstr(captured,"card push") && !strstr(captured,"OK NOR"));
        run_nor("nor stat\n"); assert(strstr(captured,"poisoned=1"));
        assert(strstr(captured,"cause=session cancellation"));
        nor_latch_tests();
        nor_no_confirm_tests();
        nor_model_attach(); end_xfer_fixture();
    }
    assert(!fclose(nor_session)); nor_session=0;
    puts("PASS NOR shell: HS/FS; canonical card verbs+aliases; unit-wide hash auth; subset program; exact data; all11 danger units incl unit7; direct next-line confirmation; wrong-line/expiry/reset cancellation; one-shot binding; rehash after prompt; post-launch reset suppresses further mutation");
    puts("PASS NOR latch: HS/FS danger erase -> transient ID timeout -> escalated program-back; latched danger erase+restore; sticky named first cause; free read/hash/id/stat; ordinary program/erase/write require retype; wrong/expired/session-loss/recheck cancellation; 0->1 rejected; successful retries do not clear latch");
}
