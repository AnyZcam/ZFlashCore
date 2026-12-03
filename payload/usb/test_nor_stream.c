/* Rev43: production CDC/shell/NOR driver, RAM flash and explicit USB packets. */
extern uint8_t nor_upload_buffer[NOR_UNIT];
static uint8_t nor_stream_body[NOR_UNIT+32], nor_stream_before[NOR_UNIT];
static void stream_begin(const char *verb,unsigned off,unsigned length,uint32_t current,uint32_t payload,const char *eol) {
    char line[128];
    snprintf(line,sizeof line,"nor %s 0x%x %u %08x crc=%08x%s",verb,off,length,current,payload,eol);
    run_nor(line);
}
static uint32_t stream_crc(unsigned n) { return crc32_update(UINT32_MAX,nor_stream_body,n)^UINT32_MAX; }
static void stream_clean_refusal(unsigned unit,unsigned before) {
    assert(model_mutations==before && !memcmp(nor_flash+unit*NOR_UNIT,nor_stream_before,NOR_UNIT));
    assert(!strstr(captured,"DONE ") && strstr(captured,"ERR") && !nor_diag.poisoned);
    assert_quarantine();
}
static void nor_stream_tests(void) {
    nor_session=fopen("build-shell/nor-stream-session.txt","w"); assert(nor_session);
    for (unsigned fs=0;fs<2;++fs) {
        start_xfer_fixture(fs);nor_model_attach();
        for (unsigned i=0;i<sizeof nor_stream_body;i++)nor_stream_body[i]=(uint8_t)(i*37+11);
        memcpy(nor_stream_body,"\nhelp\r\n\0\xff",9); /* Leading LF is binary, never command EOL. */
        for (unsigned form=0;form<2;++form) {
            memset(nor_flash+11*NOR_UNIT,0x55,NOR_UNIT);
            unsigned before=model_mutations;uint32_t crc=stream_crc(NOR_UNIT);
            stream_begin(form?"write":"push",11*NOR_UNIT,NOR_UNIT,unit_hash(11),crc,"\n");
            assert(strstr(captured,"READY 131072\r\n") && !strstr(captured,"confirm") && model_mutations==before);
            input_bytes(nor_stream_body,NOR_UNIT-1);drive(20);assert(model_mutations==before);
            input_bytes(nor_stream_body+NOR_UNIT-1,1);drive(1200);
            char done[40];snprintf(done,sizeof done,"DONE %08x\r\n> ",crc);
            assert(strstr(captured,done) && !memcmp(nor_flash+11*NOR_UNIT,nor_stream_body,NOR_UNIT));
            assert(!nor_diag.poisoned && model_mutations==before+1+NOR_UNIT/4);
        }
        /* Range write uses the inline form's alignment and same-unit rule.
         * Full unit is erased; bytes before and after the range become FF. */
        memset(nor_flash+11*NOR_UNIT,0x55,NOR_UNIT);unsigned before=model_mutations;
        stream_begin("write",11*NOR_UNIT+252,520,unit_hash(11),stream_crc(520),"\r");
        assert(!strstr(captured,"READY") && before==model_mutations);
        input_bytes("\n",1);drive(20);assert(strstr(captured,"READY 520"));
        input_bytes(nor_stream_body,520);drive(1000);
        assert(strstr(captured,"DONE ") && !memcmp(nor_flash+11*NOR_UNIT+252,nor_stream_body,520));
        for(unsigned i=0;i<NOR_UNIT;i++)if(i<252 || i>=772)assert(nor_flash[11*NOR_UNIT+i]==255);
        /* CRC mismatch is checked before any erase/program register writes. */
        memset(nor_flash+11*NOR_UNIT,0x66,NOR_UNIT);memcpy(nor_stream_before,nor_flash+11*NOR_UNIT,NOR_UNIT);
        before=model_mutations;unsigned registers=model_reg_writes;
        stream_begin("push",11*NOR_UNIT,NOR_UNIT,unit_hash(11),stream_crc(NOR_UNIT)^1,"\n");
        input_bytes(nor_stream_body,NOR_UNIT);drive(1000);
        assert(strstr(captured,"payload-crc-mismatch") && registers==model_reg_writes);stream_clean_refusal(11,before);
        /* Short body: no terminator can turn an incomplete transfer into a write. */
        stream_begin("write",11*NOR_UNIT,512,unit_hash(11),stream_crc(512),"\n");
        input_bytes(nor_stream_body,511);drive(20);shell_tick(SHELL_XFER_IDLE_US);drive(30);
        assert(strstr(captured,"idle-timeout"));stream_clean_refusal(11,before);
        /* Excess body and valid-looking commands remain quarantined binary. */
        stream_begin("write",11*NOR_UNIT,4,unit_hash(11),stream_crc(4),"\n");
        input_bytes(nor_stream_body,5);drive(1000);
        assert(strstr(captured,"excess-data"));stream_clean_refusal(11,before);
        /* A RAM corruption after receive is caught by the independent stage CRC. */
        stream_begin("write",11*NOR_UNIT,4,unit_hash(11),stream_crc(4),"\n");
        nor_stage_corrupt=1;input_bytes(nor_stream_body,4);drive(1000);
        assert(strstr(captured,"staged-crc-mismatch"));stream_clean_refusal(11,before);
        /* Authorization rehash after the upload detects an external unit change. */
        stream_begin("write",11*NOR_UNIT,4,unit_hash(11),stream_crc(4),"\n");
        nor_flash[12*NOR_UNIT-1]^=1;memcpy(nor_stream_before,nor_flash+11*NOR_UNIT,NOR_UNIT);
        input_bytes(nor_stream_body,4);drive(1000);
        assert(strstr(captured,"whole-unit-hash-mismatch"));stream_clean_refusal(11,before);
        /* Danger confirmation is before READY, consumes one bare next line,
         * and split CR/LF never consumes a leading binary LF after READY. */
        stream_begin("write",7*NOR_UNIT,4,unit_hash(7),stream_crc(4),"\r\n");
        assert(strstr(captured,"boot parameters") && strstr(captured,"type the unit hash") && !strstr(captured,"READY"));
        char hashline[20];snprintf(hashline,sizeof hashline,"%08x\r",unit_hash(7));run_nor(hashline);
        assert(!strstr(captured,"READY"));input_bytes("\n",1);drive(800);
        assert(strstr(captured,"READY 4"));input_bytes(nor_stream_body,4);drive(1000);
        assert(strstr(captured,"DONE ") && !memcmp(nor_flash+7*NOR_UNIT,nor_stream_body,4));
        before=model_mutations;
        stream_begin("push",0,NOR_UNIT,unit_hash(0),stream_crc(NOR_UNIT),"\n");
        assert(strstr(captured,"firststage") && !strstr(captured,"READY"));run_nor("help\n");
        assert(strstr(captured,"confirmation cancelled") && !strstr(captured,"READY") && before==model_mutations);
        stream_begin("push",0,NOR_UNIT,unit_hash(0),stream_crc(NOR_UNIT),"\n");
        shell_tick(SHELL_XFER_IDLE_US);drive(30);assert(strstr(captured,"expired") && before==model_mutations);
        stream_begin("push",0,NOR_UNIT,unit_hash(0),stream_crc(NOR_UNIT),"\n");fresh_session();
        snprintf(hashline,sizeof hashline,"%08x\n",unit_hash(0));run_nor(hashline);
        assert(strstr(captured,"use help") && before==model_mutations);
        /* Poison escalates an ordinary unit, without a new latch or automatic clear. */
        model_cmd_busy=0;model_fail_command=0x9eb30401;run_nor("nor id\n");model_fail_command=0;
        assert(nor_diag.poisoned && nor_diag.poison_result==NOR_TIMEOUT);
        before=model_mutations;
        stream_begin("write",11*NOR_UNIT,4,unit_hash(11),stream_crc(4),"\n");
        assert(strstr(captured,"WARNING NOR poisoned: timeout") && !strstr(captured,"READY"));
        snprintf(hashline,sizeof hashline,"%08x\n",unit_hash(11)^1);run_nor(hashline);
        assert(strstr(captured,"confirmation cancelled") && before==model_mutations);
        stream_begin("write",11*NOR_UNIT,4,unit_hash(11),stream_crc(4),"\n");
        snprintf(hashline,sizeof hashline,"%08x\n",unit_hash(11));run_nor(hashline);
        assert(strstr(captured,"READY 4") && before==model_mutations);
        input_bytes(nor_stream_body,4);drive(1000);
        assert(strstr(captured,"DONE ") && nor_diag.poisoned && nor_diag.poison_result==NOR_TIMEOUT);
        /* Inline form remains unambiguous, including exactly eight hex digits. */
        nor_model_attach();snprintf(hashline,sizeof hashline,"%08x",unit_hash(11));
        char inline_cmd[100];snprintf(inline_cmd,sizeof inline_cmd,"nor write 0x160004 4 11223344 %s\n",hashline);run_nor(inline_cmd);
        assert(strstr(captured,"OK NOR verified") && !strstr(captured,"READY") && !memcmp(nor_flash+11*NOR_UNIT+4,"\x11\x22\x33\x44",4));
        const char *bad[]={"nor push 0x160004 131072 154803cc crc=00000000\n","nor push 0x160000 4 154803cc crc=00000000\n",
            "nor push 0x160000 131072 154803cc\n","nor write 0x160000 4 154803cc crc=z0000000\n",
            "nor write 0x160001 4 154803cc crc=00000000\n","nor write 0x17fffc 8 154803cc crc=00000000\n",
            "nor write 0x160000 0 154803cc crc=00000000\n","nor write 0x160000 131076 154803cc crc=00000000\n",
            "nor write 0x8000000 4 154803cc crc=00000000\n","nor push 0x160000 131072 154803cc c\n"};
        before=model_mutations;
        for(unsigned i=0;i<sizeof bad/sizeof bad[0];i++) {run_nor(bad[i]);assert(strstr(captured,"ERR") && !strstr(captured,"READY"));}
        assert(before==model_mutations);
        /* Reset before full body: original unit intact; no old-session DONE. */
        memcpy(nor_stream_before,nor_flash+11*NOR_UNIT,NOR_UNIT);
        stream_begin("push",11*NOR_UNIT,NOR_UNIT,unit_hash(11),stream_crc(NOR_UNIT),"\n");
        input_bytes(nor_stream_body,64);fresh_session();drive(1000);
        assert(model_mutations==before && !memcmp(nor_flash+11*NOR_UNIT,nor_stream_before,NOR_UNIT) && !strstr(captured,"DONE"));
        /* Reset inside posted erase: existing cleanup/latch, never program. */
        nor_model_attach();stream_begin("write",11*NOR_UNIT,4,unit_hash(11),stream_crc(4),"\n");
        nor_reset_at=4;input_bytes(nor_stream_body,4);drive(1000);
        assert(model_mutations==1 && !model_array_writes && nor_diag.poisoned && !strstr(captured,"DONE"));
        fresh_session();nor_model_attach();
        /* A program verify failure reports the existing phase and sticky cause. */
        stream_begin("write",11*NOR_UNIT,4,unit_hash(11),stream_crc(4),"\n");
        model_bad_program=1;input_bytes(nor_stream_body,4);drive(1000);
        assert(strstr(captured,"ERR NOR 7 phase=5") && strstr(captured,"RESET_REQUIRED") && nor_diag.poisoned && !strstr(captured,"DONE"));
        assert_quarantine();nor_model_attach();end_xfer_fixture();
    }
    assert(!fclose(nor_session));nor_session=0;
    puts("PASS NOR stream: HS/FS whole-unit push and write; partial-unit range; pre-erase expected/staged CRC, count, auth rehash; short/long refuses; danger/poison confirmation before READY; split CR/LF and leading LF; inline unchanged; reset/expiry/quarantine; existing erase/program diagnostics");
}
