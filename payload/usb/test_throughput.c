/* Synthetic pipeline ownership, not hardware throughput qualification. */
static void stream_out(const uint8_t *p,unsigned n) {
    assert(usb.ep[3].active && n<=usb.ep[3].programmed);
    memcpy((void *)(memory.cpu+usb.ep[3].buffer_offset),p,n);
    bulk_complete(3,usb.ep[3].programmed-n);
}
static unsigned storage_tx_completions;
static void storage_tx_progress(void) {
    if (usb.ep[2].active && usb.ep[2].stream && !usb.ep[2].ending) {
        unsigned n=usb.ep[2].programmed;
        assert(captured_length+n<sizeof captured);
        memcpy(captured+captured_length,(const void *)(memory.cpu+usb.ep[2].buffer_offset),n);
        captured_length+=n;captured[captured_length]=0;bulk_complete(2,0);
        ++storage_tx_completions;assert(!cdc_service());
    }
}
static void throughput_tests(void) {
    static uint8_t bytes[98317],copy[32768];
    for (unsigned i=0;i<sizeof bytes;++i) bytes[i]=(uint8_t)(i*37+(i>>9));
    for (unsigned fs=0;fs<2;++fs) {
        start_xfer_fixture(fs);nor_model_attach();
        run_command("card read ZLOG.TXT\n");
        assert(strstr(captured,"rev16 alive") && !strstr(captured,"SIZE"));
        const char *bad[]={"card write X 0\n","card dump X\n","nor push 0 4\n","mem pull 0 4\n","mem push 0 4\n"};
        unsigned writes=shell_fixture_writes();
        for(unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {run_command(bad[i]);assert(strstr(captured,"ERR"));}
        assert(writes==shell_fixture_writes() && !model_mutations);
        captured_length=0;captured[0]=0;
        uint8_t *a=cdc_tx_reserve();assert(a);memcpy(a,bytes,16384);cdc_tx_commit(16384);assert(!cdc_service());
        assert(usb.ep[2].stream && usb.ep[2].count==1 && usb.ep[2].programmed==16384);
        uint8_t *b=cdc_tx_reserve();assert(b && b!=a);memcpy(b,bytes+16384,16384);cdc_tx_commit(16384);
        assert(!cdc_tx_reserve() && !memcmp(a,bytes,16384));
        push_word((2<<1)|(2<<6));pump();assert(!cdc_tx_reserve()); /* Progress is not retirement. */
        drive(4);assert(captured_length==32768 && !memcmp(captured,bytes,32768));
        assert(cdc_stream_diag.tx_high==2 && cdc_tx_idle());
        /* Two retained OUT buffers: stop rearming until the consumer releases
         * one, handle a short packet and a zero-length completion explicitly. */
        cdc_rx_begin(3*16384);bulk_complete(3,usb.ep[3].programmed);assert(!cdc_service());
        stream_out(bytes,16384);assert(!cdc_service());stream_out(bytes+16384,16384);
        assert(!cdc_service() && !usb.ep[3].active && cdc_stream_diag.rx_high==2);
        assert(cdc_read_block(copy,sizeof copy)==sizeof copy && !memcmp(copy,bytes,sizeof copy));
        assert(!cdc_service());stream_out(bytes,37);assert(!cdc_service());
        assert(cdc_read_block(copy,sizeof copy)==37 && !memcmp(copy,bytes,37));
        stream_out(bytes+37,16384-37);assert(cdc_read_block(copy,sizeof copy)==16384-37);
        assert(!memcmp(copy,bytes+37,16384-37));cdc_rx_end();assert(!cdc_service());
        /* No DMA buffer may be reserved/reused while old-session END events
         * are outstanding; queued bytes must not appear after the reopen. */
        a=cdc_tx_reserve();assert(a);memcpy(a,bytes,16384);cdc_tx_commit(16384);assert(!cdc_service());
        b=cdc_tx_reserve();assert(b);memcpy(b,bytes+16384,16384);cdc_tx_commit(16384);
        setup(0x21,0x22,0,0,0);no_data_status();assert(!cdc_tx_reserve());
        assert(!cdc_service() && usb.ep[2].ending && !memcmp(a,bytes,16384));
        for(unsigned bank=2;bank<=3;++bank)if(usb.ep[bank].ending)end_event(bank);
        fresh_session();assert(cdc_tx_idle());
        cdc_rx_begin(65536);bulk_complete(3,usb.ep[3].programmed);assert(!cdc_service());
        stream_out(bytes,16384);assert(!cdc_service() && usb.ep[3].stream);
        fresh_session();assert(cdc_read_block(copy,sizeof copy)==0);
        receive_file("NEW.BIN","ok",2,"\n");check_get("NEW.BIN","ok",2);
        const unsigned sizes[]={1,63,64,65,511,512,513,16383,16384,16385,32768,32769,63352,65536,65537};
        for(unsigned i=0;i<sizeof sizes/sizeof sizes[0];++i) {
            receive_file("PIPE.BIN",bytes,sizes[i],"\n");check_get("PIPE.BIN",bytes,sizes[i]);
        }
        receive_file("PIPE.BIN",bytes,sizeof bytes,"\n");
        storage_tx_completions=0;storage_transport_step=storage_tx_progress;hold_tx=2;
        run_command("card pull PIPE.BIN\n");
        storage_transport_step=0;assert(storage_tx_completions); /* USB progressed inside actual FatFs/NVMe calls. */
        hold_tx=0;drive(100);assert(!memcmp(captured+12,bytes,sizeof bytes));
        hold_tx=1;read_failure=2;run_command("card pull PIPE.BIN\n");
        hold_tx=0;drive(100);
        assert(!memcmp(captured+12,bytes,16384) && strstr(captured+12+16384,"ERR 1 read"));
        assert_quarantine();
        captured_length=0;captured[0]=0;input_bytes("card pull PIPE.BIN\n",19);
        while(captured_length<16384)drive(1);
        hold_tx=1;drive(100);unsigned pending=shell_diag.left;
        drive(100);assert(shell_diag.left==pending && cdc_stream_diag.tx_high==2);
        hold_tx=0;drive(100); /* Resume in the same session, no replay. */
        assert(captured_length==strlen("SIZE 98317\r\n")+sizeof bytes+strlen("\r\nDONE 00000000\r\n> "));
        assert(!memcmp(captured+strlen("SIZE 98317\r\n"),bytes,sizeof bytes));
        captured_length=0;captured[0]=0;input_bytes("card pull PIPE.BIN\n",19);
        while(captured_length<16384)drive(1);
        hold_tx=1;drive(100);shell_tick(SHELL_XFER_IDLE_US);drive(10);
        assert(shell_diag.stop_code==105 && shell_diag.tx_high==2);
        hold_tx=0;drive(100);assert_quarantine();
        /* NOR pull framing, byte edges, no storage/flash writes, failed source. */
        for(unsigned i=0;i<MODEL_FLASH_BYTES;++i)nor_flash[i]=(uint8_t)(i*17+3);
        writes=shell_fixture_writes();run_command("nor pull 1 0x8005\n");
        assert(!memcmp(captured,"SIZE 32773\r\n",12) && !memcmp(captured+12,nor_flash+1,32773));
        char tail[40];snprintf(tail,sizeof tail,"\r\nDONE %08x\r\n> ",unit_hash(0));
        snprintf(tail,sizeof tail,"\r\nDONE %08x\r\n> ",crc32_update(UINT32_MAX,nor_flash+1,32773)^UINT32_MAX);
        assert(!memcmp(captured+12+32773,tail,strlen(tail)) && !model_mutations && writes==shell_fixture_writes());
        model_fail_address=NOR_BASE+16384;model_fail_seen=0;
        run_command("nor pull 0 0x8000\n");assert(strstr(captured+12+16384,"nor-read") && !strstr(captured+12+16384,"DONE"));
        assert_quarantine();end_xfer_fixture();
    }
    puts("PASS throughput: HS/FS two-buffer IN/OUT ownership; progress vs completion; DMA retirement on session edge; short transfers; packet/chunk boundaries; host pause/resume/idle failure; NOR binary/unaligned/fault; verb grammar");
}
