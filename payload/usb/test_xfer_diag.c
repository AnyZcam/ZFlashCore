/* Synthetic timing is explicit accounting, never claimed as wall time. */
static void xfer_diag_tests(void) {
    start_xfer_fixture(0); nor_model_attach();
    run_command("ver 89abcdef\n");
    assert(strstr(captured,"nonce=89abcdef\r\n") && strstr(captured,"shell_diag=0x"));
    run_command("ver wrong\n"); assert(strstr(captured,"ERR use ver [8hex nonce]"));
    assert(shell_diag.magic==0x34445853 && shell_diag.bytes==sizeof shell_diag);
    /* Actual CDC/EP0 production code also discards an unparsed probe on an
     * edge. Model a queued bulk-OUT packet between the two DTR commits. */
    setup(0x21,0x22,0,0,0);no_data_status();assert(!cdc_service());
    for(unsigned bank=2;bank<=3;++bank)if(usb.ep[bank].ending)end_event(bank);
    drive(20);unsigned commands=shell_diag.commands,gen=cdc_generation();
    const char probe[]="ver 11111111\n";
    assert(usb.ep[3].active);memcpy((void *)(memory.cpu+USB_BOUNCE_OFF+3*4096),probe,sizeof probe-1);
    bulk_complete(3,usb.ep[3].mps-(sizeof probe-1));
    assert(cdc_rx_space()==1024-(sizeof probe-1));
    setup(0x21,0x22,3,0,0);no_data_status();assert(cdc_generation()!=gen && cdc_rx_space()==1024);
    assert(!cdc_service());for(unsigned bank=2;bank<=3;++bank)if(usb.ep[bank].ending)end_event(bank);
    drive(20);assert(shell_diag.commands==commands);
    run_command("ver 22222222\n");assert(strstr(captured,"nonce=22222222") && !strstr(captured,"nonce=11111111"));
    /* Expiry is checked BETWEEN steps. Successful slow storage resets age. */
    unsigned budget=SHELL_XFER_IDLE_US+123;
    write_spin_budget=budget; sync_spin_budget=budget+1;
    receive_file("SLOW.BIN","abc",3,"\n");
    assert(shell_diag.io_max>=budget+1 && !shell_diag.stop_count && !shell_diag.io_active);
    read_spin_budget=budget+2;check_get("SLOW.BIN","abc",3);
    assert(shell_diag.io_max>=budget+2 && !shell_diag.stop_count);
    write_spin_budget=budget+3;
    run_command("nor dump SLOWNOR.BIN 0 0x8000\n");
    assert(strstr(captured,"DONE NOR DUMP bytes=32768") && !strstr(captured,"idle-timeout"));
    assert(shell_diag.io_max>=budget+3 && !shell_diag.stop_count);
    /* Snapshot the old job BEFORE reset cleanup/new-session parsing. */
    dump_reset_on_write=2;run_command("nor dump RESET.BIN 0x4000 0x8000\n");drive(100);
    assert(shell_diag.stop_reason==SHELL_STOP_SESSION && shell_diag.stop_job==14);
    assert(shell_diag.stop_written==16384 && shell_diag.stop_pos==0);
    assert(shell_diag.stop_offset==0x4000 && shell_diag.stop_total==0x8000);
    assert(shell_diag.stop_generation!=shell_diag.stop_new_generation);
    uint32_t count=shell_diag.stop_count;
    run_command("ver\ncard hash SLOW.BIN\n");assert(shell_diag.stop_count==count);
    /* A real return-code failure is retained across quarantine and reopen. */
    run_command("recv FAIL.BIN 512\n"); short_write=1;
    uint8_t bytes[512]={0}; input_bytes(bytes,sizeof bytes);drive(60);
    assert(shell_diag.stop_reason==SHELL_STOP_XFER && shell_diag.stop_code==0);
    assert(shell_diag.stop_job==21 && shell_diag.stop_written==7 && shell_diag.stop_io_result==0);
    count=shell_diag.stop_count;assert_quarantine();assert(shell_diag.stop_count==count);
    /* A partial USB receive leaves data in RAM, not yet in FatFs. */
    run_command("recv WAIT.BIN 512\n");input_bytes(bytes,17);drive(5);
    shell_tick(SHELL_XFER_IDLE_US);drive(30);
    assert(shell_diag.stop_reason==SHELL_STOP_XFER && shell_diag.stop_code==105);
    assert(shell_diag.stop_rx_partial==17 && shell_diag.stop_written==0);
    assert((shell_diag.stop_out[1]&0xffffff00)==0x01000100);
    assert(shell_diag.stop_out[2]==512 && shell_diag.stop_out[3]==0x81b);
    assert_quarantine();end_xfer_fixture();
    start_xfer_fixture(0);nor_model_attach();dump_fail_write=1;
    run_command("nor dump IOERR.BIN 0 0x4000\n");
    assert(shell_diag.stop_reason==SHELL_STOP_DUMP && shell_diag.stop_code==FR_DISK_ERR);
    assert((int32_t)shell_diag.stop_nvme_error==NVME_E_STATUS && shell_diag.stop_nvme_status);
    assert(shell_diag.stop_nvme_posted && shell_diag.stop_nvme_completed);
    end_xfer_fixture();
    puts("PASS xfer diagnostics: nonce; slow read/write/sync beyond nominal idle budget; session snapshot before cleanup; retained short-write/NVMe errors; partial RX timeout and quarantine");
}
