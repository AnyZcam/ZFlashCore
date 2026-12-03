/* Real CDC/FatFs/NVMe with synthetic DMA, including events inside consumers. */
static uint8_t loan_bytes[3*CDC_STREAM_CHUNK], loan_copy[CDC_STREAM_CHUNK];
static unsigned loan_crc_dtr, loan_write_mode, loan_pending_seen, loan_complete_seen, loan_edge_seen;
static const void *loan_pointer;
extern void shell_fixture_stall(void);

static void loan_edge(unsigned dtr) {
    unsigned held=cdc_lease_diag.held_mask;
    assert(held);
    if (dtr) {
        setup(0x21,0x22,0,0,0); no_data_status(); assert(!cdc_service());
        for(unsigned b=2;b<=3;++b)if(usb.ep[b].ending)end_event(b);
        assert(!cdc_service());
    } else {
        device(1); reopen_during_storage();
    }
    assert(cdc_lease_diag.held_mask==held);
    assert(!usb.ep[3].stream); /* New console uses its separate legacy bounce. */
}
static void loan_crc_edge(void) { loan_edge(loan_crc_dtr); }
static void loan_during_storage(void) {
    if (!cdc_lease_diag.held_mask) return;
    assert(!memcmp(loan_pointer,loan_bytes+CDC_STREAM_CHUNK,CDC_STREAM_CHUNK));
    unsigned retired=nvme_dma_retired();
    if (retired) ++loan_complete_seen;
    else { ++loan_pending_seen; if(loan_write_mode==1 || loan_write_mode>=4)shell_fixture_auto(); }
    if (!loan_edge_seen && ((loan_write_mode==4 && !retired) || ((loan_write_mode==5 || loan_write_mode==7) && retired))) {
        loan_edge_seen=1; loan_edge(loan_write_mode!=7);
    }
}
static void loan_before_write(const void *p,unsigned n) {
    if (!cdc_lease_diag.held_mask) return;
    assert(n==CDC_STREAM_CHUNK && !((uintptr_t)p&(NVME_PAGE-1)));
    loan_pointer=p; lease_write_hook=0;
    if (loan_write_mode==1) { reset_in_storage=2; shell_fixture_delay(); }
    else if (loan_write_mode==4 || loan_write_mode==5 || loan_write_mode==7) shell_fixture_delay();
    else if (loan_write_mode==6) short_write=1;
    else if(loan_write_mode==2) shell_fixture_fail_opcode(1);
    else shell_fixture_stall();
    storage_transport_step=loan_during_storage;
}
static void rx_lease_tests(void) {
    for(unsigned i=0;i<sizeof loan_bytes;++i)loan_bytes[i]=(uint8_t)(i*37+(i>>7));
    for(unsigned fs=0;fs<2;++fs) {
        start_xfer_fixture(fs);
        cdc_rx_begin(sizeof loan_bytes); bulk_complete(3,usb.ep[3].programmed); assert(!cdc_service());
        stream_out(loan_bytes,CDC_STREAM_CHUNK);
        struct cdc_rx_lease first,second,third,bad;
        assert(cdc_rx_lend(&first) && first.length==CDC_STREAM_CHUNK && first.generation==cdc_generation());
        assert(!memcmp(first.data,loan_bytes,CDC_STREAM_CHUNK));
        assert(!cdc_read_block(loan_copy,sizeof loan_copy));
        assert(!cdc_service() && usb.ep[3].active);
        assert((const void *)(memory.cpu+usb.ep[3].buffer_offset)!=first.data);
        stream_out(loan_bytes+CDC_STREAM_CHUNK,CDC_STREAM_CHUNK);assert(!cdc_service() && !usb.ep[3].active);
        assert(!cdc_rx_release(&first,0) && cdc_rx_blocked());
        bad=first;bad.token++;assert(!cdc_rx_release(&bad,1));
        bad=first;bad.data++;assert(!cdc_rx_release(&bad,1));
        bad=first;bad.slot=2;assert(!cdc_rx_release(&bad,1));
        assert(cdc_lease_diag.held_mask==(1u<<first.slot));
        assert(cdc_rx_release(&first,1) && !cdc_rx_blocked());
        assert(cdc_rx_lend(&second));assert(!cdc_rx_release(&first,1));
        assert(cdc_lease_diag.held_mask==(1u<<second.slot));assert(cdc_rx_release(&second,1));
        assert(!cdc_service());stream_out(loan_bytes+2*CDC_STREAM_CHUNK,CDC_STREAM_CHUNK);
        assert(cdc_rx_lend(&third) && third.slot==first.slot && third.token!=first.token);
        assert(!cdc_rx_release(&first,1));
        loan_edge(1);assert(cdc_lease_diag.held_mask==(1u<<third.slot));
        assert(cdc_rx_release(&third,1)); /* No dequeue of the new generation. */
        assert(!cdc_rx_release(&third,1) && !cdc_lease_diag.held_mask);
        end_xfer_fixture();

        start_xfer_fixture(fs);
        cdc_rx_begin(4*CDC_STREAM_CHUNK);bulk_complete(3,usb.ep[3].programmed);assert(!cdc_service());
        stream_out(loan_bytes,37);assert(!cdc_rx_lend(&first));
        assert(cdc_read_block(loan_copy,sizeof loan_copy)==37);assert(!cdc_service());
        stream_out(loan_bytes,0);assert(!cdc_rx_lend(&first));
        assert(!cdc_read_block(loan_copy,sizeof loan_copy));assert(!cdc_service());
        /* Restore a boundary after the intentionally odd short/ZLP path. */
        unsigned capacity=usb.ep[3].programmed;
        stream_out(loan_bytes,capacity);
        assert(cdc_read_block(loan_copy,1)==1 && !cdc_rx_lend(&first));
        assert(cdc_read_block(loan_copy,sizeof loan_copy)==capacity-1);
        cdc_rx_end();end_xfer_fixture();

        start_xfer_fixture(fs);
        receive_file("LOAN.BIN",loan_bytes,sizeof loan_bytes,"\n");
        assert(cdc_lease_diag.loans>=2 && cdc_lease_diag.loans==cdc_lease_diag.releases);
        assert(!cdc_lease_diag.held_mask && !cdc_rx_blocked());check_get("LOAN.BIN",loan_bytes,sizeof loan_bytes);
        /* Short/unaligned input plus a tail must retain the accumulator. */
        run_command("recv ODD.BIN 32769\n");input_bytes(loan_bytes,37);
        input_bytes(loan_bytes+37,32769-37);drive(100);check_get("ODD.BIN",loan_bytes,32769);
        end_xfer_fixture();
    }
    for(loan_crc_dtr=0;loan_crc_dtr<2;++loan_crc_dtr) {
        start_xfer_fixture(0);run_command("recv CRCEDGE.BIN 32768\n");
        crc_transport_step=loan_crc_edge;input_bytes(loan_bytes,32768);drive(100);
        assert(!crc_transport_step && !cdc_lease_diag.held_mask);
        assert(!strstr(captured,"DONE"));check_get("CRCEDGE.BIN",loan_bytes,16384);
        end_xfer_fixture();
    }
    for(loan_write_mode=1;loan_write_mode<=7;++loan_write_mode) {
        start_xfer_fixture(0);run_command("recv DMAEDGE.BIN 32768\n");
        loan_pending_seen=loan_complete_seen=loan_edge_seen=0;lease_write_hook=loan_before_write;
        input_bytes(loan_bytes,32768);drive(100);storage_transport_step=0;
        assert(!lease_write_hook && !strstr(captured,"DONE"));
        if(loan_write_mode==1 || loan_write_mode==4 || loan_write_mode==5 || loan_write_mode==7) {
            assert(loan_pending_seen && loan_complete_seen && !cdc_lease_diag.held_mask);
            assert(loan_write_mode==1 || loan_edge_seen);
            check_get("DMAEDGE.BIN",loan_bytes,32768);
        } else if(loan_write_mode==6) {
            assert(nvme_dma_retired() && !cdc_rx_blocked() && !cdc_lease_diag.held_mask);
            assert(cdc_lease_diag.quarantines==1 && cdc_lease_diag.loans==cdc_lease_diag.releases);
            fresh_session(); /* File-transfer error quarantine is independent. */
            check_get("DMAEDGE.BIN",loan_bytes,16384+7);
        } else {
            assert(!nvme_dma_retired() && cdc_rx_blocked() && cdc_lease_diag.held_mask);
            unsigned held=cdc_lease_diag.held_mask;fresh_session();run_command("help\nver\n");
            assert(cdc_lease_diag.held_mask==held && cdc_rx_blocked());
            run_command("recv BLOCKED.BIN 32768\n");assert(!strstr(captured,"READY"));
        }
        end_xfer_fixture();
    }
    /* Only a new payload initialization clears synthetic uncertain owners. */
    start_xfer_fixture(0);assert(!cdc_lease_diag.held_mask && !cdc_rx_blocked());end_xfer_fixture();
    puts("PASS RX leases: HS/FS full and short/ZLP/odd/tail paths; first-packet alignment; dual-buffer retention; stale/forged release; CRC reset/DTR; reset and DTR in pending/completed NVMe; short-write explicit retirement; status/timeout quarantine across sessions; cold-init only reset");
}
