/* DSTS clock model only: no assertion of a calibrated device timer. */
static void perf_tests(void) {
    _Static_assert(sizeof(struct perf_record)==128 && sizeof perf_diag==264, "PRF6 unchanged");
    _Static_assert(sizeof(struct perf_extra_record)==64 && sizeof perf_extra_diag==136, "PX27 layout");
    for (unsigned fs=0;fs<2;++fs) {
        acm_ready(fs); perf_init();
        put(DSTS,(0x3ffcu<<3)|fs); perf_begin(2,16384);
        uint32_t start=perf_clock(); put(DSTS,(3u<<3)|fs);
        perf_add(PF_READ,start); perf_finish(2,16384);
        assert(perf_diag.magic==0x36465250 && perf_diag.bytes==sizeof perf_diag);
        assert(perf_diag.transfer.elapsed==7 && perf_diag.transfer.ticks[PF_READ]==7);
        assert(perf_diag.transfer.calls[PF_READ]==1 && !perf_diag.transfer.flags);
        assert(perf_diag.transfer.status==2 && perf_diag.transfer.bytes==16384);
        assert(perf_diag.transfer.tick_hz==(fs ? 1000 : 8000));
        assert(perf_extra_diag.magic==0x37325850 && perf_extra_diag.bytes==136);
        assert(perf_extra_diag.transfer.sequence==1 && perf_extra_diag.transfer.status==2);
        perf_begin(3,16384); put(DSTS,(8u<<3)|fs); perf_finish(2,16384);
        assert(perf_diag.hash.mode==3 && perf_diag.hash.elapsed==5);
        assert(perf_diag.transfer.elapsed==7 && perf_diag.transfer.sequence==1);
        assert(perf_extra_diag.hash.sequence==2 && perf_extra_diag.hash.mode==3);
        assert(perf_extra_diag.transfer.sequence==1 && perf_extra_diag.transfer.status==2);
        perf_begin(4,32768); start=perf_clock(); uint32_t usb_before=perf_usb_ticks();
        put(DSTS,(10u<<3)|fs); uint32_t usb_start=perf_clock();
        uint32_t clear=perf_extra_start(); put(DSTS,(12u<<3)|fs); perf_extra_add(PX_USB_CLEAR,clear);
        uint32_t command=perf_extra_start(); put(DSTS,(15u<<3)|fs); perf_extra_add(PX_USB_COMMAND,command);
        perf_add(PF_USB,usb_start); put(DSTS,(18u<<3)|fs); perf_nor_end(start,usb_before);
        perf_rx(1,16384); perf_rx(0,512); perf_rx(0,15872); perf_rx(0,0); perf_finish(2,32768);
        assert(perf_diag.transfer.ticks[PF_NOR]==10 && perf_diag.transfer.ticks[PF_USB]==5);
        assert(perf_extra_diag.transfer.ticks[PX_NOR_COPY]==5 && perf_extra_diag.transfer.ticks[PX_NOR_USB]==5);
        assert(perf_extra_diag.transfer.ticks[PX_USB_CLEAR]==2 && perf_extra_diag.transfer.ticks[PX_USB_COMMAND]==3);
        for(unsigned i=0;i<PX_COUNT;++i)assert(perf_extra_diag.transfer.calls[i]==1);
        assert(perf_extra_diag.transfer.rx_loan_bytes==16384 && perf_extra_diag.transfer.rx_loan_chunks==1);
        assert(perf_extra_diag.transfer.rx_copy_bytes==16384 && perf_extra_diag.transfer.rx_copy_calls==2);
        assert(perf_extra_diag.hash.sequence==2 && perf_extra_diag.hash.status==2 && !perf_diag.transfer.flags);
        perf_rx(1,99); perf_extra_add(PX_USB_CLEAR,0);
        assert(perf_extra_diag.transfer.rx_loan_bytes==16384 && perf_extra_diag.transfer.calls[PX_USB_CLEAR]==1);
        perf_begin(4,16); start=perf_clock(); perf_diag.transfer.ticks[PF_USB]=1;
        perf_nor_end(start,0); put(DSTS,(19u<<3)|fs); perf_finish(2,16);
        assert(perf_diag.transfer.flags&PF_ACCOUNTING);
        perf_begin(1,16); perf_finish(2,16); assert(perf_diag.transfer.flags&PF_NO_CLOCK);
        perf_begin(2,16); put(DSTS,(0x3000u<<3)|fs); perf_finish(2,16);
        assert(perf_diag.transfer.flags&PF_LONG_GAP);
        perf_begin(2,16); cdc_commit_control(0); perf_finish(3,0);
        assert(perf_diag.transfer.flags&PF_SESSION);
        perf_begin(2,16); usb.configuration=0; perf_finish(3,0);
        assert(perf_diag.transfer.flags&PF_DISCONNECTED);
    }
    puts("PASS stage profiler: HS/FS SOF wrap; unchanged PRF6 and separate PX27; independent transfer/hash; exclusive NOR/nested USB partition; event/command stages; loan/copy counters; frozen/gap/session/disconnect/accounting flags; no timer writes");
}
