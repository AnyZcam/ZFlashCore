/* Production EP0/CDC regression for debug1. Synthetic MMIO/DMA only. */
#define main stage1_fixture_main
#include "test_usb.c"
#undef main
#include "../whiteboard.h"

int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    for (unsigned fs = 0; fs < 2; ++fs) {
        for (unsigned value = 0; value < 4; ++value) {
            ready(); if (fs) { put(DSTS, 1); device(2); }
            configured(); assert(!cdc_connected());
            unsigned stalls = usb_diag.stalls, in = starts[1];
            setup(0x21, 0x22, value, 0, 0);
            assert(usb.configuration == 1 && usb.pending == ACTION_CONTROL);
            assert(usb.pending_value == value && usb.state == EP0_WAIT_STATUS);
            assert(usb.status_in == 1 && !usb.three_stage && !usb.ep[1].active);
            assert(!cdc_connected() && starts[1] == in && usb_diag.stalls == stalls);
            /* Background CDC service cannot synthesize a control-status event,
             * commit metadata, or start a notification for this pending request. */
            assert(cdc_service() == 0 && !usb.ep[4].active);
            not_ready(1, 2);
            assert(usb.state == EP0_STATUS_IN && usb_trb(1)[2] == 0 && usb_trb(1)[3] == 0x833);
            assert(starts[1] == in+1 && !cdc_connected());
            assert(cdc_service() == 0 && !usb.ep[4].active);
            complete(1, 0, 0);
            assert(usb.state == EP0_SETUP && usb.ep[0].active && usb.pending == ACTION_NONE);
            assert(usb_diag.stalls == stalls && !usb_diag.failure);
#ifdef CONTROL_EXPECT_DTR
            assert(!!cdc_connected() == !!(value & 1));
#else
            assert(cdc_connected());
            assert(usb_diag.control_seen == 1 && usb_diag.control_accepted == 1);
            assert(usb_diag.control_status_started == 1 && usb_diag.control_commits == 1);
            assert(usb_diag.control_value == value);
            assert(cdc_service() == 0);
            for (unsigned bank = 2; bank <= 3; ++bank) if (usb.ep[bank].ending) end_event(bank);
            assert(cdc_service() == 0 && usb.ep[3].active && usb.ep[4].active);
            assert(memory.cpu[USB_BOUNCE_OFF+4*4096+8] == 3); /* virtual ready */
            const uint8_t command[] = "help\r\n";
            for (unsigned i = 0; i < sizeof command-1; ++i) memory.cpu[USB_BOUNCE_OFF+3*4096+i] = command[i];
            usb_trb(3)[2] = usb.ep[3].mps-(sizeof command-1); usb_trb(3)[3] &= ~1u;
            push_word((3<<1)|(1<<6)); pump();
            for (unsigned i = 0; i < sizeof command-1; ++i) { uint8_t byte; assert(cdc_read(&byte) && byte == command[i]); }
            assert(cdc_write("reply", 5) == 5 && !cdc_service() && usb.ep[2].active);
#endif
            printf("PASS %s value=%u: accepted, status-IN833 completed, stalls=%u, connected=%u\n",
                   fs ? "FS" : "HS", value, usb_diag.stalls-stalls, !!cdc_connected());
        }
    }
#ifndef CONTROL_EXPECT_DTR
    ready(); addressed(); setup(0x21,0x22,0,0,0);
    assert(usb_diag.cancel_reason == USB_CANCEL_CLASS_CONTEXT && usb_diag.cancel_configuration == 0);
    setup(0,9,1,0,0); no_data_status(); setup(0x21,0x22,0,1,0);
    assert(usb_diag.cancel_reason == USB_CANCEL_CLASS_CONTEXT && usb_diag.cancel_setup[4] == 1);
    setup(0x21,0x22,4,0,0); assert(usb_diag.cancel_reason == USB_CANCEL_CLASS_REQUEST);
    setup(0x21,0x22,0,0,0); not_ready(0,2);
    assert(usb_diag.cancel_reason == USB_CANCEL_STATUS_DIRECTION && usb_diag.cancel_state == EP0_WAIT_STATUS);
    assert(usb_diag.control_commits == 0 && !cdc_connected());
    setup(0x21,0x22,0,0,0); not_ready(1,1);
    assert(usb_diag.cancel_reason == USB_CANCEL_DATA_DIRECTION);
    setup(0x21,0x22,0,0,0); not_ready(1,2); complete(1,0,2);
    assert(usb_diag.cancel_reason == USB_CANCEL_SETUP_PENDING && !cdc_connected());
    /* A host that never sends line-state requests may still use bulk data. */
    ready(); configured(); assert(!cdc_connected()); assert(!cdc_service());
    memory.cpu[USB_BOUNCE_OFF+3*4096] = 'v';
    usb_trb(3)[2] = usb.ep[3].mps-1; usb_trb(3)[3] &= ~1u;
    push_word((3<<1)|(1<<6)); pump();
    uint8_t byte; assert(cdc_connected() && cdc_read(&byte) && byte == 'v');
    device(1); assert(!cdc_connected());
    puts("PASS cancel reason snapshots; no premature control commit; first bulk data opens without DTR; reset closes");
#endif
    for (unsigned fs=0;fs<2;++fs) {
        ready(); if (fs) { put(DSTS,1); device(2); }
        configured(); whiteboard_init(); whiteboard_mount(WB_FAILED,11,1);
        whiteboard_begin(0x15,23); whiteboard_bind(23,25);
        whiteboard_writer()->job.error=-4;
        whiteboard_writer()->info.known|=1; whiteboard_nor_changed();
        cdc_lease_diag.held_mask=1; cdc_lease_diag.quarantine_mask=2;
        whiteboard_transport(24,3,1,2); assert(whiteboard_cancel(whiteboard_get()->job.job_serial));
        for (unsigned v=0;v<5;++v) {
            uint8_t expected[416];
            unsigned n=whiteboard_encode(v,expected,sizeof expected);
            assert(n==(v==0 ? 48u : v==1 ? 416u : v==2 ? 200u : v==3 ? 96u : 112u));
            setup(0xc0,0x53,1,v,n); assert(usb.state==EP0_DATA_IN && usb_trb(1)[2]==n);
            assert(!memcmp((const void *)(memory.cpu+USB_CTRL_OFF),expected,n));
            assert(cdc_lease_diag.held_mask==1 && cdc_lease_diag.quarantine_mask==2);
            read_status();
        }
        setup(0xc0,0x53,1,0,47); assert(usb_diag.cancel_reason==USB_CANCEL_REQUEST);
        setup(0xc0,0x53,1,3,95); assert(usb_diag.cancel_reason==USB_CANCEL_REQUEST);
        setup(0xc0,0x53,1,4,111); assert(usb_diag.cancel_reason==USB_CANCEL_REQUEST);
        setup(0xc0,0x53,1,5,112); assert(usb_diag.cancel_reason==USB_CANCEL_REQUEST);
        cdc_lease_diag.held_mask=cdc_lease_diag.quarantine_mask=0;
    }
    puts("PASS HS/FS EP0 status, history and INFO equal shared encoding during lease and quarantine");
    puts("ALL CONTROL-LINE OFFLINE FIXTURES PASS");
    return 0;
}
