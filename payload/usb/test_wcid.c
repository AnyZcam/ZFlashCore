/* Synthetic host driving SETUP, DMA completion and status on the production EP0. */
#define main enum_fixture_main
#include "test_usb.c"
#undef main
#include "../whiteboard.h"

struct query {
    const char *name;
    unsigned type, request, value, index, size, header;
};
static const struct query queries[] = {
    {"device",0x80,6,0x100,0,18,8}, {"qualifier",0x80,6,0x600,0,10,2},
    {"config",0x80,6,0x200,0,75+9*PAYLOAD_USB_WCID,9},
    {"other",0x80,6,0x700,0,75+9*PAYLOAD_USB_WCID,9}, {"language",0x80,6,0x300,0,4,2},
    {"bos",0x80,6,0x0f00,0,33,5}, {"string",0x80,6,0x03ee,0,18,2},
    {"os2",0xc0,0x54,0,7,170,10}, {"compat1",0xc0,0x54,0,4,64,16},
    {"compat_page",0xc0,0x54,0xa500,4,64,16},
    {"props_if",0xc1,0x54,2,5,146,10}, {"props_dev",0xc0,0x54,0x0200,5,146,10}
};
static unsigned probes, rejected, chains;

static void stall(unsigned bm, unsigned req, unsigned v, unsigned i, unsigned n) {
    unsigned prior = usb_diag.stalls;
    setup(bm,req,v,i,n);
    assert(usb_diag.stalls == prior+1 && usb.state == EP0_SETUP && !usb_diag.failure);
    ++rejected;
}
static void start_speed(unsigned fs) {
    ready();
    if (fs) { put(DSTS,1); device(2); }
}
static void descriptors(unsigned fs, unsigned config) {
    start_speed(fs);
    if (config) configured();
    for (unsigned k = 0; k < sizeof queries/sizeof queries[0]; ++k) {
        const struct query *q = &queries[k];
        uint8_t full[170];
        unsigned lengths[] = {q->size,0,1,q->header,64,65,q->size-1,q->size+1,255,65535};
        for (unsigned j = 0; j < sizeof lengths/sizeof lengths[0]; ++j) {
            unsigned n = lengths[j], amount = q->size < n ? q->size : n;
            if (!PAYLOAD_USB_WCID && k >= 5) { stall(q->type,q->request,q->value,q->index,n); continue; }
            unsigned prior = starts[1];
            memset((void *)(memory.cpu+USB_CTRL_OFF),0xac,USB_CTRL_CAP);
            setup(q->type,q->request,q->value,q->index,n);
            ++probes;
            assert(memory.cpu[USB_CTRL_OFF+amount] == 0xac);
            if (!n) { assert(starts[1] == prior); no_data_status(); continue; }
            assert(starts[1] == prior+1 && usb.state == EP0_DATA_IN && usb_trb(1)[2] == amount);
            if (!j) {
                memcpy(full,(const void *)(memory.cpu+USB_CTRL_OFF),amount);
                printf("WIRE %u %u %s ",fs,config,q->name);
                for (unsigned b=0; b<amount; ++b) printf("%02x",full[b]);
                putchar('\n');
            } else assert(!memcmp(full,(const void *)(memory.cpu+USB_CTRL_OFF),amount));
            if (q->size == 64 && n > 64) {
                assert(usb.ep[1].count == 2 && usb_trb(1)[3] == 0x55);
                assert(!usb_trb(1)[6] && usb_trb(1)[7] == 0x853);
                usb_trb(1)[7] &= ~1u;
                overwrite_after_ack = 1;
                ++chains;
            } else assert(usb_trb(1)[3] == 0x853);
            read_status();
            assert(starts[1] == prior+1);
        }
    }
    stall(0x80,6,0x3ee,0x409,18); stall(0x80,6,0xf01,0,33); stall(0x81,6,0xf00,0,33);
    stall(0x80,6,0xf00,1,33); stall(0x00,6,0xf00,0,33); stall(0x80,6,0x301,0,18);
    stall(0xc0,0x54,1,7,170); stall(0xc1,0x54,0,7,170); stall(0xc0,0x54,1,4,64);
    stall(0xc1,0x54,0,5,146); stall(0xc1,0x54,1,5,146); stall(0xc1,0x54,0x0200,5,146);
    stall(0xc0,0x54,2,5,146); stall(0xc0,0x54,0,5,146); stall(0x40,0x54,0,8,0);
    stall(0x40,0x54,0,7,170); stall(0xc0,0x54,0,8,10);
    stall(0x21,0x22,3,2,0); stall(0x01,11,1,2,0); stall(0x01,11,0,3,0);
    stall(0x01,11,0,2,1); stall(0x81,10,1,2,1); stall(0x81,0,0,2,1);
    if (!config || !PAYLOAD_USB_WCID) {
        stall(0x81,0,0,2,2); stall(0x81,10,0,2,1); stall(0x01,11,0,2,0);
    }
    if (!config) stall(0xc0,0x53,1,0,48);
    setup(0x80,6,0x100,0,18); read_status();
}

static void cdc_overlap(unsigned fs) {
    start_speed(fs);
    /* Compare all configuration, START, END and endpoint-enable writes on banks 2–4. */
    trace_enabled=1;
    configured();
    setup(0x21,0x22,3,0,0); no_data_status(); assert(!cdc_service());
    for (unsigned b=2;b<=3;++b) if (usb.ep[b].ending) end_event(b);
    assert(!cdc_service());
    cdc_rx_begin(CDC_STREAM_CHUNK);
    complete(3,usb.ep[3].programmed,0); assert(!cdc_service() && usb.ep[3].stream);
    memset((void *)(memory.cpu+usb.ep[3].buffer_offset),0x9c,CDC_STREAM_CHUNK);
    complete(3,0,0);
    struct cdc_rx_lease loan;
    assert(cdc_rx_lend(&loan) && loan.length == CDC_STREAM_CHUNK);
    for (unsigned n=0;n<2;++n) {
        uint8_t *tx=cdc_tx_reserve(); assert(tx);
        memset(tx,0x60+n,CDC_STREAM_CHUNK); cdc_tx_commit(CDC_STREAM_CHUNK);
    }
    assert(!cdc_service() && usb.ep[2].stream && !cdc_tx_reserve());
    unsigned gen=cdc_generation(), held=cdc_lease_diag.held_mask;
    assert(held == (1u<<loan.slot) && !cdc_lease_diag.quarantine_mask);
    unsigned saved_starts[3], saved_ends[3];
    memcpy(saved_starts,starts+2,sizeof saved_starts); memcpy(saved_ends,ends+2,sizeof saved_ends);
    if (PAYLOAD_USB_WCID) {
        setup(0x81,0,0,2,2); assert(!usb_le16((const uint8_t *)(memory.cpu+USB_CTRL_OFF))); read_status();
        setup(0x81,10,0,2,1); assert(!memory.cpu[USB_CTRL_OFF]); read_status();
        setup(0x01,11,0,2,0); assert(usb.pending == ACTION_NONE); no_data_status();
    }
    whiteboard_init(); whiteboard_begin(0x15,23);
    for (unsigned view=0;view<5;++view) {
        uint8_t expected[416]; unsigned n=whiteboard_encode(view,expected,sizeof expected);
        assert(n==(view==0 ? 48u : view==1 ? 416u : view==2 ? 200u : view==3 ? 96u : 112u));
        setup(0xc0,0x53,1,view,n); assert(usb_trb(1)[2]==n);
        assert(!memcmp((const void *)(memory.cpu+USB_CTRL_OFF),expected,n)); read_status();
        stall(0xc0,0x53,1,view,n-1);
    }
    stall(0xc0,0x53,1,5,112);
    assert(cdc_connected() && cdc_generation()==gen && cdc_lease_diag.held_mask==held &&
           !cdc_lease_diag.quarantine_mask && !cdc_tx_reserve());
    assert(!memcmp(saved_starts,starts+2,sizeof saved_starts) && !memcmp(saved_ends,ends+2,sizeof saved_ends));
    for (unsigned i=0;i<loan.length;++i) assert(loan.data[i]==0x9c);
    assert(cdc_rx_release(&loan,1)); cdc_rx_end();
    for (unsigned n=0;n<2;++n) {
        assert(usb.ep[2].stream && usb.ep[2].programmed==CDC_STREAM_CHUNK);
        for (unsigned i=0;i<CDC_STREAM_CHUNK;++i) assert(memory.cpu[usb.ep[2].buffer_offset+i]==0x60+n);
        complete(2,0,0); assert(!cdc_service());
    }
    assert(cdc_tx_idle() && !cdc_lease_diag.held_mask);
    device(1);
    for (unsigned b=2;b<=4;++b) if (usb.ep[b].ending) end_event(b);
    for (unsigned i=0;i<ntrace;++i) {
        uintptr_t a=trace[i].addr;
        if (trace[i].op=='W' && ((a>=PAR2(2) && a<=EPCMD(4)) || a==DALEPENA))
            printf("CDC %u %lx %08x\n",fs,(unsigned long)a,trace[i].value);
    }
}

#if PAYLOAD_USB_WCID
static void start_chain(void) { ready(); setup(0xc0,0x54,0,4,255); assert(usb.ep[1].count==2); }
static void cancel_chain(unsigned reset) {
    start_chain();
    unsigned armed=starts[0];
    if (reset) device(1); else complete(1,0,2); /* unvisited ZLP is still owned */
    assert(usb.state==EP0_CANCEL && usb.ep[1].active && ends[1]==1 && starts[0]==armed);
    push_word((1<<1)|(1<<6)); pump(); assert(usb.ep[1].active);
    end_event(1);
    assert(!usb.ep[1].active && !usb.ep[1].count && !(usb_trb(1)[3]&1) && !(usb_trb(1)[7]&1));
    assert(usb.state==EP0_SETUP && starts[0]==armed+1);
    if (reset) device(2);
    setup(0x80,6,0x100,0,18); read_status();
}
static void chain_failures(void) {
    cancel_chain(0); cancel_chain(1);
    start_chain(); not_ready(0,2); assert(!usb.ep[0].active);
    usb_trb(1)[7]&=~1u; complete(1,0,0);
    assert(usb.state==EP0_STATUS_OUT); complete(0,0,0);
    start_chain(); usb_trb(1)[7]&=~1u; usb_trb(1)[6]=2u<<28; complete(1,0,0);
    assert(usb.state==EP0_SETUP && usb_diag.cancel_reason==USB_CANCEL_SETUP_PENDING);
    start_chain(); usb_trb(1)[7]&=~1u; complete(1,1,0);
    assert(usb.state==EP0_SETUP && usb_diag.cancel_reason==USB_CANCEL_IN_RESIDUAL);
    /* Ownership, transfer status and residual on each descriptor. */
    for (unsigned i=0;i<6;++i) {
        start_chain();
        usb_trb(1)[2]=i==0 ? 65u : i==1 ? 1u<<28 : 0;
        usb_trb(1)[6]=i==3 ? 1u : i==4 ? 1u<<28 : 0;
        if (i!=2) usb_trb(1)[3]&=~1u;
        if (i!=5) usb_trb(1)[7]&=~1u;
        push_word((1<<1)|(1<<6)); assert(usb_pump()==-USB_E_TRANSFER); sticky(USB_E_TRANSFER);
    }
}
#endif
int main(void) {
    for (unsigned fs=0;fs<2;++fs) {
        descriptors(fs,0); descriptors(fs,1); cdc_overlap(fs);
    }
#if PAYLOAD_USB_WCID
    chain_failures();
#endif
    printf("COUNTS %u %u %u\n",probes,rejected,chains);
    return 0;
}
