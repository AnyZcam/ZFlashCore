/* Original bounded ordinary-transfer implementation. MAIN M--O/S operands;
 * Xilinx usbpsu's publish -> START -> residual completion model (MIT).
 * FACT bank numbers differ from logical endpoint enable bits on this target.
 */
#include "internal.h"
#include "../platform.h"
#include <string.h>

static unsigned changing, target_configuration;
static const unsigned enable_mask = (1u << 3) | (1u << 4) | (1u << 7);

int usb_data_bank(unsigned address) {
    switch (address) { case 0x81: return 2; case 0x02: return 3; case 0x83: return 4; }
    return -1;
}
void usb_data_init(void) { changing = target_configuration = 0; cdc_reset(); }
int usb_data_ready(void) {
    if (changing) return 0;
    for (unsigned b = 2; b <= 4; ++b) if (usb.ep[b].halt_pending) return 0;
    return 1;
}
int usb_data_prepare(unsigned configuration) {
    target_configuration = configuration; changing = 1;
    usb.configuration = usb_diag.configuration = 0;
    cdc_reset(); /* generation changes immediately; old output is discarded. */
    for (unsigned b = 2; b <= 4; ++b) USB_TRY(usb_end(b));
    return usb_data_service();
}
int usb_data_halt(unsigned bank, unsigned halt) {
    if (bank < 2 || bank > 4 || !usb.configuration || changing)
        return usb_ep0_reject(USB_CANCEL_HALT);
#if SAPP_ZR_POWEROFF
    if (bank==2) cdc_poweroff_fin_bytes=0;
#endif
    usb.ep[bank].halted = halt;
    usb.ep[bank].halt_pending = 1;
    USB_TRY(usb_end(bank));
    return usb_data_service();
}
int usb_data_service(void) {
    if (changing) {
        for (unsigned b = 2; b <= 4; ++b) if (usb.ep[b].active) return 0;
        usb_rmw(DALEPENA, ~enable_mask, 0); usb_barrier();
        for (unsigned b = 2; b <= 4; ++b) {
            if (usb.ep[b].halted) USB_TRY(usb_command(b, 5, 0));
            memset(&usb.ep[b], 0, sizeof usb.ep[b]);
        }
        if (target_configuration) {
            USB_TRY(usb_ep_config(1, 2));
            USB_TRY(usb_command(0, 9, 2)); /* FACT no PAR writes. */
            /* INFERENCE private CDC descriptor order: notification first,
             * therefore FIFO1, then bulk IN FIFO2; OUT FIFO0. */
            static const unsigned order[] = {4, 2, 3};
            for (unsigned i = 0; i < 3; ++i) {
                unsigned b = order[i], in = b != 3, ep = b == 2 ? 1 : b == 3 ? 2 : 3;
#if PAYLOAD_USB_SS
                unsigned mps = b == 4 ? 16 : usb_is_ss() ? 1024 : usb.speed ? 512 : 64;
#else
                unsigned mps = b == 4 ? 16 : usb.speed ? 512 : 64;
#endif
                unsigned fifo = b == 4 ? 1 : b == 2 ? 2 : 0;
                uint32_t p0 = ((b == 4 ? 3u : 2u) << 1) | (mps << 3) | (fifo << 17);
                uint32_t p1 = (in << 25) | (ep << 26) | 0x500 | (b == 4 ? 9u << 16 : 0);
                USB_TRY(usb_param_command(b, 1, 0, p0, p1, 0));
                USB_TRY(usb_param_command(b, 2, 0, 1, 0, 0));
                usb.ep[b].mps = mps;
                usb_rmw(DALEPENA, 0xffffffff, 1u << (2*ep + in));
                usb_barrier();
            }
        }
        changing = 0;
    }
    for (unsigned b = 2; b <= 4; ++b) {
        if (!usb.ep[b].halt_pending || usb.ep[b].active) continue;
        USB_TRY(usb_command(b, usb.ep[b].halted ? 4 : 5, 0));
        usb.ep[b].halt_pending = 0;
    }
    return 0;
}
int usb_data_start(unsigned bank, unsigned length, unsigned zlp) {
    if (bank < 2 || bank > 4) return usb_fail(USB_E_TRANSFER);
    struct usb_endpoint *ep = &usb.ep[bank];
    unsigned out = bank == 3, mps = ep->mps;
    /* RX is deliberately one MPS: short packets cannot leave chained OUT
     * TRBs owned. TX <=4KiB; 64 FS packets + a ZLP fit the MAIN pool of 65. */
    if (!usb.configuration || !usb_data_ready() || ep->active || ep->halted ||
        !mps || length > 4096 || (out && (length != mps || zlp)) ||
        (bank == 4 && (length > mps || zlp))) return usb_fail(USB_E_TRANSFER);
    unsigned count = length ? (length + mps - 1) / mps : 1;
    if (zlp && length && length % mps == 0) ++count;
    if (count > 65) return usb_fail(USB_E_TRANSFER);
    volatile uint32_t *trb = usb_trb(bank);
    unsigned left = length, offset = USB_BOUNCE_OFF + bank*4096;
    for (unsigned i = 0; i < count; ++i) {
        unsigned n = left > mps ? mps : left;
        uint64_t address = usb_dma(offset);
        trb[4*i] = (uint32_t)address; trb[4*i+1] = address >> 32;
        trb[4*i+2] = n;
        /* FACT ordinary IN 15/813, OUT 1d/81b. */
        trb[4*i+3] = i + 1 == count ? (out ? 0x81b : 0x813) : (out ? 0x1d : 0x15);
        offset += n; left -= n;
    }
    ep->count = count; ep->programmed = length; ep->active = 1;
    ep->stream=0; ep->segment=mps; ep->buffer_offset=USB_BOUNCE_OFF+bank*4096;
    usb_barrier();
    uint64_t address = usb_dma(USB_TRB_OFF + bank*USB_TRB_STRIDE);
    USB_TRY(usb_param_command(bank, 6, 0, address >> 32, (uint32_t)address, 0));
    ep->resource = (usb_read(EPCMD(bank)) >> 16) & 0x7f;
    return 0;
}
int usb_stream_start(unsigned bank, unsigned offset, unsigned length) {
    if (bank!=2 && bank!=3) return usb_fail(USB_E_TRANSFER);
    struct usb_endpoint *ep=&usb.ep[bank];
    if (!usb.configuration || !usb_data_ready() || ep->active || ep->halted ||
        !ep->mps || !length || length>CDC_STREAM_CHUNK || offset<0x10000 ||
        offset>USB_ARENA_SIZE-CDC_STREAM_CHUNK || (offset&(CDC_STREAM_CHUNK-1)) ||
        (bank==3 && length%ep->mps)) return usb_fail(USB_E_TRANSFER);
    /* One NORMAL TRB describes many packets. A single OUT descriptor safely
     * retires on a short packet; no unconsumed chained OUT HWO remains. */
    volatile uint32_t *t=usb_trb(bank); uint64_t a=usb_dma(offset);
    t[0]=(uint32_t)a; t[1]=a>>32; t[2]=length; t[3]=bank==3 ? 0x81b : 0x813;
    ep->count=1; ep->programmed=length; ep->segment=length;
    ep->buffer_offset=offset; ep->stream=ep->active=1;
    usb_barrier(); a=usb_dma(USB_TRB_OFF+bank*USB_TRB_STRIDE);
    USB_TRY(usb_param_command(bank,6,0,a>>32,(uint32_t)a,0));
    ep->resource=(usb_read(EPCMD(bank))>>16)&0x7f;
    return 0;
}
int usb_data_event(const struct usb_event *event) {
    unsigned word = event->word[0], bank = (word >> 1) & 31;
    unsigned type = (word >> 6) & 15, status = (word >> 12) & 15;
    if (bank < 2 || bank > 4) return usb_fail(USB_E_TRANSFER);
    struct usb_endpoint *ep = &usb.ep[bank];
    if (type == 7) {
        if (status) return usb_fail(USB_E_COMMAND_STATUS);
        if (((word >> 24) & 15) == 8 && ep->ending) {
            usb_barrier(); ep->active = ep->ending = ep->resource = 0;
            USB_TRY(usb_data_service());
            return usb_ep0_continue();
        }
        return 0;
    }
    if (ep->ending || type != 1) return 0;
    if (!ep->active || !ep->count || (status & 1)) return usb_fail(USB_E_TRANSFER);
    unsigned left = ep->programmed, actual = 0;
    for (unsigned i = 0; i < ep->count; ++i) {
        unsigned n = left > ep->segment ? ep->segment : left;
        unsigned residual = event->sizes[i] & 0xffffff;
        if ((event->controls[i] & 1) || (event->sizes[i] >> 28) || residual > n ||
            (bank != 3 && residual)) return usb_fail(USB_E_TRANSFER);
        actual += n - residual; left -= n;
    }
    usb_barrier(); ep->active = ep->resource = 0;
#if SAPP_ZR_POWEROFF
    if (bank==2 && !ep->stream && cdc_poweroff_fin_bytes &&
        usb.configuration && !changing && !ep->halted) {
        if (actual!=cdc_poweroff_fin_bytes) return usb_fail(USB_E_TRANSFER);
        cdc_poweroff_fin_bytes=0;
        zr_loader_power_exit();
    }
#endif
    if (ep->stream && usb.configuration && !changing && !ep->halted)
        cdc_stream_complete(bank,actual);
    else if (bank == 3 && usb.configuration && !changing && !ep->halted)
        cdc_receive(event->data, actual);
    return 0;
}
