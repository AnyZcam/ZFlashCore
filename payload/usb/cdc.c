#include "../model_profile.h"
#ifdef PAYLOAD_SAPPATCH
#include "../whiteboard.h"
#endif
/* Original CDC-ACM transport. Queue memory is CPU-owned, outside all DMA
 * slots. No heap, spinning producer, storage calls or application callbacks. */
#include "internal.h"
#include <string.h>
#define RX_OFF 0xe000u
#if PAYLOAD_USB_SS
#define RX_CAP 2048u /* 2x 1024B SS bulk packets inside 0xe000..0xf000. */
#else
#define RX_CAP 1024u
#endif
#define TX_OFF 0xf000u
#define TX_CAP 4096u
_Static_assert(USB_STATUS_OFF + 16 <= RX_OFF && RX_OFF + RX_CAP <= TX_OFF &&
               TX_OFF + TX_CAP <= USB_ARENA_SIZE, "CDC queues do not overlap DMA");
static unsigned rx_head, rx_tail, rx_count, tx_head, tx_tail, tx_count;
static unsigned control, generation, notify_pending, session_seen, retire_pending;
/* State0 free,1 filling,2 queued,3 DMA-owned. Upper arena was unused rev24. */
static unsigned tx_state[2], tx_len[2], tx_fill, tx_send, tx_have;
static unsigned rx_len[2], rx_pos, rx_fill, rx_take, rx_have, rx_on, rx_left, rx_total;
#if SAPP_ZR_POWEROFF
unsigned cdc_poweroff_fin_bytes;
#endif
struct cdc_stream_diagnostics cdc_stream_diag;
struct cdc_lease_diagnostics cdc_lease_diag;
static struct { unsigned generation, token; } rx_lease[2];
static unsigned lease_serial;
static uint8_t *slot(unsigned n) {
    return (uint8_t *)(uintptr_t)(usb.mem.cpu+0x10000+n*CDC_STREAM_CHUNK);
}
void cdc_lease_init(void) {
    memset(rx_lease,0,sizeof rx_lease);
    memset(&cdc_lease_diag,0,sizeof cdc_lease_diag); lease_serial=0;
}
unsigned cdc_rx_blocked(void) { return cdc_lease_diag.quarantine_mask; }
int cdc_rx_lend(struct cdc_rx_lease *lease) {
    if (!lease || !cdc_connected() || retire_pending || !rx_on || !rx_have || rx_count ||
        rx_pos || rx_len[rx_take]!=CDC_STREAM_CHUNK || rx_lease[rx_take].token ||
        usb.ep[3].ending || cdc_rx_blocked()) return 0;
    if (lease_serial==UINT32_MAX) { (void)usb_fail(USB_E_QUEUE); return 0; }
    rx_lease[rx_take].generation=generation; rx_lease[rx_take].token=++lease_serial;
    *lease=(struct cdc_rx_lease){slot(2+rx_take),CDC_STREAM_CHUNK,rx_take,generation,lease_serial};
    cdc_lease_diag.held_mask|=1u<<rx_take; ++cdc_lease_diag.loans;
    return 1;
}
int cdc_rx_release(const struct cdc_rx_lease *lease, unsigned retired) {
    if (!lease || lease->slot>=2 || !lease->token ||
        lease->token!=rx_lease[lease->slot].token ||
        lease->generation!=rx_lease[lease->slot].generation ||
        lease->data!=slot(2+lease->slot) || lease->length!=CDC_STREAM_CHUNK) {
        ++cdc_lease_diag.stale; return 0;
    }
    unsigned mask=1u<<lease->slot;
    if (!retired) {
        if (!(cdc_lease_diag.quarantine_mask&mask)) ++cdc_lease_diag.quarantines;
        cdc_lease_diag.quarantine_mask|=mask; return 0;
    }
    if (lease->generation==generation) {
        if (!rx_have || rx_take!=lease->slot || rx_pos || rx_len[rx_take]!=CDC_STREAM_CHUNK) {
            (void)usb_fail(USB_E_QUEUE); return 0;
        }
        --rx_have; rx_take^=1;
    }
    /* An old-generation lease may retire without touching new FIFO state. */
    rx_lease[lease->slot].token=0;
    cdc_lease_diag.held_mask&=~mask; cdc_lease_diag.quarantine_mask&=~mask;
    ++cdc_lease_diag.releases; return 1;
}
static void stream_reset(void) {
#if SAPP_ZR_POWEROFF
    cdc_poweroff_fin_bytes=0;
#endif
    memset(tx_state,0,sizeof tx_state); memset(rx_len,0,sizeof rx_len);
    tx_fill=tx_send=tx_have=rx_pos=rx_fill=rx_take=rx_have=rx_on=rx_left=rx_total=0;
}
uint8_t cdc_line[7], cdc_pending_line[7];
void cdc_reset(void) {
    static const uint8_t default_line[7] = {0x00,0xc2,0x01,0,0,0,8}; /* 115200 8N1 */
    rx_head = rx_tail = rx_count = tx_head = tx_tail = tx_count = 0;
    control = notify_pending = session_seen = retire_pending = 0; ++generation;
    stream_reset();
    memcpy(cdc_line, default_line, 7); memcpy(cdc_pending_line, default_line, 7);
}
unsigned cdc_generation(void) { return generation; }
/* A virtual console does not require a modem's DTR convention. Any committed
 * legal line state (including0/2), or the first bulk input, opens a session. */
unsigned cdc_connected(void) { return usb.configuration && session_seen; }
unsigned cdc_rx_pending(void) { return rx_count || rx_have; }
unsigned cdc_rx_space(void) { return RX_CAP - rx_count; }
int cdc_line_valid(const uint8_t *p) {
    return (p[0] || p[1] || p[2] || p[3]) && p[4] <= 2 && p[5] <= 4 &&
           ((p[6] >= 5 && p[6] <= 8) || p[6] == 16);
}
void cdc_commit_control(unsigned value) {
    if ((control ^ value) & 1) {
        /* Only software queues are reset here; DMA slots retire below. */
        rx_head = rx_tail = rx_count = tx_head = tx_tail = tx_count = 0;
        stream_reset();
        ++generation;
        /* A new tty session must not inherit the previous host's in-flight
         * chunk or OUT packet. END events, not CMDACT, release these slots. */
        retire_pending = 1;
    }
    /* Pure software commit: EP0 rearms SETUP before service issues any END
     * or notification command. Do not couple that hardware work to status. */
    control = value; session_seen = notify_pending = 1;
}
void cdc_receive(const uint8_t *p, unsigned length) {
    if (!usb.configuration || !length) return;
    if (!session_seen) session_seen = notify_pending = 1;
    if (length > cdc_rx_space()) { (void)usb_fail(USB_E_QUEUE); return; }
    for (unsigned i = 0; i < length; ++i) {
        usb.mem.cpu[RX_OFF + rx_head] = p[i]; rx_head = (rx_head + 1) % RX_CAP;
    }
    rx_count += length;
    if (rx_on) {
        rx_left-=length>rx_left ? rx_left : length;
        cdc_stream_diag.rx_bytes+=length;
    }
}
int cdc_read(uint8_t *byte) {
    return cdc_read_block(byte,1)!=0;
}
unsigned cdc_read_block(void *bytes, unsigned length) {
    uint8_t *p=bytes; unsigned copied=0;
    if (!cdc_connected()) return 0;
    while (copied<length && rx_count) {
        p[copied++]=usb.mem.cpu[RX_OFF+rx_tail]; rx_tail=(rx_tail+1)%RX_CAP; --rx_count;
    }
    while (copied<length && rx_have && !rx_lease[rx_take].token) {
        unsigned n=rx_len[rx_take]-rx_pos;
        if (n>length-copied) n=length-copied;
        memcpy(p+copied,slot(2+rx_take)+rx_pos,n); copied+=n; rx_pos+=n;
        if (rx_pos==rx_len[rx_take]) { --rx_have; rx_take^=1; rx_pos=0; }
    }
    return copied;
}
void cdc_rx_begin(unsigned length) {
    rx_on=1; rx_total=length; rx_left=length>rx_count ? length-rx_count : 0;
}
void cdc_rx_end(void) { rx_on=0; }
uint8_t *cdc_tx_reserve(void) {
    if (!cdc_connected() || retire_pending || usb.ep[2].ending || usb.ep[3].ending ||
        tx_count || tx_state[tx_fill]) { ++cdc_stream_diag.tx_waits; return 0; }
    tx_state[tx_fill]=1; return slot(tx_fill);
}
void cdc_tx_commit(unsigned length) {
    if (!length || length>CDC_STREAM_CHUNK || tx_state[tx_fill]!=1) {
        (void)usb_fail(USB_E_QUEUE); return;
    }
    tx_len[tx_fill]=length; tx_state[tx_fill]=2; tx_fill^=1; ++tx_have;
    if (tx_have>cdc_stream_diag.tx_high) cdc_stream_diag.tx_high=tx_have;
}
int cdc_tx_idle(void) { return !tx_count && !tx_have && !usb.ep[2].active; }
void cdc_stream_complete(unsigned bank, unsigned actual) {
    if (bank==2) {
        if (!tx_have || tx_state[tx_send]!=3) { (void)usb_fail(USB_E_QUEUE); return; }
        cdc_stream_diag.tx_bytes+=actual; tx_state[tx_send]=0; tx_send^=1; --tx_have;
    } else {
        rx_len[rx_fill]=actual; rx_fill^=1; ++rx_have;
        rx_left-=actual>rx_left ? rx_left : actual;
        cdc_stream_diag.rx_bytes+=actual;
        if (rx_have>cdc_stream_diag.rx_high) cdc_stream_diag.rx_high=rx_have;
    }
}
size_t cdc_write(const void *data, size_t length) {
    if (!cdc_connected()) return 0;
    if (length > TX_CAP - tx_count) length = TX_CAP - tx_count;
    const uint8_t *p = data;
    for (size_t i = 0; i < length; ++i) {
        usb.mem.cpu[TX_OFF + tx_head] = p[i]; tx_head = (tx_head + 1) % TX_CAP;
    }
    tx_count += length;
    return length;
}
int cdc_service(void) {
#ifdef PAYLOAD_SAPPATCH
    whiteboard_transport(generation,whiteboard_get()->link,cdc_lease_diag.held_mask,cdc_lease_diag.quarantine_mask);
#endif
    if (usb_diag.failure) return -(int)usb_diag.failure;
    if (retire_pending) {
        USB_TRY(usb_end(2)); USB_TRY(usb_end(3)); retire_pending = 0;
    }
    USB_TRY(usb_data_service());
    if (!usb.configuration || !usb_data_ready()) return 0;
    if (!usb.ep[3].active && !usb.ep[3].halted) {
        if (rx_on && rx_left) {
            if (rx_have<2 && !rx_lease[rx_fill].token) {
                /* The already armed console OUT may receive the first packet.
                 * Finish that logical chunk before full aligned lending slots.
                 * Odd short packets retain the accumulator/MPS-rounding path. */
                unsigned boundary=CDC_STREAM_CHUNK-((rx_total-rx_left)&(CDC_STREAM_CHUNK-1));
                unsigned n=rx_left>boundary ? boundary : rx_left;
                n=(n+usb.ep[3].mps-1)&~(usb.ep[3].mps-1);
                USB_TRY(usb_stream_start(3,0x18000+rx_fill*CDC_STREAM_CHUNK,n));
                ++cdc_stream_diag.rx_starts;
            } else ++cdc_stream_diag.rx_full;
        } else if (!rx_on && !rx_have && cdc_rx_space()>=usb.ep[3].mps)
            USB_TRY(usb_data_start(3,usb.ep[3].mps,0));
    }
    if (notify_pending && !usb.ep[4].active && !usb.ep[4].halted) {
        /* DCD/DSR describe this virtual console's readiness, not a DTR echo. */
        const uint8_t notice[10] = {0xa1,0x20,0,0,0,0,2,0, cdc_connected() ? 3 : 0,0};
        for (unsigned i = 0; i < sizeof notice; ++i)
            usb.mem.cpu[USB_BOUNCE_OFF + 4*4096 + i] = notice[i];
        USB_TRY(usb_data_start(4, sizeof notice, 0)); notify_pending = 0;
    }
    /* Binary buffers already queued precede any later error text. reserve()
     * only admits them once the earlier SIZE text has left the text queue. */
    if (cdc_connected() && tx_count && !tx_have && !usb.ep[2].active && !usb.ep[2].halted) {
        unsigned n = tx_count; /* <=4096; FS 64 TRBs plus optional final ZLP. */
        for (unsigned i = 0; i < n; ++i) {
            usb.mem.cpu[USB_BOUNCE_OFF + 2*4096 + i] = usb.mem.cpu[TX_OFF + tx_tail];
            tx_tail = (tx_tail + 1) % TX_CAP;
        }
        tx_count -= n;
        USB_TRY(usb_data_start(2, n, 1));
    } else if (cdc_connected() && tx_have && tx_state[tx_send]==2 && !usb.ep[2].active && !usb.ep[2].halted) {
        tx_state[tx_send]=3;
        USB_TRY(usb_stream_start(2,0x10000+tx_send*CDC_STREAM_CHUNK,tx_len[tx_send]));
        ++cdc_stream_diag.tx_starts;
    }
    return 0;
}
