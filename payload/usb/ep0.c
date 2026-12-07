/* Chapter9 and optional ACM, original code. MAIN operands/state phases; TF-A driver
 * shape for direction checks and XferNotReady(status) gating. No GPL code.
 */
#include "internal.h"
#include "../model_profile.h"
#ifdef PAYLOAD_SAPPATCH
#include "../whiteboard.h"
#endif
#ifdef USB_SHELL
#include <string.h>
int usb_ep0_reject(unsigned reason) {
    usb_diag.cancel_reason = reason; usb_diag.cancel_state = usb.state;
    usb_diag.cancel_pending = usb.pending; usb_diag.cancel_configuration = usb.configuration;
    usb_diag.cancel_event = usb_diag.event[0]; usb_diag.cancel_trb_size = usb_diag.trb_size;
    for (unsigned i = 0; i < 8; ++i) usb_diag.cancel_setup[i] = usb_diag.setup[i];
    return usb_ep0_cancel();
}
#define EP0_CANCEL(reason) usb_ep0_reject(reason)
#else
#define EP0_CANCEL(reason) usb_ep0_cancel()
#endif

/* INFERENCE private lab descriptors. 1209:0001 is pid.codes' shared test PID,
 * NOT universally unique and NOT for distribution/manufacturing.
 * https://pid.codes/1209/0001/ . */
#ifdef USB_SHELL
#if PAYLOAD_USB_WCID
#include "wcid.h"
#define LAST_INTERFACE WCID_IF
#define CONFIG_LENGTH 84
#define USB_BCD_MINOR 0x01 /* USB 2.01 enables BOS discovery at attachment. */
#else
#define LAST_INTERFACE 1u
#define CONFIG_LENGTH 75
#define USB_BCD_MINOR 0x00
#endif
static const uint8_t device_descriptor[] = {
    18,1,USB_BCD_MINOR,2,0xef,2,1,64,9,0x12,1,0,0,2,0,0,0,1
};
static const uint8_t config_descriptor[] = {
    9,2,CONFIG_LENGTH,0,LAST_INTERFACE+1,1,0,0xc0,0,
    8,11,0,2,2,2,1,0,              /* IAD: CDC ACM, interfaces 0/1 */
    9,4,0,0,1,2,2,1,0,
    5,0x24,0,0x10,1,               /* CDC 1.10 Header */
    5,0x24,1,0,1,                  /* Call Management: no modem, data IF1 */
    4,0x24,2,2,                    /* ACM: line coding/state/serial state */
    5,0x24,6,0,1,                  /* Union: control0 -> data1 */
    7,5,0x83,3,16,0,9,             /* notification IN, FIFO1 */
    9,4,1,0,2,0x0a,0,0,0,
    7,5,0x81,2,64,0,0,             /* bulk IN, FIFO2; MPS patched per speed */
    7,5,0x02,2,64,0,0,
#if PAYLOAD_USB_WCID
    9,4,WCID_IF,0,0,0xff,0,0,0     /* WinUSB status, EP0 only */
#endif
};
static const uint8_t qualifier_descriptor[] = {10,6,USB_BCD_MINOR,2,0xef,2,1,64,1,0};
static const uint8_t language_descriptor[] = {4,3,9,4};
_Static_assert(sizeof config_descriptor == CONFIG_LENGTH, "configuration total size");
#if PAYLOAD_USB_SS
#define SS_CONFIG_LENGTH (CONFIG_LENGTH + 18)
static const uint8_t ss_device_descriptor[] = {
    18,1,0x00,0x03,0xef,2,1,9,9,0x12,1,0,0,2,0,0,0,1
};
static const uint8_t ss_config_descriptor[] = {
    9,2,SS_CONFIG_LENGTH,0,LAST_INTERFACE+1,1,0,0xc0,0,
    8,11,0,2,2,2,1,0,              /* IAD: CDC ACM, interfaces 0/1 */
    9,4,0,0,1,2,2,1,0,
    5,0x24,0,0x10,1,               /* CDC 1.10 Header */
    5,0x24,1,0,1,                  /* Call Management: no modem, data IF1 */
    4,0x24,2,2,                    /* ACM: line coding/state/serial state */
    5,0x24,6,0,1,                  /* Union: control0 -> data1 */
    7,5,0x83,3,16,0,9,             /* notification IN, FIFO1, MPS=16 */
    6,0x30,0,0,16,0,               /* SS Companion: bMaxBurst=0, 16 B/interval */
    9,4,1,0,2,0x0a,0,0,0,
    7,5,0x81,2,0,4,0,              /* bulk IN, FIFO2, MPS=1024 */
    6,0x30,0,0,0,0,                /* SS Companion: bMaxBurst=0, no streams */
    7,5,0x02,2,0,4,0,              /* bulk OUT, FIFO0, MPS=1024 */
    6,0x30,0,0,0,0,                /* SS Companion: bMaxBurst=0, no streams */
#if PAYLOAD_USB_WCID
    9,4,WCID_IF,0,0,0xff,0,0,0     /* WinUSB status, EP0 only */
#endif
};
#if !PAYLOAD_USB_WCID
static const uint8_t ss_bos_descriptor[] = {
    5,15,22,0,2,                   /* BOS: wTotalLength=22, 2 caps */
    7,16,2,0x02,0,0,0,             /* USB 2.0 Extension: LPM capable */
    10,16,3,0,0x0e,0,1,0,0,0       /* SuperSpeed Dev Cap: FS/HS/SS, U1/U2=0 */
};
_Static_assert(sizeof ss_bos_descriptor == 22, "SS BOS total size");
#endif
_Static_assert(sizeof ss_device_descriptor == 18, "SS device descriptor size");
_Static_assert(sizeof ss_config_descriptor == SS_CONFIG_LENGTH, "SS configuration total size");
#endif
#else
static const uint8_t device_descriptor[] = {
    18, 1, 0x00, 0x02, 0, 0, 0, 64, 0x09, 0x12, 0x01, 0x00,
    0x00, 0x01, 0, 0, 0, 1
};
static const uint8_t config_descriptor[] = {
    9, 2, 18, 0, 1, 1, 0, 0xc0, 0, /* battery/self-powered, no remote wake */
    9, 4, 0, 0, 0, 0xff, 0, 0, 0  /* one interface, no data endpoints */
};
static const uint8_t qualifier_descriptor[] = {10, 6, 0, 2, 0, 0, 0, 64, 1, 0};
static const uint8_t language_descriptor[] = {4, 3, 9, 4};
_Static_assert(sizeof device_descriptor == 18, "device descriptor size");
_Static_assert(sizeof config_descriptor == 18, "configuration total size");
#if PAYLOAD_USB_SS
static const uint8_t ss_device_descriptor[] = {
    18, 1, 0x00, 0x03, 0, 0, 0, 9, 0x09, 0x12, 0x01, 0x00,
    0x00, 0x01, 0, 0, 0, 1
};
static const uint8_t ss_bos_descriptor[] = {
    5, 15, 22, 0, 2,
    7, 16, 2, 0x02, 0, 0, 0,
    10, 16, 3, 0, 0x0e, 0, 1, 0, 0, 0
};
_Static_assert(sizeof ss_device_descriptor == 18, "SS device descriptor size");
_Static_assert(sizeof ss_bos_descriptor == 22, "SS BOS total size");
#endif

#define LAST_INTERFACE 0u
#endif

int usb_ep0_arm(void) {
    if (usb.ep[0].active || usb.ep[1].active) return usb_fail(USB_E_TRANSFER);
    usb_diag.row = 90;
#if PAYLOAD_USB_SS
    if (!usb_is_ss()) usb_delay(1000); /* Z9 MAIN 0x40c6ef40: skip 1ms delay on SS/SS+. */
#else
    usb_delay(1000); /* FACT HS/FS SETUP-arm delay; initial speed99 also. */
#endif
    usb.mem.cpu[USB_STATUS_OFF] = 0;
    usb_state(EP0_SETUP); usb.status_ready = 0;
    return usb_start(0, USB_SETUP_OFF, 8, 0x823);
}
void usb_ep0_forget_request(void) {
    /* INFERENCE cancelled SET_ADDRESS did not commit at USB status. */
    if (usb.pending == ACTION_ADDRESS) usb_rmw(DCFG, 0xfffffc07, usb.address << 3);
#ifdef USB_SHELL
    if (usb.pending == ACTION_CONFIG) (void)usb_data_prepare(0);
#endif
    usb.pending = ACTION_NONE; usb.pending_value = 0; usb.status_ready = 0;
}
static int cancel_finish(void) {
    if (usb.ep[0].active || usb.ep[1].active) return 0;
    USB_TRY(usb_command(0, 4, 0)); /* FACT control stall on OUT only. */
    ++usb_diag.stalls;
    usb.cancelling = 0;
    return usb_ep0_arm(); /* Hardware clears control stall on next SETUP. */
}
int usb_ep0_cancel(void) {
    usb_ep0_forget_request(); usb.cancelling = 1; usb_state(EP0_CANCEL);
    USB_TRY(usb_end(0)); USB_TRY(usb_end(1));
    return cancel_finish();
}
int usb_ep0_end_complete(unsigned bank) {
    if (!usb.ep[bank].ending) return 0; /* An old command event is not data. */
    usb_barrier();
#if PAYLOAD_USB_WCID
    if (bank == 1 && usb.ep[bank].count == 2) {
        /* END has retired this transfer, including an unvisited tail. */
        usb_trb(bank)[3] &= ~1u;
        usb_trb(bank)[7] &= ~1u;
        usb.ep[bank].count = 0;
    }
#endif
    usb.ep[bank].active = usb.ep[bank].ending = 0; usb.ep[bank].resource = 0;
    return usb.cancelling ? cancel_finish() : 0;
}
int usb_ep0_reset(void) {
    usb_diag.row = 133;
    usb.address = usb.configuration = 0;
    usb_diag.address = usb_diag.configuration = 0;
    usb_ep0_forget_request();
#ifdef USB_SHELL
    USB_TRY(usb_data_prepare(0));
#endif
    usb_rmw(DCFG, 0xfffffc07, 0); usb_no_lpm();
    usb_rmw(DCTL, 0xdfff1a1e, 0); usb_rmw(DCTL, 0xdfff0e1e, 0);
    usb_resume_phys();
    /* FACT: retain a SETUP already armed; no second START on its resource.
     * Bus reset does not reset the event cursor. Other phases cancel first. */
    if (usb.state == EP0_SETUP && usb.ep[0].active && !usb.ep[0].ending && !usb.ep[1].active)
        return 0;
    return EP0_CANCEL(USB_CANCEL_RESET);
}

static int start_status(void) {
    if (usb.state != EP0_WAIT_STATUS || !usb.status_ready) return 0;
#ifdef USB_SHELL
    if ((usb.pending == ACTION_CONFIG || usb.pending == ACTION_HALT) && !usb_data_ready()) return 0;
#endif
    usb_state(usb.status_in ? EP0_STATUS_IN : EP0_STATUS_OUT);
    int result = usb_start(usb.status_in, USB_STATUS_OFF, 0, usb.three_stage ? 0x843 : 0x833);
#ifdef USB_SHELL
    if (!result && usb.pending == ACTION_CONTROL) ++usb_diag.control_status_started;
#endif
    return result;
}
#ifdef USB_SHELL
int usb_ep0_continue(void) { return start_status(); }
#endif
static int reply(const uint8_t *bytes, unsigned length, unsigned requested, unsigned other_speed) {
    unsigned amount = length < requested ? length : requested;
    if (amount > USB_CTRL_CAP) return usb_fail(USB_E_TRANSFER);
    if (!requested) { usb_state(EP0_WAIT_STATUS); return 0; }
    for (unsigned i = 0; i < amount; ++i) usb.mem.cpu[USB_CTRL_OFF + i] = bytes[i];
    if (other_speed && amount > 1) usb.mem.cpu[USB_CTRL_OFF + 1] = 7;
    usb_state(EP0_DATA_IN);
    if (amount && amount < requested && amount % usb.mps == 0) {
#if PAYLOAD_USB_WCID
        /* A full last packet needs an explicit short DATA packet before status. */
        return usb_ep0_start_zlp(amount);
#else
        return usb_fail(USB_E_TRANSFER);
#endif
    }
    return usb_start(1, USB_CTRL_OFF, amount, 0x853);
}
static int descriptor(unsigned value, unsigned index, unsigned length) {
    unsigned type = value >> 8, number = value & 255;
#if PAYLOAD_USB_WCID
    if (value == 0x03ee && !index) return reply(wcid_string, sizeof wcid_string, length, 0);
#endif
    if (number || index) return EP0_CANCEL(USB_CANCEL_REQUEST);
#if PAYLOAD_USB_SS
    if (usb_is_ss()) {
        switch (type) {
        case 1: return reply(ss_device_descriptor, sizeof ss_device_descriptor, length, 0);
#ifdef USB_SHELL
        case 2: return reply(ss_config_descriptor, sizeof ss_config_descriptor, length, 0);
#else
        case 2: return reply(config_descriptor, sizeof config_descriptor, length, 0);
#endif
        case 3: return reply(language_descriptor, sizeof language_descriptor, length, 0);
#if PAYLOAD_USB_WCID
        case 15: return reply(wcid_ss_bos, sizeof wcid_ss_bos, length, 0);
#else
        case 15: return reply(ss_bos_descriptor, sizeof ss_bos_descriptor, length, 0);
#endif
        default: return EP0_CANCEL(USB_CANCEL_REQUEST); /* USB3: STALL qualifier/other-speed. */
        }
    }
#endif
#ifdef USB_SHELL
    if (type == 2 || type == 7) {
        uint8_t config[sizeof config_descriptor];
        memcpy(config, config_descriptor, sizeof config);
        unsigned high = type == 7 ? !usb.speed : usb.speed;
        config[65] = config[72] = high ? 0 : 64;
        config[66] = config[73] = high ? 2 : 0;
        return reply(config, sizeof config, length, type == 7);
    }
#endif
    switch (type) {
#if PAYLOAD_USB_WCID
#if PAYLOAD_USB_SS
    case 15: return reply(wcid_ss_bos, sizeof wcid_ss_bos, length, 0);
#else
    case 15: return reply(wcid_bos, sizeof wcid_bos, length, 0);
#endif
#elif PAYLOAD_USB_SS
    case 15: return reply(ss_bos_descriptor, sizeof ss_bos_descriptor, length, 0);
#endif
    case 1: return reply(device_descriptor, sizeof device_descriptor, length, 0);
    case 2: return reply(config_descriptor, sizeof config_descriptor, length, 0);
    case 3: return reply(language_descriptor, sizeof language_descriptor, length, 0);
    case 6: return reply(qualifier_descriptor, sizeof qualifier_descriptor, length, 0);
    case 7: return reply(config_descriptor, sizeof config_descriptor, length, 1);
    default: return EP0_CANCEL(USB_CANCEL_REQUEST);
    }
}
static int setup_request(const uint8_t *s) {
    unsigned request_type = s[0], request = s[1];
    unsigned value = usb_le16(s + 2), index = usb_le16(s + 4), length = usb_le16(s + 6);
    for (unsigned i = 0; i < 8; ++i) usb_diag.setup[i] = s[i];
    if (usb.speed == 99) return usb_fail(USB_E_SPEED);
    usb.three_stage = length != 0;
    usb.status_in = !length || !(request_type & 0x80);
    usb.status_ready = 0; usb.pending = ACTION_NONE;
    usb_state(EP0_WAIT_STATUS);
#ifdef USB_SHELL
#ifdef PAYLOAD_SAPPATCH
    if (request_type==0xc0 && request==0x53) {
        if (!whiteboard_ep0(usb.configuration,request_type,request,value,index,length,
                            (void *)(uintptr_t)(usb.mem.cpu+USB_CTRL_OFF)))
            return EP0_CANCEL(USB_CANCEL_REQUEST);
        usb_state(EP0_DATA_IN);
        return usb_start(1,USB_CTRL_OFF,length,0x853);
    }
#endif
    if (request_type == 0x21 || request_type == 0xa1) {
        if (request_type == 0x21 && request == 0x22) ++usb_diag.control_seen;
        if (!usb.configuration || index) return EP0_CANCEL(USB_CANCEL_CLASS_CONTEXT);
        if (request_type == 0xa1 && request == 0x21 && !value && length == 7)
            return reply(cdc_line, 7, 7, 0);
        if (request_type == 0x21 && request == 0x20 && !value && length == 7) {
            usb.pending = ACTION_LINE; usb_state(EP0_DATA_OUT);
            /* FACT MAIN control OUT capacity400/control853, not a 7-byte
             * DMA buffer. Accept only actual=7 when the short packet lands. */
            return usb_start(0, USB_CTRL_OFF, USB_CTRL_CAP, 0x853);
        }
        if (request_type == 0x21 && request == 0x22 && value <= 3 && !length) {
            ++usb_diag.control_accepted;
            usb.pending = ACTION_CONTROL; usb.pending_value = value; return 0;
        }
        return EP0_CANCEL(USB_CANCEL_CLASS_REQUEST); /* SEND_BREAK, encapsulated commands unsupported. */
    }
#endif
#if PAYLOAD_USB_SS
    /* USB 3.0 SET_SEL (0x00/0x30): 6-byte OUT data stage (Z9 MAIN 0x40c6f160). */
    if (request_type == 0x00 && request == 0x30) {
        if (!usb_is_ss() || value || index || length != 6)
            return EP0_CANCEL(USB_CANCEL_REQUEST);
        usb.pending = ACTION_SEL; usb_state(EP0_DATA_OUT);
        /* DWC3 requires MPS-aligned OUT TRB (USB_CTRL_CAP=1024 = 2*512). */
        return usb_start(0, USB_CTRL_OFF, USB_CTRL_CAP, 0x853);
    }
#endif
    /* No other supported OUT-data request. Reject BEFORE ever arming control DMA,
     * including wLength>0x400, class/vendor/test or reserved recipient bits. */
    if (!(request_type & 0x80) && length) return EP0_CANCEL(USB_CANCEL_REQUEST);
    switch ((request_type << 8) | request) {
#if PAYLOAD_USB_WCID
    case 0xc000 | WCID_VENDOR_CODE:
        if (index == 7 && !value) return reply(wcid_os2, sizeof wcid_os2, length, 0);
        if (index == 4 && !(value & 0xff)) return reply(wcid_compat1, sizeof wcid_compat1, length, 0);
        if (index == 5 && value == (WCID_IF << 8)) return reply(wcid_props1, sizeof wcid_props1, length, 0);
        break;
    case 0xc100 | WCID_VENDOR_CODE:
        if (index == 5 && value == WCID_IF) return reply(wcid_props1, sizeof wcid_props1, length, 0);
        break;
#endif
    case 0x8006: return descriptor(value, index, length);
#if PAYLOAD_USB_SS
    case 0x0031: /* USB 3.0 SET_ISOCH_DELAY (Z9 MAIN 0x40c6f168..0x40c6f190). */
        if (!usb_is_ss() || index || length) break;
        return 0;
#endif
    case 0x0005: /* SET_ADDRESS: FACT controller write BEFORE status stage. */
        if (value > 127 || index || length || usb.configuration) break;
        usb_rmw(DCFG, 0xfffffc07, value << 3); usb_barrier();
        usb.pending = ACTION_ADDRESS; usb.pending_value = value;
        return 0;
    case 0x8008: { /* GET_CONFIGURATION */
        if (value || index || length != 1 || !usb.address) break;
        uint8_t config = usb.configuration;
        return reply(&config, 1, length, 0);
    }
    case 0x0009: /* SET_CONFIGURATION0/1. Commit only on status complete. */
        if (value > 1 || index || length || !usb.address) break;
#ifdef USB_SHELL
        USB_TRY(usb_data_prepare(value));
#else
        if (value) {
            USB_TRY(usb_ep_config(1, 2));
            USB_TRY(usb_command(0, 9, 2)); /* FACT S: no PAR writes. */
            /* No non-control descriptor -> no CONFIG/RESOURCE/enable loop. */
        }
#endif
        usb_no_lpm();
        usb.pending = ACTION_CONFIG; usb.pending_value = value;
        return 0;
    case 0x8000: case 0x8100: case 0x8200: { /* GET_STATUS */
        if (value || length != 2) break;
        uint8_t status[2] = {0, 0};
        if (request_type == 0x80) {
            if (index) break;
            status[0] = 1; /* self-powered, remote wake disabled */
        } else if (request_type == 0x81) {
            if (!usb.configuration || index > LAST_INTERFACE) break;
        } else if (index != 0 && index != 0x80) {
#ifdef USB_SHELL
            int bank = usb_data_bank(index);
            if (!usb.configuration || bank < 0) break;
            status[0] = usb.ep[bank].halted;
#else
            break;
#endif
        }
        return reply(status, 2, length, 0);
    }
    case 0x810a: { /* GET_INTERFACE, advertised interfaces / alternate0. */
        if (!usb.configuration || value || index > LAST_INTERFACE || length != 1) break;
        uint8_t alternate = 0;
        return reply(&alternate, 1, length, 0);
    }
    case 0x010b: /* SET_INTERFACE, only alternate0 is advertised. */
        if (!usb.configuration || value || index > LAST_INTERFACE || length) break;
#ifdef USB_SHELL
#if PAYLOAD_USB_WCID
        if (index == WCID_IF) return 0; /* No data endpoints to reconfigure. */
#endif
        /* The CDC control and data interfaces are reconfigured together. */
        USB_TRY(usb_data_prepare(1));
        usb.pending = ACTION_CONFIG; usb.pending_value = 1;
#endif
        return 0;
#ifdef USB_SHELL
    case 0x0201: case 0x0203: {
        int bank = usb_data_bank(index);
        if (!usb.configuration || value || length || bank < 0) break;
        usb.pending = ACTION_HALT;
        return usb_data_halt((unsigned)bank, request == 3);
    }
#endif
    default: break; /* Unsupported requests stall; no success stub. */
    }
    return EP0_CANCEL(USB_CANCEL_REQUEST);
}

int usb_ep0_event(const struct usb_event *event) {
    uint32_t word = event->word[0];
    unsigned bank = (word >> 1) & 31, type = (word >> 6) & 15, status = (word >> 12) & 15;
    if (bank >= USB_SLOTS) return usb_fail(USB_E_EVENT);
    if (bank > 1) return usb_fail(USB_E_TRANSFER); /* never enabled here */
    if (type == 7) {
        /* Command completion is never payload completion. */
        if (status) return usb_fail(USB_E_COMMAND_STATUS);
        return ((word >> 24) & 15) == 8 ? usb_ep0_end_complete(bank) : 0;
    }
    if (usb.cancelling || usb.ep[bank].ending) return 0;
    if (type == 3) {
        if (usb.state == EP0_SETUP) return 0; /* no request decoded yet */
        unsigned phase = status & 3;
        if (phase == 2) {
            if (bank != usb.status_in) return EP0_CANCEL(USB_CANCEL_STATUS_DIRECTION);
            if (usb.state == EP0_DATA_IN || usb.state == EP0_WAIT_STATUS
#if defined(USB_SHELL) || PAYLOAD_USB_SS
                || usb.state == EP0_DATA_OUT
#endif
            ) {
                usb.status_ready = 1;
                return start_status(); /* waits for data complete if necessary */
            }
#if defined(USB_SHELL) || PAYLOAD_USB_SS
        } else if (phase == 1 && (bank != !usb.status_in || !usb.three_stage)) {
#else
        } else if (phase == 1 && (bank != 1 || !usb.three_stage)) {
#endif
            return EP0_CANCEL(USB_CANCEL_DATA_DIRECTION);
        }
        return 0;
    }
    if (type != 1) return 0; /* progress/stream/unknown is not final completion */
    usb_diag.trb_size = event->trb_size; usb_diag.trb_control = event->trb_control;
    if (!usb.ep[bank].active || (event->trb_control & 1) || (status & 1))
        return usb_fail(USB_E_TRANSFER);
    unsigned residual = event->trb_size & 0xffffff, trb_status = event->trb_size >> 28;
    if (residual > usb.ep[bank].programmed) return usb_fail(USB_E_TRANSFER);
#if PAYLOAD_USB_WCID
    if (bank == 1 && usb.ep[bank].count == 2) {
        if (event->controls[1] & 1) {
            /* A preempting SETUP may leave the chained ZLP owned by hardware. */
            if (trb_status == 2) return EP0_CANCEL(USB_CANCEL_SETUP_PENDING);
            return usb_fail(USB_E_TRANSFER);
        }
        unsigned tail_status = event->sizes[1] >> 28;
        if ((event->sizes[1] & 0xffffff) || (tail_status && tail_status != 2))
            return usb_fail(USB_E_TRANSFER);
        if (!trb_status) trb_status = tail_status;
        usb.ep[bank].count = 0;
    }
#endif
    usb_barrier(); usb.ep[bank].active = 0; usb.ep[bank].resource = 0;
    if (trb_status == 2) return EP0_CANCEL(USB_CANCEL_SETUP_PENDING); /* INFERENCE preempting SETUP */
    if (trb_status) return usb_fail(USB_E_TRANSFER);
    switch (usb.state) {
    case EP0_SETUP:
        if (bank || residual) return usb_fail(USB_E_TRANSFER);
        return setup_request(event->setup);
#if defined(USB_SHELL) || PAYLOAD_USB_SS
    case EP0_DATA_OUT:
        if (bank) return usb_fail(USB_E_TRANSFER);
#if PAYLOAD_USB_SS
        if (usb.pending == ACTION_SEL) {
            if (USB_CTRL_CAP - residual != 6) return EP0_CANCEL(USB_CANCEL_REQUEST);
            /* U1/U2 init disabled in DCTL -> param=0 per Z9 MAIN 0x40c6f8f8 / Linux dwc3. */
            USB_TRY(usb_dgcmd(2, 0));
            usb_state(EP0_WAIT_STATUS);
            return start_status();
        }
#endif
#ifdef USB_SHELL
        if (usb.pending != ACTION_LINE || USB_CTRL_CAP - residual != 7 ||
            !cdc_line_valid(event->data)) return EP0_CANCEL(USB_CANCEL_LINE_DATA);
        memcpy(cdc_pending_line, event->data, 7);
        usb_state(EP0_WAIT_STATUS);
        return start_status();
#else
        return usb_fail(USB_E_TRANSFER);
#endif
#endif
    case EP0_DATA_IN:
        if (bank != 1) return usb_fail(USB_E_TRANSFER);
        if (residual) return EP0_CANCEL(USB_CANCEL_IN_RESIDUAL);
        usb_state(EP0_WAIT_STATUS);
        return start_status();
    case EP0_STATUS_IN: case EP0_STATUS_OUT:
        if (bank != usb.status_in || residual) return usb_fail(USB_E_TRANSFER);
        if (usb.pending == ACTION_ADDRESS) {
            usb.address = usb.pending_value; usb_diag.address = usb.address;
        } else if (usb.pending == ACTION_CONFIG) {
            usb.configuration = usb.pending_value; usb_diag.configuration = usb.configuration;
            if (usb.configuration) ++usb_diag.configured_count;
        }
#ifdef USB_SHELL
        if (usb.pending == ACTION_LINE) memcpy(cdc_line, cdc_pending_line, 7);
        if (usb.pending == ACTION_CONTROL) {
            ++usb_diag.control_commits; usb_diag.control_value = usb.pending_value;
            cdc_commit_control(usb.pending_value);
        }
#endif
        usb.pending = ACTION_NONE;
        return usb_ep0_arm();
    default: return usb_fail(USB_E_TRANSFER);
    }
}
