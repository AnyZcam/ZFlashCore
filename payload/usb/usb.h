#ifndef Z6III_USB_H
#define Z6III_USB_H
#include <stdint.h>
#include <stddef.h>

/* MAIN B-layout, relocated; CPU and bus bases are intentionally separate. */
#define USB_ARENA_SIZE  0x20000u
#define USB_SETUP_OFF   0x0000u
#define USB_CTRL_OFF    0x0010u
#define USB_CTRL_CAP    0x0400u
#define USB_BOUNCE_OFF  0x0410u
/* Shell banks 2/3 are bulk; bank 4 is a 16-byte notification. Banks 5–8
 * have no endpoint. This page-aligned window ends before the TRB pool. */
#define USB_SHELL_WORK_OFF 0x5000u
#define USB_SHELL_WORK_SIZE 0x4000u
#define USB_TRB_OFF     0x9410u
#define USB_TRB_STRIDE  0x0410u
#define USB_EVENT_OFF   0xc000u
#define USB_EVENT_SIZE  0x1000u
#define USB_STATUS_OFF  0xd000u
#define USB_SLOTS       9u

/* Long pulse + N dots. Stages 1..9 remain the separate FatFs application's. */
enum usb_failure {
    USB_E_MEMORY = 10,       /* invalid arena / CPU readback */
    USB_E_GIC_ACTIVE = 11,   /* active IRQ141 or inherited non-level trigger */
    USB_E_PHY_STALE = 12,    /* cannot observe pending=0 before a trigger */
    USB_E_PHY_TIMEOUT = 13,  /* no fresh phase-2 notification */
    USB_E_PHY_ACK = 14,      /* pending does not deassert after peripheral ack */
    USB_E_RESET = 15,        /* device soft reset did not complete */
    USB_E_HIBERNATION = 16,  /* unsupported inherited/requested hibernation */
    USB_E_COMMAND_TIMEOUT = 17,
    USB_E_COMMAND_STATUS = 18,
    USB_E_EVENT = 19,        /* malformed count/record/bank or ring relocation */
    USB_E_TRANSFER = 20,     /* ownership/residual/phase contradiction */
    USB_E_SPEED = 21,        /* negotiated speed outside FS/HS profile */
    USB_E_CONTROLLER = 22,   /* erratic error / overflow */
    USB_E_ENUM_TIMEOUT = 23, /* unconfigured for 30,000 spin-budget ms */
    USB_E_END_TIMEOUT = 24,  /* no ENDTRANSFER command-complete event */
    USB_E_DISCONNECTED = 25, /* stopped/reinitialized; explicit cold restart */
    USB_E_QUEUE = 29         /* software receive queue invariant failed */
};

struct usb_memory {
    volatile uint8_t *cpu;
    uint64_t dma;
    size_t size;
};
struct usb_diagnostics {
    uint32_t failure, row, last_value, command, command_result;
    uint64_t last_register, cpu_base, dma_base;
    uint32_t count, consumer, event[3], events, resets, connects, stalls;
    uint32_t state, speed, mps, address, configuration, configured_count;
    uint32_t trb_size, trb_control, portparam, wait_samples;
    uint8_t setup[8];
#ifdef USB_SHELL
    /* RAM-only debug1 evidence: accept != status started != status committed.
     * Last cancellation is retained across later valid requests. */
    uint32_t control_seen, control_accepted, control_status_started, control_commits, control_value;
    uint32_t cancel_reason, cancel_state, cancel_pending, cancel_configuration;
    uint32_t cancel_event, cancel_trb_size;
    uint8_t cancel_setup[8];
#endif
};
extern volatile struct usb_diagnostics usb_diag;

#if defined(PAYLOAD_MODEL_Z9) && !defined(USB_HOST_TEST)
struct z9_usb_bisect_diag {
    uint32_t clk_before, clk_after, pfr_after, gpio_hi, gpio_lo;
    uint32_t i2c_cr_rb, i2c_s_tx1, i2c_q_tx1, intb_polls;
    uint32_t cs_status, cs_val, gpio_post_cs;
    uint32_t rb_status, rb_val, tca_sts_pre, cc_pre, cc_post, conn_dsts;
    uint32_t vbus_wait_ms;
    uint8_t stage[6];
    uint8_t fail_stage, fail_code, stage_d_tries, vbus_bounces;
};
extern volatile struct z9_usb_bisect_diag z9_bisect_diag;
extern volatile uint8_t z9_bisect_fail_stage;
extern volatile uint8_t z9_bisect_fail_code;
unsigned z9_vbus_present(void);
int z9_usb_attach_prepare(void);
#endif

/* Single owner, masked CPU IRQs, MMU/D-cache off. usb_init is called ONCE.
 * No call retries after a failure; negative returns encode the LED stage.
 * portparam is an explicit, electrically UNKNOWN input, never auto-probed.
 */
int usb_init(const struct usb_memory *memory, unsigned portparam);
/* One bounded record per call: count -> copy -> consume -> dispatch. */
int usb_pump(void);
/* Account for explicit platform spin delays, NOT wall-clock timestamps. */
int usb_tick(unsigned elapsed_us);
unsigned usb_configuration(void);
#endif
