#ifndef Z6III_USB_INTERNAL_H
#define Z6III_USB_INTERNAL_H
#include "usb.h"
#include "../model_profile.h"

#define GCTL        0x1788c110u
#define GUCTL1      0x1788c11cu
#define GUCTL       0x1788c12cu
#define USB2PHY     0x1788c200u
#define USB3PIPE    0x1788c2c0u
#define EVENT_LO    0x1788c400u
#define EVENT_HI    0x1788c404u
#define EVENT_SIZ   0x1788c408u
#define EVENT_COUNT 0x1788c40cu
#define DCFG        0x1788c700u
#define DCTL        0x1788c704u
#define DEVTEN      0x1788c708u
#define DSTS        0x1788c70cu
#define DGCMDPAR    0x1788c710u
#define DGCMD       0x1788c714u
#define DALEPENA    0x1788c720u
#define PAR2(n)     (0x1788c800u + 16u * (n))
#define PAR1(n)     (0x1788c804u + 16u * (n))
#define PAR0(n)     (0x1788c808u + 16u * (n))
#define EPCMD(n)    (0x1788c80cu + 16u * (n))
#define PHY_PENDING 0x0d000210u
#define PHY_BIT     0x2000u

enum ep0_state { EP0_OFF, EP0_SETUP, EP0_DATA_OUT = 4, EP0_DATA_IN = 5,
    EP0_WAIT_STATUS = 7, EP0_STATUS_IN, EP0_STATUS_OUT, EP0_CANCEL };
enum pending_action { ACTION_NONE, ACTION_ADDRESS, ACTION_CONFIG,
    ACTION_LINE, ACTION_CONTROL, ACTION_HALT, ACTION_SEL };
struct usb_endpoint {
    uint32_t programmed;
    uint8_t resource, active, ending;
#ifdef USB_SHELL
    uint8_t count, halted, halt_pending;
    uint16_t mps;
    uint32_t buffer_offset, segment;
    unsigned stream;
#endif
};
struct usb_controller {
    struct usb_memory mem;
    struct usb_endpoint ep[USB_SLOTS]; /* ENUM:0/1, SHELL:0..4; MAIN reserves9 */
    uint32_t consumer, enum_us, end_us;
    unsigned state, speed, mps, address, configuration;
    unsigned status_in, three_stage, status_ready, pending, pending_value;
    unsigned cancelling, pumping, initialized;
};
struct usb_event {
    uint32_t word[3], size, trb_size, trb_control;
    uint8_t setup[8];
#ifdef USB_SHELL
    uint32_t sizes[65], controls[65];
#if PAYLOAD_USB_SS
    uint8_t data[1024]; /* OUT data copied before event consumption (SS bulk MPS=1024). */
#else
    uint8_t data[512]; /* OUT data copied before event consumption. */
#endif
#elif PAYLOAD_USB_SS
    uint8_t data[8]; /* EP0 control OUT data (SET_SEL = 6 B). */
#endif
};
extern struct usb_controller usb;

#ifdef USB_HOST_TEST
uint32_t usb_test_read(uintptr_t reg);
void usb_test_write(uintptr_t reg, uint32_t value);
void usb_test_barrier(void);
void usb_test_delay(unsigned us);
#define usb_barrier usb_test_barrier
#define usb_delay usb_test_delay
#else
#include "platform.h"
static inline void usb_barrier(void) { __asm__ volatile("dsb sy" ::: "memory"); }
#define usb_delay platform_delay_us
#endif

uint32_t usb_read(uintptr_t reg);
void usb_write(uintptr_t reg, uint32_t value);
void usb_rmw(uintptr_t reg, uint32_t mask, uint32_t value);
int usb_fail(unsigned stage);
int usb_poll(uintptr_t reg, uint32_t mask, uint32_t expect,
             unsigned samples, unsigned delay_us, unsigned failure);
int usb_board_init(unsigned portparam);
int usb_core_reset(void);
int usb_core_configure(void);
int usb_command(unsigned bank, unsigned command, unsigned parameter);
int usb_param_command(unsigned bank, unsigned command, unsigned parameter,
                      uint32_t p0, uint32_t p1, uint32_t p2);
#if PAYLOAD_USB_SS
int usb_dgcmd(unsigned command, uint32_t parameter);
#endif
int usb_ep_config(unsigned bank, unsigned action);
int usb_start(unsigned bank, unsigned buffer_offset, unsigned length, uint32_t control);
#if PAYLOAD_USB_WCID
int usb_ep0_start_zlp(unsigned length);
#endif
int usb_end(unsigned bank);
void usb_no_lpm(void);
void usb_resume_phys(void);
int usb_ep0_arm(void);
int usb_ep0_event(const struct usb_event *event);
int usb_ep0_cancel(void);
int usb_ep0_reset(void);
int usb_ep0_end_complete(unsigned bank);
void usb_ep0_forget_request(void);
#ifdef USB_SHELL
#include "cdc.h"
#define USB_LAST_BANK 4u
enum usb_cancel_reason {
    USB_CANCEL_REQUEST = 1, USB_CANCEL_CLASS_CONTEXT, USB_CANCEL_CLASS_REQUEST,
    USB_CANCEL_STATUS_DIRECTION, USB_CANCEL_DATA_DIRECTION, USB_CANCEL_SETUP_PENDING,
    USB_CANCEL_LINE_DATA, USB_CANCEL_IN_RESIDUAL, USB_CANCEL_RESET, USB_CANCEL_HALT
};
int usb_ep0_reject(unsigned reason);
void usb_data_init(void);
int usb_data_prepare(unsigned configuration);
int usb_data_ready(void);
int usb_data_service(void);
int usb_data_event(const struct usb_event *event);
int usb_data_start(unsigned bank, unsigned length, unsigned zlp);
int usb_stream_start(unsigned bank, unsigned offset, unsigned length);
void cdc_stream_complete(unsigned bank, unsigned actual);
int usb_data_bank(unsigned address);
int usb_data_halt(unsigned bank, unsigned halt);
int usb_ep0_continue(void);
void cdc_reset(void);
void cdc_lease_init(void); /* Only the initial usb_init, never bus/session reset. */
void cdc_receive(const uint8_t *data, unsigned length);
unsigned cdc_rx_space(void);
void cdc_commit_control(unsigned value);
int cdc_line_valid(const uint8_t *line);
extern uint8_t cdc_line[7], cdc_pending_line[7];
#else
#define USB_LAST_BANK 1u
#endif

static inline volatile uint32_t *usb_trb(unsigned bank) {
    return (volatile uint32_t *)(usb.mem.cpu + USB_TRB_OFF + bank * USB_TRB_STRIDE);
}
static inline uint64_t usb_dma(unsigned offset) { return usb.mem.dma + offset; }
static inline void usb_state(unsigned state) { usb.state = state; usb_diag.state = state; }
static inline unsigned usb_is_ss(void) { return (usb.speed | 1u) == 3u; }
static inline uint16_t usb_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
#define USB_TRY(expr) do { int usb_result_ = (expr); if (usb_result_ < 0) return usb_result_; } while (0)
#ifdef USB_SHELL
_Static_assert(USB_LAST_BANK==4 && USB_BOUNCE_OFF+4*4096+16<=USB_SHELL_WORK_OFF &&
               USB_SHELL_WORK_OFF+USB_SHELL_WORK_SIZE<=USB_TRB_OFF, "shell workspace overlaps active endpoint");
#endif
_Static_assert(USB_CTRL_OFF + USB_CTRL_CAP == USB_BOUNCE_OFF, "control/bounce layout");
_Static_assert(USB_BOUNCE_OFF + USB_SLOTS * 0x1000 == USB_TRB_OFF, "bounce/TRB layout");
_Static_assert(USB_TRB_OFF + USB_SLOTS * USB_TRB_STRIDE <= USB_EVENT_OFF, "TRB/ring overlap");
_Static_assert(USB_EVENT_OFF + USB_EVENT_SIZE == USB_STATUS_OFF, "ring/status layout");
_Static_assert(USB_STATUS_OFF + 16 <= USB_ARENA_SIZE, "arena capacity");
_Static_assert((USB_TRB_OFF | USB_TRB_STRIDE) % 16 == 0, "TRB alignment");
#endif
