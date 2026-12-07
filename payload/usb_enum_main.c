/* Direct-entry ZR/Z8 B.5: the existing cold USB/EP0 engine, no storage prefix. */
#include "model_profile.h"
#include "platform.h"
#include "app_diag.h"
#include "usb/usb.h"
#if !defined(PAYLOAD_MILESTONE_B5) || (!defined(PAYLOAD_MODEL_ZR) && !defined(PAYLOAD_MODEL_Z8) && !defined(PAYLOAD_MODEL_ZF) && !defined(PAYLOAD_MODEL_Z5II) && !defined(PAYLOAD_MODEL_Z9) && !defined(PAYLOAD_MODEL_Z50II)) || defined(USB_SHELL)
#error This entry is exclusively the direct ZR/Z8/Zf/Z5II/Z9/Z50II USB-enumeration milestone
#endif
#if USB_PORTPARAM != 0
#error B.5 first profile requires explicit USB_PORTPARAM=0
#endif

extern unsigned char __usb_dma_start[], __usb_dma_end[];
volatile struct app_diagnostics app_diag;
/* Values also identify the repeated pulse count, except INIT's fast blink. */
enum { LED_INIT = 1, LED_ARMED = 2, LED_CONFIGURED = 5 };
static unsigned led_mode, led_phase, led_us, delayed_us;
#define SPIN_US(iterations) (((iterations) + PLATFORM_DELAY_ITERS_PER_US - 1u) / PLATFORM_DELAY_ITERS_PER_US)
#define DOT_US SPIN_US(DOT_ON_ITERS)
#define OFF_US SPIN_US(PULSE_OFF_ITERS)
#define GROUP_OFF_US SPIN_US(PULSE_OFF_ITERS + GROUP_EXTRA_ITERS)

static void led_mode_set(unsigned mode) {
    led_mode = mode; led_phase = led_us = 0;
    platform_led_set(1);
}
void platform_delay_progress(unsigned us) {
    if (!led_mode) return;
    /* Include command/SETUP waits as well as the main-loop delay in the
     * unchanged usb_tick budgets. Never call usb_tick/pump recursively. */
    if (led_mode != LED_INIT) delayed_us += us;
    unsigned phases = led_mode * 2;
    unsigned duration = led_mode == LED_INIT ? 100000u :
        led_phase == phases - 1 ? GROUP_OFF_US : (led_phase & 1) ? OFF_US : DOT_US;
    led_us += us;
    if (led_us >= duration) {
        led_us -= duration;
        led_phase = (led_phase + 1) % phases;
        platform_led_set(!(led_phase & 1));
    }
}
static void require(int result) {
    if (result < 0) {
        app_diag.stage = (unsigned)-result; app_diag.result = (unsigned)result;
        platform_failure((unsigned)-result);
    }
}
int main(void) {
    platform_dots(1); /* C entry, BEFORE touching the USB controller. */
    led_mode_set(LED_INIT);
    const struct usb_memory memory = {
        __usb_dma_start, (uint64_t)(uintptr_t)__usb_dma_start,
        (size_t)(__usb_dma_end - __usb_dma_start)
    };
    require(usb_init(&memory, USB_PORTPARAM));
    /* usb_init returned only after SETUP START, endpoint enable, RUN/STOP. */
    led_mode_set(LED_ARMED);
    for (;;) {
        require(usb_pump());
        unsigned configured = usb_configuration() != 0;
        app_diag.complete = configured;
        unsigned mode = configured ? LED_CONFIGURED : LED_ARMED;
        if (mode != led_mode) led_mode_set(mode);
        platform_delay_us(100);
        unsigned elapsed = delayed_us;
        delayed_us = 0;
        require(usb_tick(elapsed)); /* 30M enum / 100k END spin-us caps. */
    }
}
