#include "whiteboard.h"
#include "app_diag.h"
#include "model_profile.h"
#if defined(USB_ENUM_ONLY) || defined(USB_SHELL)
#include "usb/usb.h"
#include "platform.h"
#ifndef USB_PORTPARAM
#define USB_PORTPARAM 0 /* explicit experimental input; electrical validity UNKNOWN */
#endif
extern unsigned char __usb_dma_start[], __usb_dma_end[];
#ifdef USB_SHELL
#include "ff.h"
#include "nvme_c.h"
#include "shell.h"
#ifdef PAYLOAD_SAPPATCH
#include "patch_job.h"
#endif
#include "usb/cdc.h"
#include "probe.h"
#include "nor.h"
#include "perf.h"
#ifndef PAYLOAD_NO_NAND
#include "nand.h"
#include "nand_ftl.h"
#include "nf_init.h"
#endif
static FATFS volume;
#ifndef PAYLOAD_NO_NVME
#ifndef USB_HOST_TEST
__attribute__((section(".info_code")))
#endif
const FATFS *app_volume(void) { return volume.fs_type ? &volume : 0; }
#endif
static unsigned usb_started;
#ifdef PAYLOAD_MILESTONE_C
/* CNTPCT is restarted/checked by the prefix. Account actual elapsed time,
 * including storage work, once; nested cooperative polls share this cursor. */
static uint64_t budget_ticks, led_ticks;
static unsigned led_enabled, led_mode, led_phase, led_us, configured_seen;
static unsigned mount_warning;
extern unsigned shell_idle(void);
static void zr_led_mode(unsigned mode) {
    led_mode=mode; led_phase=led_us=0; platform_led_set(1);
}
static void zr_led_service(void) {
    uint64_t now=platform_console_ticks(), elapsed=(now-led_ticks)/PAYLOAD_COUNTER_TICKS_US;
    led_ticks+=elapsed*PAYLOAD_COUNTER_TICKS_US;
    if (!led_enabled) return;
    unsigned configured=usb_started && usb_configuration();
    if (mount_warning) {
        if (led_mode!=26) zr_led_mode(26);
    } else if (!usb_started) {
        if (led_mode!=1) zr_led_mode(1);
    } else if (!configured) {
        configured_seen=0;
        if (led_mode!=2) zr_led_mode(2);
    } else {
        unsigned want=configured_seen && shell_idle() ? 3 : 5;
        if (led_mode!=want) zr_led_mode(want);
    }
    led_us+=(unsigned)elapsed;
    unsigned duration;
    if (led_mode==26) duration=led_phase==0 ? 1000000 :
        led_phase==1 || led_phase==54 ? 500000 : (led_phase&1) ? 175000 : 250000;
    else duration=led_mode==1 ? 100000 :
        led_phase==2*led_mode-1 ? 500000 : (led_phase&1) ? 175000 : 250000;
    if (led_us>=duration) {
        led_us-=duration; ++led_phase;
        if (led_mode==26 && led_phase==55) {
            mount_warning=0; zr_led_mode(configured ? 5 : 2); return;
        }
        if (led_mode!=26 && led_phase==2*led_mode) {
            led_phase=0;
            if (led_mode==5 && configured) configured_seen=1;
        }
        platform_led_set(led_mode==26 ? led_phase<54 && !(led_phase&1) : !(led_phase&1));
    }
}
/* Used during bounded board/controller waits as well as steady-state work. */
void platform_delay_progress(unsigned us) { (void)us; zr_led_service(); }
static void zr_account(void) {
    uint64_t now=platform_console_ticks(), us=(now-budget_ticks)/PAYLOAD_COUNTER_TICKS_US;
    budget_ticks+=us*PAYLOAD_COUNTER_TICKS_US;
    if (usb_started) { (void)usb_tick((unsigned)us); shell_tick((unsigned)us); }
    zr_led_service();
}
#endif

void shell_storage_poll(void) {
#ifdef PAYLOAD_MILESTONE_C
    if (!usb_started) { platform_delay_us(1); return; }
#endif
    if (!usb_started || usb_diag.failure) return;
    uint32_t begin=perf_clock();
    for (unsigned i=0;i<8;++i) {
        unsigned before=usb_diag.events;
        (void)usb_pump(); (void)cdc_service();
        if (before==usb_diag.events || usb_diag.failure) break;
    }
    platform_delay_us(1);
#ifdef PAYLOAD_MILESTONE_C
    zr_account();
#else
    (void)usb_tick(1); shell_tick(1);
#endif
    perf_add(PF_USB,begin);
#ifndef PAYLOAD_NO_NAND
    nand_usb_account(begin);
#endif
}
#ifndef PAYLOAD_NO_NOR
void shell_nor_poll(void) {
#ifdef PAYLOAD_SAPPATCH
    if (patch_job_active()) patch_control_point(); else
#endif
    shell_storage_poll();
    platform_delay_us(99);
#ifdef PAYLOAD_MILESTONE_C
    zr_account();
#else
    (void)usb_tick(99); shell_tick(99);
#endif
}
#endif
#endif
volatile struct app_diagnostics app_diag;
static void usb_require(int result) {
    if (result < 0) {
#if defined(USB_SHELL) && defined(PAYLOAD_SAPPATCH)
        if (shell_patch_committed()) return;
#endif
        app_diag.stage = (unsigned)-result; app_diag.result = (unsigned)result;
        platform_failure((unsigned)-result);
    }
}
int main(void) {
    platform_dots(1); /* C reached; the same four read/admin NVMe commands precede it. */
#ifdef PAYLOAD_MILESTONE_C
    led_ticks=platform_console_ticks(); led_enabled=1; zr_led_mode(1);
#endif
#ifdef USB_SHELL
    whiteboard_init();
    probe_init(); /* Failure disables probes; enumeration/filesystem shell still run. */
#ifdef PAYLOAD_MILESTONE_N
    unsigned arena_error=platform_nand_arena_probe();
    if (arena_error) whiteboard_mount(WB_ARENA_UNAVAILABLE,arena_error,1);
#endif
#ifndef PAYLOAD_NO_NAND
    if (whiteboard_get()->info.mount!=WB_ARENA_UNAVAILABLE) nand_cold_init();
#endif
    int fs_result = nvme_init_after_asm();
    if (!fs_result) fs_result = f_mount(&volume, "0:", 1);
    app_diag.result = (unsigned)fs_result;
    if (fs_result) app_diag.stage = 26; /* Nonfatal, serviced LED warning below. */
#if defined(PAYLOAD_MILESTONE_N) && !defined(PAYLOAD_NO_NAND)
    if (!arena_error) nf_boot_configure();
#endif
    shell_init(fs_result);
    client_boot_identity(fs_result);
#ifdef PAYLOAD_MILESTONE_N
    nand_ftl_boot_mount(arena_error);
#else
    whiteboard_mount(WB_DISABLED,0,1);
#endif
#endif
    const struct usb_memory memory = {
        __usb_dma_start, (uint64_t)(uintptr_t)__usb_dma_start,
        (size_t)(__usb_dma_end - __usb_dma_start)
    };
    usb_require(usb_init(&memory, USB_PORTPARAM));
#ifdef USB_SHELL
    usb_started = 1;
#ifdef PAYLOAD_MILESTONE_C
    budget_ticks=led_ticks=platform_console_ticks();
    mount_warning=fs_result!=0; zr_led_mode(2);
#else
    unsigned warning = fs_result != 0, warning_phase = 0, warning_us = 0;
#endif
#endif
#ifndef PAYLOAD_MILESTONE_C
    unsigned led_phase = 0, led_us = 0, was_configured = 0;
#endif
    for (;;) {
#ifdef USB_SHELL
        unsigned slice=shell_fast_active() ? 1 : 100;
        uint32_t begin=perf_clock();
        for (unsigned i=0;i<8;++i) {
            unsigned before=usb_diag.events;
            usb_require(usb_pump()); usb_require(cdc_service());
            if (before==usb_diag.events) break;
        }
#else
        unsigned slice=100;
        usb_require(usb_pump());
#endif
#ifdef USB_SHELL
        usb_require(cdc_service()); perf_add(PF_USB,begin); shell_service();
#if defined(PAYLOAD_SAPPATCH) && defined(PAYLOAD_MILESTONE_N)
        if (shell_idle()) patch_job_discover();
#endif
#endif
        unsigned configured = usb_configuration() != 0;
        app_diag.complete = configured;
#ifndef PAYLOAD_MILESTONE_C
        /* Run-to-completion app work: never block USB with platform_success.
         * LED segments count explicit spin work only; usb_pump runs between
         * each 100us budget slice, including all five success pulses. */
#ifdef USB_SHELL
        unsigned warning_sample = warning;
        if (warning) {
            /* One long pulse +26 dots; USB runs throughout, then five-dot
             * success if configured. Mount failure also remains in ver. */
            unsigned duration = warning_phase == 0 ? 500000 :
                warning_phase == 1 || warning_phase == 54 ? 250000 :
                (warning_phase & 1) ? 87500 : 125000;
            platform_led_set(warning_phase < 54 && !(warning_phase & 1));
            warning_us += slice;
            if (warning_us >= duration) {
                warning_us = 0;
                if (++warning_phase == 55) { warning = 0; platform_led_set(0); }
            }
            was_configured = 0;
        } else
#endif
        if (!configured) {
            if (was_configured) platform_led_set(0);
            led_phase = led_us = 0;
        } else {
            if (!was_configured) platform_led_set(1);
            unsigned duration = led_phase == 9 ? 250000 : (led_phase & 1) ? 87500 : 125000;
            led_us += slice;
            if (led_us >= duration) {
                led_us -= duration; led_phase = (led_phase + 1) % 10;
                platform_led_set(!(led_phase & 1));
            }
        }
#ifdef USB_SHELL
        if (!warning_sample)
#endif
        was_configured = configured;
#endif
        platform_delay_us(slice);
#ifdef PAYLOAD_MILESTONE_C
        zr_account(); usb_require(usb_diag.failure ? -(int)usb_diag.failure : 0);
#else
        usb_require(usb_tick(slice));
#ifdef USB_SHELL
        shell_tick(slice);
#endif
#endif
    }
}
#else
#include "ff.h"
#include "diskio.h"
#include "nvme_c.h"
#include "platform.h"
#include <string.h>
/* LED conveys stage; this retained diagnostic also holds the exact result. */
volatile struct app_diagnostics app_diag;
static FATFS volume;
static FIL file;
static char readback[32];
static const char message[] = "rev16 alive\r\n";
static const char path[] = "0:/ZLOG.TXT";
static void require(unsigned stage, int result) {
    app_diag.stage = stage; app_diag.result = (unsigned)result;
    if (result) platform_failure(stage);
}
int main(void) {
    platform_dots(1); /* C reached, after the four asm admin commands. */
    require(1, nvme_init_after_asm());
    require(2, f_mount(&volume, "0:", 1));
    /* This test writes only a partitioned FAT32 volume. No formatter. */
    require(3, volume.fs_type != FS_FAT32 || volume.volbase < NVME_WRITE_FLOOR);
    require(4, f_open(&file, path, FA_CREATE_ALWAYS | FA_WRITE));
    UINT bytes = 0;
    require(5, f_write(&file, message, sizeof message - 1, &bytes));
    app_diag.bytes = bytes;
    require(5, bytes != sizeof message - 1);
    require(6, f_sync(&file));
    require(6, f_close(&file));
    /* Discard FatFs's window before readback, forcing fresh sector reads. */
    require(7, f_mount(0, "0:", 0));
    require(7, f_mount(&volume, "0:", 1));
    require(7, f_open(&file, path, FA_READ));
    require(7, f_read(&file, readback, sizeof readback, &bytes));
    app_diag.bytes = bytes;
    require(8, bytes != sizeof message - 1 || memcmp(readback, message, sizeof message - 1));
    require(8, f_close(&file));
    require(9, disk_ioctl(0, CTRL_SYNC, 0) != RES_OK);
    require(9, f_mount(0, "0:", 0));
    app_diag.complete = 1;
    platform_success();
}
#endif
