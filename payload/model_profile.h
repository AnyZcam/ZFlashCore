#ifndef PAYLOAD_MODEL_PROFILE_H
#define PAYLOAD_MODEL_PROFILE_H
#ifndef PAYLOAD_DEV_EXTRACT
#define PAYLOAD_DEV_EXTRACT 0
#endif
#ifndef PAYLOAD_TEXT_SHELL
#define PAYLOAD_TEXT_SHELL 0
#endif
#ifndef PAYLOAD_SAP1
#define PAYLOAD_SAP1 0
#endif
#if defined(USB_SHELL) && !PAYLOAD_TEXT_SHELL && !PAYLOAD_SAP1
#error The application requires a qualified ingress before text can be disabled
#endif
/* The stock GPIO terminal has been qualified on the ZR developer firmware. */
#if PAYLOAD_SAP1 && PAYLOAD_DEV_EXTRACT && defined(PAYLOAD_MODEL_ZR) && defined(PAYLOAD_MILESTONE_N)
#define SAPP_ZR_POWEROFF 1
#else
#define SAPP_ZR_POWEROFF 0
#endif
/* Device builds default both write gates off. The ZR milestone-N NOR trial
 * enables NAND history. NISI target writes require separate qualification. */
#ifndef PAYLOAD_NAND_HISTORY_QUALIFIED
#define PAYLOAD_NAND_HISTORY_QUALIFIED 0
#endif
#ifndef PAYLOAD_NISI_QUALIFIED
#define PAYLOAD_NISI_QUALIFIED 0
#endif
#if defined(PAYLOAD_MILESTONE_N) && !defined(PAYLOAD_NOR_READONLY)
#define SAPP_HISTORY_MUTATION PAYLOAD_NAND_HISTORY_QUALIFIED
#else
#define SAPP_HISTORY_MUTATION 0
#endif
#define SAPP_NISI_MUTATION (SAPP_HISTORY_MUTATION && PAYLOAD_NISI_QUALIFIED)
#ifndef PAYLOAD_FLASH_SCRATCH_TRIAL
#define PAYLOAD_FLASH_SCRATCH_TRIAL 0
#endif
/* Compile the read-only component source planner for ZR milestone N. */
#ifndef PAYLOAD_FLASH_FILE
#if defined(PAYLOAD_MODEL_ZR) && defined(PAYLOAD_MILESTONE_N)
#define PAYLOAD_FLASH_FILE 1
#else
#define PAYLOAD_FLASH_FILE 0
#endif
#endif
#if PAYLOAD_FLASH_SCRATCH_TRIAL && !(defined(PAYLOAD_MODEL_ZR) && defined(PAYLOAD_MILESTONE_N))
#error The flash sequence trial has scratch destinations only on ZR milestone N
#endif
/* Shared by assembly and the preprocessed milestone linker script.
 * Milestone C explicitly selects the shared CDC/card application. */
#if (defined(PAYLOAD_MODEL_ZR)) > 1
#error Select one payload model
#endif
#ifdef PAYLOAD_MODEL_ZR
#define PAYLOAD_MODEL_NAME "ZR"
#define PAYLOAD_NOR_RW265 1
#define MODEL_NOR_SERIAL_OFF 0x06e00000u
#define PAYLOAD_COUNTER_TICKS_MS 24000u
#define PAYLOAD_LOAD_ADDRESS 0x800200000
#define PAYLOAD_SAPP_DISCRIMINATOR 0x06
/* ZR service C-loop throughput: 125M iterations took ~53s live (~2.36M/s).
 * This is not a processor-clock measurement. Preserve A's loop/cache state
 * and ~250ms/175ms/325ms visual cadence. */
#define DOT_ON_ITERS       590000u
#define PULSE_OFF_ITERS    415000u
#define LONG_ON_ITERS     2360000u
#define GROUP_EXTRA_ITERS  765000u
/* Rounded up from 2.36 iterations/us; approximate spin work, not a clock. */
#define PLATFORM_DELAY_ITERS_PER_US 3u
#else
#error Select a configured payload model profile (see model_profile.h)
#endif
#if !defined(PAYLOAD_NO_NOR) && defined(PAYLOAD_MODEL_ZR)
#define PAYLOAD_SAPPATCH 1
#endif
#ifndef PAYLOAD_USB_WCID
#define PAYLOAD_USB_WCID 0
#endif
#if PAYLOAD_USB_WCID && !(defined(USB_SHELL) && defined(PAYLOAD_SAPPATCH))
#error WCID requires the application EP0 status observer
#endif
/* Both loaders write 0x016e3600 to 0d140020. Keep C's checked 24MHz model.
 * Milestone C2 enables NOR erase/program (per-profile unit size). */
#if defined(PAYLOAD_MILESTONE_N) && !defined(PAYLOAD_MILESTONE_C)
#define PAYLOAD_MILESTONE_C 1
#endif
#ifdef PAYLOAD_MILESTONE_C
#if !defined(PAYLOAD_MODEL_ZR)
#error Milestone C requires a configured target model
#endif
#ifndef PAYLOAD_MILESTONE_N
#define PAYLOAD_NO_NAND 1
#endif
#define PAYLOAD_COUNTER_HZ 24000000u
#define PAYLOAD_COUNTER_TICKS_US 24u
#define PAYLOAD_COUNTER_POLL_CAP 0x00400000u
#endif
#ifndef PAYLOAD_COUNTER_TICKS_MS
#ifdef PAYLOAD_COUNTER_TICKS_US
#define PAYLOAD_COUNTER_TICKS_MS (PAYLOAD_COUNTER_TICKS_US * 1000u)
#else
#define PAYLOAD_COUNTER_TICKS_MS 24000u
#endif
#endif
#define PAYLOAD_C_STACK_TOP (PAYLOAD_LOAD_ADDRESS + 0x14000)
#define PAYLOAD_HEADER_OFFSET 0x1500
#define PAYLOAD_BODY_OFFSET 0x1600
#endif
