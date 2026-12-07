#ifndef SAPP_CLIENT_FLASH_FILE_H
#define SAPP_CLIENT_FLASH_FILE_H

#include "model_profile.h"
#if PAYLOAD_FLASH_FILE
#include "client_flash_seq.h"
#include "client_protocol.h"
#include "cpu_zr.h"
#include "sappatch.h"

#if (ZR_SMP && defined(__aarch64__) && !defined(USB_HOST_TEST)) || defined(USB_HOST_TEST)
#define FF_SMP_RING 1
#else
#define FF_SMP_RING 0
#endif

enum { FF_WHICH_EG = 1, FF_WHICH_LI = 2, FF_WHICH_BOTH = 3 };
/* Source scan order. The caller supplies the readers in argument order (EG, LI). */
enum flash_file_source { FLASH_FILE_LI, FLASH_FILE_EG, FLASH_FILE_SOURCES };
enum flash_file_form { FLASH_FILE_RAW, FLASH_FILE_MEMBER };
enum flash_file_scan_result {
    FLASH_FILE_MORE, FLASH_FILE_DONE, FLASH_FILE_BAD_ARGUMENT, FLASH_FILE_SIZE, FLASH_FILE_IO
};
enum flash_file_check_status {
    FF_CHK_VALID = 0,
    FF_CHK_EMPTY,
    FF_CHK_OVERSIZE,
    FF_CHK_ENCRYPTED_PKG,
    FF_CHK_LI_IN_EG,
    FF_CHK_BAD_HEADER,
    FF_CHK_SIZE,
    FF_CHK_TRAILER,
    FF_CHK_IO
};
enum flash_file_phase {
    FF_SCAN, FF_EXEC_LI, FF_EXEC_EG, FF_EXEC_BOTH, FF_DONE, FF_PURGE
};
struct flash_file_info {
    uint64_t payload_bytes;
    uint32_t payload_crc32;
    uint32_t units; /* Logical pages for LI, erase units for EG. */
    enum flash_file_form form;
};
struct flash_file_check_report {
    enum flash_file_check_status status;
    struct flash_file_info info;
};
struct flash_file_plan {
    const struct patch_reader *files[FLASH_FILE_SOURCES];
    struct flash_file_info info[FLASH_FILE_SOURCES];
    enum flash_file_source current;
    enum flash_file_scan_result result;
    uint64_t position;
    uint32_t crc32;
    uint16_t crc16;
    uint8_t trailer[2];
};
struct flash_file {
    uint8_t phase, which, plan_started, li_opened, seq_active;
    uint8_t parallel_active, li_done, li_touched, eg_eof, eg_nor_marked;
    uint8_t force, check_head_done;
    uint8_t check_ready[FLASH_FILE_SOURCES];
    uint8_t check_status[FLASH_FILE_SOURCES];
    uint8_t verify_started[FLASH_FILE_SOURCES];
    uint64_t pos;
    struct flash_file_plan plan;
    struct flash_sequence seq;
    uint32_t unit, verified_total, failures_total;
    uint32_t li_buf_base, li_buf_count;
    uint32_t li_verified, li_failures, li_step_done, eg_queued;
    int32_t li_result, li_media_error;
    char names[FLASH_FILE_SOURCES][CLIENT_NAME_MAX + 1];
};

/* Supply at least one reader. Readers must remain valid for the entire scan. */
enum flash_file_scan_result flash_file_plan_begin(struct flash_file_plan *plan,
    const struct patch_reader *eg, const struct patch_reader *li);
/* Reads at most one buffer. DONE and error results are stable until the next begin. */
enum flash_file_scan_result flash_file_plan_step(struct flash_file_plan *plan,
    uint8_t *buffer, unsigned capacity);
int flash_file_step(struct flash_file *f, const struct patch_reader *eg,
    const struct patch_reader *li, uint8_t *stage, uint8_t *work, unsigned capacity);
/* Wait for an active secondary EG worker to stop and exit before tearing down state. */
void flash_file_abort_join(struct flash_file *f);
/* Finalize per-leg whiteboard state on job termination (no-op for single-leg modes). */
void flash_file_finalize_legs(struct flash_file *f, int result);
/* Read-only input validation for `flash --check` and default `flash eg|li|both`.
 * Reuses flash_file_plan_step() for single-pass trailer verification. */
enum flash_file_check_status flash_file_check_head(enum flash_file_source role,
    const struct patch_reader *file);
enum flash_file_check_status flash_file_check_tail(enum flash_file_source role,
    const struct patch_reader *file, const struct flash_file_info *info);
enum flash_file_check_status flash_file_check(enum flash_file_source role,
    const struct patch_reader *file, uint8_t *work, unsigned capacity,
    int (*poll)(void *), void *poll_ctx, struct flash_file_check_report *out);
const char *flash_file_check_reason(enum flash_file_check_status status);

#if FF_SMP_RING
/* Shared 4 x NOR_UNIT DRAM ring (.flash_eg_ring) reused by patch parallel legs
 * when no flash job is active. Single active job guarantees exclusive ownership. */
extern uint8_t flash_eg_ring_buf[];
#endif

#ifdef USB_HOST_TEST
extern unsigned flash_both_host_fail_smp;
extern unsigned flash_both_host_eg_steps;
extern unsigned flash_both_host_in_worker;
extern unsigned flash_both_host_ring_high;
extern unsigned flash_both_host_parallel_used;
void flash_both_host_tick_eg(unsigned turns);
#endif

#endif
#endif
