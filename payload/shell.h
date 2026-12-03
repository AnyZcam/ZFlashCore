#ifndef ZFLASH_SHELL_H
#define ZFLASH_SHELL_H
#include <stdint.h>
#include "model_profile.h"
/* RAM ABI v1, all little-endian u32; ticks are explicit spin accounting, not
 * wall time. stop_* survives later commands/reopens until another job fails.
 * A CPU reset clears this BSS record. Read its address from ver. */
enum shell_stop { SHELL_STOP_SESSION=1, SHELL_STOP_XFER, SHELL_STOP_DUMP };
struct shell_diagnostics {
    uint32_t magic, bytes, commands, ticks;
    uint32_t job, generation, connected, output_pending;
    uint32_t mode, total, left, written, nor_offset, nor_length, nor_pos, age;
    uint32_t io_active, io_job, io_last, io_max, io_result;
    uint32_t stop_count, stop_reason, stop_job, stop_code;
    uint32_t stop_generation, stop_new_generation, stop_pos, stop_written, stop_left, stop_age;
    uint32_t stop_usb_failure, stop_usb_event, stop_usb_resets, stop_control_value;
    uint32_t stop_nvme_error, stop_nvme_status, stop_nvme_posted, stop_nvme_completed;
    uint32_t stop_io_last, stop_io_result, stop_offset, stop_total, stop_mode;
    uint32_t rx_partial, stop_rx_partial;
    /* Each endpoint: programmed, resource|active<<8|ending<<16|count<<24,
     * first size/control, last size/control. DMA RAM reads only. */
    uint32_t stop_in[6], stop_out[6], stop_rx_space, stop_output_pending;
    /* rev25 appended tail; original0xf0 bytes and job numbers remain stable. */
    uint32_t tx_bytes, rx_bytes, tx_starts, rx_starts, tx_waits, rx_full, tx_high, rx_high;
};
extern volatile struct shell_diagnostics shell_diag;
void shell_init(int filesystem_result);
void shell_service(void);
void shell_tick(unsigned us); /* explicit spin budget, not a wall clock */
unsigned shell_fast_active(void);
#ifdef PAYLOAD_SAPPATCH
int shell_patch_active(void);
int shell_patch_checking(void);
int shell_patch_committed(void);
/* Bounded terminal service inside a long read. Busy/status input only. */
void shell_patch_scan_service(unsigned announce);
int shell_observe_identity(const char *line);
#else
static inline int shell_patch_active(void) { return 0; }
static inline int shell_patch_checking(void) { return 0; }
static inline int shell_patch_committed(void) { return 0; }
#endif
static inline int shell_patch_local(void) { return shell_patch_checking() || shell_patch_committed(); }
unsigned shell_nand_owner_ok(void); /* Own NAND reports and passive observers only. */
int shell_storage_writes_allowed(void);
/* Internal dispatch gate; returns busy without disturbing an existing job. */
unsigned shell_nf_start(void);
unsigned shell_nf_configure_start(void);
#define SHELL_XFER_MAX 0x08000000u /* card push, overwrite, pull and hash */
#define SHELL_NOR_DUMP_CHUNK 16384u
/* nor pull: bytes copied between cooperative USB polls (power of two, >=512). */
#define SHELL_NOR_POLL_BYTES 4096u
#define SHELL_XFER_IDLE_US 30000000u
/* Called between NVMe completion polls/commands. Never calls FatFs/parser. */
void shell_storage_poll(void);
/* Output helpers exported for separate-TU verb glue (inp). */
void shell_out(const char *text);
void shell_hex8(uint32_t value);
int shell_hash8(const char *s,uint32_t *value);
#endif
