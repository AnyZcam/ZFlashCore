#ifndef Z6III_PERF_H
#define Z6III_PERF_H
#include <stdint.h>
#include "model_profile.h"
/* Raw DSTS SOF/microframe ticks. Inclusive stages may overlap (USB inside
 * FatFs/NOR); no counter/timer/cache/interrupt is enabled by this profiler. */
enum { PF_META, PF_READ, PF_WRITE, PF_SYNC, PF_CLOSE, PF_CRC, PF_NOR, PF_COPY, PF_USB, PF_COUNT };
enum { PF_NO_CLOCK=1, PF_LONG_GAP=2, PF_SESSION=4, PF_DISCONNECTED=8, PF_ACCOUNTING=16 };
struct perf_record {
    uint32_t sequence, status, mode, generation, total, bytes, tick_hz, flags;
    uint32_t start, elapsed, samples, max_gap, crc_hardware, reserved;
    uint32_t ticks[PF_COUNT], calls[PF_COUNT];
};
struct perf_diagnostics { uint32_t magic, bytes; struct perf_record transfer, hash; };
extern volatile struct perf_diagnostics perf_diag;
/* Separate extension: the complete PRF6/264-byte ABI above stays unchanged.
 * Match sequence/mode/generation/status before joining records. */
enum { PX_NOR_COPY, PX_NOR_USB, PX_USB_CLEAR, PX_USB_COMMAND, PX_COUNT };
struct perf_extra_record {
    uint32_t sequence, status, mode, generation;
    uint32_t ticks[PX_COUNT], calls[PX_COUNT];
    uint32_t rx_loan_bytes, rx_loan_chunks, rx_copy_bytes, rx_copy_calls;
};
struct perf_extra_diagnostics { uint32_t magic, bytes; struct perf_extra_record transfer, hash; };
extern volatile struct perf_extra_diagnostics perf_extra_diag;
uint32_t perf_extra_start(void);
void perf_extra_add(unsigned stage, uint32_t begin);
uint32_t perf_usb_ticks(void);
void perf_nor_end(uint32_t begin, uint32_t usb_begin);
void perf_rx(unsigned lent, unsigned bytes);
void perf_init(void);
uint32_t perf_clock(void);
void perf_begin(unsigned mode, unsigned total);
void perf_total(unsigned total);
void perf_add(unsigned stage, uint32_t begin);
void perf_finish(unsigned status, unsigned bytes); /* 2 done / 3 failed */
/* Use the existing PRF clock and stage definitions for a developer FL-0 run.
 * Its retrospective result is separate from the last stream/hash records. */
#if PAYLOAD_DEV_EXTRACT && PAYLOAD_SAP1 && (defined(PAYLOAD_MODEL_ZR) || defined(PAYLOAD_MODEL_Z8) || defined(PAYLOAD_MODEL_ZF) || defined(PAYLOAD_MODEL_Z5II) || defined(PAYLOAD_MODEL_Z9) || defined(PAYLOAD_MODEL_Z50II) || (defined(PAYLOAD_MODEL_Z6III) && defined(PAYLOAD_MILESTONE_C)))
#define PERF_FL0 1
enum { PERF_VERIFY_MODE=6 };
extern volatile struct perf_record perf_verify;
static inline uint32_t verify_start(void) { return perf_verify.status==1 ? perf_clock() : 0; }
static inline uint32_t verify_control_ticks(void) { return perf_verify.ticks[PF_META]; }
void verify_elapsed(unsigned stage,uint32_t begin,uint32_t nested);
#else
#define PERF_FL0 0
static inline uint32_t verify_start(void) { return 0; }
static inline uint32_t verify_control_ticks(void) { return 0; }
static inline void verify_elapsed(unsigned stage,uint32_t begin,uint32_t nested) {
    (void)stage; (void)begin; (void)nested;
}
#endif
#define PERF(stage,call) ({ uint32_t pf_start_=perf_clock(); \
    __auto_type pf_value_=(call); perf_add((stage),pf_start_); pf_value_; })
#define PERF_EXTRA(stage,call) ({ uint32_t px_start_=perf_extra_start(); \
    __auto_type px_value_=(call); perf_extra_add((stage),px_start_); px_value_; })
#endif
