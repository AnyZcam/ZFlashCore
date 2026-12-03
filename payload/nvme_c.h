#ifndef ZFLASH_NVME_C_H
#define ZFLASH_NVME_C_H
#include "model_profile.h"
#include <stddef.h>
#include <stdint.h>
typedef uint32_t u32;
typedef uint64_t u64;
#define NVME_BAR       UINT64_C(0x600010000)
#define NVME_ROOT      UINT64_C(0x1a800104)
#define NVME_QSTATE    ((u64)PAYLOAD_LOAD_ADDRESS + 0x15100)
#define NVME_ID_NS     UINT64_C(0x80001da00)
#define NVME_ID_CTRL   UINT64_C(0x80001ea00)
#define NVME_AQSQ      UINT64_C(0x80016c000)
#define NVME_AQCQ      UINT64_C(0x80016d000)
#define NVME_IOSQ      UINT64_C(0x80016e000)
#define NVME_IOCQ      UINT64_C(0x80016f000)
#define NVME_PAGE      4096u
#define NVME_MAX_SECTORS 256u
#define NVME_SECTOR    512u
#ifdef PAYLOAD_MILESTONE_C
#define NVME_TIMEOUT_TICKS ((u64)PAYLOAD_COUNTER_HZ * 10u)
#ifndef NVME_POLL_CAP
#define NVME_POLL_CAP PAYLOAD_COUNTER_POLL_CAP
#endif
#else
#define NVME_TIMEOUT_TICKS UINT64_C(251658240)
#endif
#ifndef NVME_POLL_CAP
#define NVME_POLL_CAP  0x04000000u
#endif
#define NVME_WRITE_FLOOR UINT64_C(0x58) /* Preserve MBR and raw records 0x40..0x57. */
/* Exact assembly cmdtab record. No pointer is retained after nvme_post(). */
struct cmdrec { u32 qid, opcode, nsid, cdw10, cdw11, cdw12; u64 prp1, prp2; };
_Static_assert(sizeof(struct cmdrec) == 40, "assembly command record size");
_Static_assert(offsetof(struct cmdrec, prp1) == 24, "PRP1 offset");
_Static_assert(offsetof(struct cmdrec, prp2) == 32, "PRP2 offset");
/* Preserve the indices produced by asm init and its four admin completions. */
struct nvme_qstate {
    u32 sq_tail[2], cq_head[2], old_phase[2], cid[2];
    u32 stride, reserved;
    u64 asm_trace_cursor;
};
_Static_assert(offsetof(struct nvme_qstate, cq_head) == 8, "head offset");
_Static_assert(offsetof(struct nvme_qstate, old_phase) == 16, "phase offset");
_Static_assert(offsetof(struct nvme_qstate, cid) == 24, "CID offset");
_Static_assert(offsetof(struct nvme_qstate, stride) == 32, "stride offset");
_Static_assert(offsetof(struct nvme_qstate, asm_trace_cursor) == 40, "trace offset");
_Static_assert(sizeof(struct nvme_qstate) == 48, "QSTATE size");
enum nvme_result {
    NVME_OK = 0, NVME_AGAIN = 1,
    NVME_E_PARAM = -1, NVME_E_BUSY = -2, NVME_E_NOT_READY = -3,
    NVME_E_ROOT = -4, NVME_E_STATUS = -5, NVME_E_COMPLETION = -6,
    NVME_E_TIMEOUT = -7, NVME_E_POLL_CAP = -8, NVME_E_GEOMETRY = -9,
    NVME_E_PROTECTED = -10
};
struct nvme_diagnostics {
    int error;
    u32 qid, status, root_status, completion_cid, completion_sqid;
    u32 posted, completed;
};
extern volatile struct nvme_diagnostics nvme_diag;
int nvme_init_after_asm(void);
int nvme_is_ready(void);
#ifdef USB_SHELL
/* Positive proof that neither queue retains a posted command. Fatal/uncertain
 * completions never satisfy this; an error return alone is not retirement. */
int nvme_dma_retired(void);
#endif
int nvme_post(int qid, const struct cmdrec *cmd);
/* budget counts CQ samples; 0 means one nonblocking sample. Returns AGAIN if
 * pending. Deadline/poll cap belong to the post, not this invocation.
 * Callers serialize per queue: one outstanding command per queue. A future
 * IRQ integration needs a critical section; FatFs stays single-threaded. */
int nvme_complete(int qid, u32 budget);
int nvme_submit(int qid, const struct cmdrec *cmd);
/* Fatal transport/completion errors poison the core. DMA buffers remain owned
 * by the controller until reset; returning an error does not cancel DMA. */
int blk_read(u64 lba, u32 count, void *buffer);
int blk_write(u64 lba, u32 count, const void *buffer);
int blk_sync(void);
u64 blk_sector_count(void);
#endif
