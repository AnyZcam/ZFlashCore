/* C port of the proven serializer/polling contract. Never calls asm submit,
 * whose register clobbers deliberately do not obey the C calling convention. */
#include "nvme_c.h"
#include "nvme_io.h"
#ifdef USB_SHELL
#include "shell.h"
#ifdef PAYLOAD_SAPPATCH
#include "client_card.h"
#include "patch_job.h"
#endif
#endif
enum { NVME_MAX_PAGES = NVME_MAX_SECTORS / 8u };
struct pending_command { u64 start; u32 polls, cid, active; };
static volatile struct pending_command pending[2];
static u64 sector_count;
static u32 max_sectors;
static int ready;
/* Single-page PRP list for transfers > 2 pages (> 8 KiB). QID 1 serializes one
 * command at a time; link.ld places this immediately after bounce at 4 KiB alignment. */
static u64 io_prp_list[NVME_MAX_PAGES] __attribute__((aligned(NVME_PAGE)));
volatile struct nvme_diagnostics nvme_diag;
static u64 state_addr(unsigned offset, int qid) { return NVME_QSTATE + offset + (u32)qid * 4u; }
static u32 state_get(unsigned offset, int qid) { return io_read32(state_addr(offset, qid)); }
static void state_put(unsigned offset, int qid, u32 v) { io_write32(state_addr(offset, qid), v); }
static int fatal(int error, int qid) {
    nvme_diag.error = error; nvme_diag.qid = (u32)qid;
    ready = 0; /* Pending DMA is NOT cancelled or recycled. */
    return error;
}
static int root_check(int qid) {
    u32 r = io_read32(NVME_ROOT);
    nvme_diag.root_status = r;
    return (r & (1u << 14)) ? fatal(NVME_E_ROOT, qid) : NVME_OK;
}
int nvme_init_after_asm(void) {
    /* Once after a completed controller reset/init; never to clear a timeout
     * on a running controller. Does not reset the shared queue indices. */
    ready = 0; sector_count = 0;
    for (int q = 0; q != 2; ++q) {
        pending[q].active = 0; pending[q].polls = 0;
        if (state_get(0, q) > 1 || state_get(8, q) > 1 || state_get(16, q) > 1)
            return fatal(NVME_E_GEOMETRY, q);
    }
    u32 stride = io_read32(NVME_QSTATE + 0x20);
    if (stride < 4 || stride > (4u << 15) || (stride & (stride - 1)))
        return fatal(NVME_E_GEOMETRY, 1);
    /* FLBAS: containing aligned dword, never a word load from NS+0x1a.
     * This C layer requires 512-byte LBAs without metadata; asm allows 9..12. */
    u32 flbas = (io_read32(NVME_ID_NS + 0x18) >> 16) & 0xff;
    u32 lbaf = io_read32(NVME_ID_NS + 0x80 + 4u * (flbas & 15u));
    sector_count = io_read64(NVME_ID_NS);
    if ((flbas & 0x60) || (lbaf & 0xffff) || ((lbaf >> 16) & 0xff) != 9 ||
        sector_count <= NVME_WRITE_FLOOR) return fatal(NVME_E_GEOMETRY, 1);
    /* Identify Controller MDTS (byte 0x4d): 2^MDTS pages of MPSMIN (4 KiB),
     * 0 = no limit. Clamp to our single-page PRP list capacity. */
    u32 limit = NVME_MAX_SECTORS;
    u32 mdts = (io_read32(NVME_ID_CTRL + 0x4c) >> 8) & 0xffu;
    if (mdts) {
        u32 ctrl_sec = mdts >= 8u ? NVME_MAX_SECTORS : (8u << mdts);
        if (ctrl_sec < limit) limit = ctrl_sec;
    }
    max_sectors = limit;
    if (root_check(1)) return NVME_E_ROOT;
    nvme_diag.error = 0; ready = 1;
    return NVME_OK;
}
int nvme_is_ready(void) { return ready; }
#ifdef USB_SHELL
int nvme_dma_retired(void) { return ready && !pending[0].active && !pending[1].active; }
#endif
u64 blk_sector_count(void) { return sector_count; }
int nvme_post(int qid, const struct cmdrec *cmd) {
    if ((unsigned)qid >= 2 || !cmd || cmd->qid != (u32)qid || cmd->opcode > 255 ||
        ((cmd->prp1 | cmd->prp2) & (NVME_PAGE - 1u))) return NVME_E_PARAM;
    if (!ready) return NVME_E_NOT_READY;
    if (pending[qid].active) return NVME_E_BUSY;
    u32 tail = state_get(0, qid), cid = state_get(24, qid);
    u64 sqe = (qid ? NVME_IOSQ : NVME_AQSQ) + 64u * tail;
    for (u32 n = 0; n != 64; n += 8) io_write64(sqe + n, 0);
    io_write32(sqe, cmd->opcode | (cid << 16));
    io_write32(sqe + 4, cmd->nsid);
    io_write64(sqe + 0x18, cmd->prp1);
    io_write64(sqe + 0x20, cmd->prp2);
    io_write32(sqe + 0x28, cmd->cdw10);
    io_write32(sqe + 0x2c, cmd->cdw11);
    io_write32(sqe + 0x30, cmd->cdw12);
    pending[qid].start = io_ticks(); pending[qid].polls = 0;
    pending[qid].cid = cid & 0xffff; pending[qid].active = 1;
    io_barrier();
    io_write32(NVME_BAR + 0x10, UINT32_MAX); /* INTMC, as in proven path. */
    tail ^= 1;
    state_put(0, qid, tail);
    u32 stride = io_read32(NVME_QSTATE + 0x20);
    io_write32(NVME_BAR + 0x1000 + 2u * (u32)qid * stride, tail);
    ++nvme_diag.posted;
    return root_check(qid);
}
int nvme_complete(int qid, u32 budget) {
    if ((unsigned)qid >= 2) return NVME_E_PARAM;
    if (!ready) return NVME_E_NOT_READY;
    if (!pending[qid].active) return NVME_E_PARAM;
    u32 head = state_get(8, qid), old = state_get(16, qid);
    u64 cqe = (qid ? NVME_IOCQ : NVME_AQCQ) + 16u * head;
    if (!budget) budget = 1;
    do {
        u32 status = io_read16(cqe + 0xe);
        if ((status & 1) != old) {
            io_write32(NVME_BAR + 0xc, UINT32_MAX); /* INTMS before consume. */
            io_barrier(); /* Acquire the rest of CQE and DMA read data. */
            status = io_read16(cqe + 0xe);
            u32 cid = io_read16(cqe + 0xc), sqid = io_read16(cqe + 0xa);
            nvme_diag.status = status; nvme_diag.completion_cid = cid;
            nvme_diag.completion_sqid = sqid;
            if (status & 0x0ffe) return fatal(NVME_E_STATUS, qid);
            if (cid != pending[qid].cid || sqid != (u32)qid)
                return fatal(NVME_E_COMPLETION, qid);
            head ^= 1;
            state_put(8, qid, head);
            if (!head) state_put(16, qid, old ^ 1);
            state_put(24, qid, state_get(24, qid) + 1);
            io_barrier();
            u32 stride = io_read32(NVME_QSTATE + 0x20);
            io_write32(NVME_BAR + 0x1000 + (2u * (u32)qid + 1u) * stride, head);
            if (root_check(qid)) return NVME_E_ROOT;
            pending[qid].active = 0; ++nvme_diag.completed;
            return NVME_OK;
        }
        if (io_ticks() - pending[qid].start >= NVME_TIMEOUT_TICKS)
            return fatal(NVME_E_TIMEOUT, qid);
        if (++pending[qid].polls >= NVME_POLL_CAP)
            return fatal(NVME_E_POLL_CAP, qid);
    } while (--budget);
    return NVME_AGAIN;
}
int nvme_submit(int qid, const struct cmdrec *cmd) {
    int r = nvme_post(qid, cmd);
    if (r) return r;
#ifdef USB_SHELL
    /* USB service only: no recursive FatFs or shell parser calls. */
    do {
        r = nvme_complete(qid, 64);
        /* Patch schedules service across both card and target reads. Other
         * jobs yield even on immediate completion for multi-command FatFs calls. */
#ifdef PAYLOAD_SAPPATCH
        if (client_card_file_io()) {
            /* Also service long FAT-chain seeks and delayed commands. The
             * command must retire before a cancellation can release the buffer. */
            static u64 last_control;
            u64 now=io_ticks();
            if (now-last_control>=2*PAYLOAD_COUNTER_TICKS_MS) {
                last_control=now;
                patch_control_point();
            }
        } else
#endif
        if (!shell_patch_active()) shell_storage_poll();
    } while (r == NVME_AGAIN);
#else
    do { r = nvme_complete(qid, 4096); } while (r == NVME_AGAIN);
#endif
    return r;
}
static int transfer(u32 opcode, u64 lba, u32 count, const void *buffer) {
    if (!ready) return NVME_E_NOT_READY;
    if (!buffer || !count || count > NVME_MAX_SECTORS ||
        ((uintptr_t)buffer & (NVME_PAGE - 1u)) ||
        lba >= sector_count || count > sector_count - lba ||
        (uintptr_t)buffer > UINTPTR_MAX - (u64)count * NVME_SECTOR) return NVME_E_PARAM;
    if (opcode == 1 && lba < NVME_WRITE_FLOOR) return NVME_E_PROTECTED;
    u64 addr = (u64)(uintptr_t)buffer;
    while (count) {
        u32 chunk = count > max_sectors ? max_sectors : count;
        u32 pages = (chunk + 7u) / 8u;
        u64 prp2 = 0;
        if (pages == 2u) {
            prp2 = addr + NVME_PAGE;
        } else if (pages > 2u) {
            for (u32 i = 1u; i < pages; ++i)
                io_prp_list[i - 1u] = addr + (u64)i * NVME_PAGE;
            prp2 = (u64)(uintptr_t)io_prp_list;
        }
        struct cmdrec cmd = {1, opcode, 1, (u32)lba, (u32)(lba >> 32), chunk - 1u, addr, prp2};
        int r = nvme_submit(1, &cmd);
        if (r) return r;
        addr += (u64)chunk * NVME_SECTOR;
        lba += chunk;
        count -= chunk;
    }
    return NVME_OK;
}
int blk_read(u64 lba, u32 count, void *buffer) { return transfer(2, lba, count, buffer); }
int blk_write(u64 lba, u32 count, const void *buffer) { return transfer(1, lba, count, buffer); }
int blk_sync(void) {
    const struct cmdrec cmd = {1, 0, 1, 0, 0, 0, 0, 0};
    return nvme_submit(1, &cmd);
}
