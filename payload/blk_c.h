#ifndef SAPP_BLK_C_H
#define SAPP_BLK_C_H
#include "model_profile.h"

#ifdef PAYLOAD_STORAGE_SD
#include "sd_c.h"
#define BLK_PAGE        SD_PAGE
#define BLK_SECTOR      SD_SECTOR
#define BLK_MAX_SECTORS SD_MAX_SECTORS
#define BLK_WRITE_FLOOR SD_WRITE_FLOOR
#define BLK_OK          SD_OK
#define blk_init_after_asm sd_init_after_asm
#define blk_is_ready       sd_is_ready
#define blk_dma_retired    sd_dma_retired

/* Retained shell/whiteboard diagnostics layout shared with nvme_c.h. */
struct nvme_diagnostics {
    int error;
    u32 qid, status, root_status, completion_cid, completion_sqid;
    u32 posted, completed;
};
extern volatile struct nvme_diagnostics nvme_diag;
#else
#include "nvme_c.h"
#define BLK_PAGE        NVME_PAGE
#define BLK_SECTOR      NVME_SECTOR
#define BLK_MAX_SECTORS NVME_MAX_SECTORS
#define BLK_WRITE_FLOOR NVME_WRITE_FLOOR
#define BLK_OK          NVME_OK
#define blk_init_after_asm nvme_init_after_asm
#define blk_is_ready       nvme_is_ready
#define blk_dma_retired    nvme_dma_retired
#endif
#endif
