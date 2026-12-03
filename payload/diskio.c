/* Based on fatResearch/recommended/diskio_glue.c. FatFs owns partition
 * translation; all block LBAs are absolute. One drive, 512-byte sectors. */
#include "ff.h"
#include "diskio.h"
#include "nvme_c.h"
#include <string.h>
#ifdef USB_SHELL
#include "shell.h"
#ifndef PAYLOAD_NO_NAND
#include "nand.h"
#endif
#endif
static BYTE bounce[NVME_PAGE] __attribute__((aligned(NVME_PAGE)));
static int drive_ready;
DSTATUS disk_initialize(BYTE pdrv) {
    if (pdrv) return STA_NOINIT;
    drive_ready = nvme_is_ready() && blk_sector_count() <= UINT32_MAX;
    return drive_ready ? 0 : STA_NOINIT;
}
DSTATUS disk_status(BYTE pdrv) {
#if defined(USB_SHELL) && !defined(PAYLOAD_NO_NAND)
    if (nand_storage_blocked()) return STA_NOINIT;
#endif
    return (!pdrv && drive_ready && nvme_is_ready()) ? 0 : STA_NOINIT;
}
static DRESULT xfer(int write, BYTE *buf, LBA_t sector, UINT count) {
#if FF_FS_READONLY
    (void)write;
#endif
    u64 lba = sector, total = blk_sector_count();
    if (!buf || !count || lba >= total || count > total - lba ||
        (uintptr_t)buf > UINTPTR_MAX - (u64)count * NVME_SECTOR) return RES_PARERR;
#if !FF_FS_READONLY
    if (write && lba < NVME_WRITE_FLOOR) return RES_WRPRT;
#ifdef USB_SHELL
    if (write && !shell_storage_writes_allowed()) return RES_WRPRT;
#endif
#endif
    while (count) {
        UINT n = count > NVME_MAX_SECTORS ? NVME_MAX_SECTORS : count;
        int r;
        if ((uintptr_t)buf & (NVME_PAGE - 1u)) {
            if (n > 8) n = 8;
#if !FF_FS_READONLY
            if (write) { memcpy(bounce, buf, n * NVME_SECTOR); r = blk_write(lba, n, bounce); }
            else
#endif
            { r = blk_read(lba, n, bounce); if (!r) memcpy(buf, bounce, n * NVME_SECTOR); }
        } else {
#if FF_FS_READONLY
            r = blk_read(lba, n, buf);
#else
            r = write ? blk_write(lba, n, buf) : blk_read(lba, n, buf);
#endif
        }
        if (r) return RES_ERROR;
        buf += n * NVME_SECTOR; lba += n; count -= n;
    }
    return RES_OK;
}
DRESULT disk_read(BYTE pdrv, BYTE *buf, LBA_t sector, UINT count) {
    return disk_status(pdrv) ? RES_NOTRDY : xfer(0, buf, sector, count);
}
#if !FF_FS_READONLY
DRESULT disk_write(BYTE pdrv, const BYTE *buf, LBA_t sector, UINT count) {
    return disk_status(pdrv) ? RES_NOTRDY : xfer(1, (BYTE *)buf, sector, count);
}
#endif
DRESULT disk_ioctl(BYTE pdrv, BYTE cmd, void *buf) {
    if (disk_status(pdrv)) return RES_NOTRDY;
#if FF_FS_READONLY
    if (cmd == CTRL_SYNC) return RES_OK;
#else
#ifdef USB_SHELL
    if (cmd == CTRL_SYNC && !shell_storage_writes_allowed()) return RES_WRPRT;
#endif
    if (cmd == CTRL_SYNC) return blk_sync() ? RES_ERROR : RES_OK;
#endif
    if (!buf) return RES_PARERR;
    switch (cmd) {
    case GET_SECTOR_COUNT: {
        LBA_t n = (LBA_t)blk_sector_count(); memcpy(buf, &n, sizeof n); return RES_OK;
    }
    case GET_SECTOR_SIZE: {
        WORD n = NVME_SECTOR; memcpy(buf, &n, sizeof n); return RES_OK;
    }
    case GET_BLOCK_SIZE: {
        DWORD n = 1; memcpy(buf, &n, sizeof n); return RES_OK;
    }
    default: return RES_PARERR;
    }
}
