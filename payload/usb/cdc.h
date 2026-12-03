#ifndef ZFLASH_CDC_H
#define ZFLASH_CDC_H
#include "../model_profile.h"
#include <stdint.h>
#include <stddef.h>
/* Nonblocking, single-owner API. No FatFs or shell callback from USB. */
int cdc_service(void);
size_t cdc_write(const void *data, size_t length);
int cdc_read(uint8_t *byte);
unsigned cdc_connected(void);
/* Session opens after any legal line-state status commit or first bulk data;
 * DTR edges still discard prior session queues, but DTR-low does not gate I/O. */
unsigned cdc_generation(void);
#define CDC_STREAM_CHUNK 16384u
/* Two DMA buffers per direction in the existing arena's unused upper64KiB.
 * Reserve/commit belongs to the shell; service/completion never calls it. */
uint8_t *cdc_tx_reserve(void);
void cdc_tx_commit(unsigned length);
int cdc_tx_idle(void);
#if SAPP_ZR_POWEROFF
/* A fresh generation cancels an undelivered poweroff FIN. */
extern unsigned cdc_poweroff_fin_bytes;
#endif
unsigned cdc_rx_pending(void);
void cdc_rx_begin(unsigned length);
void cdc_rx_end(void);
unsigned cdc_read_block(void *bytes, unsigned length);
/* A full completed OUT slot remains unavailable to USB until explicitly
 * retired by its CPU/storage consumer. Reset does not retire an NVMe reader. */
struct cdc_rx_lease {
    const uint8_t *data;
    unsigned length, slot, generation, token;
};
int cdc_rx_lend(struct cdc_rx_lease *lease);
int cdc_rx_release(const struct cdc_rx_lease *lease, unsigned dma_retired);
unsigned cdc_rx_blocked(void);
struct cdc_lease_diagnostics {
    uint32_t loans, releases, stale, quarantines, held_mask, quarantine_mask;
};
extern struct cdc_lease_diagnostics cdc_lease_diag;
struct cdc_stream_diagnostics {
    uint32_t tx_bytes, rx_bytes, tx_starts, rx_starts;
    uint32_t tx_waits, rx_full, tx_high, rx_high;
};
extern struct cdc_stream_diagnostics cdc_stream_diag;
#endif
