#ifndef SAPP_CLIENT_CARD_H
#define SAPP_CLIENT_CARD_H
#include "client_protocol.h"
#include "client_framed.h"
#include "usb/cdc.h"
#include "ff.h"
struct card_rx_chunk {
    const uint8_t *data;
    unsigned length, copied;
    int lent;
    struct cdc_rx_lease lease;
};
int client_card_active(void);
int client_card_writing(void);
int client_card_raw_owned(void);
void client_card_cancel(void);
void client_card_tick(unsigned us);
void client_card_step(void);
void client_card_list(void);
void client_card_upload(const char *name,uint32_t size,const uint8_t sha[32]);
void client_card_verify_package(const char *name);
/* Unified fast receive primitive shared by SAP1_OP_PATCH_UPLOAD and card push. */
int client_card_rx_acquire(FIL *file,uint8_t *stage,unsigned *used,unsigned left,
                           struct card_rx_chunk *out);
FRESULT client_card_rx_write(FIL *file,const struct card_rx_chunk *chunk,UINT *written);
/* The foreground worker opens one reader at a time. Reset after each open,
 * including a reopen of the same FIL object for a new verification. */
void client_card_read_reset(void);
int client_card_file_io(void);
uint8_t *client_card_scan_buffer(uint64_t offset,unsigned *capacity);
int client_card_read_at(void *file,uint64_t offset,void *dst,unsigned bytes);
#if PAYLOAD_SAP1
int client_card_stream(struct sap1_stream *desc);
void client_card_stream_end(struct sap1_end *end);
FRESULT client_card_activate(const char *name);
#if !PAYLOAD_DEV_EXTRACT
void client_card_raw_list(void);
void client_card_read_file(const char *name);
void client_card_pull(const char *name);
void client_card_push(const char *name,uint32_t size);
void client_card_hash(const char *name);
#endif
#endif
FRESULT client_card_path(const char *name,char path[CLIENT_NAME_MAX+4],int patch_only);
#endif
