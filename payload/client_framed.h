/* Control buffers are shared with the text frontend. DMA bodies never use them. */
#ifndef SAPP_CLIENT_FRAMED_H
#define SAPP_CLIENT_FRAMED_H
#include "sap1_registry.h"
#include <stdint.h>
struct sap1_buffers {
    union {
        uint8_t rx[SAP1_MAX_RX+1];
        struct { uint8_t epoch[SAP1_E_BYTES]; char line[SAP1_OPERAND_MAX+1]; };
    };
    union {
        uint8_t tx[SAP1_HDR_BYTES+SAP1_MAX_TX];
        struct { uint8_t prefix[SAP1_HDR_BYTES+SAP1_E_BYTES]; char output[SAP1_TEXT_MAX]; };
    };
};
#if PAYLOAD_SAP1
extern struct sap1_buffers client_buffers;
void sap1_init(void);
int sap1_service(void);
void sap1_poll(void);
void sap1_tick(unsigned us);
void sap1_retired(unsigned activity);
unsigned sap1_link(void);
unsigned sap1_request(void);
unsigned sap1_operation(void);
int sap1_upgrade(const char *line, unsigned crlf);
void sap1_text_fault(void);
void sap1_putc(char c);
void sap1_fault(void);
/* Worker adapters provide everything after E. Values remain owned by the worker
 * until FIN is staged. No transport code reads media or releases a DMA lease. */
struct sap1_stream {
    uint64_t bytes;
    uint32_t first, requested, native_job, nonce;
    uint8_t dir, format;
};
struct sap1_end {
    uint64_t bytes;
    uint32_t extent, errors, holes, crc;
    const uint8_t *sha;
    const char *name;
    uint8_t end;
};
#define SAP1_ASYNC 0xffu
unsigned sap1_execute(unsigned op, uint8_t *args, unsigned n);
const uint8_t *sap1_opmap(void);
int sap1_worker_active(void);
int sap1_worker_local(void);
void sap1_worker_detach(void);
void sap1_worker_step(void);
int sap1_worker_challenge(uint32_t *target);
void sap1_worker_confirm(uint32_t value);
int sap1_worker_stream(struct sap1_stream *desc);
void sap1_worker_end(struct sap1_end *end);
const uint8_t *sap1_identity(const char **model,const char **build);
void sap1_transport_pump(void);
#if PAYLOAD_DEV_EXTRACT
void sap1_dev_identity(int info,const char *echo);
#endif
#else
static inline unsigned sap1_link(void) { return 0; }
static inline unsigned sap1_request(void) { return 0; }
static inline unsigned sap1_operation(void) { return 0; }
static inline int sap1_upgrade(const char *s,unsigned crlf) { (void)s;(void)crlf;return 0; }
static inline void sap1_text_fault(void) {}
static inline void sap1_init(void) {}
static inline void sap1_retired(unsigned activity) { (void)activity; }
static inline void sap1_tick(unsigned us) {(void)us;}
static inline int sap1_service(void) {return 0;}
static inline void sap1_poll(void) {}
static inline void sap1_putc(char c) {(void)c;}
#endif
#endif
