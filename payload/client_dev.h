#ifndef SAPP_CLIENT_DEV_H
#define SAPP_CLIENT_DEV_H

#include "model_profile.h"
#include "client_framed.h"

#if PAYLOAD_SAP1 && PAYLOAD_DEV_EXTRACT
struct dev_request {
    unsigned op;
    uint32_t word[4], nonce;
    uint64_t lba;
    const char *name;
    const uint8_t *data;
    uint8_t flags;
};
unsigned nand_observe_request(const struct dev_request *request,unsigned idle,unsigned fs);
int nand_stream_description(unsigned op,struct sap1_stream *description);
void nand_stream_result(struct sap1_end *end);
unsigned nand_job_result(unsigned op);
void nand_job_progress(unsigned op);
unsigned sap1_dev_execute(unsigned op, uint8_t *args, unsigned size);
unsigned shell_dev_start(const struct dev_request *request);
int shell_dev_active(void);
int shell_dev_local(void);
void shell_dev_step(void);
void shell_dev_detach(void);
int shell_dev_stream(struct sap1_stream *description);
void shell_dev_end(struct sap1_end *end);
#endif
#endif
