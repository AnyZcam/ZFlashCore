#ifndef ZFLASH_PROBE_MODEL_H
#define ZFLASH_PROBE_MODEL_H
#include <stdint.h>
void probe_model_reset(void);
void probe_model_abort(unsigned access, unsigned fnv);
void probe_model_mismatch(void);
unsigned probe_model_accesses(void);
unsigned probe_model_writes(void);
unsigned probe_model_nand_reads(void);
uint64_t probe_model_nand_address(unsigned index);
void probe_policy_tests(void);
struct probe_model_nf_access { uint32_t write, address, value; };
void probe_model_nf(unsigned ready_after, uint32_t pre300, uint32_t pre304);
void probe_model_nf_configure(void);
unsigned probe_model_nf_count(void);
struct probe_model_nf_access probe_model_nf_at(unsigned index);
extern void (*probe_model_nf_hook)(unsigned write, uint32_t address, uint32_t *value);
#endif
