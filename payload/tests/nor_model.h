#ifndef TEST_NOR_MODEL_H
#define TEST_NOR_MODEL_H
#include "nor.h"
#ifndef MODEL_FLASH_UNITS
#define MODEL_FLASH_UNITS 24
#endif
#define MODEL_FLASH_BYTES (MODEL_FLASH_UNITS*NOR_UNIT)
struct nor_trace { char op; uint32_t address, value; };
extern struct nor_trace nor_trace[10000];
extern unsigned nor_trace_count, nor_trace_enabled;
extern uint8_t nor_flash[MODEL_FLASH_BYTES];
extern unsigned model_geometry, model_epoch, model_connected;
extern unsigned model_pauses, model_cancel_after, model_cmd_busy, model_program_busy, model_wip;
extern unsigned model_mutations, model_array_reads, model_array_writes, model_reg_writes;
extern unsigned model_full_read_pattern;
#ifdef PAYLOAD_NOR_RW265
extern enum nor_probe_framing model_framing;
extern uint32_t model_sfdp[512], model_vcr0, model_jedec;
#endif
extern uint32_t model_fail_command, model_fail_address;
extern unsigned model_fail_occurrence, model_fail_seen;
extern int model_fail_write, model_stall_program, model_stall_wip, model_error70, model_bad_program, model_bad_erase;
extern void (*model_pause_hook)(void);
extern unsigned (*model_epoch_hook)(void);
extern int (*model_connected_hook)(void);
void nor_model_reset(void);
void nor_model_export(const char *path);
#endif
