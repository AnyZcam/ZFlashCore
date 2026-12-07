#ifndef SAPP_PATCH_JOB_H
#define SAPP_PATCH_JOB_H
#include <stdint.h>
enum patch_mode { PATCH_INSTALL, PATCH_CHECK_RANGES, PATCH_CHECK_FULL, PATCH_STATUS };
/* A unified request takes its target from the file. Developer aliases may
 * constrain that target to the named device. */
enum patch_scope { PATCH_SINGLE_NOR, PATCH_SINGLE_NAND, PATCH_BUNDLE, PATCH_BUNDLE_NOR, PATCH_BUNDLE_NAND };
void patch_job_start(const char *path, enum patch_scope scope, unsigned check, unsigned revert,
                     unsigned skip_lf);
void patch_job_start_named(const char *name,unsigned check,unsigned skip_lf);
unsigned patch_job_step(char *output, unsigned capacity);
unsigned patch_job_active(void);
unsigned patch_job_read_only(void);
unsigned patch_job_waiting(void);
int patch_job_challenge(uint32_t *value);
void patch_job_confirm_value(uint32_t value);
unsigned patch_job_confirmed(void);
void patch_job_progress(void);
void patch_job_scan_progress(void);
int patch_job_observe_line(const char *line);
void patch_control_point(void);
void patch_job_query(unsigned revert,unsigned metadata);
unsigned patch_job_start_history(void);
unsigned patch_job_start_history_purge(void);
void flash_job_query(void);
#if PAYLOAD_FLASH_SCRATCH_TRIAL
unsigned patch_job_start_flash(const char *name,unsigned li,uint32_t target_crc,unsigned skip_lf);
#endif
#if PAYLOAD_FLASH_FILE
unsigned patch_job_start_flash_file(unsigned which,const char *name,const char *name2,unsigned force,unsigned skip_lf);
unsigned patch_job_check_flash_file(unsigned which,const char *name,const char *name2);
#endif
void patch_job_discover(void);
int patch_history_occupied(void);
void patch_job_cancel(void);
void patch_job_tick(unsigned us);
#endif
