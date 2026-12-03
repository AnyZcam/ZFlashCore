#ifndef SAPP_CLIENT_FLASH_TRIAL_H
#define SAPP_CLIENT_FLASH_TRIAL_H
#include "client_update.h"
#include "client_flash_seq.h"

enum { FLASH_SCRATCH_UNIT=885, FLASH_SCRATCH_LPN=5000 };
enum trial_phase { FT_DIRECTORY, FT_VERIFY_FILE, FT_PREIMAGE, FT_CONSENT, FT_RECHECK, FT_EXEC, FT_DONE };
struct flash_trial {
    struct update_plan package;
    struct flash_sequence seq;
    enum update_role role;
    enum trial_phase phase;
    uint32_t required_crc, stage_crc, recheck_crc, target_crc, pos;
};
int flash_trial_step(struct flash_trial *, const struct patch_reader *, uint8_t *stage, uint8_t *work, unsigned capacity);
#endif
