#ifndef SAPP_WHITEBOARD_H
#define SAPP_WHITEBOARD_H
#include "model_profile.h"
#include "patch_bundle.h"
#include "client_protocol.h"

struct info_common {
    uint8_t version, known, stale, card, nf, nf_reason, boot_mount, boot_reason;
    char fw[13], serial[9];
    uint8_t mount, mount_reason;
};
#if PAYLOAD_DEV_EXTRACT
struct info_dev {
    uint64_t sampled_ms, sectors, fs_bytes, fs_free;
    uint32_t known, strap;
    int32_t fs_result;
    char card_model[40], card_serial[20], card_fw[8];
    uint8_t battery_reason, fs_type, nor_poison, crc_hw, probe, nvme, usb_speed, reserved;
};
#endif
struct patch_whiteboard {
    uint64_t root_generation, applied_generation, applied_utc;
    uint32_t job_serial, done, total, step_done, step_total;
    int32_t error;
    struct { uint32_t region, unit; } last_verified, in_flight;
    uint32_t model, firmware, file_version, root_version;
    uint8_t operation, activity, archive, durable_phase;
    uint8_t result, member_count, verified_copies, durable_direction;
    uint8_t transaction[16], forward_sha256[32];
    struct { uint32_t region, units; } member[PATCH_MAX_MEMBERS];
    char name[CLIENT_NAME_MAX + 1];
};
#if PAYLOAD_FLASH_FILE || defined(PAYLOAD_MILESTONE_N)
#define SAPP_WB_LEGS 1
#else
#define SAPP_WB_LEGS 0
#endif
#if SAPP_WB_LEGS
struct flash_leg_progress {
    uint32_t units_done, units_total, unit, step_done, step_total;
    uint32_t attempt, failures;
    int32_t result, media_error;
    uint8_t phase, state, touched, reserved;
};
#endif
/* Append-only build-identity record baked at compile time and published at boot.
 * View 4 wire encoding matches this 112-byte little-endian layout verbatim. */
enum {
    SAPP_BUILD_FLAG_DIRTY        = 1u << 0,
    SAPP_BUILD_FLAG_GIT_VALID    = 1u << 1,
    SAPP_BUILD_FLAG_INPUTS_VALID = 1u << 2,
    SAPP_BUILD_FLAG_DEV_EXTRACT  = 1u << 3,
    SAPP_BUILD_FLAG_TEXT_SHELL   = 1u << 4,
    SAPP_BUILD_FLAG_WCID         = 1u << 5,
    SAPP_BUILD_FLAG_RELEASE      = 1u << 6
};
enum {
    SAPP_PROFILE_OTHER = 0,
    SAPP_PROFILE_N     = 1,
    SAPP_PROFILE_C2    = 2,
    SAPP_PROFILE_SHELL = 3
};
struct build_identity {
    uint8_t schema;             /*   0: 1 */
    uint8_t flags;              /*   1: SAPP_BUILD_FLAG_* */
    uint8_t profile;            /*   2: SAPP_PROFILE_* */
    uint8_t reserved0;          /*   3: 0 */
    uint32_t reserved1;         /*   4..7: 0 */
    uint64_t utc_epoch;         /*   8..15: UTC Unix timestamp (seconds) */
    uint8_t git_sha1[20];       /*  16..35: raw 20-byte git commit SHA-1 */
    uint8_t inputs_sha256[32];  /*  36..67: raw 32-byte inputs SHA-256 */
    char utc_iso[24];           /*  68..91: NUL-terminated "YYYY-MM-DDTHH:MM:SSZ" */
    char model[16];             /*  92..107: NUL-terminated model string */
    uint32_t reserved2;         /* 108..111: 0 */
};
extern const struct build_identity sapp_build_identity;
struct published_whiteboard {
    struct patch_whiteboard job;
    uint32_t current_gen, origin_gen;
    uint16_t origin_req;
    uint8_t link, latches;
    uint32_t page_errors;
    struct info_common info;
#if PAYLOAD_DEV_EXTRACT
    struct info_dev dev;
#endif
#if PAYLOAD_FLASH_SCRATCH_TRIAL || SAPP_WB_LEGS
    /* Append-only flash/leg RAM tail. All existing SAP1 and EP0 view offsets are fixed. */
    struct { uint32_t unit, attempt, failures, verified; uint8_t kind, phase, touched; } flash;
#endif
#if SAPP_WB_LEGS
    /* Appended per-leg progress tail for dual-leg `flash both` and patch apply/revert. */
    struct {
        uint8_t active, mode;
        uint16_t reserved;
        struct flash_leg_progress li, eg;
    } flash_legs;
#endif
    /* Appended build-identity tail published once at boot (View 4, 112 B). */
    struct build_identity build;
};

enum wb_mount { WB_UNKNOWN, WB_MOUNTING, WB_READY, WB_NF_UNAVAILABLE, WB_FAILED, WB_INVALID, WB_DISABLED, WB_ARENA_UNAVAILABLE };
enum wb_activity { WB_IDLE, WB_DISCOVERY, WB_ATTACH, WB_PLAN, WB_CONSENT, WB_RECHECK, WB_ARCHIVING, WB_TARGET, WB_VERIFY, WB_TRANSFER, WB_CLEANUP, WB_STOPPING };
enum wb_archive { WB_UNSEEN, WB_EMPTY, WB_PRESENT, WB_DEGRADED, WB_LEGACY, WB_ORPHAN };
enum wb_result { WB_RUNNING, WB_SUCCESS, WB_ERROR, WB_CANCELLED, WB_RECOVERY };
enum { WB_CANCEL=16, WB_DETACHED=32 };
/* SAP1/EP0 observer API. Zero means invalid selector or insufficient space. */
const struct published_whiteboard *whiteboard_get(void);
unsigned whiteboard_encode(unsigned view, void *out, unsigned capacity);
static inline unsigned whiteboard_ep0(unsigned configured,unsigned type,unsigned request,unsigned value,unsigned view,unsigned length,void *out) {
    static const uint16_t sizes[]={48,416,200,96,112};
    if (!configured || type!=0xc0 || request!=0x53 || value!=1 || view>=5 || sizes[view]!=length) return 0;
    return whiteboard_encode(view,out,length);
}
int whiteboard_cancel(uint32_t job_serial);
void whiteboard_transport(uint32_t generation, unsigned link, unsigned held, unsigned quarantine);
void whiteboard_bind(uint32_t generation, uint16_t request);
void whiteboard_init(void);
void whiteboard_mount(unsigned state, unsigned reason, int boot);
int whiteboard_mount_unavailable(void);
void whiteboard_nor_changed(void);
void whiteboard_begin(unsigned opcode, uint32_t generation);
void whiteboard_end(unsigned result, int error);
int whiteboard_cancelled(void);
/* A scratch trial can stop between two physical operations inside a single
 * logical write. Other callers retain their existing cancellation policy. */
static inline int whiteboard_flash_cancelled(void) {
#if PAYLOAD_FLASH_SCRATCH_TRIAL || SAPP_WB_LEGS
    uint8_t k = whiteboard_get()->flash.kind;
    return k >= 1u && k <= 5u && whiteboard_cancelled();
#else
    return 0;
#endif
}
/* Writer access is for the single, non-yielding publication turn. */
struct published_whiteboard *whiteboard_writer(void);
#if SAPP_WB_LEGS
/* Optional lock-free refresh hook invoked by whiteboard_encode() for views 0/3. */
void whiteboard_set_flash_hook(void (*fn)(void));
#endif
void client_boot_identity(int filesystem_result);
#endif
