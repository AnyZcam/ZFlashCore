/* Rev37 scan domain; NSC4/NSR4 layout remains the rev34 ABI. */
#ifndef ZFLASH_SCOUT_SPEC_ABI_H
#define ZFLASH_SCOUT_SPEC_ABI_H
#include <stdint.h>
#include <stddef.h>

#define SCOUT_TABLE_CRC32 UINT32_C(0) /* No table: block=index, page=0, row=index<<6. */
#define SCOUT_COUNT 1024u
#define SCOUT_LIMIT 4u
#define SCOUT_NONE UINT32_C(0xffffffff)
#define SCOUT_CONTROL_OFFSET 0x550u
#define SCOUT_NDR1_BYTES 0x5d0u
#define SCOUT_RECORDS_OFFSET 0x4000u
#define SCOUT_RECORD_STRIDE 0x1000u
#define SCOUT_DIAG_OFFSET 0x100u
#define SCOUT_DIAG_BYTES 0x550u
#define SCOUT_OBSERVATION_OFFSET 0x700u
#define SCOUT_OBSERVATION_BYTES 0x818u
#define SCOUT_CONTROL_MAGIC UINT32_C(0x3443534e) /* bytes NSC4 */
#define SCOUT_RECORD_MAGIC UINT32_C(0x3452534e)  /* bytes NSR4 */

enum scout_owner { SO_NONE, SO_ORDINARY, SO_RAW_SINGLE, SO_SCOUT };
enum scout_state { SS_IDLE, SS_ACTIVE, SS_READY, SS_CONTENT_STOP, SS_DONE, SS_STOP };
enum scout_stop { ST_NONE, ST_BUDGET, ST_TABLE_END, ST_NONFF, ST_ATTEMPT_ERROR,
                 ST_SESSION, ST_CONTEXT, ST_OWNERSHIP, ST_INTEGRITY };
enum scout_commit { RC_EMPTY, RC_IN_PROGRESS, RC_FINAL };
enum scout_outcome { RO_UNKNOWN, RO_FF_SUCCESS, RO_CONTENT_STOP, RO_ERROR_STOP };
enum scout_content { CONTENT_UNKNOWN, CONTENT_ALL_FF, CONTENT_NON_FF };
enum scout_hints { H_FTL_PREFIX=1, H_NISI_PREFIX=2, H_ARM64_MAGIC=4, H_MAIN_ZERO=8 };

/* All words little-endian u32; no native pointers, implicit bitfields or packing. */
struct scout_control {
    uint32_t magic, version, bytes, owner;                        /* 00..0c */
    uint32_t state, nonce, session_generation, clock_hz;          /* 10..1c */
    uint32_t init_generation, configure_generation;              /* 20..24 */
    uint32_t first_index, next_index, admitted, published;        /* 28..34 */
    uint32_t used_mask, stop_reason, active_slot, last_slot;       /* 38..44; mask bit n = first_index+n */
    uint32_t terminal_nd_reason, profile_install_slot;            /* 48..4c */
    uint32_t records_offset, record_stride, record_capacity;      /* 50..58 */
    uint32_t candidate_table_crc32, candidate_count, per_boot_limit; /* 5c..64 */
    uint32_t stop_generation, reserved_6c, seq;                   /* 68..70 */
    uint32_t reserved_74[3];                                     /* 74..7c */
};

struct scout_record_header {
    uint32_t magic, version, bytes, commit;                      /* 00..0c */
    uint32_t ordinal, candidate_index, row, nonce;                /* 10..1c */
    uint32_t session_generation, outcome, attempt_nd_result, content; /* 20..2c */
    uint32_t hint_bits, observation_present;                     /* 30..34 */
    uint32_t diag_offset, diag_image_bytes;                      /* 38..3c */
    uint32_t observation_offset, observation_bytes;              /* 40..44 */
    uint32_t scout_state_after, stop_reason_after;                /* 48..4c */
    uint32_t raw_r_attempted, raw_r_issued;                       /* 50..54 */
    uint32_t raw_c_attempted, raw_c_issued;                       /* 58..5c */
    uint32_t record_crc32, live_ndr1_bytes;                       /* 60..64 */
    uint32_t reserved_68[6];                                     /* 68..7c */
    uint8_t reserved_80[0x80];                                   /* 80..ff */
};

struct scout_record {
    struct scout_record_header header;
    uint8_t frozen_ndr1_prefix[SCOUT_DIAG_BYTES];                 /* 100..64f */
    uint8_t reserved_650[0xb0];                                 /* 650..6ff */
    uint8_t observation[SCOUT_OBSERVATION_BYTES];                /* 700..f17 */
    uint8_t reserved_f18[0xe8];                                 /* f18..fff */
};

_Static_assert(sizeof(struct scout_control)==0x80, "control ABI");
_Static_assert(offsetof(struct scout_control,seq)==0x70, "control sequence");
_Static_assert(offsetof(struct scout_control,candidate_table_crc32)==0x5c, "table CRC offset");
_Static_assert(sizeof(struct scout_record_header)==0x100, "record header ABI");
_Static_assert(offsetof(struct scout_record_header,commit)==0x0c, "commit word");
_Static_assert(offsetof(struct scout_record_header,record_crc32)==0x60, "CRC word");
_Static_assert(sizeof(struct scout_record)==0x1000, "record ABI");
_Static_assert(offsetof(struct scout_record,frozen_ndr1_prefix)==0x100, "prefix offset");
_Static_assert(offsetof(struct scout_record,observation)==0x700, "observation offset");
_Static_assert(SCOUT_RECORDS_OFFSET+SCOUT_LIMIT*SCOUT_RECORD_STRIDE==0x8000, "stage alias bound");
_Static_assert(SCOUT_CONTROL_OFFSET+sizeof(struct scout_control)==SCOUT_NDR1_BYTES, "NDR1 append");
_Static_assert(SCOUT_NDR1_BYTES<=0x800, "NDR1 reservation");
#endif
