/* SAP1 v1 numeric registry, shared by the device codec and host tooling.
 * Source of truth: spec/sap1-spec.md, section G, [FINAL] tables. All wire
 * integers are little-endian. Header layout is <2sBBHHII> (16 bytes). */
#ifndef SAP1_REGISTRY_H
#define SAP1_REGISTRY_H

#define SAP1_VERSION        1u
#define SAP1_MAGIC0         0x01u
#define SAP1_MAGIC1         0xf1u
#define SAP1_HDR_BYTES      16u   /* magic2 kind code id16 len16 pcrc32 hcrc32 */
#define SAP1_E_BYTES        12u   /* E = <IQ>: CDC generation u32, client nonce u64 */
#define SAP1_MAX_RX         303u  /* payload incl. E, host -> device */
#define SAP1_MAX_TX         1036u /* payload incl. E, device -> host */
#define SAP1_OPERAND_MAX    291u  /* operand bytes after E; byte 292 is local NUL */
#define SAP1_TEXT_MAX       1024u /* existing output slice carried after E */
#define SAP1_HELLO_BYTES    12u   /* <BBHQ> min, max, zero, nonce (no E) */
#define SAP1_FIN_COMMON     12u   /* after E: op u8, phase u8, rsv u16, detail i32, job u32 */
#define SAP1_STREAM_TAIL    32u   /* <BBHIQ4I> appended to a stream FIN */
#define SAP1_READY_DESC     16u   /* <BBBBIQ>; native adds <IIII> */
#define SAP1_READY_NATIVE   16u
#define SAP1_UPLOAD_MIN     256u  /* sizeof(struct patch_header) SAPLUGIN v6 */

/* Kinds (header byte 2). */
enum sap1_kind {
    SAP1_K_REQ = 0x01,  /* host -> device */
    SAP1_K_FIN = 0x80,  /* code = enum sap1_result */
    SAP1_K_TEXT = 0x81, /* code = 0 */
    SAP1_K_RESP = 0x82  /* code = enum sap1_resp */
};
enum sap1_resp {
    SAP1_R_STATE = 0x01, SAP1_R_CANCEL_REQUESTED = 0x02, SAP1_R_CHALLENGE = 0x03,
    SAP1_R_READY_STREAM = 0x04, SAP1_R_CONTROL_REJECT = 0x05
};
enum sap1_result {
    SAP1_OK = 0x00, SAP1_BAD_ARGS = 0x01, SAP1_UNSUPPORTED = 0x02, SAP1_BUSY = 0x03,
    SAP1_ENGINE_ERROR = 0x04, SAP1_CANCELLED = 0x05, SAP1_BAD_PAYLOAD_CRC = 0x06,
    SAP1_VERSION_E = 0x07, SAP1_STALE = 0x08, SAP1_UNAVAILABLE = 0x09
};

/* Operations (REQ code). Brackets in the spec denote optional suffixes. */
enum sap1_op {
    /* link */
    SAP1_OP_HELLO = 0x01, SAP1_OP_STATUS = 0x02, SAP1_OP_CANCEL = 0x03, SAP1_OP_CONFIRM = 0x04,
    /* both profiles */
    SAP1_OP_VER = 0x10, SAP1_OP_INFO = 0x11, SAP1_OP_PATCH_LIST = 0x12,
    SAP1_OP_PATCH_UPLOAD = 0x13, SAP1_OP_PATCH_CHECK = 0x14, SAP1_OP_PATCH_APPLY = 0x15,
    SAP1_OP_REVERT = 0x16, SAP1_OP_FLASH = 0x17, SAP1_OP_HISTORY = 0x18,
    /* dev */
    SAP1_OP_MEM_READ = 0x20, SAP1_OP_MEM_WRITE = 0x21, SAP1_OP_CARD_LIST = 0x22,
    SAP1_OP_CARD_READ = 0x23, SAP1_OP_CARD_PULL = 0x24, SAP1_OP_CARD_PUSH = 0x25,
    SAP1_OP_CARD_HASH = 0x26, SAP1_OP_SECTOR_DUMP = 0x27, SAP1_OP_POWEROFF = 0x28,
    SAP1_OP_CARD_ACTIVATE = 0x29,
    SAP1_OP_NOR_ID = 0x30, SAP1_OP_NOR_STAT = 0x31, SAP1_OP_NOR_READ = 0x32,
    SAP1_OP_NOR_HASH = 0x33, SAP1_OP_NOR_PULL = 0x34, SAP1_OP_NOR_DUMP = 0x35,
    SAP1_OP_NOR_SFDP = 0x36, SAP1_OP_NOR_PROGRAM = 0x37, SAP1_OP_NOR_ERASE = 0x38,
    SAP1_OP_NOR_WRITE_INLINE = 0x39, SAP1_OP_NOR_PUSH = 0x3a, SAP1_OP_NOR_WRITE_STREAM = 0x3b,
    SAP1_OP_NOR_PATCH_CHECK = 0x3c, SAP1_OP_NOR_PATCH_APPLY = 0x3d, SAP1_OP_NOR_REVERT = 0x3e,
    SAP1_OP_NF_INIT = 0x40, SAP1_OP_NF_CONFIGURE = 0x41, SAP1_OP_NAND_READ = 0x42,
    SAP1_OP_NAND_PIN = 0x43, SAP1_OP_NAND_UNPIN = 0x44, SAP1_OP_NAND_RAW = 0x45,
    SAP1_OP_NAND_SCAN = 0x46, SAP1_OP_NAND_SCOUT = 0x47, SAP1_OP_NAND_SCOUT_STATUS = 0x48,
    SAP1_OP_NAND_SCOUT_RECORD = 0x49, SAP1_OP_NAND_DUMP = 0x4a, SAP1_OP_NAND_PULL = 0x4b,
    SAP1_OP_NAND_VERIFY = 0x4c, SAP1_OP_NAND_STAGE = 0x4d, SAP1_OP_NAND_WRITE = 0x4e,
    SAP1_OP_NAND_ERASE = 0x4f,
    SAP1_OP_NAND_LSTAT = 0x50, SAP1_OP_NAND_LREAD = 0x51, SAP1_OP_NAND_LWRITE = 0x52,
    SAP1_OP_NAND_LDISCARD = 0x53, SAP1_OP_NAND_LPULL = 0x54, SAP1_OP_NAND_PATCH_CHECK = 0x55,
    SAP1_OP_NAND_PATCH_APPLY = 0x56,
    SAP1_OP_INP_INIT = 0x60, SAP1_OP_INP_ONCE = 0x61, SAP1_OP_INP_REGS = 0x62,
    SAP1_OP_NOC_REPLAY = 0x63
};
/* Legacy reboot trials accept an empty operand. The tagged poweroff form
 * is distinct in both directions and the CLI supplies the selector. */
#define SAP1_POWER_OFF 1u
/* HISTORY with no operands reports the journal; subop 1 discards it. */
#define SAP1_HISTORY_PURGE 1u
#define SAP1_OP_BITMAP_BYTES 32u /* HELLO: bit (op % 8) of byte (op / 8) */
/* FLASH with no operands retains its previous unavailable disposition.
 * VERIFY is followed by the UTF-8 root filename, without a terminator. */
#define SAP1_FLASH_VERIFY 1u
#define SAP1_FLASH_SCRATCH_EG 2u
#define SAP1_FLASH_SCRATCH_LI 3u
#define SAP1_FLASH_EG 4u
#define SAP1_FLASH_LI 5u
#define SAP1_FLASH_BOTH 6u
#define SAP1_FLASH_CHECK_EG 7u
#define SAP1_FLASH_CHECK_LI 8u
#define SAP1_FLASH_CHECK_BOTH 9u
#define SAP1_FLASH_FORCE_EG 10u
#define SAP1_FLASH_FORCE_LI 11u
#define SAP1_FLASH_FORCE_BOTH 12u
#define SAP1_FLASH_FLAG_FORCE 0x08u /* View 3 byte 3 bit 3: flash --force */
/* Per-invocation dev-write consent bypass flag (appended flags byte on 0x37..0x3b,
 * 0x4e, 0x4f, 0x53; NUL + flags byte after variable-length name on 0x52).
 * Never persisted device-side; never bypasses NOR danger/poisoned gating. */
#define SAP1_DEV_FLAG_NOCONFIRM 0x80u

/* STATUS views and EP0 selector (bmRequestType 0xc0, bRequest 0x53, wValue 1). */
enum sap1_view { SAP1_VIEW_SUMMARY = 0, SAP1_VIEW_HISTORY = 1, SAP1_VIEW_INFO = 2, SAP1_VIEW_FLASH = 3 };
#define SAP1_VIEW0_BYTES    48u
#define SAP1_VIEW1_BYTES    416u
#define SAP1_VIEW2_BYTES    200u
#define SAP1_VIEW3_BYTES    96u
enum sap1_flash_mode {
    SAP1_FLASH_MODE_NONE = 0, SAP1_FLASH_MODE_PARALLEL = 1, SAP1_FLASH_MODE_SEQUENTIAL = 2
};
enum sap1_flash_kind {
    SAP1_KIND_NONE = 0, SAP1_KIND_SCRATCH_EG = 1, SAP1_KIND_SCRATCH_LI = 2,
    SAP1_KIND_FILE_EG = 3, SAP1_KIND_FILE_LI = 4, SAP1_KIND_FILE_BOTH = 5,
    SAP1_KIND_PATCH_APPLY = 6, SAP1_KIND_PATCH_REVERT = 7, SAP1_KIND_PATCH_CHECK = 8
};
enum sap1_flash_phase {
    SAP1_PHASE_NONE = 0, SAP1_PHASE_ERASE = 1, SAP1_PHASE_SCAN = 2, SAP1_PHASE_BLANK = 3,
    SAP1_PHASE_PROGRAM = 4, SAP1_PHASE_COMPARE = 5, SAP1_PHASE_LWRITE = 6, SAP1_PHASE_LREAD = 7,
    SAP1_PHASE_METADATA = 8, SAP1_PHASE_PRECHECK = 9, SAP1_PHASE_WRITE = 10, SAP1_PHASE_VERIFY = 11
};
enum sap1_flash_leg_state {
    SAP1_LEG_IDLE = 0, SAP1_LEG_RUNNING = 1, SAP1_LEG_DONE = 2,
    SAP1_LEG_ERROR = 3, SAP1_LEG_CANCELLED = 4
};
#define SAP1_EP0_REQTYPE    0xc0u
#define SAP1_EP0_REQUEST    0x53u
#define SAP1_EP0_VALUE      1u

/* Summary byte 1. */
enum sap1_link {
    SAP1_LINK_TEXT = 0, SAP1_LINK_AWAIT_HELLO = 1, SAP1_LINK_OPEN = 2,
    SAP1_LINK_BODY_RX = 3, SAP1_LINK_BODY_TX = 4, SAP1_LINK_FAULT = 5
};
/* Summary byte 3 and FIN phase. */
enum sap1_activity {
    SAP1_ACT_IDLE = 0, SAP1_ACT_DISCOVERY, SAP1_ACT_MOUNT, SAP1_ACT_PLAN, SAP1_ACT_CONSENT,
    SAP1_ACT_RECHECK, SAP1_ACT_ARCHIVE_IO, SAP1_ACT_TARGET_IO, SAP1_ACT_VERIFY,
    SAP1_ACT_TRANSFER, SAP1_ACT_CLEANUP, SAP1_ACT_STOPPING
};
enum sap1_archive { SAP1_AR_UNKNOWN = 0, SAP1_AR_EMPTY, SAP1_AR_PRESENT, SAP1_AR_DEGRADED,
    SAP1_AR_LEGACY, SAP1_AR_ORPHAN };
enum sap1_phase { SAP1_PH_UNOBSERVED = 0, SAP1_PH_INTENT, SAP1_PH_PREPARED, SAP1_PH_ACTIVE,
    SAP1_PH_REVERTING, SAP1_PH_CLEANUP };
enum sap1_job_result { SAP1_JR_RUNNING = 0, SAP1_JR_SUCCESS, SAP1_JR_FAILED, SAP1_JR_CANCELLED,
    SAP1_JR_RECOVERY };
enum sap1_unit { SAP1_U_UNKNOWN = 0, SAP1_U_BYTES, SAP1_U_PAGES, SAP1_U_TXN, SAP1_U_STEPS };
enum sap1_mount { SAP1_MNT_UNKNOWN = 0, SAP1_MNT_MOUNTING, SAP1_MNT_READY, SAP1_MNT_NF_UNAVAILABLE,
    SAP1_MNT_FAILED, SAP1_MNT_INVALID, SAP1_MNT_DISABLED, SAP1_MNT_ARENA_UNAVAILABLE };
#define SAP1_FLAG_CANCEL    0x01u /* summary byte 23 bit 0 */
#define SAP1_FLAG_DETACHED  0x02u /* summary byte 23 bit 1 */

/* READY_STREAM. */
enum sap1_dir { SAP1_DIR_H2D = 1, SAP1_DIR_D2H = 2 };
enum sap1_format { SAP1_FMT_RAW = 1, SAP1_FMT_NDP2_PHYS = 2, SAP1_FMT_NDP2_LOGICAL = 3 };
#define SAP1_SF_LEN_EXACT          0x01u
#define SAP1_SF_PAGE_ERRORS_DATA   0x02u
#define SAP1_SF_NATIVE_FOOTER      0x04u
#define SAP1_RAW_FLAGS             SAP1_SF_LEN_EXACT
#define SAP1_RAW_REVISION          0u
#define SAP1_NATIVE_FLAGS          (SAP1_SF_PAGE_ERRORS_DATA | SAP1_SF_NATIVE_FOOTER)
#define SAP1_NATIVE_REVISION       2u
enum sap1_stream_end { SAP1_END_FULL = 1, SAP1_END_NATIVE_FOOTER = 2 };

/* Device-local FIN detail values used by the codec itself (no worker detail). */
#define SAP1_DETAIL_NONE           0
#define SAP1_DETAIL_UNPUBLISHED    (-1) /* worker went idle without publishing an outcome */

#endif
