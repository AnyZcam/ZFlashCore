#ifndef Z6III_NAND_H
#define Z6III_NAND_H
#include <stddef.h>
#include <stdint.h>
#include "scout_abi.h"
#include "model_profile.h"
#if defined(PAYLOAD_MILESTONE_N) && defined(PAYLOAD_MODEL_Z8)
#define NAND_BUILD_ID "rev43 usb-shell Z8-milestone-N 2026-11-13"
#elif defined(PAYLOAD_MILESTONE_N) && defined(PAYLOAD_MODEL_Z6III)
#define NAND_BUILD_ID "rev43 usb-shell Z6III-milestone-N 2026-11-13"
#elif defined(PAYLOAD_MILESTONE_N) && defined(PAYLOAD_MODEL_ZF)
#define NAND_BUILD_ID "rev43 usb-shell Zf-milestone-N 2026-12-05"
#elif defined(PAYLOAD_MILESTONE_N) && defined(PAYLOAD_MODEL_Z5II)
#define NAND_BUILD_ID "rev43 usb-shell Z5II-milestone-N 2026-12-05"
#elif defined(PAYLOAD_MILESTONE_N) && defined(PAYLOAD_MODEL_Z9)
#define NAND_BUILD_ID "rev43 usb-shell Z9-milestone-N 2026-12-06"
#elif defined(PAYLOAD_MILESTONE_N) && defined(PAYLOAD_MODEL_Z50II)
#define NAND_BUILD_ID "rev43 usb-shell Z50II-milestone-N 2026-12-06"
#elif defined(PAYLOAD_MILESTONE_N)
#define NAND_BUILD_ID "rev43 usb-shell ZR-milestone-N 2026-11-13"
#else
#define NAND_BUILD_ID "rev43 usb-shell nor-stream 2026-11-11"
#endif
/* Milestone N retains the high NF arena on both models: the stock adapter
 * accepts CPU 0x840250040 -> NF 0x80250040 and rejects the low 0x800... band.
 * All CPU-only shadow, metadata, hash, text and write staging retain the same
 * bounded layout; physical reachability is not static proof. */
#define NAND_BASE UINT64_C(0x840250000)
#define NAND_END UINT64_C(0x840260000)
#define NAND_CPU (NAND_BASE+0x40)
#define NAND_DMA 0x80250040u
#define NAND_SPAN 0x818u
#define NAND_PAGES 131072u
#define NAND_MANAGED_PAGES 65536u
#define NAND_TRACE 32u
/* Pure status interpretation follows pE B3: bit1 alone is not an error. */
enum { NR_BUSY, NR_COMPLETE, NR_ERROR, NR_ECC, NR_INVALID };
/* Installed interpretation, not a boolean. CONFIGURED is the B..F baseline. */
enum { NPRO_CONFIGURED, NPRO_ORDINARY, NPRO_RAW24, NPRO_COUNT };
enum { ND_OK, ND_BUSY, ND_CONFIG, ND_RANGE, ND_LADDER, ND_POISON,
       ND_CONTEXT, ND_SESSION, ND_FAULT, ND_PREFLIGHT, ND_ONES, ND_TIMEOUT,
       ND_CLOCK, ND_COMMAND, ND_ECC, ND_FRESHNESS, ND_GUARD, ND_EXTENT,
       ND_ORDER, ND_IO, ND_SHORT, ND_HASH, ND_LEASE, ND_SYNTAX };
enum { NP_VALID=1, NP_WEAK=2, NP_GUARD=4, NP_OBSERVED=8, NP_FRESH_LEGACY=8, NP_ALL_FF=16, NP_EQUAL_NEIGHBOR=32,
       NP_ADMIT_WAIT=64, NP_UNMAPPED=128 };
#define NP_REASON_SHIFT 8u
#define NP_REASON_MASK 0xff00u
/* Rev40 ordinary error reason occupies flag bits8..15; sizes are unchanged.
 * Rev39 ordinary bit0x08 means the complete A5/C3 observation tuple was measured.
 * It does not assert a BUSY edge or full DMA overwrite; A5 may be data.
 * NP_FRESH_LEGACY is used only by the retained legacy RAW_SINGLE diagnostic.
 * NDP1 semantics are bound to the build and FLAGS header record. */
/* NDR1 measurement fields; NDP1 record sizes stay unchanged. */
enum { NM_BEFORE=1, NM_AFTER=2, NM_CRC=4, NM_DATA_FF=8, NM_META_FF=16,
       NM_EXTENT=32, NM_PRE=64, NM_STATUS=128, NM_ADMIT=256,
       NM_TRANSITION=512, NM_META=1024, NM_PREFILL=2048 };
#define NM_RAM (NM_BEFORE|NM_AFTER|NM_CRC|NM_DATA_FF|NM_META_FF|NM_EXTENT|NM_META)
#define NAND_OBSERVATION (NAND_BASE+0xc600)
struct nand_page { uint32_t row,status,flags,crc,ticks,admit_polls,complete_polls,changed; };
/* Dump/pull status record, schema NAND44: 16 bytes, little-endian, one per page
 * in physical order. crc is CRC-32 of the 2072 emitted bytes (main2048 then
 * meta24), or 0 when OBSERVED is clear and the bytes are A5 placeholders.
 * flags: VALID|GUARD|OBSERVED|ADMIT_WAIT, ND reason in bits 8..15. polls is the
 * completion-poll count, saturated. WEAK/ALL_FF are host-derived, not stored. */
struct nand_record { uint32_t row,status,crc;uint16_t flags,polls; };
_Static_assert(sizeof(struct nand_record)==16,"NAND44 record size");
struct nand_sample { uint32_t serial,stage,address,value,operation; };
struct nand_qual { struct nand_page page; uint8_t meta[24]; uint32_t before,after,first,last; };
struct nand_diagnostics {
    uint32_t magic,bytes,poison,reason,stage,generation,qualification,profile;
    uint32_t active,quarantined,sink_quarantined,reads,issued,attempts,trace_count,pre_status,admission;
    uint32_t canary_before,canary_after,changed_first,changed_last,prefill,retired;
    uint32_t fault_address,fault_operation,fault_value,clock_hz,elapsed;
    uint32_t first,count,acquired,emitted,verified,sink,error,file_bytes[3];
    uint32_t crc[3],hash[3],job,nonce,frames,stale_leases,host_roundtrips;
    uint32_t source_ticks,poll_ticks,crc_ticks,card_ticks,hash_ticks,usb_ticks;
    uint32_t latches[8];
    uint64_t esr,far,elr;
    struct nand_page page;
    struct nand_qual qual[3];
    struct nand_sample trace[NAND_TRACE];
    /* Appended: old offsets preserved. Zero without the corresponding measured
     * bit is unknown. Observation bytes are RAM evidence, never DMA retirement. */
    uint32_t measured,data_all_ff,meta_all_ff,first_status,prior_status,transitions,status_samples,fresh_seen;
    uint32_t discovery_used,candidate_valid,candidate_row,pinned,target,qualification_reads;
    /* RAW24 experiment identity and durable store evidence; never a page record.
     * nonce is host-assigned to the cold-boot trial, not a hardware boot UUID.
     * Store masks distinguish attempted/returned stores (fault outcome unknown).
     * raw_measured: bit0=42c, bits1/2=pre-C quiet/status, bits3/4=pre-R quiet/status. */
    uint32_t raw_attempt,raw_nonce,raw_row,raw_init_generation,raw_config_generation,raw_clock_start;
    uint32_t raw_c[4],raw_r[6],raw_c_attempted,raw_c_issued,raw_r_attempted,raw_r_issued;
    uint32_t raw_check,raw_measured,raw_quiet[2],raw_pre[2];
    uint8_t build_hash[32]; /* SHA256 of deterministic build inputs, not self-hash. */
    struct scout_control scout;
};
_Static_assert(offsetof(struct nand_diagnostics,scout)==SCOUT_CONTROL_OFFSET,"old NDR1 prefix");
_Static_assert(sizeof(struct nand_diagnostics)==SCOUT_NDR1_BYTES,"NDR1 scout append");
/* Match the definition/link reservation in every TU. With -mstrict-align an
 * unqualified byte-array extern makes volatile u32 fields byte accesses and
 * cannot supply the NSC4/NSR4 single-word publication contract. */
extern uint8_t nand_arena[65536] __attribute__((aligned(4096)));
#define nand_diag (*(volatile struct nand_diagnostics *)(void *)(nand_arena+0x2000))
void nand_cold_init(void);
unsigned nand_status(uint32_t status);
unsigned nand_read_once(uint64_t block,uint64_t page,unsigned idle);
unsigned nand_raw_once(uint32_t nonce,unsigned idle);
unsigned nand_pin(uint64_t block,unsigned idle);
unsigned nand_unpin(unsigned idle);
unsigned nand_admit_dump(uint32_t first,uint32_t count,unsigned idle);
uint32_t nand_capture(uint32_t row,uint8_t *main,uint8_t *meta,uint32_t *chain,struct nand_record *record);
uint32_t nand_frame_crc(uint32_t frame,const void *record,uint32_t data_crc);
void nand_session_lost(void);
unsigned nand_scout_owned(void);
void nand_scout_monitor(void);
void nand_fail(unsigned reason);
void nand_finish_read(void);
uint8_t *nand_data(void);
unsigned nand_command(char *arguments,unsigned idle,unsigned filesystem_ready);
unsigned nand_step(char *output,unsigned capacity);
unsigned nand_active(void);
unsigned nand_storage_writes_allowed(void);
unsigned nand_storage_blocked(void);
void nand_cancel_job(void);
void nand_usb_account(uint32_t begin);
unsigned nand_lpull_start(uint32_t first,uint32_t count);
#ifdef USB_HOST_TEST
void nand_test_clock_step(void);
void nand_test_lease_step(void);
#endif
#endif
