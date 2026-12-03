#ifndef ZFLASH_NAND_PRIVATE_H
#define ZFLASH_NAND_PRIVATE_H
#include "nand.h"
#include "ff.h"
#ifdef PAYLOAD_MILESTONE_N
#include "nand_history.h"
#include "patch_job.h"
#endif
/* Type-2 spare tags identify private pages even after logical discard. */
static inline int nand_private_record(const uint8_t *meta) {
#ifdef PAYLOAD_MILESTONE_N
    uint32_t lpn = (uint32_t)meta[4] | (uint32_t)meta[5] << 8 |
                   (uint32_t)meta[6] << 16 | (uint32_t)meta[7] << 24;
    return meta[0] == 0xff && meta[1] == 2 && history_lpn(lpn);
#else
    (void)meta;
    return 0;
#endif
}
/* All new state lives in the explicitly reserved arena, never old BSS. */
struct nand_private {
    uint32_t clock_last,ticks,started,page_start,generation,profile_cursor,request_cursor;
    uint32_t last_stage,last_value,last_address,last_op,submit,seed,clock_still;
    uint32_t job_state,mode,first,total,next,group,group_count,batch_count,batch_pos;
    uint32_t group_first,report_row,code,open_mask,io_active,allow_writes;
    uint32_t crc[3],hash[3],bytes[3],hash_file,hash_left,hash_begin;
    uint32_t nonce,job_serial,frame_serial,lease_serial,lease_live,lease_generation;
    uint32_t wire_pos,wire_count,header_sent,footer_sent,pull_done,card_done,failed;
    uint32_t profile_target;
    uint32_t owner,scout_running,scout_reply,scout_slot,scout_nonce,scout_index;
    uint32_t expected[3],end_state,finish_phase,close_file,age,progress,progress_tick,io_usb,wait_steps;
    FIL file[3];
    char text[512];
    uint32_t page_errors,verifiable,unmapped_pages;
};
#define ns (*(struct nand_private *)(void *)(nand_arena+0x2800))
#define nd nand_diag
#define sc (nd.scout)
#define NAND_REPORT_JOB 1u
_Static_assert(SCOUT_RECORDS_OFFSET==0x4000 && SCOUT_RECORDS_OFFSET+SCOUT_LIMIT*SCOUT_RECORD_STRIDE<=0xc000,"scout aliases only ordinary main staging");
#define nd_shadow (nand_arena+0x1000)
#define nd_main (nand_arena+0x4000)
#define nd_meta (nand_arena+0xc000)
#define nd_observation (nand_arena+0xc600)
_Static_assert(64*24==0x600 && 0xc600+NAND_SPAN<=0xd000,"NAND observation excludes sink staging");
#define nd_hash (nand_arena+0xd000)
/* 64 binary status records per group; page-aligned for the direct card write. */
#define nd_rec ((struct nand_record *)(void *)(nand_arena+0xe000))
_Static_assert(sizeof(struct nand_diagnostics)<=0x800,"NAND diagnostic region");
_Static_assert(sizeof(struct nand_private)<=0x1800,"NAND private region");
unsigned nand_watch(unsigned service);
uint32_t nand_io_clock(void);
unsigned nand_context(void);
unsigned nand_preflight(void);
#endif
