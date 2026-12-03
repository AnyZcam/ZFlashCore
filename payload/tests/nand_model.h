#ifndef ZFLASH_NAND_MODEL_H
#define ZFLASH_NAND_MODEL_H
#include <stdint.h>
struct nand_model_state {
    unsigned enabled,accesses,writes,commands,profile_writes,read_polls,admit_polls;
    unsigned fail_at,session_at,context_at,busy,admission_busy,never,stale,dma_bytes;
    unsigned guard_before,guard_after,all_ff,weak,completion,status_before,latency_us;
    unsigned context_bad,read_limit,rows_first[8],row_last,clock_frozen,bytes_written;
    unsigned lease_fault,fail_row,fail_row_enabled,access_us;
    unsigned data_ff,meta_ff,zero_crc;
    unsigned override_stage,override_value,fresh_c2,quiet_phase;
    unsigned ownership_at,clock_jump_at,content_kind,content_offset,guard_byte_plus_one;
    uint64_t virtual_us;
    void (*row_source)(uint32_t row); /* Select synthetic media from the actual ROW store. */
    void (*page_hook)(uint32_t row); /* Synthetic per-page completion schedule. */
    void (*mutate_hook)(unsigned erase,uint32_t row,const uint8_t *data); /* Full-domain RAM write hook. */
    const uint8_t *observation; /* Fixture-supplied DMA bytes, never target code. */
    uint8_t *media;
    unsigned media_block,media_ff_ecc;
    unsigned mutating,mutate_accesses,mutate_fail_at,mutate_busy,mutate_never,mutate_admission;
    unsigned mutate_completion,programs,erases,cleaned,mutate_trace_count;
    struct { uint32_t operation,address,value; } mutate_trace[128];
    uint8_t clean_bytes[2072];
};
extern struct nand_model_state nm;
void nand_model_begin(void);
void nand_model_end(void);
uint8_t nand_model_byte(uint32_t row,unsigned offset);
#endif
