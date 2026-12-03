#ifndef ZFLASH_NAND_FTL_H
#define ZFLASH_NAND_FTL_H
#include "nand.h"
#include "nand_write.h"

/* Logical page size in the managed FTL domain (main payload, excluding 24B meta). */
#define NAND_FTL_LPAGE_BYTES 2048u
#define NAND_FTL_ARENA_OFFSET 0x4000u
#define NAND_FTL_ARENA_LIMIT  0x8000u

/* Logical observers use the same mount, lookup and private-range admission as text. */
unsigned nand_ftl_observe(unsigned opcode,uint32_t first,uint32_t last,unsigned idle);
unsigned nand_ftl_result(void);
unsigned nand_ftl_command(char *args, unsigned idle, unsigned filesystem_ready, unsigned skip_lf);
unsigned nand_ftl_step(char *output, unsigned capacity);
unsigned nand_ftl_active(void);
unsigned nand_ftl_is_mounted(void);
void nand_ftl_cancel(void);
void nand_ftl_invalidate(void);
void nand_ftl_media_changed(unsigned cause);
void nand_ftl_tick(unsigned us);

unsigned nand_session_admit(uint32_t generation);
unsigned nand_hex8(const char *s, uint32_t *value);
unsigned shell_nand_load_logical(const char *name, void *image);
void nand_ftl_lpull_info(uint32_t out[3]);
uint32_t nand_ftl_lpull_page(uint32_t lpn, uint8_t *main_dst, uint32_t *main_crc, struct nand_record *rec);

#ifdef PAYLOAD_MILESTONE_N
int nand_ftl_local_reader(void);
int nand_ftl_deadline_expired(void);
void nand_ftl_boot_mount(unsigned arena_error);
unsigned nand_check_read_admit(void);
unsigned nand_ftl_patch_open(uint32_t pages);
unsigned nand_ftl_patch_page(uint32_t lpn,uint8_t *dst,unsigned *mapped);
int nand_history_mount(void *);
int nand_history_read(void *, uint32_t lpn, uint8_t *dst, unsigned *mapped);
int nand_history_write(void *, uint32_t lpn, const uint8_t *src);
int nand_history_write_batch(void *, uint32_t lpn, const uint8_t *src, unsigned flush);
int nand_nisi_write(uint32_t lpn,uint32_t pages,const uint8_t *data);
int nand_nisi_write_batch(uint32_t lpn,uint32_t pages,const uint8_t *data,unsigned flush);
uint64_t nand_history_sequence(void);
uint32_t nand_history_mapped(void);
#endif
#endif
