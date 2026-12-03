#ifndef ZFLASH_NAND_WRITE_H
#define ZFLASH_NAND_WRITE_H
#include "nand_private.h"
/* Unused tail of the existing private reservation. No new DMA/BSS region. */
#define NW_STATE_OFFSET 0x3630u
#define NW_IMAGE_OFFSET 0x37e0u
#define nw_image (nand_arena+NW_IMAGE_OFFSET)
struct nand_write_result {
    int32_t submit,completion,gate_clear;
    uint32_t status,status_valid,admission,admit_polls,complete_polls,launched;
};
struct nand_write_state {
    uint32_t state,ready,generation,age,erase,block,page,hash,crc,target,staged_crc;
    uint32_t code,read_code,read_status,read_crc,skip_lf,length,bad;
    struct nand_write_result result;
    char name[128],line[9];
    uint8_t no_confirm;
};
#define nw (*(struct nand_write_state *)(void *)(nand_arena+NW_STATE_OFFSET))
_Static_assert(0x2800+sizeof(struct nand_private)<=NW_STATE_OFFSET,"NAND private overlap");
_Static_assert(NW_STATE_OFFSET+sizeof(struct nand_write_state)<=NW_IMAGE_OFFSET,"write state overlap");
_Static_assert(NW_IMAGE_OFFSET+NAND_SPAN<=0x4000 && !(NW_IMAGE_OFFSET&7),"staged image overlap/alignment");
/* Codes 0/-6/-7 are stock low-driver outcomes; -8 is a scalar probe fault,
 * -4 an invalid port argument/state. Completion/gate_clear=1 means not attempted;
 * ERASE gate_clear=0 is not applicable (no gate on that path). */
void nand_array_mutate(unsigned erase,uint32_t row,const uint8_t *image,struct nand_write_result *result);
unsigned nand_stage_file(const char *name,unsigned idle,unsigned filesystem_ready);
unsigned nand_write_command(char *args,unsigned idle,unsigned filesystem_ready,unsigned skip_lf);
unsigned nand_write_step(char *output,unsigned capacity);
unsigned nand_write_active(void);
void nand_write_cancel(void);
void nand_write_tick(unsigned us);
unsigned shell_nand_load(const char *name,void *image);
#ifdef USB_HOST_TEST
void nand_test_mutate(unsigned active);
void nand_test_clean(const void *p,unsigned size);
#endif
#endif
