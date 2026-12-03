#ifndef ZFLASH_NAND_SCAN_H
#define ZFLASH_NAND_SCAN_H
#include "nand_private.h"
/* Private owner/job values; NSC4 and its four NSR4 slots are untouched. */
#define NAND_SCAN_OWNER 4u
#define NAND_SCAN_JOB 17u
struct nand_scan_state {
    uint32_t nonce,started,phase,block,ff,content,err,offset,code,install;
    uint32_t main_mode,cls_raw,nonzero,signatures,stop;
};
/* Mutually exclusive with ordinary qualification's retained first page. */
#define sweep (*(struct nand_scan_state *)(void *)nd_shadow)
_Static_assert(sizeof(struct nand_scan_state)<=4096,"scan private reservation");
unsigned nand_scan_start(uint32_t nonce,unsigned idle);
unsigned nand_scan_step(char *output,unsigned capacity);
unsigned nand_scan_page(uint32_t row,uint32_t nonce,unsigned install);
#endif
