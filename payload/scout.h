#ifndef ZFLASH_SCOUT_H
#define ZFLASH_SCOUT_H
#include "nand_private.h"
enum { SQ_NONE,SQ_NEW,SQ_REPLAY,SQ_RECORD,SQ_STATUS,SQ_REFUSED,SQ_BUSY };
static inline struct scout_record *scout_slot(unsigned slot) {
    return (struct scout_record *)(void *)(nand_arena+SCOUT_RECORDS_OFFSET+slot*SCOUT_RECORD_STRIDE);
}
void scout_cold_init(void);
void scout_claim_owner(unsigned owner);
void scout_session_lost(void);
void scout_close(unsigned stop,unsigned reason);
unsigned scout_guard(unsigned *stop);
void scout_profile_attempt(void);
unsigned scout_record_valid(unsigned slot);
uint32_t scout_record_crc(const struct scout_record *record);
unsigned scout_request(uint32_t nonce,unsigned index,unsigned idle);
unsigned scout_query(unsigned disposition,unsigned slot,unsigned idle);
unsigned scout_command(char **args,unsigned count,unsigned idle);
unsigned scout_refused(unsigned code);
unsigned scout_report(char *output,unsigned capacity,unsigned line);
unsigned nand_scout_run(uint32_t row,uint32_t nonce,unsigned first);
#endif
