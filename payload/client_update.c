#include "client_update.h"
#include "icache.h"
#include "perf.h"
#include <string.h>

enum { LABEL = 32, HEADER = 48, ENTRY = 32, TRAILER = 16 };
static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3];
}
static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0]<<8 | p[1]); }
static int filled(const uint8_t *p,unsigned n,uint8_t value) {
    for (unsigned i=0;i<n;++i) if (p[i]!=value) return 0;
    return 1;
}
/* CRC-16/XMODEM, initial 0, non-reflected, polynomial 0x1021. */
/* The size-optimized payload would otherwise call this twice per input byte. */
static inline __attribute__((always_inline)) uint16_t crc_byte(uint16_t crc,uint8_t byte) {
    unsigned x=(crc>>8)^byte;
    x^=x>>4;
    return (uint16_t)((crc<<8)^(x<<12)^(x<<5)^x);
}
/* Divide (word << 16) by x^16+x^12+x^5+1, MSB first. For the quotient q,
 * its high-word contribution is (I+A)q, A = >>4 ^ >>11 ^ >>16. Invert
 * with (I+A)(I+A^2)(I+A^4)(I+A^8); A^16 is zero for a 64-bit word.
 * The low 16 bits of q times the polynomial give the remainder. */
static inline __attribute__((always_inline)) uint16_t crc_word(uint16_t seed,uint64_t word) {
    uint64_t q=word ^ ((uint64_t)seed<<48);
    q^=(q>>4) ^ (q>>11) ^ (q>>16);
    q^=(q>>8) ^ (q>>22) ^ (q>>32);
    q^=(q>>16) ^ (q>>44);
    q^=q>>32;
    return (uint16_t)(q ^ (q<<5) ^ (q<<12));
}
/* Naturally aligned 64-bit reads from uncached DRAM, with scalar ends for
 * unaligned buffers and partial last words. Caller manages I-cache window. */
static uint16_t crc16_fast(uint16_t crc,const uint8_t *buf,unsigned n) {
    while (n && ((uintptr_t)buf & 7u)) {
        crc=crc_byte(crc,*buf++);
        --n;
    }
    while (n>=8) {
        uint64_t word;
        __builtin_memcpy(&word,__builtin_assume_aligned(buf,8),sizeof word);
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        word=__builtin_bswap64(word);
#endif
        crc=crc_word(crc,word);
        buf+=8; n-=8;
    }
    while (n--) crc=crc_byte(crc,*buf++);
    return crc;
}
uint16_t update_crc16(uint16_t crc,const uint8_t *p,unsigned n) {
    if (n<16) {
        while (n--) crc=crc_byte(crc,*p++);
        return crc;
    }
    uint64_t saved=icache_window_open();
    crc=crc16_fast(crc,p,n);
    icache_window_close(saved);
    return crc;
}
/* CRC is linear. Advance the XOR of the two incoming seeds through n zero
 * bytes, then XOR it with the new member CRC to recover the aggregate.
 * x^32768 mod 0x11021 = x, so each complete 4096 bytes costs one bit step. */
static uint16_t advance_zeros(uint16_t crc,unsigned n) {
    for (unsigned blocks=n/4096; blocks; --blocks)
        crc=(uint16_t)((crc<<1) ^ ((crc&0x8000u) ? 0x1021u : 0));
    n%=4096;
    while (n>=8) { crc=crc_word(crc,0); n-=8; }
    while (n--) crc=crc_byte(crc,0);
    return crc;
}
static void member_crcs(struct update_plan *p,const uint8_t *buf,unsigned n) {
    uint16_t member=p->member_crc;
    uint64_t saved=icache_window_open();
    uint16_t delta=advance_zeros(member^p->aggregate,n);
    member=crc16_fast(member,buf,n);
    icache_window_close(saved);
    p->member_crc=member; p->aggregate=member^delta;
}
static int alnum(uint8_t c) {
    return (c>='0' && c<='9') || (c>='a' && c<='z') || (c>='A' && c<='Z');
}
static unsigned member_role(const uint8_t *s,enum update_model model) {
    unsigned n=0;
    while (n<16 && s[n]) ++n;
    if (!filled(s+n,16-n,0)) return UPDATE_ROLES;
    const char *touch = model==UPDATE_ZR ? "_tps00_" : model==UPDATE_Z50II ? "_tpt01_" : "_tpj01_";
    if (n==15 && !memcmp(s,touch,7) && !memcmp(s+11,".bin",4)) {
        for (unsigned i=7;i<11;++i) if (s[i]<'0' || s[i]>'9') return UPDATE_ROLES;
        return UPDATE_TOUCH;
    }
    if (model==UPDATE_Z9 && n==15 && !memcmp(s,"_gst00_",7) && !memcmp(s+11,".bin",4)) {
        for (unsigned i=7;i<11;++i) if (s[i]<'0' || s[i]>'9') return UPDATE_ROLES;
        return UPDATE_GPS;
    }
    const char *plat = model==UPDATE_ZR ? "2210_" : model==UPDATE_Z8 ? "2070_" : model==UPDATE_ZF ? "2110_" : model==UPDATE_Z5II ? "2270_" : model==UPDATE_Z9 ? "1990_" : model==UPDATE_Z50II ? "2295_" : "2010_";
    if (n!=(model==UPDATE_ZR ? 15u : 16u) || memcmp(s+2,plat,5) ||
        memcmp(s+13,model==UPDATE_ZR ? ".b" : ".bi",n-13)) return UPDATE_ROLES;
    for (unsigned i=7;i<13;++i) if (!alnum(s[i])) return UPDATE_ROLES;
    if (!memcmp(s,"vr",2)) return UPDATE_VR;
    if (!memcmp(s,"li",2)) return UPDATE_LI;
    if (!memcmp(s,"ex",2)) return UPDATE_EX;
    if (!memcmp(s,"eg",2)) return UPDATE_EG;
    return UPDATE_ROLES;
}
static uint64_t aligned(uint64_t n,enum update_model model) {
    return model==UPDATE_ZR ? (n+15u)&~UINT64_C(15) : n;
}
enum update_result update_plan_open(struct update_plan *p,const struct patch_reader *file,enum update_model model) {
    uint8_t header[HEADER+ENTRY*UPDATE_ROLES];
    memset(p,0,sizeof *p);
    if ((model!=UPDATE_ZR && model!=UPDATE_Z8 && model!=UPDATE_Z6III && model!=UPDATE_ZF && model!=UPDATE_Z5II && model!=UPDATE_Z9 && model!=UPDATE_Z50II) || file->size<HEADER+ENTRY+TRAILER || file->size>UINT32_MAX)
        return UPDATE_DIRECTORY;
    if (file->read(file->context,0,header,LABEL)) return UPDATE_IO;
    if (!filled(header,LABEL,' ')) {
        p->origin=(model==UPDATE_ZR || model==UPDATE_Z6III || model==UPDATE_ZF || model==UPDATE_Z5II || model==UPDATE_Z50II) ? 0x260 : 0x20;
        if (file->size<p->origin+HEADER+ENTRY+TRAILER) return UPDATE_DIRECTORY;
        if (file->read(file->context,p->origin,header,LABEL)) return UPDATE_IO;
        if (!filled(header,LABEL,' ')) return UPDATE_DIRECTORY;
    }
    p->body_bytes=(uint32_t)file->size-p->origin;
    if (file->read(file->context,p->origin+LABEL,header+LABEL,HEADER-LABEL)) return UPDATE_IO;
    unsigned max_roles=model==UPDATE_Z9 ? UPDATE_ROLES : UPDATE_GPS;
    unsigned count=be32(header+32), dir=be32(header+36);
    if (!count || count>max_roles || dir!=HEADER+count*ENTRY ||
        dir>p->body_bytes-TRAILER || !filled(header+40,8,0)) return UPDATE_DIRECTORY;
    if (file->read(file->context,p->origin+HEADER,header+HEADER,count*ENTRY)) return UPDATE_IO;
    for (unsigned i=0;i<count;++i) {
        const uint8_t *e=header+HEADER+i*ENTRY;
        unsigned role=member_role(e,model);
        if (role>=UPDATE_ROLES || p->member[role].name[0]) return UPDATE_COMPONENT;
        uint32_t off=be32(e+16), bytes=be32(e+20);
        if (bytes<=2 || off>p->body_bytes-TRAILER || bytes>p->body_bytes-TRAILER-off ||
            !filled(e+24,8,0)) return UPDATE_DIRECTORY;
        struct update_member *m=&p->member[role];
        memcpy(m->name,e,16); m->offset=off; m->bytes=bytes-2;
        /* Consume the file sequentially even if directory rows are shuffled. */
        unsigned at=i;
        while (at && p->member[p->order[at-1]].offset>off) {
            p->order[at]=p->order[at-1]; --at;
        }
        p->order[at]=(uint8_t)role;
    }
    uint64_t end=dir;
    for (unsigned i=0;i<count;++i) {
        const struct update_member *m=&p->member[p->order[i]];
        if (m->offset!=aligned(end,model)) return UPDATE_DIRECTORY;
        end=(uint64_t)m->offset+m->bytes+2;
    }
    if (aligned(end,model)!=p->body_bytes-TRAILER) return UPDATE_DIRECTORY;
    p->count=(uint8_t)count; p->position=dir;
    p->aggregate=update_crc16(0,header,dir);
    return UPDATE_MORE;
}
enum update_result update_plan_step(struct update_plan *p,const struct patch_reader *file,uint8_t *buf,unsigned cap) {
    if (!p->count || cap<TRAILER) return UPDATE_DIRECTORY;
    if (p->position==p->body_bytes) return UPDATE_DONE;
    struct update_member *m=p->index<p->count ? &p->member[p->order[p->index]] : NULL;
    uint32_t start=m ? m->offset : p->body_bytes-TRAILER;
    int gap=p->position<start;
    int member_tail=m && p->position==start+m->bytes;
    uint32_t n;
    if (gap) n=start-p->position;
    else if (!m) n=TRAILER;
    else if (member_tail) n=2;
    else n=start+m->bytes-p->position;
    if (n>cap) n=cap;
    if (file->read(file->context,(uint64_t)p->origin+p->position,buf,n)) return UPDATE_IO;
    if (gap) {
        if (!filled(buf,n,0)) return UPDATE_PADDING;
    } else if (!m) {
        if (!filled(buf+2,TRAILER-2,0)) return UPDATE_PADDING;
        if (be16(buf)!=p->aggregate) return UPDATE_AGGREGATE_CRC;
        p->position+=TRAILER;
        return UPDATE_DONE;
    } else if (member_tail) {
        m->crc=be16(buf);
        if (m->crc!=p->member_crc) return UPDATE_MEMBER_CRC;
        ++p->index; p->member_crc=0;
    } else {
        uint32_t begin=verify_start();
        member_crcs(p,buf,n);
        verify_elapsed(PF_CRC,begin,0);
        p->position+=n;
        return UPDATE_MORE;
    }
    p->aggregate=update_crc16(p->aggregate,buf,n); p->position+=n;
    return UPDATE_MORE;
}
