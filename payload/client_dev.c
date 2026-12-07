/* Decode typed operands before entering any worker. Text-free developer builds
 * use exactly the same validation and execution paths as dual-mode builds. */
#include "client_dev.h"

#if PAYLOAD_SAP1 && PAYLOAD_DEV_EXTRACT
#include "shell.h"
#include "nor.h"

static uint32_t le32(const uint8_t *p) {
    return p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}

unsigned sap1_dev_execute(unsigned op,uint8_t *p,unsigned n) {
    struct dev_request r={.op=op};
    unsigned words=0;
    int name=0;
    switch (op) {
    case SAP1_OP_POWEROFF:
        if (!n) return SAP1_UNAVAILABLE;
        if (n!=1 || p[0]!=SAP1_POWER_OFF) return SAP1_BAD_ARGS;
#if SAPP_ZR_POWEROFF
        n=0;
        break;
#else
        return SAP1_UNAVAILABLE;
#endif
    case SAP1_OP_MEM_READ:
        if (n!=8u && n!=12u) return SAP1_BAD_ARGS;
        r.lba=le32(p) | ((uint64_t)le32(p+4)<<32);
        r.word[0]=n==12u ? le32(p+8) : 0x100u;
        n=0; break;
    case SAP1_OP_MEM_WRITE:
        if (n!=12u) return SAP1_BAD_ARGS;
        r.lba=le32(p) | ((uint64_t)le32(p+4)<<32);
        r.word[0]=le32(p+8);
        n=0; break;
    case SAP1_OP_CARD_LIST:
        break;
    case SAP1_OP_CARD_PULL: case SAP1_OP_CARD_HASH: case SAP1_OP_CARD_READ: case SAP1_OP_CARD_ACTIVATE:
        name=1; break;
    case SAP1_OP_CARD_PUSH:
        words=1; name=1; break;
    case SAP1_OP_SECTOR_DUMP:
        if (n!=8) return SAP1_BAD_ARGS;
        r.lba=le32(p) | ((uint64_t)le32(p+4)<<32); n=0; break;
#ifndef PAYLOAD_NO_NOR
    case SAP1_OP_NOR_ID: case SAP1_OP_NOR_STAT: break;
    case SAP1_OP_NOR_READ: case SAP1_OP_NOR_PULL: case SAP1_OP_NOR_HASH:
        words=2; break;
    case SAP1_OP_NOR_DUMP:
        if (!n || *p>1) return SAP1_BAD_ARGS;
        words=*p++ ? 2 : 0; --n; name=1; r.word[1]=NOR_BOUND; break;
#ifdef PAYLOAD_NOR_RW265
    case SAP1_OP_NOR_SFDP:
        if (n!=1 || *p>2) return SAP1_BAD_ARGS;
        r.word[0]=*p; n=0; break;
#endif
#ifndef PAYLOAD_NOR_READONLY
    case SAP1_OP_NOR_PROGRAM: {
        if (n<9u) return SAP1_BAD_ARGS;
        uint32_t off=le32(p), len=le32(p+4);
        unsigned has_hash=p[8];
        if (has_hash>1u || !len || len>NOR_SHELL_DATA_MAX || ((off|len)&3u)) return SAP1_BAD_ARGS;
        unsigned hdr=has_hash ? 13u : 9u;
        if (n==hdr+len) {
            if (!has_hash) return SAP1_BAD_ARGS;
        } else if (!has_hash && n==hdr+len+1u && p[hdr+len]==SAP1_DEV_FLAG_NOCONFIRM) {
            r.flags=SAP1_DEV_FLAG_NOCONFIRM;
        } else return SAP1_BAD_ARGS;
        r.word[0]=off; r.word[1]=len; r.word[2]=has_hash ? le32(p+9) : 0u; r.data=p+hdr;
        n=0; break;
    }
    case SAP1_OP_NOR_ERASE:
        if (n==8u) {
            r.word[0]=le32(p); r.word[1]=le32(p+4);
        } else if (n==9u && p[8]==SAP1_DEV_FLAG_NOCONFIRM && le32(p+4)==0u) {
            r.word[0]=le32(p); r.flags=SAP1_DEV_FLAG_NOCONFIRM;
        } else return SAP1_BAD_ARGS;
        n=0; break;
    case SAP1_OP_NOR_WRITE_INLINE: {
        if (n<12u) return SAP1_BAD_ARGS;
        uint32_t off=le32(p), len=le32(p+4), crc=le32(p+8);
        if (!len || len>NOR_SHELL_DATA_MAX || ((off|len)&3u)) return SAP1_BAD_ARGS;
        if (n==12u+len) {
            r.word[2]=crc;
        } else if (n==13u+len && p[12u+len]==SAP1_DEV_FLAG_NOCONFIRM && crc==0u) {
            r.flags=SAP1_DEV_FLAG_NOCONFIRM;
        } else return SAP1_BAD_ARGS;
        r.word[0]=off; r.word[1]=len; r.data=p+12;
        n=0; break;
    }
    case SAP1_OP_NOR_PUSH: case SAP1_OP_NOR_WRITE_STREAM:
        if (n==16u) {
            r.word[2]=le32(p+8);
        } else if (n==17u && p[16]==SAP1_DEV_FLAG_NOCONFIRM && le32(p+8)==0u) {
            r.flags=SAP1_DEV_FLAG_NOCONFIRM;
        } else return SAP1_BAD_ARGS;
        r.word[0]=le32(p); r.word[1]=le32(p+4); r.word[3]=le32(p+12);
        n=0; break;
#endif
#ifdef PAYLOAD_SAPPATCH
    case SAP1_OP_NOR_PATCH_CHECK:
#ifdef PAYLOAD_MILESTONE_N
    case SAP1_OP_NAND_PATCH_CHECK:
#endif
        if (!n || *p>1) return SAP1_BAD_ARGS;
        r.word[0]=*p++; --n; name=1; break;
    case SAP1_OP_NOR_PATCH_APPLY:
#ifdef PAYLOAD_MILESTONE_N
    case SAP1_OP_NAND_PATCH_APPLY:
#endif
        name=1; break;
    case SAP1_OP_NOR_REVERT: break;
#endif
#endif
#ifndef PAYLOAD_NO_NAND
    case SAP1_OP_NF_INIT: case SAP1_OP_NF_CONFIGURE: case SAP1_OP_NAND_UNPIN:
    case SAP1_OP_NAND_SCOUT_STATUS: case SAP1_OP_NAND_VERIFY: case SAP1_OP_NAND_LSTAT:
        break;
    case SAP1_OP_NAND_PIN: case SAP1_OP_NAND_LREAD: case SAP1_OP_NAND_SCOUT_RECORD:
        words=1; break;
    case SAP1_OP_NAND_READ: case SAP1_OP_NAND_LPULL:
        words=2; break;
    case SAP1_OP_NAND_SCOUT: case SAP1_OP_NAND_RAW: case SAP1_OP_NAND_SCAN:
    case SAP1_OP_NAND_PULL:
        if (n<4 || !(r.nonce=le32(p))) return SAP1_BAD_ARGS;
        p+=4; n-=4;
        if (op==SAP1_OP_NAND_SCOUT) { words=1; break; }
        if (op==SAP1_OP_NAND_SCAN) {
            if (n!=1 || *p>1) return SAP1_BAD_ARGS;
            r.word[0]=*p; n=0; break;
        }
        if (op==SAP1_OP_NAND_RAW) break;
        /* A physical pull and a card dump use identical inclusive ranges. */
        __attribute__((fallthrough));
    case SAP1_OP_NAND_DUMP:
        if (n) words=4;
        else { r.word[2]=1023; r.word[3]=63; }
        break;
    case SAP1_OP_NAND_STAGE: name=1; break;
#endif
#if defined(PAYLOAD_MILESTONE_C) && !defined(PAYLOAD_MILESTONE_N)
    case SAP1_OP_INP_INIT: case SAP1_OP_INP_ONCE: case SAP1_OP_INP_REGS: break;
#ifdef PAYLOAD_MODEL_ZR
    case SAP1_OP_NOC_REPLAY: break;
#endif
#endif
    default: return SAP1_UNSUPPORTED;
    }
    if (n<4*words) return SAP1_BAD_ARGS;
    for (unsigned i=0;i<words;++i) r.word[i]=le32(p+4*i);
    p+=4*words; n-=4*words;
    if (name) {
        if (!n || n>127) return SAP1_BAD_ARGS;
        for (unsigned i=0;i<n;++i) if (!p[i]) return SAP1_BAD_ARGS;
        r.name=(const char *)p; /* The frame decoder supplied the trailing NUL. */
    } else if (n) return SAP1_BAD_ARGS;
    return shell_dev_start(&r);
}
#endif
