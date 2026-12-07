/* SAP1 admission and workers. Product policy and card publication have one executor. */
#include "client_framed.h"
#include "build_version.h"
#include "client_dev.h"
#include "client_dispatch.h"
#include "client_card.h"
#include "whiteboard.h"
#include "patch_job.h"
#include "shell.h"
#include "sappatch.h"
#include "usb/cdc.h"
#ifdef PAYLOAD_MILESTONE_N
#include "nand.h"
#endif
#include <string.h>

const uint8_t *sap1_identity(const char **model,const char **build) {
    *model=PAYLOAD_MODEL_NAME;
#if SAPP_ZR_POWEROFF
    *build="ZR shutdown-v1 / " NAND_BUILD_ID " [" SAPP_BUILD_TAG "]";
#elif defined(NAND_BUILD_ID)
    *build=NAND_BUILD_ID " [" SAPP_BUILD_TAG "]";
#else
    *build="client-1 [" SAPP_BUILD_TAG "]";
#endif
    return sapp_wire_policy+8;
}
/* The packager verifies these same capability bytes in the loadable image. */
const uint8_t sapp_framed_ops[32] __attribute__((used,section(".client_caps")))={
    [0]=0x1e, [2]=0xff, [3]=0x01,
#if PAYLOAD_DEV_EXTRACT
    [4]=0xff, [5]=0x03,
#else
    [4]=0x7c, [5]=0x02,
#endif
#if PAYLOAD_DEV_EXTRACT
#ifndef PAYLOAD_NO_NOR
    [6]=0x3fu
#ifdef PAYLOAD_NOR_RW265
        | 0x40u
#endif
#ifndef PAYLOAD_NOR_READONLY
        | 0x80u
#endif
    ,
#if !defined(PAYLOAD_NOR_READONLY) || defined(PAYLOAD_SAPPATCH)
    [7]=0u
#ifndef PAYLOAD_NOR_READONLY
        | 0x0fu
#endif
#ifdef PAYLOAD_SAPPATCH
        | 0x70u
#endif
    ,
#endif
#endif
#ifndef PAYLOAD_NO_NAND
    [8]=0xff, [9]=0x3f,
#if defined(PAYLOAD_SAPPATCH) && defined(PAYLOAD_MILESTONE_N)
    [10]=0x73,
#else
    [10]=0x13,
#endif
#endif
#if defined(PAYLOAD_MILESTONE_C) && !defined(PAYLOAD_MILESTONE_N)
#ifdef PAYLOAD_MODEL_ZR
    [12]=0x0f,
#else
    [12]=0x07,
#endif
#endif
#endif
};
const uint8_t *sap1_opmap(void) { return sapp_framed_ops; }
unsigned sap1_execute(unsigned op,uint8_t *p,unsigned n) {
#if PAYLOAD_DEV_EXTRACT
    if (op>=SAP1_OP_MEM_READ) return sap1_dev_execute(op,p,n);
#else
    if (op==SAP1_OP_CARD_LIST || op==SAP1_OP_CARD_READ || op==SAP1_OP_CARD_PULL ||
        op==SAP1_OP_CARD_PUSH || op==SAP1_OP_CARD_HASH || op==SAP1_OP_CARD_ACTIVATE) {
        int card_ready = whiteboard_get()->info.card==4;
        if (op==SAP1_OP_CARD_LIST) {
            if (n) return SAP1_BAD_ARGS;
            if (!card_ready) { shell_out("ERR card\r\n"); return SAP1_UNAVAILABLE; }
            if (client_card_active() || patch_job_active()) return SAP1_BUSY;
            client_card_raw_list();
            return SAP1_ASYNC;
        }
        unsigned off = op==SAP1_OP_CARD_PUSH ? 4u : 0u;
        if (n<=off || n-off>CLIENT_NAME_MAX) return SAP1_BAD_ARGS;
        for (unsigned i=off; i<n; ++i) if (!p[i]) return SAP1_BAD_ARGS;
        const char *name = (const char *)p + off;
        if (!client_package_basename(name)) return SAP1_BAD_ARGS;
        uint32_t size = 0;
        if (op==SAP1_OP_CARD_PUSH) {
            size = (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24);
            if (size > SHELL_XFER_MAX) return SAP1_BAD_ARGS;
            if (cdc_rx_blocked()) return SAP1_UNAVAILABLE;
            if (cdc_rx_pending()) { sap1_fault(); return SAP1_BAD_ARGS; }
        }
        if (!card_ready) { shell_out("ERR card\r\n"); return SAP1_UNAVAILABLE; }
        if (client_card_active() || patch_job_active()) return SAP1_BUSY;
        if (op==SAP1_OP_CARD_ACTIVATE) {
            whiteboard_begin(SAP1_OP_CARD_ACTIVATE, cdc_generation());
            FRESULT fr = client_card_activate(name);
            whiteboard_end(fr==FR_OK ? WB_SUCCESS : WB_ERROR, (int)fr);
            return SAP1_ASYNC;
        }
        if (op==SAP1_OP_CARD_READ) client_card_read_file(name);
        else if (op==SAP1_OP_CARD_PULL) client_card_pull(name);
        else if (op==SAP1_OP_CARD_PUSH) client_card_push(name, size);
        else client_card_hash(name);
        return SAP1_ASYNC;
    }
#endif
    struct client_request r={0};
    unsigned size=0;
    unsigned prefix=op==SAP1_OP_PATCH_UPLOAD ? 36 : 0;
    char echo[9];
#if PAYLOAD_FLASH_FILE
    char name1[CLIENT_NAME_MAX+1];
#endif
    if (op==SAP1_OP_VER) {
        if (n && n!=4) return SAP1_BAD_ARGS;
        if (n) {
            for(unsigned i=0;i<8;++i) echo[i]="0123456789abcdef"[(p[3-i/2]>>((1-i%2)*4))&15];
            echo[8]=0; r.name=echo;
        }
        r.op=CLIENT_VER;
    } else if (op==SAP1_OP_FLASH && n) {
        prefix=1;
        if (p[0]==SAP1_FLASH_VERIFY) r.mode=CLIENT_CHECK;
#if PAYLOAD_FLASH_SCRATCH_TRIAL
        else if ((p[0]==SAP1_FLASH_SCRATCH_EG || p[0]==SAP1_FLASH_SCRATCH_LI) && n>5) {
            prefix=5;
            r.mode=p[0]==SAP1_FLASH_SCRATCH_EG ? CLIENT_SCRATCH_EG : CLIENT_SCRATCH_LI;
            r.target_crc=(uint32_t)p[1] | ((uint32_t)p[2]<<8) | ((uint32_t)p[3]<<16) | ((uint32_t)p[4]<<24);
        }
#endif
#if PAYLOAD_FLASH_FILE
        else if (p[0]==SAP1_FLASH_EG || p[0]==SAP1_FLASH_LI ||
                 p[0]==SAP1_FLASH_CHECK_EG || p[0]==SAP1_FLASH_CHECK_LI ||
                 p[0]==SAP1_FLASH_FORCE_EG || p[0]==SAP1_FLASH_FORCE_LI) {
            r.mode=p[0]==SAP1_FLASH_EG ? CLIENT_FILE_EG
                 : p[0]==SAP1_FLASH_LI ? CLIENT_FILE_LI
                 : p[0]==SAP1_FLASH_CHECK_EG ? CLIENT_CHECK_EG
                 : p[0]==SAP1_FLASH_CHECK_LI ? CLIENT_CHECK_LI
                 : p[0]==SAP1_FLASH_FORCE_EG ? CLIENT_FORCE_EG : CLIENT_FORCE_LI;
        } else if (p[0]==SAP1_FLASH_BOTH || p[0]==SAP1_FLASH_CHECK_BOTH ||
                   p[0]==SAP1_FLASH_FORCE_BOTH) {
            if (n<=2 || !p[1] || 2u+p[1]>=n || n-(2u+p[1])>CLIENT_NAME_MAX) return SAP1_BAD_ARGS;
            for (unsigned i=2;i<n;++i) if (!p[i]) return SAP1_BAD_ARGS;
            memcpy(name1,p+2,p[1]); name1[p[1]]=0;
            r.mode=p[0]==SAP1_FLASH_BOTH ? CLIENT_FILE_BOTH
                 : p[0]==SAP1_FLASH_CHECK_BOTH ? CLIENT_CHECK_BOTH : CLIENT_FORCE_BOTH;
            r.name=name1;
            r.name2=(char *)p+2+p[1];
            if (!client_package_basename(r.name) || !client_package_basename(r.name2)) return SAP1_BAD_ARGS;
            r.op=CLIENT_FLASH;
        }
#endif
        else return SAP1_BAD_ARGS;
        if (r.op!=CLIENT_FLASH) {
            if (n<=prefix || n-prefix>CLIENT_NAME_MAX) return SAP1_BAD_ARGS;
            for (unsigned i=prefix;i<n;++i) if (!p[i]) return SAP1_BAD_ARGS;
            r.name=(char *)p+prefix;
            if (!client_package_basename(r.name)) return SAP1_BAD_ARGS;
            r.op=CLIENT_FLASH;
        }
    } else if (op==SAP1_OP_PATCH_UPLOAD || op==SAP1_OP_PATCH_CHECK || op==SAP1_OP_PATCH_APPLY) {
        if (n<=prefix || n-prefix>CLIENT_NAME_MAX) return SAP1_BAD_ARGS;
        for (unsigned i=prefix;i<n;++i) if (!p[i]) return SAP1_BAD_ARGS;
        r.name=(char *)p+prefix;
        if (!client_basename(r.name)) return SAP1_BAD_ARGS;
        if (prefix) {
            size=(uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
            if (!size) return SAP1_BAD_ARGS;
            if (cdc_rx_blocked()) return SAP1_UNAVAILABLE;
            if (cdc_rx_pending()) { sap1_fault(); return SAP1_BAD_ARGS; }
            r.upload_size=size; r.upload_sha=p+4;
        }
        r.op=CLIENT_PATCH; r.mode=prefix ? CLIENT_UPLOAD : op==SAP1_OP_PATCH_CHECK ? CLIENT_CHECK : CLIENT_APPLY;
    } else if (op==SAP1_OP_HISTORY) {
        if (!n) return patch_job_start_history();
        if (n==1 && p[0]==SAP1_HISTORY_PURGE) return patch_job_start_history_purge();
        return SAP1_BAD_ARGS;
    } else {
        if (n) return SAP1_BAD_ARGS;
        switch(op) {
        case SAP1_OP_INFO: r.op=CLIENT_INFO; break;
        case SAP1_OP_FLASH: r.op=CLIENT_FLASH; break;
        case SAP1_OP_PATCH_LIST: r.op=CLIENT_PATCH; r.mode=CLIENT_LIST; break;
        case SAP1_OP_REVERT: r.op=CLIENT_REVERT; break;
        default: return SAP1_UNSUPPORTED;
        }
    }
#if PAYLOAD_DEV_EXTRACT
    if (r.op==CLIENT_VER || r.op==CLIENT_INFO) { sap1_dev_identity(r.op==CLIENT_INFO,r.name); return SAP1_OK; }
#endif
    unsigned result=client_execute(&r,whiteboard_get()->info.card==4,0);
    if (result!=SAP1_OK || r.op==CLIENT_VER || r.op==CLIENT_INFO ||
        (r.op==CLIENT_FLASH && (r.mode==CLIENT_CHECK_EG || r.mode==CLIENT_CHECK_LI || r.mode==CLIENT_CHECK_BOTH)))
        return result;
    return SAP1_ASYNC;
}
int sap1_worker_active(void) {
#if PAYLOAD_DEV_EXTRACT
    if (shell_dev_active()) return 1;
#endif
    return client_card_active() || patch_job_active();
}
int sap1_worker_local(void) {
#if PAYLOAD_DEV_EXTRACT
    if (shell_dev_active()) return shell_dev_local();
#endif
    return patch_job_active() && (patch_job_read_only() || patch_job_confirmed());
}
void sap1_worker_detach(void) {
#if PAYLOAD_DEV_EXTRACT
    if (shell_dev_active()) { shell_dev_detach(); return; }
#endif
    if(client_card_active()) client_card_cancel();
    else if(!sap1_worker_local()) patch_job_cancel();
}
void sap1_worker_step(void) {
#if PAYLOAD_DEV_EXTRACT
    if (shell_dev_active()) { shell_dev_step(); return; }
#endif
    if(client_card_active()) client_card_step();
    else if(patch_job_active()) patch_job_step(NULL,0);
}
int sap1_worker_challenge(uint32_t *value) {
#if PAYLOAD_DEV_EXTRACT
    if (shell_dev_active()) return 0;
#endif
    return patch_job_challenge(value);
}
void sap1_worker_confirm(uint32_t value) {
#if PAYLOAD_DEV_EXTRACT
    if (shell_dev_active()) return;
#endif
    patch_job_confirm_value(value);
}
int sap1_worker_stream(struct sap1_stream *desc) {
#if PAYLOAD_DEV_EXTRACT
    if (sap1_operation()>=SAP1_OP_MEM_READ) return shell_dev_stream(desc);
#endif
    unsigned op=sap1_operation();
    return (op==SAP1_OP_PATCH_UPLOAD || op==SAP1_OP_CARD_PUSH || op==SAP1_OP_CARD_PULL) &&
           client_card_stream(desc);
}
void sap1_worker_end(struct sap1_end *end) {
#if PAYLOAD_DEV_EXTRACT
    if (sap1_operation()>=SAP1_OP_MEM_READ) { shell_dev_end(end); return; }
#endif
    unsigned op=sap1_operation();
    if (op==SAP1_OP_PATCH_UPLOAD || op==SAP1_OP_CARD_PUSH ||
        op==SAP1_OP_CARD_PULL || op==SAP1_OP_CARD_HASH)
        client_card_stream_end(end);
}
void sap1_transport_pump(void) { shell_storage_poll(); }
_Static_assert(sizeof(struct patch_header)==SAP1_UPLOAD_MIN,"SAP1 patch upload minimum");
