#include "whiteboard.h"
#include "build_version.h"
#include "blk_c.h"
#include "client_dispatch.h"
#include "client_card.h"
#include "shell.h"
#include "patch_job.h"
#include "model_profile.h"
#include "probe.h"
#include "nor.h"
#include <string.h>
#ifdef PAYLOAD_MILESTONE_N
#include "nf_init.h"
#include "nand.h"
#endif

/* Read by the image packager from the actual linked/packaged bytes. */
const unsigned char sapp_wire_policy[12] __attribute__((used,section(".client_caps")))={'S','A','P','P','C','A','P',1,
    PAYLOAD_DEV_EXTRACT,PAYLOAD_TEXT_SHELL,SAPP_HISTORY_MUTATION | (SAPP_NISI_MUTATION<<1),5};

#include "client_framed.h"
unsigned client_execute(const struct client_request *r,int card_ready,unsigned skip_lf) {
    if (r->op==CLIENT_VER) {
        shell_out("sappOS model=" PAYLOAD_MODEL_NAME); shell_out(sap1_link() ? " protocol=SAP1 dev_extract=" : " protocol=text/1 dev_extract=");
        shell_hex8(sapp_wire_policy[8]);
        shell_out(PAYLOAD_TEXT_SHELL ? " text_shell=1 ops=" : " text_shell=0 ops=");
        for (unsigned i=0;i<sizeof client_ops/sizeof *client_ops;++i) {
            if (i) shell_out(",");
            shell_out(client_ops[i].name);
        }
#ifdef PAYLOAD_MILESTONE_N
        shell_out(" build=" NAND_BUILD_ID);
#else
        shell_out(" build=client-1");
#endif
        shell_out(" git=" SAPP_BUILD_GIT_SHORT " inputs=" SAPP_BUILD_INPUTS_SHORT
                  " utc=" SAPP_BUILD_UTC_STR);
        shell_out(SAPP_BUILD_DIRTY ? " dirty=1" : " dirty=0");
        if (r->name) { shell_out(" nonce="); shell_out(r->name); }
        shell_out("\r\n"); return SAP1_OK;
    }
    if (r->op==CLIENT_INFO) {
        const struct info_common *i=&whiteboard_get()->info;
        shell_out("model=" PAYLOAD_MODEL_NAME " fw_stock=");
        shell_out(i->stale&1 ? "stale" : i->known&1 ? i->fw : "unknown");
        shell_out(!(i->known&4) ? " card=unknown" : i->card==4 ? " card=mounted" : " card=unavailable");
#ifdef PAYLOAD_MILESTONE_N
        shell_out(" nf_state="); if (i->known&8) shell_hex8(i->nf); else shell_out("unknown");
#endif
        shell_out(" plugin_check=1 mutation=");
        shell_out(sapp_wire_policy[10]==3 ? "nor+nisi" : sapp_wire_policy[10] ? "nor" : "unqualified");
        shell_out("\r\n"); return SAP1_OK;
    }
    if (r->op==CLIENT_FLASH) {
        if (r->mode==CLIENT_STATUS) { flash_job_query(); return SAP1_OK; }
#if PAYLOAD_FLASH_SCRATCH_TRIAL
        if (r->mode==CLIENT_SCRATCH_EG || r->mode==CLIENT_SCRATCH_LI) {
            if (!card_ready) { shell_out("ERR card\r\n"); return SAP1_UNAVAILABLE; }
            return patch_job_start_flash(r->name,r->mode==CLIENT_SCRATCH_LI,r->target_crc,skip_lf);
        }
#endif
#if PAYLOAD_FLASH_FILE
        if (r->mode==CLIENT_FILE_EG || r->mode==CLIENT_FILE_LI || r->mode==CLIENT_FILE_BOTH ||
            r->mode==CLIENT_FORCE_EG || r->mode==CLIENT_FORCE_LI || r->mode==CLIENT_FORCE_BOTH) {
            if (!card_ready) { shell_out("ERR card\r\n"); return SAP1_UNAVAILABLE; }
            unsigned force=(r->mode==CLIENT_FORCE_EG || r->mode==CLIENT_FORCE_LI || r->mode==CLIENT_FORCE_BOTH);
            unsigned which=(r->mode==CLIENT_FILE_BOTH || r->mode==CLIENT_FORCE_BOTH) ? 3u
                         : (r->mode==CLIENT_FILE_EG || r->mode==CLIENT_FORCE_EG) ? 1u : 2u;
            return patch_job_start_flash_file(which,r->name,r->name2,force,skip_lf);
        }
        if (r->mode==CLIENT_CHECK_EG || r->mode==CLIENT_CHECK_LI || r->mode==CLIENT_CHECK_BOTH) {
            if (!card_ready) { shell_out("ERR card\r\n"); return SAP1_UNAVAILABLE; }
            unsigned which=r->mode==CLIENT_CHECK_BOTH ? 3 : r->mode==CLIENT_CHECK_EG ? 1 : 2;
            return patch_job_check_flash_file(which,r->name,r->name2);
        }
#endif
#if defined(PAYLOAD_MODEL_ZR) || defined(PAYLOAD_MODEL_Z8) || defined(PAYLOAD_MODEL_Z6III) || defined(PAYLOAD_MODEL_ZF) || defined(PAYLOAD_MODEL_Z5II) || defined(PAYLOAD_MODEL_Z9) || defined(PAYLOAD_MODEL_Z50II)
        if (r->mode==CLIENT_CHECK) {
            if (!card_ready) { shell_out("ERR card\r\n"); return SAP1_UNAVAILABLE; }
            client_card_verify_package(r->name); return SAP1_OK;
        }
#endif
        shell_out("ERR unavailable\r\n"); return SAP1_UNAVAILABLE;
    }
    if (r->mode==CLIENT_STATUS || (r->op==CLIENT_REVERT && r->mode==CLIENT_LIST)) {
        patch_job_query(r->op==CLIENT_REVERT,r->mode==CLIENT_LIST); return SAP1_OK;
    }
#ifdef PAYLOAD_MILESTONE_N
    if ((r->op==CLIENT_REVERT || r->mode==CLIENT_APPLY) && whiteboard_mount_unavailable()) {
        shell_out("ERR PLUGIN FTL unavailable mount="); shell_hex8(whiteboard_get()->info.mount);
        shell_out(" reason="); shell_hex8(whiteboard_get()->info.mount_reason); shell_out("\r\n"); return SAP1_UNAVAILABLE;
    }
#endif
    if (r->op==CLIENT_REVERT) { patch_job_start(NULL,PATCH_BUNDLE,PATCH_INSTALL,1,skip_lf); return SAP1_OK; }
    if (!card_ready) { shell_out("ERR card\r\n"); return SAP1_UNAVAILABLE; }
    if (r->mode==CLIENT_LIST) { client_card_list(); return SAP1_OK; }
    if (r->mode==CLIENT_UPLOAD) {
        if (!r->upload_sha) return SAP1_UNSUPPORTED;
        client_card_upload(r->name,r->upload_size,r->upload_sha);
        return SAP1_OK;
    }
    patch_job_start_named(r->name,r->mode==CLIENT_CHECK ? PATCH_CHECK_RANGES : PATCH_INSTALL,skip_lf);
    return SAP1_OK;
}

static uint64_t info_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (unsigned i = 8; i--; ) v = (v << 8) | p[i];
    return v;
}
int client_firmware(char out[16]) {
    static const char needle[20] = "Engine %s - %d\0Ver.";
    uint8_t h[32];
    if (!probe_ready || nor_read(0x1680a8u, h, 32) != NOR_OK) return 0;
    uint64_t sig = info_le64(h), ro_va = info_le64(h + 24);
    if (sig != UINT64_C(0x40168000) ||
        ro_va <= UINT64_C(0x40168000) || ro_va >= UINT64_C(0x46000000) ||
        (ro_va & 0xfffu)) return 0;
    uint32_t base = (uint32_t)(ro_va - UINT64_C(0x40000000));
    uint8_t buf[512 + 32];
    unsigned carry = 0;
    for (uint32_t off = 0; off < 0x8000u; off += 512u) {
        if (nor_read(base + off, buf + carry, 512u) != NOR_OK) return 0;
        unsigned total = carry + 512u;
        for (unsigned j = 0; j + 28u <= total; ++j) {
            if (buf[j] == 'E' && !memcmp(buf + j, needle, 19u)) {
                const uint8_t *v = buf + j + 15u;
                unsigned ok = !v[12];
                for (unsigned i = 4; i < 12 && ok; ++i) {
                    uint8_t c = v[i];
                    ok = (i == 6 || i == 9) ? (c == '.') :
                         (i < 9) ? ((unsigned)(c - '0') <= 9u) :
                                   ((unsigned)(c - 33u) <= 93u);
                }
                if (ok) { memcpy(out, v, 13u); return 1; }
            }
        }
        memcpy(buf, buf + total - 32u, 32u);
        carry = 32u;
    }
    return 0;
}

void client_boot_identity(int fs_result) {
    struct info_common *i=&whiteboard_writer()->info;
    char fw[16];
    if (client_firmware(fw)) { memcpy(i->fw,fw,sizeof i->fw); i->known|=1; }
    i->card=!blk_is_ready() ? 2 : fs_result ? 3 : 4;
    i->known|=4;
#ifdef PAYLOAD_MILESTONE_N
    if (nf_diag.magic) { i->nf=nf_diag.state; i->nf_reason=nf_diag.reason; i->known|=8; }
#endif
#if PAYLOAD_DEV_EXTRACT
    extern void shell_boot_info(int);
    shell_boot_info(fs_result);
#endif
}
