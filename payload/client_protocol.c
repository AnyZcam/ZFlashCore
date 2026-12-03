#include "client_protocol.h"
#if PAYLOAD_FLASH_SCRATCH_TRIAL
#include "shell.h"
#endif
#include <string.h>

const struct client_op_entry client_ops[5] = {
    {"ver",CLIENT_VER},{"info",CLIENT_INFO},{"patch",CLIENT_PATCH},
    {"revert",CLIENT_REVERT},{"flash",CLIENT_FLASH}
};

static int equal(const char *a, const char *b) {
    while (*a && *a==*b) { ++a; ++b; }
    return *a==*b;
}
static int suffix(const char *a, const char *b) {
    while (*a && (*a|32)==*b) { ++a; ++b; }
    return *a==*b;
}
const char *client_patch_extension(const char *name) {
    const char *ext="";
    for (; *name; ++name)
        if (*name=='.') ext=name+1;
    if (suffix(ext,"spt")) return "spt";
    if (suffix(ext,"zplugin")) return "zplugin";
    return NULL;
}
/* FatFs uses UTF-8 LFNs. Invalid or overlong sequences are never path arguments. */
uint32_t client_codepoint(const char **s) {
    const unsigned char *p=(const unsigned char *)*s;
    uint32_t c=*p++;
    if (c<0x80) { *s=(const char *)p; return c; }
    unsigned tail=c>=0xc2 && c<=0xdf ? 1 : c>=0xe0 && c<=0xef ? 2 :
                  c>=0xf0 && c<=0xf4 ? 3 : 0;
    if (!tail) return UINT32_MAX;
    c&=0x7f>>(tail+1);
    for (unsigned i=0;i<tail;++i) {
        if ((*p&0xc0)!=0x80) return UINT32_MAX;
        c=c*64+(*p++&63);
    }
    if ((tail==2 && c<0x800) || (tail==3 && c<0x10000) || c>0x10ffff ||
        (c>=0xd800 && c<=0xdfff)) return UINT32_MAX;
    *s=(const char *)p; return c;
}
static int basename_ok(const char *s,int patch) {
    unsigned i=0;
    if (!*s || *s==' ') return 0;
    for (; s[i]; ++i) {
        unsigned char c=s[i];
        if (i>=CLIENT_NAME_MAX || c<32 || c==127 || c=='/' || c=='\\' || c==':' ||
            c=='*' || c=='?' || c=='"' || c=='<' || c=='>' || c=='|') return 0;
    }
    for (const char *p=s;*p;) if (client_codepoint(&p)==UINT32_MAX) return 0;
    if (!patch) return s[i-1]!=' ' && s[i-1]!='.';
    return client_patch_extension(s)!=NULL;
}
int client_basename(const char *s) { return basename_ok(s,1); }
int client_package_basename(const char *s) { return basename_ok(s,0); }
static char *word(char **line) {
    char *s=*line;
    while (*s==' ') ++s;
    char *p=s;
    while (*p && *p!=' ') ++p;
    if (*p) *p++=0;
    while (*p==' ') ++p;
    *line=p;
    return s;
}
int client_parse(char *line, struct client_request *r) {
    *r=(struct client_request){0};
    char *arg=line, *op=word(&arg);
    for (unsigned i=0; i<sizeof client_ops/sizeof *client_ops; ++i)
        if (equal(op,client_ops[i].name)) { r->op=client_ops[i].op; break; }
    if (!r->op) return CLIENT_UNSUPPORTED;
    if (r->op==CLIENT_VER && *arg) {
        unsigned i=0;
        for (; arg[i]; ++i) if (!((arg[i]>='0' && arg[i]<='9') ||
                           ((arg[i]|32)>='a' && (arg[i]|32)<='f'))) return CLIENT_USAGE;
        r->name=arg;
        return i==8 ? CLIENT_VALID : CLIENT_USAGE;
    }
    if (r->op!=CLIENT_PATCH && r->op!=CLIENT_REVERT && r->op!=CLIENT_FLASH) return *arg ? CLIENT_USAGE : CLIENT_VALID;
    if (!*arg) return r->op==CLIENT_PATCH ? CLIENT_USAGE : CLIENT_VALID;
    char *mode=word(&arg);
    if (r->op==CLIENT_FLASH) {
        if (equal(mode,"--verify")) r->mode=CLIENT_CHECK;
        else if (equal(mode,"--status")) r->mode=CLIENT_STATUS;
#if PAYLOAD_FLASH_SCRATCH_TRIAL
        else if (equal(mode,"--scratch-eg") || equal(mode,"--scratch-li")) {
            r->mode=equal(mode,"--scratch-eg") ? CLIENT_SCRATCH_EG : CLIENT_SCRATCH_LI;
            if (!shell_hash8(word(&arg),&r->target_crc)) return CLIENT_USAGE;
        }
#endif
        else return CLIENT_USAGE;
    } else if (equal(mode,"--ls")) r->mode=CLIENT_LIST;
    else if (equal(mode,"--status")) r->mode=CLIENT_STATUS;
    else if (r->op!=CLIENT_PATCH) return CLIENT_USAGE;
    else if (equal(mode,"--check")) r->mode=CLIENT_CHECK;
    else if (equal(mode,"--apply")) r->mode=CLIENT_APPLY;
    else return CLIENT_USAGE;
    if (r->mode==CLIENT_LIST || r->mode==CLIENT_STATUS) return *arg ? CLIENT_USAGE : CLIENT_VALID;
    if (*arg=='"') {
        char *p=++arg;
        while (*p && *p!='"') ++p;
        if (!*p || p[1]) return CLIENT_USAGE;
        *p=0;
    } else {
        for (char *p=arg; *p; ++p) if (*p==' ') return CLIENT_USAGE;
    }
    r->name=arg;
    int valid=r->op==CLIENT_FLASH ? client_package_basename(arg) : client_basename(arg);
    return valid ? CLIENT_VALID : CLIENT_USAGE;
}
