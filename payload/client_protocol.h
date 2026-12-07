#ifndef SAPP_CLIENT_PROTOCOL_H
#define SAPP_CLIENT_PROTOCOL_H
#include <stdint.h>
#define CLIENT_NAME_MAX 255u
#define CLIENT_LINE_BYTES (CLIENT_NAME_MAX+32)
enum client_op { CLIENT_VER=1, CLIENT_INFO, CLIENT_PATCH, CLIENT_REVERT, CLIENT_FLASH };
enum client_mode { CLIENT_DEFAULT, CLIENT_UPLOAD, CLIENT_APPLY, CLIENT_CHECK, CLIENT_STATUS, CLIENT_LIST,
                   CLIENT_SCRATCH_EG, CLIENT_SCRATCH_LI,
                   CLIENT_FILE_EG, CLIENT_FILE_LI, CLIENT_FILE_BOTH,
                   CLIENT_CHECK_EG, CLIENT_CHECK_LI, CLIENT_CHECK_BOTH,
                   CLIENT_FORCE_EG, CLIENT_FORCE_LI, CLIENT_FORCE_BOTH };
enum client_parse { CLIENT_VALID, CLIENT_UNSUPPORTED, CLIENT_USAGE };
struct client_request { enum client_op op; enum client_mode mode; char *name, *name2;
    uint32_t upload_size;
    const uint8_t *upload_sha;
#if PAYLOAD_FLASH_SCRATCH_TRIAL
    uint32_t target_crc;
#endif
};
struct client_op_entry { const char *name; enum client_op op; };
extern const struct client_op_entry client_ops[5];
uint32_t client_codepoint(const char **s);
int client_basename(const char *);
const char *client_patch_extension(const char *);
int client_package_basename(const char *);
int client_parse(char *line, struct client_request *);
#endif
