#ifndef SAPP_CLIENT_DISPATCH_H
#define SAPP_CLIENT_DISPATCH_H
#include "client_protocol.h"
unsigned client_execute(const struct client_request *,int card_ready,unsigned skip_lf);
int client_firmware(char out[16]);
extern const unsigned char sapp_wire_policy[12];
#endif
