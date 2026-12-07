#ifndef SAPP_CLIENT_UPDATE_H
#define SAPP_CLIENT_UPDATE_H
#include "sappatch.h"

/* Enum order is the stock dispatch order, independent of directory order. */
enum update_role { UPDATE_VR, UPDATE_TOUCH, UPDATE_LI, UPDATE_EX, UPDATE_EG, UPDATE_GPS, UPDATE_ROLES };
enum update_model { UPDATE_ZR, UPDATE_Z8, UPDATE_Z6III, UPDATE_ZF, UPDATE_Z5II, UPDATE_Z9, UPDATE_Z50II };
enum update_result {
    UPDATE_MORE, UPDATE_DONE, UPDATE_IO, UPDATE_DIRECTORY, UPDATE_COMPONENT,
    UPDATE_PADDING, UPDATE_MEMBER_CRC, UPDATE_AGGREGATE_CRC
};
struct update_member {
    uint32_t offset, bytes; /* Body-relative offset and payload bytes, excluding CRC. */
    uint16_t crc;
    char name[17];
};
struct update_plan {
    struct update_member member[UPDATE_ROLES];
    uint32_t origin, body_bytes, position;
    uint16_t aggregate, member_crc;
    uint8_t order[UPDATE_ROLES], count, index;
};

/* CRC-16/XMODEM for update members. Start with zero and compare to a BE16 trailer. */
uint16_t update_crc16(uint16_t crc, const uint8_t *data, unsigned bytes);
enum update_result update_plan_open(struct update_plan *, const struct patch_reader *, enum update_model);
/* One bounded card read per call. UPDATE_DONE means all stored CRCs matched. */
enum update_result update_plan_step(struct update_plan *, const struct patch_reader *, uint8_t *buf, unsigned capacity);
#endif
