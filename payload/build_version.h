#ifndef SAPP_BUILD_VERSION_H
#define SAPP_BUILD_VERSION_H
/* Build identity baked at compile time by scripts/build.py from VERSION / stamp
 * inputs and published in HELLO and whiteboard view 4 at boot. */

#ifndef SAPP_BUILD_PRODUCT
#define SAPP_BUILD_PRODUCT "ZFlashCore"
#endif
#ifndef SAPP_BUILD_VERSION
#define SAPP_BUILD_VERSION "0.1.0"
#endif
#ifndef SAPP_BUILD_DISPLAY_MODEL
#define SAPP_BUILD_DISPLAY_MODEL "M1"
#endif
#ifndef SAPP_BUILD_DATE
#define SAPP_BUILD_DATE "1970-01-01"
#endif
#ifndef SAPP_BUILD_RELEASE
#define SAPP_BUILD_RELEASE 1u
#endif
#ifndef SAPP_BUILD_GIT_BYTES
#define SAPP_BUILD_GIT_BYTES {0x5a,0x46,0x6c,0x61,0x73,0x68,0x43,0x6f,0x72,0x65,0x20,0x30,0x2e,0x31,0x2e,0x30,0,0,0,0}
#endif
#ifndef SAPP_BUILD_GIT_SHORT
#define SAPP_BUILD_GIT_SHORT "0.1.0"
#endif
#ifndef SAPP_BUILD_GIT_VALID
#define SAPP_BUILD_GIT_VALID 0u
#endif
#ifndef SAPP_BUILD_INPUTS_BYTES
#define SAPP_BUILD_INPUTS_BYTES {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}
#endif
#ifndef SAPP_BUILD_INPUTS_SHORT
#define SAPP_BUILD_INPUTS_SHORT "00000000"
#endif
#ifndef SAPP_BUILD_INPUTS_VALID
#define SAPP_BUILD_INPUTS_VALID 0u
#endif
#ifndef SAPP_BUILD_UTC_EPOCH
#define SAPP_BUILD_UTC_EPOCH UINT64_C(0)
#endif
#ifndef SAPP_BUILD_UTC_STR
#define SAPP_BUILD_UTC_STR "1970-01-01T00:00:00Z"
#endif
#ifndef SAPP_BUILD_DIRTY
#define SAPP_BUILD_DIRTY 0u
#endif
#ifndef SAPP_BUILD_TAG
#define SAPP_BUILD_TAG "0.1.0"
#endif
#ifndef SAPP_BUILD_BANNER
#define SAPP_BUILD_BANNER "ZFlashCore 0.1.0 (M1 1970-01-01)"
#endif
#endif
