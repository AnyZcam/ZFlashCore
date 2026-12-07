#ifndef SAPP_BUILD_VERSION_H
#define SAPP_BUILD_VERSION_H
/* Build identity baked at compile time by scripts/build.py (in its isolated
 * work directory) and published in whiteboard view 4 at boot. Checked-in
 * fallback defaults allow standalone offline host tests to compile cleanly. */

#ifndef SAPP_BUILD_GIT_BYTES
#define SAPP_BUILD_GIT_BYTES {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}
#endif
#ifndef SAPP_BUILD_GIT_SHORT
#define SAPP_BUILD_GIT_SHORT "unknown"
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
#define SAPP_BUILD_DIRTY 1u
#endif
#ifndef SAPP_BUILD_TAG
#define SAPP_BUILD_TAG "untracked"
#endif
#endif
