/* Shell-only compile overlay; original FatFs sources/config stay pinned. */
#include "ffconf.h"
#undef FF_FS_READONLY
#define FF_FS_READONLY 0 /* rev20 recv; diskio/NVMe absolute-LBA floor retained */
