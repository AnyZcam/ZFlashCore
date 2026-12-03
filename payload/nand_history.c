#include "nand_history.h"
#include <string.h>

/* v2 has version/size at 8/12. v3 inserted a 32-byte digest before version.
 * In both historical layouts the final 32 bytes seal the entire root. */
int history_legacy_decode(const uint8_t page[HISTORY_PAGE],struct legacy_root_info *out) {
    if (memcmp(page,"SAPHIST2",8)) return 0;
    uint32_t version2, size2, version3;
    memcpy(&version2,page+8,4); memcpy(&size2,page+12,4); memcpy(&version3,page+40,4);
    unsigned version, size;
    if (version2==2 && size2==400) { version=2; size=400; }
    else if (version3==3) { version=3; size=416; }
    else return 0;
    uint8_t digest[32];
    patch_digest(page,size-32,digest);
    if (memcmp(page+size-32,digest,32)) return 0;
    for (unsigned i=size;i<HISTORY_PAGE;++i) if (page[i]) return 0;
    struct legacy_root_info r={.version=version};
    memcpy(&r.phase,page+(version==2 ? 256 : 44),4);
    memcpy(&r.generation,page+(version==2 ? 248 : 80),8);
    if (!r.generation || r.phase<HIST_INTENT || r.phase>HIST_CLEANUP) return 0;
    if (version==2) patch_digest(page+16,232,r.identity_digest);
    else memcpy(r.identity_digest,page+8,32);
    *out=r; return 1;
}
