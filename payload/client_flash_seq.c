#include "client_flash_seq.h"
#include <string.h>

enum flash_result flash_eg_begin(struct flash_sequence *s, uint32_t groups, const uint8_t *image, size_t bytes) {
    *s=(struct flash_sequence){.phase=FS_ERASE,.units=groups,.image=image,.bytes=bytes,.attempt=1};
    if (!groups || (bytes && !image) || bytes>(uint64_t)groups*FLASH_GROUP_BYTES)
        s->result=FS_RANGE;
    return s->result;
}
enum flash_result flash_li_begin(struct flash_sequence *s, uint32_t base, const uint8_t *image, size_t bytes) {
    size_t pages=bytes/FLASH_LPAGE;
    *s=(struct flash_sequence){.phase=FS_LWRITE,.base=base,.image=image,.bytes=bytes};
    if (!image || !pages || pages>UINT32_MAX || bytes%FLASH_LPAGE || pages-1>UINT32_MAX-base)
        s->result=FS_RANGE;
    else s->units=(uint32_t)pages;
    return s->result;
}
static void select_group(struct flash_sequence *s, enum flash_phase phase, uint32_t index) {
    s->phase=phase; s->index=index; s->offset=0;
}
static enum flash_result failed(struct flash_sequence *s, int media_error) {
    s->media_error=media_error;
    ++s->failures;
    if (s->phase==FS_LWRITE || s->phase==FS_LREAD) {
        if (s->failures<3) { s->phase=FS_LWRITE; return FS_MORE; }
    } else if (s->attempt<6) {
        ++s->attempt;
        s->verified=0;
        select_group(s,FS_ERASE,0);
        return FS_MORE;
    }
    return s->result=media_error ? FS_IO : FS_MISMATCH;
}
static enum flash_result logical_step(struct flash_sequence *s,const struct flash_media *io,uint8_t *buf) {
    uint32_t lpn=s->base+s->index;
    const uint8_t *expected=s->image+(size_t)s->index*FLASH_LPAGE;
    if (s->phase==FS_LWRITE) {
        int rc=io->write(io->context,lpn,0,expected,FLASH_LPAGE);
        if (rc) return failed(s,rc);
        s->phase=FS_LREAD;
    } else {
        int rc=io->read(io->context,lpn,0,buf,FLASH_LPAGE);
        if (rc || memcmp(expected,buf,FLASH_LPAGE)) return failed(s,rc);
        if (++s->verified==s->units) return s->result=FS_DONE;
        ++s->index; s->phase=FS_LWRITE;
    }
    return FS_MORE;
}
static int all_ff(const uint8_t *buf) {
    for (unsigned i=0;i<FLASH_NOR_PAGE;i+=sizeof(uint64_t)) {
        uint64_t word;
        __builtin_memcpy(&word,__builtin_assume_aligned(buf+i,8),sizeof word);
        if (word!=UINT64_MAX) return 0;
    }
    return 1;
}
static int page_equal(const uint8_t *a,const uint8_t *b) {
    for (unsigned i=0;i<FLASH_NOR_PAGE;i+=sizeof(uint64_t)) {
        uint64_t left,right;
        __builtin_memcpy(&left,__builtin_assume_aligned(a+i,8),sizeof left);
        __builtin_memcpy(&right,__builtin_assume_aligned(b+i,8),sizeof right);
        if (left!=right) return 0;
    }
    return 1;
}
static void source_page(const struct flash_sequence *s,uint8_t *out) {
    uint64_t pos=(uint64_t)s->index*FLASH_GROUP_BYTES+s->offset;
    size_t n=0;
    if (pos<s->bytes) {
        n=s->bytes-(size_t)pos;
        if (n>FLASH_NOR_PAGE) n=FLASH_NOR_PAGE;
        memcpy(out,s->image+(size_t)pos,n);
    }
    memset(out+n,0xff,FLASH_NOR_PAGE-n);
}
enum flash_result flash_sequence_step(struct flash_sequence *s,const struct flash_media *io,uint8_t buf[FLASH_LPAGE]) {
    if (s->result!=FS_MORE) return s->result;
    if (s->phase==FS_LWRITE || s->phase==FS_LREAD) return logical_step(s,io,buf);
    int rc;
    switch (s->phase) {
    case FS_ERASE:
        rc=io->erase(io->context,s->index);
        if (rc) return failed(s,rc);
        select_group(s,FS_BLANK,s->index);
        break;
    case FS_SCAN: case FS_BLANK:
        rc=io->read(io->context,s->index,s->offset,buf,FLASH_NOR_PAGE);
        if (rc) return failed(s,rc);
        if (!all_ff(buf)) {
            if (s->phase==FS_BLANK) return failed(s,0);
            select_group(s,FS_ERASE,s->index);
        } else if ((s->offset+=FLASH_NOR_PAGE)==FLASH_GROUP_BYTES) {
            if (s->index==s->units-1) select_group(s,FS_PROGRAM,s->units>1 ? 1 : 0);
            else select_group(s,FS_SCAN,s->index+1);
        }
        break;
    case FS_PROGRAM:
        source_page(s,buf);
        rc=io->write(io->context,s->index,s->offset,buf,FLASH_NOR_PAGE);
        if (rc) return failed(s,rc);
        if ((s->offset+=FLASH_NOR_PAGE)==FLASH_GROUP_BYTES) select_group(s,FS_COMPARE,s->index);
        break;
    case FS_COMPARE:
        source_page(s,buf+FLASH_NOR_PAGE);
        rc=io->read(io->context,s->index,s->offset,buf,FLASH_NOR_PAGE);
        if (rc || !page_equal(buf,buf+FLASH_NOR_PAGE)) return failed(s,rc);
        if ((s->offset+=FLASH_NOR_PAGE)==FLASH_GROUP_BYTES) {
            ++s->verified;
            if (!s->index) return s->result=FS_DONE;
            select_group(s,FS_PROGRAM,s->index==s->units-1 ? 0 : s->index+1);
        }
        break;
    default: return s->result=FS_RANGE;
    }
    return FS_MORE;
}
