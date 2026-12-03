/* The independent harness accepts one DUT translation unit. Compile the
 * actual worker here and supply only ABI adapters and its scheduler. */
#include "fixture.h"
#include "../client_flash_seq.c"

_Static_assert(FLASH_GROUP_BYTES==EG_GROUP_SIZE && FLASH_NOR_PAGE==EG_PAGE_SIZE &&
               FLASH_LPAGE==LI_PAGE_SIZE,"sequence fixture geometry");
static int run(struct flash_sequence *s,const struct flash_media *media) {
    _Alignas(8) uint8_t scratch[FLASH_LPAGE];
    while (s->result==FS_MORE) flash_sequence_step(s,media,scratch);
    return s->result!=FS_DONE;
}
#ifdef EG_BATCH_BYTES
/* Present the same individual 256-byte physical operations as the NOR backend. */
static int erase_eg(void *ctx,uint32_t group) {
    const struct eg_ops *io=ctx;
    return io->erase_group(io->ctx,group);
}
static int program_eg(void *ctx,uint32_t group,uint32_t off,const uint8_t *p,uint32_t n) {
    const struct eg_ops *io=ctx;
    if (n!=EG_BATCH_BYTES) return 1;
    for (unsigned pos=0;pos<n;pos+=FLASH_NOR_PAGE) {
        int rc=io->program(io->ctx,group,off+pos,p+pos,FLASH_NOR_PAGE);
        if (rc) return rc;
    }
    return 0;
}
static int read_eg(void *ctx,uint32_t group,uint32_t off,uint8_t *p,uint32_t n) {
    const struct eg_ops *io=ctx;
    return io->read(io->ctx,group,off,p,n);
}
#endif
int dut_eg_write(const struct eg_ops *io,uint32_t groups,const uint8_t *image,size_t bytes) {
    if (!io || !io->erase_group || !io->program || !io->read) return 1;
    struct flash_sequence s;
    flash_eg_begin(&s,groups,image,bytes);
#ifdef EG_BATCH_BYTES
    const struct flash_media media={(void *)io,erase_eg,program_eg,read_eg};
#else
    const struct flash_media media={io->ctx,io->erase_group,io->program,io->read};
#endif
    return run(&s,&media);
}
static int write_lpn(void *ctx,uint32_t lpn,uint32_t off,const uint8_t *p,uint32_t n) {
    const struct li_ops *io=ctx;
    return off || n!=LI_PAGE_SIZE || io->write_page(io->ctx,lpn,p);
}
static int read_lpn(void *ctx,uint32_t lpn,uint32_t off,uint8_t *p,uint32_t n) {
    const struct li_ops *io=ctx;
    return off || n!=LI_PAGE_SIZE || io->read_page(io->ctx,lpn,p);
}
int dut_li_write(const struct li_ops *io,uint32_t base,const uint8_t *image,size_t bytes) {
    if (!io || !io->write_page || !io->read_page) return 1;
    struct flash_sequence s;
    flash_li_begin(&s,base,image,bytes);
    const struct flash_media media={(void *)io,NULL,write_lpn,read_lpn};
    return run(&s,&media);
}
