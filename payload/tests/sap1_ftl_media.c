/* Export the existing synthetic FTL fixture as sparse rows for the USB bus model. */
#define main original_ftl_test_main
#include "../../host/ftl_host_test.c"
#undef main

int main(void) {
    static const uint8_t zero[24];
    uint8_t erased[24];
    memset(erased, 255, sizeof erased);
    flash_main=malloc(65536u * 2048);
    flash_meta=malloc(65536u * 24);
    assert(flash_main && flash_meta);
    init_synthetic_flash();
    clean_erased_reads=1;
    struct nand_ftl *f=ftl_ptr();
    assert(mount_ftl(f)==ND_OK);
    run_direct_write(f,1,0x5a);
    run_direct_write(f,2,0x6b);
    for (uint32_t row=0;row<65536;++row) {
        const uint8_t *tag=flash_meta+row*24;
        if (!memcmp(tag,erased,sizeof erased)) continue;
        assert(memcmp(tag,zero,sizeof zero));
        assert(fwrite(&row,4,1,stdout)==1);
        assert(fwrite(flash_main+(size_t)row*2048,2048,1,stdout)==1);
        assert(fwrite(tag,24,1,stdout)==1);
    }
    free(flash_main);
    free(flash_meta);
    return ferror(stdout);
}
