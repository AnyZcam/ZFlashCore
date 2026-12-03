/* pE REPORT section1: no-IRQ array submit + stock low poll, no recovery/FTL. */
#include "nand_write.h"
#include "icache.h"
#include "nf_init.h"
#include "probe.h"
#include "shell.h"
#include "usb/internal.h"
#include <string.h>
static int load(unsigned off,uint32_t *v) { return probe_load32(0x17800000u+off,v) ? -8 : 0; }
static int store(unsigned off,uint32_t v) { return probe_store32(0x17800000u+off,v) ? -8 : 0; }
static int gate(unsigned enable) {
    uint32_t v;int r=load(0x1000,&v);
    return r ? r : store(0x1000,enable ? v|1u : v&~1u);
}
static int wait_status(struct nand_write_result *r,unsigned completion) {
    uint32_t start=nand_io_clock(),hz=(shell_patch_committed() || usb.speed) ? 8000u : 1000u;
    for (unsigned n=0;n<100000;++n) {
        uint32_t v;int rc=load(completion ? 0x14 : 0x120,&v);
        if (completion) ++r->complete_polls;else ++r->admit_polls;
        if (rc) return rc;
        if (completion) {
            r->status=v;r->status_valid=1;
            if (v&0x4000) return -6;
            if (v&0x8000) return 0;
        } else { r->admission=v;if ((v&255)!=1) return 0; }
        if (nand_io_clock()-start>=5*hz) break;
    }
    return -7; /* Also bounded when SOF stops. */
}
static void clean_input(void) {
    usb_barrier();
#ifdef USB_HOST_TEST
    nand_test_clean(nand_data(),NAND_SPAN);
#else
    uint64_t ctr;__asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uintptr_t line=4ul<<((ctr>>16)&15),end=NAND_CPU+NAND_SPAN;
    for (uintptr_t p=NAND_CPU&~(line-1);p<end;p+=line)
        __asm__ volatile("dc cvac, %0" :: "r"(p) : "memory");
#endif
    usb_barrier();
}
void nand_array_mutate(unsigned erase,uint32_t row,const uint8_t *image,struct nand_write_result *r) {
    *r=(struct nand_write_result){.submit=-4,.completion=1,.gate_clear=erase ? 0 : 1};
    if (erase>1 || row>=NAND_MANAGED_PAGES || (erase ? (row&63)!=0 : !image) ||
        !nf_read_ready() || nd.profile!=NPRO_ORDINARY || nd.active || !nand_context() ||
        ns.owner!=SO_ORDINARY || sc.owner!=SO_ORDINARY) return;
    /* The existing ordinary preflight proves 2048 blocks/CE: the managed
     * 0..1023 domain is CE0, so (CE<<24)|(block_in_CE<<6)|page == row. */
    probe_reset();
#ifdef USB_HOST_TEST
    nand_test_mutate(1);
#endif
    if (!erase) {
        uint64_t win=icache_window_open();
        memcpy(nand_data(),image,NAND_SPAN);
        icache_window_close(win);
        clean_input();
        r->submit=gate(1); /* P0, before admission */
        if (r->submit) goto done;
    }
    r->submit=wait_status(r,0);
    if (!r->submit) {
        const uint32_t address[]={0x400,0x404,4,8,12,0};
        const uint32_t value[]={2,0x04180400,row,erase ? 0 : NAND_DMA,0,erase ? 0x40001000 : 0x40202100};
        for (unsigned i=erase ? 2 : 0;i<6;++i) {
            r->submit=store(address[i],value[i]);
            if (r->submit) break;
            if (i==5) r->launched=1;
        }
    }
    if (!erase) r->gate_clear=gate(0); /* P7, including admission timeout. */
    if (!r->submit && !r->gate_clear) r->completion=wait_status(r,1);
done:
#ifdef USB_HOST_TEST
    nand_test_mutate(0);
#endif
    return;
}
