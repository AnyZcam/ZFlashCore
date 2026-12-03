#include "perf.h"
#include "usb/internal.h"
#include "crc32.h"
#include <string.h>
volatile struct perf_diagnostics perf_diag;
volatile struct perf_extra_diagnostics perf_extra_diag;
static volatile struct perf_record *active;
static volatile struct perf_extra_record *extra;
#if PERF_FL0
volatile struct perf_record perf_verify;
static volatile struct perf_extra_record verify_extra;
void verify_elapsed(unsigned stage,uint32_t begin,uint32_t nested) {
    if (active!=&perf_verify) return;
    uint32_t ticks=perf_clock()-begin;
    if (nested>ticks) { active->flags|=PF_ACCOUNTING; nested=ticks; }
    active->ticks[stage]+=ticks-nested;
    ++active->calls[stage];
}
#endif
static uint32_t clock_ticks, last_sof, seeded, sequence;
void perf_init(void) {
    memset((void *)&perf_diag,0,sizeof perf_diag);
    perf_diag.magic=0x36465250; perf_diag.bytes=sizeof perf_diag; /* PRF6 */
    memset((void *)&perf_extra_diag,0,sizeof perf_extra_diag);
    perf_extra_diag.magic=0x37325850; perf_extra_diag.bytes=sizeof perf_extra_diag; /* PX27 */
    active=0; extra=0; clock_ticks=last_sof=seeded=sequence=0;
#if PERF_FL0
    perf_verify.status=0;
#endif
}
uint32_t perf_clock(void) {
    if (!usb.configuration) {
        seeded=0;
        if (active) active->flags|=PF_DISCONNECTED;
        return clock_ticks;
    }
    uint32_t now=(usb_read(DSTS)>>3)&0x3fff;
    uint32_t delta=seeded ? (now-last_sof)&0x3fff : 0;
    seeded=1; last_sof=now; clock_ticks+=delta;
    if (active) {
        ++active->samples;
        if (delta>active->max_gap) active->max_gap=delta;
        if (delta>=0x2000) active->flags|=PF_LONG_GAP;
        if (active->generation!=cdc_generation()) active->flags|=PF_SESSION;
        active->elapsed=clock_ticks-active->start;
    }
    return clock_ticks;
}
void perf_begin(unsigned mode,unsigned total) {
    uint32_t now=perf_clock();
    active=mode==3 ? &perf_diag.hash : &perf_diag.transfer;
    extra=mode==3 ? &perf_extra_diag.hash : &perf_extra_diag.transfer;
#if PERF_FL0
    if (mode==PERF_VERIFY_MODE) { active=&perf_verify; extra=&verify_extra; }
#endif
    memset((void *)active,0,sizeof *active);
    active->sequence=++sequence; active->mode=mode; active->generation=cdc_generation();
    active->status=1; active->total=total; active->start=now;
    active->tick_hz=usb.speed ? 8000 : 1000; active->crc_hardware=crc32_hardware();
    memset((void *)extra,0,sizeof *extra);
    extra->sequence=active->sequence; extra->status=1; extra->mode=mode; extra->generation=active->generation;
}
void perf_total(unsigned total) { if (active) active->total=total; }
void perf_add(unsigned stage,uint32_t begin) {
    uint32_t end=perf_clock();
    if (active && stage<PF_COUNT) { active->ticks[stage]+=end-begin; ++active->calls[stage]; }
}
uint32_t perf_extra_start(void) { return active ? perf_clock() : 0; }
void perf_extra_add(unsigned stage,uint32_t begin) {
    if (!active || stage>=PX_COUNT) return;
    extra->ticks[stage]+=perf_clock()-begin; ++extra->calls[stage];
}
uint32_t perf_usb_ticks(void) { return active ? active->ticks[PF_USB] : 0; }
void perf_nor_end(uint32_t begin,uint32_t usb_begin) {
    uint32_t elapsed=perf_clock()-begin;
    if (!active) return;
    uint32_t nested=active->ticks[PF_USB]-usb_begin;
    if (nested>elapsed) { active->flags|=PF_ACCOUNTING; nested=elapsed; }
    active->ticks[PF_NOR]+=elapsed; ++active->calls[PF_NOR];
    extra->ticks[PX_NOR_COPY]+=elapsed-nested; ++extra->calls[PX_NOR_COPY];
    extra->ticks[PX_NOR_USB]+=nested; ++extra->calls[PX_NOR_USB];
}
void perf_rx(unsigned lent,unsigned bytes) {
    if (!extra || !bytes) return;
    if (lent) { extra->rx_loan_bytes+=bytes; ++extra->rx_loan_chunks; }
    else { extra->rx_copy_bytes+=bytes; ++extra->rx_copy_calls; }
}
void perf_finish(unsigned status,unsigned bytes) {
    if (!active) return;
    (void)perf_clock();
    active->bytes=bytes; active->status=status;
    extra->status=status;
    if (!active->elapsed) active->flags|=PF_NO_CLOCK;
    active=0; extra=0;
}
