/* Production EP0/bulk/CDC/shell/FatFs/NVMe, synthetic MMIO and RAM media only. */
#define main stage1_fixture_main
#include "test_usb.c"
#undef main
#include "shell.h"
#include "ff.h"
#include "nvme_c.h"
#include "probe.h"
#include "tests/probe_model.h"
#include "crc32.h"
#include "perf.h"
#include "nf_init.h"
#include "nand.h"
#include "diskio.h"
#include <stdlib.h>
#include <unistd.h>
#include <poll.h>
extern unsigned shell_fixture_usb_enabled;
static const FATFS *test_active_volume;
const FATFS *app_volume(void) { return test_active_volume && test_active_volume->fs_type ? test_active_volume : 0; }
void shell_fixture_init(void);
void shell_fixture_destroy(void);
void shell_fixture_delay(void);
void shell_fixture_auto(void);
unsigned shell_fixture_hooks(void);
unsigned shell_fixture_reads(void);
unsigned shell_fixture_writes(void);
unsigned shell_fixture_flushes(void);
void shell_fixture_allow_write(void);
void shell_fixture_fail_opcode(unsigned opcode);
void shell_fixture_protected(void);
static unsigned reset_in_storage, nor_stage_corrupt;
extern uint8_t nor_upload_buffer[];
#include "../whiteboard.h"
static void fixture_boot_shell(int fs) {
    whiteboard_init(); shell_init(fs); client_boot_identity(fs);
}
static void (*storage_transport_step)(void);
static void (*crc_transport_step)(void);
static void (*lease_write_hook)(const void *, unsigned);
#ifdef PERF_PULL_BYTES
/* Only the timed pull test advances this synthetic 14-bit microframe clock. */
static unsigned pull_complete_every, pull_turn;
static void pull_advance(unsigned ticks) {
    if (pull_complete_every) advance_sof(ticks);
}
#endif
uint32_t __real_crc32_update(uint32_t,const void *,size_t);
uint32_t __wrap_crc32_update(uint32_t crc,const void *p,size_t n) {
#ifdef PERF_PULL_BYTES
    if (n>=512) pull_advance(3);
#endif
    if (crc_transport_step && cdc_lease_diag.held_mask) {
        void (*step)(void)=crc_transport_step; crc_transport_step=0; step();
    }
    if (nor_stage_corrupt && p==nor_upload_buffer) { nor_upload_buffer[0]^=1; nor_stage_corrupt=0; }
    return __real_crc32_update(crc,p,n);
}
static void reopen_during_storage(void);
void shell_fixture_usb_poll(void) {
#ifdef PERF_PULL_BYTES
    uint32_t begin=perf_clock();
    pull_advance(2);
#endif
    unsigned reopen = reset_in_storage == 2;
    if (reset_in_storage) { reset_in_storage = 0; push_word(0x101); }
    pump(); assert(cdc_service() == 0); assert(usb_tick(1) == 0);
    shell_tick(1);
    if (reopen) reopen_during_storage();
    if (storage_transport_step) storage_transport_step();
#ifdef PERF_PULL_BYTES
    perf_add(PF_USB,begin);
#endif
}
static void bulk_complete(unsigned bank, unsigned residual) {
    assert(usb.ep[bank].active && !usb.ep[bank].ending);
    for (unsigned i = 0; i < usb.ep[bank].count; ++i) {
        usb_trb(bank)[4*i+2] = i ? 0 : residual;
        usb_trb(bank)[4*i+3] &= ~1u;
    }
    push_word((bank << 1) | (1 << 6)); pump();
}
static void open_acm(void) {
    unsigned before = cdc_connected();
    setup(0x21, 0x22, 3, 0, 0); assert(cdc_connected() == before);
    no_data_status(); assert(cdc_connected());
    assert(cdc_service() == 0); /* deferred DTR-edge retirement, after EP0 rearm */
    for (unsigned b = 2; b <= 3; ++b) if (usb.ep[b].ending) end_event(b);
    assert(cdc_service() == 0);
    assert(usb.ep[3].active && usb.ep[4].active);
}
static void acm_ready(unsigned fs) {
    ready(); if (fs) { put(DSTS,1); device(2); }
    configured(); open_acm();
    shell_fixture_usb_enabled = 1;
}
static void reopen_during_storage(void) {
    for (unsigned b=0;b<=4;++b) if (usb.ep[b].ending) end_event(b);
    device(2); configured(); open_acm();
    for (unsigned i=0;i<5;++i) memory.cpu[USB_BOUNCE_OFF+3*4096+i]="help\n"[i];
    bulk_complete(3,usb.ep[3].mps-5); /* USB only; never recurse into the shell/FatFs. */
}
static void trace_save(const char *name) {
    FILE *f = fopen(name,"w"); assert(f);
    for (unsigned i = 0; i < ntrace; ++i)
        fprintf(f,"%c\t%lx\t%x\n",trace[i].op,(unsigned long)trace[i].addr,trace[i].value);
    assert(!fclose(f)); trace_enabled = 0;
}
static void blob_save(const char *name, const volatile uint8_t *p, unsigned length) {
    FILE *f = fopen(name,"wb"); assert(f);
    while (length--) assert(fputc(*p++,f) != EOF);
    assert(!fclose(f));
}
static void descriptors(void) {
    for (unsigned fs = 0; fs < 2; ++fs) {
        ready(); if (fs) { put(DSTS,1); device(2); }
        setup(0x80,6,0x100,0,18);
        assert(memory.cpu[USB_CTRL_OFF+4] == 0xef);
        blob_save("build-shell/device.bin",memory.cpu+USB_CTRL_OFF,18); read_status();
        setup(0x80,6,0x200,0,255);
        assert(usb.ep[1].programmed == 75);
        assert(memory.cpu[USB_CTRL_OFF+65] == (fs ? 64 : 0));
        assert(memory.cpu[USB_CTRL_OFF+66] == (fs ? 0 : 2));
        blob_save(fs ? "build-shell/config-fs.bin" : "build-shell/config-hs.bin",memory.cpu+USB_CTRL_OFF,75);
        read_status();
        setup(0x80,6,0x700,0,255);
        assert(memory.cpu[USB_CTRL_OFF+1] == 7);
        assert(memory.cpu[USB_CTRL_OFF+65] == (fs ? 0 : 64)); read_status();
        addressed(); ntrace = 0; trace_enabled = 1;
        setup(0,9,1,0,0); no_data_status(); open_acm();
        uint8_t bytes[1024] = {0}; assert(cdc_write(bytes,sizeof bytes) == sizeof bytes);
        assert(cdc_service() == 0); device(1);
        for (unsigned bank = 2; bank <= 4; ++bank) if (usb.ep[bank].ending) end_event(bank);
        trace_save(fs ? "build-shell/acm-fs-trace.tsv" : "build-shell/acm-hs-trace.tsv");
        assert(get(DALEPENA) == 3 && !usb.configuration);
    }
    puts("PASS ACM descriptors: IAD/CDC interfaces/functionals, HS/FS and other-speed MPS; configuration/START/END traces");
}
static void line_data(const uint8_t *p, unsigned actual) {
    for (unsigned i = 0; i < 7; ++i) memory.cpu[USB_CTRL_OFF+i] = p[i];
    complete(0,USB_CTRL_CAP-actual,0);
}
static void write_status(void) {
    not_ready(1,2); assert(usb.state == EP0_STATUS_IN && usb_trb(1)[3] == 0x843);
    complete(1,0,0);
}
static void classes(void) {
    acm_ready(0);
    setup(0xa1,0x21,0,0,7); assert(memory.cpu[USB_CTRL_OFF+1] == 0xc2); read_status();
    const uint8_t line[7] = {0x80,0x25,0,0,0,0,8};
    setup(0x21,0x20,0,0,7);
    assert(usb.state == EP0_DATA_OUT && usb_trb(0)[2] == 1024 && usb_trb(0)[3] == 0x853);
    not_ready(0,1); overwrite_after_ack = 1; line_data(line,7);
    assert(cdc_line[1] == 0xc2); write_status(); assert(!memcmp(cdc_line,line,7));
    setup(0xa1,0x21,0,0,7); assert(!memcmp((const void *)(memory.cpu+USB_CTRL_OFF),line,7)); read_status();
    unsigned lens[] = {0,1,6,8,64,1024,1025,65535};
    for (unsigned i = 0; i < sizeof lens/sizeof lens[0]; ++i) {
        unsigned before = usb_diag.stalls;
        setup(0x21,0x20,0,0,lens[i]); assert(usb_diag.stalls == before+1 && usb.state == EP0_SETUP);
    }
    const unsigned bad[][5] = {{0x21,0x20,1,0,7},{0x21,0x20,0,1,7},{0xa1,0x20,0,0,7},
        {0x21,0x22,4,0,0},{0x21,0x22,1,1,0},{0x21,0x22,1,0,7},{0xa1,0x21,0,0,8},
        {0x21,0x23,1,0,0},{0x21,0,0,0,10}};
    for (unsigned i = 0; i < sizeof bad/sizeof bad[0]; ++i) {
        unsigned before = usb_diag.stalls;
        setup(bad[i][0],bad[i][1],bad[i][2],bad[i][3],bad[i][4]);
        assert(usb_diag.stalls == before+1);
    }
    for (unsigned actual = 6; actual <= 8; actual += 2) {
        unsigned before = usb_diag.stalls;
        setup(0x21,0x20,0,0,7); line_data(line,actual); assert(usb_diag.stalls == before+1);
    }
    uint8_t invalid[7] = {1,0,0,0,3,0,8};
    setup(0x21,0x20,0,0,7); line_data(invalid,7); assert(usb.state == EP0_SETUP);
    setup(0x21,0x20,0,0,7); not_ready(1,2); /* early status does not publish before data */
    assert(usb.state == EP0_DATA_OUT); line_data(line,7); assert(usb.state == EP0_STATUS_IN);
    complete(1,0,0);
    setup(0x21,0x20,0,0,7); device(1); assert(usb.ep[0].ending);
    end_event(0); assert(usb.state == EP0_SETUP);
    puts("PASS CDC class: OUT capacity/residual, status-only commit, early status, line roundtrip, malformed lengths/fields/directions, reset in OUT");
}
static void chains(void) {
    for (unsigned fs = 0; fs < 2; ++fs) {
        acm_ready(fs); unsigned mps = fs ? 64 : 512;
        assert(usb.ep[3].programmed == mps && usb_trb(3)[3] == 0x81b);
        blob_save(fs ? "build-shell/out-fs-trb.bin" : "build-shell/out-hs-trb.bin",
                  (const volatile uint8_t *)usb_trb(3),16);
        const unsigned lengths[] = {1,63,64,65,511,512,513,1024,4096};
        uint8_t bytes[4096]; for (unsigned i = 0; i < sizeof bytes; ++i) bytes[i] = i;
        for (unsigned j = 0; j < sizeof lengths/sizeof lengths[0]; ++j) {
            unsigned n = lengths[j], count = (n+mps-1)/mps + (n%mps == 0);
            assert(cdc_write(bytes,n) == n && cdc_service() == 0);
            assert(usb.ep[2].count == count && count <= 65);
            if (n == 4096) blob_save(fs ? "build-shell/in-fs-trbs.bin" : "build-shell/in-hs-trbs.bin",
                                    (const volatile uint8_t *)usb_trb(2),count*16);
            for (unsigned i = 0; i < count; ++i) {
                assert(usb_trb(2)[4*i+3] == (i+1 == count ? 0x813 : 0x15));
                assert(usb_trb(2)[4*i] == (uint32_t)(memory.dma+USB_BOUNCE_OFF+8192+i*mps));
                assert(usb_trb(2)[4*i+1] == 8);
                assert(usb_trb(2)[4*i+2] == (n-i*mps > mps ? mps : n-i*mps));
            }
            push_word((2 << 1) | (2 << 6)); pump(); assert(usb.ep[2].active); /* progress */
            push_word((2 << 1) | (7 << 6) | (6u << 24)); pump(); assert(usb.ep[2].active);
            bulk_complete(2,0); assert(!usb.ep[2].active);
        }
        const uint8_t short_packet[] = "help\r\n";
        for (unsigned i = 0; i < sizeof short_packet-1; ++i)
            memory.cpu[USB_BOUNCE_OFF+3*4096+i] = short_packet[i];
        overwrite_after_ack = 1; bulk_complete(3,mps-(sizeof short_packet-1));
        for (unsigned i = 0; i < sizeof short_packet-1; ++i) { uint8_t c; assert(cdc_read(&c) && c == short_packet[i]); }
        uint8_t c; assert(!cdc_read(&c));
        for (unsigned i = 0; i < 1024/mps; ++i) { assert(!cdc_service()); bulk_complete(3,0); }
        assert(cdc_rx_space() == 0 && !cdc_service() && !usb.ep[3].active);
        for (unsigned i = 0; i < mps; ++i) assert(cdc_read(&c));
        assert(!cdc_service() && usb.ep[3].active);
        guards();
    }
    acm_ready(0); usb_trb(3)[2] = 513; usb_trb(3)[3] &= ~1u;
    push_word((3<<1)|(1<<6)); assert(usb_pump() == -USB_E_TRANSFER);
    acm_ready(0); assert(cdc_write("test",4) == 4); assert(!cdc_service());
    push_word((2<<1)|(1<<6)); assert(usb_pump() == -USB_E_TRANSFER); /* HWO */
    puts("PASS bulk: HS/FS chains and exact-MPS final ZLP through 65 TRBs; short OUT residuals, RX backpressure, high bus address, progress/command not completion, HWO/residual guards");
}
static void lifecycle(void) {
    acm_ready(0); assert(cdc_write("pending",7) == 7); assert(!cdc_service());
    unsigned gen = cdc_generation(), tx = starts[2]; device(1);
    assert(!usb.configuration && cdc_generation() != gen);
    assert(usb.ep[2].ending && usb.ep[2].active);
    push_word((2<<1)|(1<<6)); pump(); assert(usb.ep[2].active); /* END still owns it */
    device(2); addressed(); setup(0,9,1,0,0); not_ready(1,2);
    assert(usb.state == EP0_WAIT_STATUS && starts[2] == tx);
    end_event(2); end_event(3); assert(usb.state == EP0_WAIT_STATUS);
    end_event(4); assert(usb.state == EP0_STATUS_IN);
    complete(1,0,0); assert(usb.configuration == 1 && !cdc_connected()); open_acm();
    assert(!usb.ep[2].active); /* old TX never resurfaces */
    setup(2,3,0,2,0); not_ready(1,2); assert(usb.state == EP0_WAIT_STATUS && usb.ep[3].ending);
    end_event(3); assert(usb.state == EP0_STATUS_IN); complete(1,0,0);
    assert(usb.ep[3].halted); setup(0x82,0,0,2,2); assert(memory.cpu[USB_CTRL_OFF] == 1); read_status();
    setup(2,1,0,2,0); no_data_status(); assert(!usb.ep[3].halted && !cdc_service() && usb.ep[3].active);
    setup(0,9,0,0,0); not_ready(1,2);
    for (unsigned b = 2; b <= 4; ++b) if (usb.ep[b].ending) end_event(b);
    assert(usb.state == EP0_STATUS_IN); complete(1,0,0); assert(get(DALEPENA) == 3);
    setup(0,9,1,0,0); no_data_status(); open_acm();
    assert(cdc_write("disconnect",10) == 10 && !cdc_service());
    push_word(1); assert(usb_pump() == -USB_E_DISCONNECTED);
    for (unsigned b = 0; b <= 4; ++b) assert(!usb.ep[b].active);
    assert(!cdc_connected() && !(get(DCTL)&0x80000000)); sticky(USB_E_DISCONNECTED);
    acm_ready(0); device(1); assert(usb_tick(99999) == 0 && usb_tick(1) == -USB_E_END_TIMEOUT);
    acm_ready(0); assert(cdc_write("old session",11) == 11 && !cdc_service());
    setup(0x21,0x22,0,0,0); no_data_status();
    assert(cdc_connected() && !usb.ep[2].ending && !usb.ep[3].ending);
    assert(!cdc_service() && usb.ep[2].ending && usb.ep[3].ending);
    end_event(2); end_event(3); open_acm(); assert(!usb.ep[2].active);
    setup(0,9,1,0,0); not_ready(0,2); /* cancel deferred configuration */
    assert(usb.state == EP0_SETUP && !usb.configuration);
    setup(0x80,6,0x100,0,18); /* unrelated EP0 IN while data ENDs drain */
    for (unsigned b = 2; b <= 4; ++b) if (usb.ep[b].ending) end_event(b);
    assert(get(DALEPENA) == 3 && usb.state == EP0_DATA_IN); read_status();
    puts("PASS lifecycle: reset during TX, deferred configuration until END events, fresh ACM session, endpoint halt/clear, config0/1, disconnect during TX, bulk END timeout");
}
static char captured[262144];
static unsigned captured_length;
static FILE *probe_session;
static unsigned hold_tx;
static FILE *nand_wire_capture;
static void drive(unsigned steps) {
    while (steps--) {
#ifdef PERF_PULL_BYTES
        pull_advance(1);
#endif
        pump(); assert(!cdc_service());
        unsigned accesses = probe_model_accesses(), nf_before=nf_diag.state;
        shell_service();
        assert(probe_model_accesses()-accesses <= 4 || ((nf_before==NF_UNUSED || nf_before==NF_OBSERVED) && nf_diag.state!=nf_before));
        assert(!cdc_service());
        unsigned retire=!hold_tx || (hold_tx==2 && !usb.ep[2].stream);
#ifdef PERF_PULL_BYTES
        if (pull_complete_every && ++pull_turn%pull_complete_every && usb.ep[2].stream) retire=0;
#endif
        if (retire && usb.ep[2].active && !usb.ep[2].ending) {
            unsigned n = usb.ep[2].programmed;
            if (nand_wire_capture) assert(fwrite((const void *)(memory.cpu+usb.ep[2].buffer_offset),1,n,nand_wire_capture)==n);
            else {
                assert(captured_length+n < sizeof captured);
                for (unsigned i = 0; i < n; ++i) captured[captured_length++] = memory.cpu[usb.ep[2].buffer_offset+i];
                captured[captured_length] = 0;
            }
            bulk_complete(2,0);
        }
        if (usb.ep[4].active && !usb.ep[4].ending) bulk_complete(4,0);
        shell_tick(shell_fast_active()?1:100);
    }
}
static void input_bytes(const void *data, unsigned length) {
    static unsigned filled, posted, epoch;
    const uint8_t *p = data;
    while (length) {
        drive(4);
        for (unsigned wait = 0; !usb.ep[3].active && wait < 10000; ++wait) drive(1);
        assert(usb.ep[3].active);
        if (posted!=starts[3] || epoch!=cdc_generation()) {
            filled=0;posted=starts[3];epoch=cdc_generation();
        }
        unsigned n = length > usb.ep[3].programmed-filled ? usb.ep[3].programmed-filled : length;
        for (unsigned i = 0; i < n; ++i) memory.cpu[usb.ep[3].buffer_offset+filled+i] = p[i];
        filled+=n;
        /* A host write boundary is not a USB short packet. Full-MPS pieces
         * keep the same TRB owned until its length or a real short packet. */
        if (filled==usb.ep[3].programmed || n%usb.ep[3].mps) {
            bulk_complete(3,usb.ep[3].programmed-filled);filled=0;
        }
        length -= n; p += n;
    }
}
static void run_command(const char *s) {
    captured_length = 0; captured[0] = 0; input_bytes(s,strlen(s)); drive(200);
    if (probe_session) {
        assert(fprintf(probe_session,"HOST: %sDEVICE:\n",s)>0);
        assert(fwrite(captured,1,captured_length,probe_session)==captured_length);
        assert(fputc('\n',probe_session)!=EOF);
    }
}
static void shell_tests(void) {
    static FATFS volume;
    shell_fixture_init(); assert(!f_mount(&volume,"0:",1));
    acm_ready(0); fixture_boot_shell(0); drive(20); assert(strstr(captured,"card push"));
    run_command("help\r\nver\nls\rcat ZLOG.TXT\n");
    assert(strstr(captured,"dump <lba") && strstr(captured,"rev43 usb-shell"));
    assert(strstr(captured,"13 ZLOG.TXT") && strstr(captured,"rev16 alive\r\n"));
    blob_save("build-shell/example-session.txt",(const volatile uint8_t *)captured,captured_length);
    run_command("cat BIG.TXT\n"); assert(captured_length == 8192+4);
    for (unsigned i = 0; i < 8192; ++i) assert((uint8_t)captured[i] == (uint8_t)i);
    run_command("dump 0\n"); assert(strstr(captured,"LBA 0\r\n0000") && strstr(captured,"01f0"));
    run_command("dump 0x0\n"); assert(strstr(captured,"01f0"));
    unsigned reads = shell_fixture_reads();
    run_command("dump 18446744073709551616\ndump -1\ncat ../ZLOG.TXT\n");
    assert(strstr(captured,"ERR") && shell_fixture_reads() == reads);
    run_command("caX\bt ZLOG.TXT\r\n"); assert(strstr(captured,"rev16 alive"));
    char oversized[2048]; memset(oversized,'a',sizeof oversized); memcpy(oversized,"cat ",4);
    captured_length = 0; input_bytes(oversized,sizeof oversized); input_bytes("\nhelp\n",6); drive(200);
    assert(strstr(captured,"oversized") && strstr(captured,"dump <lba"));
    const char nul[] = "cat ZLOG.TXT\0\nver\n";
    captured_length = 0; input_bytes(nul,sizeof nul-1); drive(200);
    assert(strstr(captured,"invalid") && !strstr(captured,"rev16 alive") && strstr(captured,"rev43"));
    unsigned rng = 0x12345678;
    for (unsigned run = 0; run < 128; ++run) {
        uint8_t bytes[300]; bytes[0] = 0;
        for (unsigned i = 1; i < sizeof bytes-1; ++i) { rng = rng*1664525+1013904223; bytes[i] = rng >> 24; }
        bytes[sizeof bytes-1] = '\n'; captured_length = 0;
        input_bytes(bytes,sizeof bytes); drive(120); guards();
    }
    run_command("help\n"); assert(strstr(captured,"dump <lba"));
    unsigned hooks = shell_fixture_hooks(); shell_fixture_delay();
    run_command("dump 0\n"); assert(shell_fixture_hooks() > hooks && strstr(captured,"01f0")); shell_fixture_auto();
    shell_fixture_delay(); reset_in_storage = 1; run_command("dump 0\n");
    assert(!usb.configuration && !strstr(captured,"LBA 0")); shell_fixture_auto();
    for (unsigned b = 2; b <= 4; ++b) if (usb.ep[b].ending) end_event(b);
    device(2); configured(); open_acm(); drive(50);
    run_command("cat ZLOG.TXT\n"); assert(strstr(captured,"rev16 alive"));
    fixture_boot_shell(FR_NO_FILESYSTEM); drive(20);
    run_command("help\nver\nls\ncat ZLOG.TXT\n");
    assert(strstr(captured,"dump <lba") && strstr(captured,"filesystem unavailable"));
    assert(usb.configuration && cdc_connected());
    assert(!f_mount(0,"0:",0)); shell_fixture_destroy();
    puts("PASS shell+real FatFs/NVMe: root listing/ZLOG, 8192 binary bytes, sector hexdump, strict LBA/name validation, CR/LF/backspace, oversized/NUL/binary fuzz, USB during delayed storage, reset in storage, mount-failure shell");
}
static void control_shell_sessions(void) {
    static FATFS volume;
    shell_fixture_init(); assert(!f_mount(&volume,"0:",1));
    shell_fixture_usb_enabled = 1;
    for (unsigned value = 0; value < 5; ++value) {
        ready(); configured(); fixture_boot_shell(0);
        captured_length = 0; captured[0] = 0;
        if (value < 4) {
            setup(0x21,0x22,value,0,0); no_data_status();
            assert(cdc_connected() && !usb_diag.stalls);
            drive(20); assert(strstr(captured,"rev43"));
        }
        /* value4 sends no line-state request: the first bulk command opens. */
        run_command("help\r\nver\nls\rcat ZLOG.TXT\n");
        assert(strstr(captured,"dump <lba") && strstr(captured,"rev43"));
        assert(strstr(captured,"13 ZLOG.TXT") && strstr(captured,"rev16 alive\r\n"));
        assert(cdc_connected() && !usb_diag.failure && !usb_diag.stalls);
        printf("PASS shell help/ver/ls/cat: %s%u, no stalls\n",value < 4 ? "line-state=" : "bulk-only case=",value);
    }
    assert(!f_mount(0,"0:",0)); shell_fixture_destroy();
}
static void probe_shell_tests(void) {
    probe_session=fopen("build-shell/peekpoke-session.txt","w"); assert(probe_session);
    assert(fputs("SYNTHETIC native bus/abort model, not camera output\n",probe_session)>=0);
    probe_model_reset(); acm_ready(0); fixture_boot_shell(FR_NO_FILESYSTEM); drive(20);
    run_command("ver\n");
    assert(strstr(captured,"usb_diag=0x") && strstr(captured,"app_diag=0x") && strstr(captured,"probe=ready"));
    run_command("poke 0x840220000 deadbeef\npeek 0x840220000 4\n");
    assert(strstr(captured,"wrote=0xdeadbeef read=0xdeadbeef"));
    assert(strstr(captured,"0000000840220000  ef be ad de") && probe_model_writes()==1);
    run_command("poke 35435708416 4294967295\npeek 35435708416 0X4\n");
    assert(strstr(captured,"wrote=0xffffffff read=0xffffffff") && strstr(captured,"ff ff ff ff"));
    unsigned before=probe_model_accesses();
    run_command("peek d151058\n"); assert(probe_model_accesses()-before==64);
    assert(strstr(captured,"000000000d151148"));
    before=probe_model_accesses();
    run_command("peek 0x40000000 0x400\n"); assert(probe_model_accesses()-before==256);
    assert(strstr(captured,"00000000400003f0"));
    const char *invalid[]={"peek\n","poke\n","poke 0x840220000\n","peek 0x\n","peek 1 4\n",
        "peek 0x40000000 0\n","peek 0x40000000 3\n","peek 0x40000000 1028\n",
        "peek 0x40000000 4 8\n","peek 0x40000000 xyz\n","poke 0x840220000 0x100000000\n",
        "poke 0x840220000 1 extra\n","poke 0x840220001 1\n","peek -4\n",
        "peek 0xfffffffffffffffC 8\n"};
    before=probe_model_accesses();
    for(unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i) {
        run_command(invalid[i]); assert(strstr(captured,"ERR") && probe_model_accesses()==before);
    }
    /* The unrestricted dev parser admits aligned addresses across the old
     * range boundary. Actual bus faults are observed by the trap below. */
    run_command("peek 0x47fffffc 8\n");
    assert(probe_model_accesses()==before+2 && !strstr(captured,"ERR"));
    before=probe_model_accesses();
    probe_model_abort(3,0); /* fault after two successful loads in the first row */
    run_command("peek 0x40000000\n");
    assert(probe_model_accesses()==before+3 && strstr(captured,"ERR bus error (read)"));
    assert(strstr(captured,"ESR=0x0000000096000010 FAR=0x0000000040000008"));
    assert(probe_fault.faulted && !probe_fault.active && strstr(captured,"> "));
    run_command("peek malformed\n"); assert(strstr(captured,"ERR") && !probe_fault.faulted && !probe_fault.esr);
    run_command("help\nver\npeek 0x40000000 4\n");
    assert(strstr(captured,"peek/poke") && strstr(captured,"rev43") && !strstr(captured,"ERR"));
    assert(!probe_fault.faulted && !probe_fault.esr);
    probe_model_abort(1,0); before=probe_model_accesses();
    run_command("poke 0x840220000 0x12345678\n");
    assert(strstr(captured,"bus error (write; outcome unknown)") && probe_model_accesses()==before+1);
    assert(strstr(captured,"ESR=0x0000000096000050")); /* no readback after failed store */
    run_command("peek 0x840220000 4\n"); assert(strstr(captured,"ff ff ff ff"));
    probe_model_abort(2,1); before=probe_model_accesses();
    run_command("poke 0x840220000 0x12345678\n");
    assert(strstr(captured,"bus error (readback after write)") && strstr(captured,"[FnV: invalid]"));
    assert(probe_model_accesses()==before+2);
    run_command("peek 0x840220000 4\n"); assert(strstr(captured,"78 56 34 12"));
    probe_model_mismatch(); run_command("poke 0x840220000 42\n");
    assert(strstr(captured,"ERR readback mismatch") && strstr(captured,"wrote=0x0000002a read=0x0000002b"));
    probe_ready=0; before=probe_model_accesses(); run_command("peek 0x40000000 4\npoke 0x840220000 1\n");
    assert(strstr(captured,"trap unavailable") && before==probe_model_accesses()); probe_ready=1;
    /* Reset cancels an unfinished max-length peek without further bus reads. */
    input_bytes("peek 0x40000000 0x400\n",22); drive(3);
    before=probe_model_accesses(); device(1); drive(5); assert(probe_model_accesses()==before);
    for (unsigned b=2;b<=4;++b) if (usb.ep[b].ending) end_event(b);
    device(2); configured(); open_acm(); drive(20); assert(probe_model_accesses()==before);
    run_command("mem write 0x840220000 0x12345678\nmem read 0x840220000 4\n");
    assert(strstr(captured,"wrote=0x12345678") && strstr(captured,"78 56 34 12"));
    before=probe_model_accesses();
    run_command("mem rd 0x40000000\nmem wr 0x840220000 1\nread 0x40000000\nwrite 0x840220000 1\n");
    assert(before==probe_model_accesses() && strstr(captured,"use mem read or mem write"));
    run_command("help\nver\n"); assert(strstr(captured,"rev43") && cdc_connected() && !usb_diag.failure);
    assert(strstr(captured,"mem read <addr>") && strstr(captured,"mem write <addr>"));
    assert(!fclose(probe_session)); probe_session=0;
    puts("PASS peek/poke shell: aligned row budget, defaults/max, hex/decimal, malformed arguments, read/write/readback aborts, FnV, mismatch, no retries, fault reset and surviving CDC session");
}
#include "test_nand_probe.c"
#include "test_nf_init.c"
#include "test_nf_configure.c"
#include "test_filexfer.c"
#include "test_nand.c"
#include "test_nand_sweep.c"
#include "test_nand_main.c"
#include "test_nand_open.c"
#include "test_nand_write.c"
#include "test_nor_shell.c"
#include "test_nor_stream.c"
#include "test_nor_dump.c"
#include "test_nor_z8.c"
#include "test_xfer_diag.c"
#include "test_throughput.c"
#include "test_rx_lease.c"
#include "test_perf.c"
#if PAYLOAD_SAP1
#include "test_sap1_dev.c"
#endif
int main(int argc, char **argv) {
#if PAYLOAD_SAP1
    if (argc==2 && !strcmp(argv[1],"--sap1-dev-tests")) { sap1_dev_tests(); return 0; }
#endif
    if (argc==2 && !strcmp(argv[1],"--wire-nand")) return wire_peer(0,2);
    if (argc==2 && !strcmp(argv[1],"--wire-bench")) return wire_peer(0,1);
    if (argc == 2 && !strcmp(argv[1],"--wire")) return wire_peer(0,0);
    if (argc == 2 && !strcmp(argv[1],"--wire-hello-race")) return wire_peer(1,0);
    setvbuf(stdout,0,_IOLBF,0);
    if (argc==2 && !strcmp(argv[1],"--nor-tests")) { nor_shell_tests();return 0; }
    if (argc==2 && !strcmp(argv[1],"--nor-stream-tests")) { nor_stream_tests();return 0; }
#ifdef PAYLOAD_MODEL_Z8
    if (argc==2 && !strcmp(argv[1],"--z8-nor-tests")) { z8_nor_tests();z8_nor_stream_tests();return 0; }
#endif
    if (argc==2 && !strcmp(argv[1],"--lease-tests")) { rx_lease_tests(); return 0; }
    if (argc==2 && !strcmp(argv[1],"--nand-sweep-tests")) { nand_sweep_tests();return 0; }
    if (argc==2 && !strcmp(argv[1],"--nand-open-tests")) { nand_open_tests();return 0; }
    if (argc==2 && !strcmp(argv[1],"--nand-write-tests")) { nand_write_tests();return 0; }
    if (argc==2 && !strcmp(argv[1],"--nand-main-tests")) { nand_main_tests();return 0; }
    if (argc==2 && !strcmp(argv[1],"--nand-tests")) { nand_tests();return 0; }
    if (argc==2 && !strcmp(argv[1],"--nand-raw-tests")) { nand_raw_tests();return 0; }
    if (argc==2 && !strcmp(argv[1],"--nand-scout-control-tests")) { scout_more_tests(0);return 0; }
    if (argc==2 && !strcmp(argv[1],"--nand-simple-tests")) { nand_simple_tests();return 0; }
    if (argc==2 && !strcmp(argv[1],"--nand-scan-tests")) { nand_scan_tests();return 0; }
    if (argc==2 && !strcmp(argv[1],"--nand-scout-tests")) { nand_scout_tests();return 0; }
    if (argc==2 && !strcmp(argv[1],"--nf-tests")) { nf_init_tests(); nf_configure_tests(); return 0; }
    test_initialization(); test_init_failures(); test_ring();
    probe_policy_tests();
    descriptors(); classes(); chains(); lifecycle(); shell_tests(); control_shell_sessions(); probe_shell_tests(); nand_probe_tests();
    filexfer_tests();
    nor_shell_tests(); nor_stream_tests();
    nor_dump_tests();
    xfer_diag_tests(); throughput_tests(); rx_lease_tests(); perf_tests(); nf_init_tests(); nf_configure_tests(); nand_tests(); nand_sweep_tests(); nand_main_tests(); nand_open_tests();
    nand_write_tests();
    puts("ALL USB SHELL OFFLINE FIXTURES PASS"); return 0;
}
