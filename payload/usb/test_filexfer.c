/* Included by test_shell.c: real USB/CDC/shell/FatFs/NVMe, synthetic media.
 * Fault wrappers supplement actual NVMe completion failures and disk-full. */
static unsigned short_write, close_failure, read_failure;
static unsigned nand_corrupt_read;
static unsigned dump_reset_on_write, dump_fail_write, dump_fail_sync, dump_write_calls;
static unsigned write_spin_budget, read_spin_budget, sync_spin_budget;
FRESULT __real_f_write(FIL *,const void *,UINT,UINT *);
FRESULT __real_f_read(FIL *,void *,UINT,UINT *);
FRESULT __real_f_close(FIL *);
FRESULT __real_f_sync(FIL *);
FRESULT __wrap_f_write(FIL *f,const void *p,UINT n,UINT *done) {
    assert(n <= (nand_active() ? 32768u : SHELL_NOR_DUMP_CHUNK));
    if (lease_write_hook) lease_write_hook(p,n);
    if (write_spin_budget) {
        assert(shell_diag.io_active); shell_tick(write_spin_budget); write_spin_budget=0;
    }
    ++dump_write_calls;
    if (dump_reset_on_write) { reset_in_storage=dump_reset_on_write; dump_reset_on_write=0; }
    if (dump_fail_write) { dump_fail_write=0; shell_fixture_fail_opcode(1); }
    if (short_write) { short_write=0; n=n>7 ? 7 : 0; }
    return __real_f_write(f,p,n,done);
}
FRESULT __wrap_f_sync(FIL *f) {
    if (sync_spin_budget) {
        assert(shell_diag.io_active); shell_tick(sync_spin_budget); sync_spin_budget=0;
    }
    if (dump_fail_sync) { dump_fail_sync=0; shell_fixture_fail_opcode(0); }
    return __real_f_sync(f);
}
FRESULT __wrap_f_read(FIL *f,void *p,UINT n,UINT *done) {
#ifdef PERF_PULL_BYTES
    pull_advance(5);
#endif
    assert(n <= (nand_active() ? 32768u : CDC_STREAM_CHUNK)); /* nand verify reads through main staging */
    if (read_spin_budget) {
        assert(shell_diag.io_active); shell_tick(read_spin_budget); read_spin_budget=0;
    }
    if (read_failure && !--read_failure) { *done=0; return FR_DISK_ERR; }
    FRESULT r=__real_f_read(f,p,n,done);
    if (nand_corrupt_read && *done) { ((uint8_t *)p)[0]^=1;nand_corrupt_read=0; }
    return r;
}
FRESULT __wrap_f_close(FIL *f) {
    FRESULT r=__real_f_close(f);
    if (close_failure) { close_failure=0; return FR_DISK_ERR; }
    return r;
}
static FATFS xfer_volume;
static void start_xfer_fixture(unsigned fs) {
    short_write=close_failure=read_failure=hold_tx=nand_corrupt_read=0;
    dump_reset_on_write=dump_fail_write=dump_fail_sync=dump_write_calls=0;
    shell_fixture_init(); assert(!f_mount(&xfer_volume,"0:",1));
    shell_fixture_allow_write(); acm_ready(fs); shell_init(0); drive(20);
    captured_length=0; captured[0]=0;
}
static void end_xfer_fixture(void) {
    shell_fixture_protected(); assert(!f_mount(0,"0:",0)); shell_fixture_destroy();
}
static void fresh_session(void) {
    device(1);
    for (unsigned b=0;b<=4;++b) if (usb.ep[b].ending) end_event(b);
    device(2); configured(); open_acm(); drive(20);
    captured_length=0; captured[0]=0;
}
static void receive_file(const char *name,const void *data,unsigned size,const char *eol) {
    char command[128]; snprintf(command,sizeof command,"recv %s %u%s",name,size,eol);
    run_command(command);
    assert(strstr(captured,"READY "));
    if (size) {
        captured_length=0; captured[0]=0; input_bytes(data,size); drive(200);
    }
    char done[40]; snprintf(done,sizeof done,"DONE %08x\r\n> ",crc32_update(UINT32_MAX,data,size)^UINT32_MAX);
    assert(strstr(captured,done));
}
static void check_get(const char *name,const void *data,unsigned size) {
    char command[128], header[40], trailer[40];
    snprintf(command,sizeof command,"get %s\n",name); run_command(command);
    unsigned h=(unsigned)snprintf(header,sizeof header,"SIZE %u\r\n",size);
    unsigned t=(unsigned)snprintf(trailer,sizeof trailer,"\r\nDONE %08x\r\n> ",crc32_update(UINT32_MAX,data,size)^UINT32_MAX);
    assert(captured_length==h+size+t && !memcmp(captured,header,h));
    assert(!memcmp(captured+h,data,size) && !memcmp(captured+h+size,trailer,t));
}
static void assert_quarantine(void) {
    unsigned writes=shell_fixture_writes(), probes=probe_model_accesses();
    run_command("mem write 0x840220000 42\nhelp\nrecv EVIL.BIN 0\n");
    assert(!captured_length && writes==shell_fixture_writes() && probes==probe_model_accesses());
    fresh_session(); run_command("help\nver\n"); assert(strstr(captured,"ZFlashCore") && cdc_connected());
}
static void filexfer_tests(void) {
    assert((crc32_update(UINT32_MAX,"123456789",9)^UINT32_MAX)==0xcbf43926);
    assert((crc32_update(UINT32_MAX,"",0)^UINT32_MAX)==0);
    unsigned char bytes[2049];
    for(unsigned i=0;i<sizeof bytes;++i)bytes[i]=(unsigned char)(i*37+11);
    const char command_data[]="\nmem write 0x840220000 42\r\nhelp\0\xff";
    memcpy(bytes,command_data,sizeof command_data);
    for(unsigned fs=0;fs<2;++fs) {
        start_xfer_fixture(fs);
        unsigned probes=probe_model_accesses(), hooks=shell_fixture_hooks();
        receive_file("A file.bin",bytes,sizeof bytes,fs ? "\r\n" : "\n");
        assert(probe_model_accesses()==probes && shell_fixture_hooks()>hooks);
        unsigned writes=shell_fixture_writes(), flushes=shell_fixture_flushes();
        assert(writes && flushes);
        check_get("A file.bin",bytes,sizeof bytes);
        run_command("crc A file.bin\n");
        char expected[50]; snprintf(expected,sizeof expected,"CRC %08x %zu\r\n> ",crc32_update(UINT32_MAX,bytes,sizeof bytes)^UINT32_MAX,sizeof bytes);
        assert(!strcmp(captured,expected));
        run_command("ls\ncat ZLOG.TXT\ndump 0\n");
        assert(strstr(captured,"rev16 alive") && writes==shell_fixture_writes() && flushes==shell_fixture_flushes());
        receive_file("A file.bin","abc",3,"\n"); check_get("A file.bin","abc",3);
        receive_file("EMPTY.BIN","",0,"\n"); check_get("EMPTY.BIN","",0);
        run_command("crc EMPTY.BIN\n"); assert(!strcmp(captured,"CRC 00000000 0\r\n> "));
        /* A split CRLF must be consumed before READY, never as the first data byte. */
        run_command("recv LF.BIN 2\r"); assert(!strstr(captured,"READY"));
        input_bytes("\n",1); drive(30); assert(strstr(captured,"READY 2"));
        input_bytes("\n\0",2); drive(30); check_get("LF.BIN","\n\0",2);
        run_command("recv LIMIT.BIN 134217728\n");
        assert(strstr(captured,"READY 134217728\r\n"));
        fresh_session();
        const char *bad[]={"recv ../bad 0\n","recv bad/thing 0\n","recv x:bad 0\n","recv bad. 0\n",
            "recv BAD* 0\n","recv . 0\n","recv .. 0\n","recv name -1\n","recv name 0x10\n",
            "recv name 134217729\n","recv name 18446744073709551616\n","recv name\n","recv\n",
            "get ../bad\n","crc /bad\n","get bad.\n","crc\n"};
        writes=shell_fixture_writes();
        for(unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {run_command(bad[i]);assert(strstr(captured,"ERR"));}
        assert(writes==shell_fixture_writes());
        run_command("get HUGE.BIN\ncrc HUGE.BIN\nrecv HUGE.BIN 1\n");
        assert(strstr(captured,"ERR 103 file-too-large") && strstr(captured,"ERR 103 existing-too-large"));
        assert(writes==shell_fixture_writes() && !strstr(captured,"READY"));
        run_command("get MISSING.BIN\nhelp\n"); assert(strstr(captured,"ERR 4 open") && strstr(captured,"mem read"));
        unsigned char word[512]={0};
        assert(disk_write(0,word,0x57,1)==RES_WRPRT);
        _Alignas(4096) unsigned char page[4096]={0};
        assert(blk_write(0x40,1,page)==NVME_E_PROTECTED && writes==shell_fixture_writes());
        /* RX capacity/OUT retirement: fill both1024-byte queue slots without shell consumption. */
        run_command("recv PRESS.BIN 1024\n");
        for(unsigned sent=0;sent<1024;) {
            assert(!cdc_service() && usb.ep[3].active);
            unsigned n=usb.ep[3].programmed;
            for(unsigned i=0;i<n;++i) memory.cpu[usb.ep[3].buffer_offset+i]=bytes[sent+i];
            bulk_complete(3,0); sent+=n;
        }
        assert(!cdc_service() && !usb.ep[3].active);
        drive(100); assert(cdc_rx_space()==1024 && strstr(captured,"DONE"));
        check_get("PRESS.BIN",bytes,1024);
        /* Overrun is quarantined; no trailing command can execute. */
        run_command("recv OVER.BIN 1\n"); input_bytes("xmem write 0x840220000 9\n",24); drive(100);
        assert(strstr(captured,"ERR 101 excess-data") && strstr(captured,"RESET_REQUIRED")); assert_quarantine();
        run_command("recv TIME.BIN 512\n"); input_bytes(bytes,17); drive(5);
        shell_tick(SHELL_XFER_IDLE_US); drive(30);
        assert(strstr(captured,"ERR 105 idle-timeout") && !strstr(captured,"DONE")); assert_quarantine();
        run_command("recv CR.BIN 1\r"); shell_tick(SHELL_XFER_IDLE_US); drive(30);
        assert(strstr(captured,"ERR 105") && strstr(captured,"RESET_REQUIRED")); assert_quarantine();
        /* Actual FatFs full-volume result is FR_OK with a short byte count. */
        xfer_volume.free_clst=0;
        run_command("recv FULL.BIN 512\n"); input_bytes(bytes,512); drive(30);
        assert(strstr(captured,"ERR 0 short-write written=0")); assert_quarantine();
        xfer_volume.free_clst=UINT32_MAX;
        short_write=1;
        run_command("recv PART.BIN 512\n"); input_bytes(bytes,512); drive(30);
        assert(strstr(captured,"ERR 0 short-write written=7")); assert_quarantine(); check_get("PART.BIN",bytes,7);
        run_command("recv CLOSE.BIN 0\n"); /* normal empty transfer already complete */
        run_command("recv CLOSE.BIN 1\n"); close_failure=1; input_bytes("x",1); drive(30);
        assert(strstr(captured,"ERR 1 close") && !strstr(captured,"DONE")); assert_quarantine();
        /* Binary get read failure has no DONE and cannot become a successful pull. */
        read_failure=1; run_command("get BIG.TXT\n");
        assert(!memcmp(captured,"SIZE 8192\r\n",11));
        assert(strstr(captured+11,"ERR 1 read") && !strstr(captured+11,"DONE")); assert_quarantine();
        /* Host stops draining IN: bounded TX queues and transfer timeout. */
        hold_tx=1; run_command("get BIG.TXT\n"); shell_tick(SHELL_XFER_IDLE_US); drive(30);
        hold_tx=0; drive(100); assert_quarantine();
        /* Reset while a write's completion hook pumps USB: no DONE in the new session. */
        run_command("recv RESET.BIN 512\n"); reset_in_storage=1;
        captured_length=0; input_bytes(bytes,512); drive(20);
        assert(!usb.configuration && !strstr(captured,"DONE"));
        for(unsigned b=0;b<=4;++b)if(usb.ep[b].ending)end_event(b);
        device(2); configured(); open_acm(); drive(30); check_get("RESET.BIN",bytes,512);
        run_command("recv REOPEN.BIN 512\n"); reset_in_storage=2;
        captured_length=0; captured[0]=0; input_bytes(bytes,512); drive(50);
        assert(cdc_connected() && strstr(captured,"mem read <addr>") && !strstr(captured,"DONE"));
        check_get("REOPEN.BIN",bytes,512);
        /* Adversarial dirty FatFs window: observer-triggered writeback is blocked. */
        writes=shell_fixture_writes(); flushes=shell_fixture_flushes();
        xfer_volume.wflag=1; xfer_volume.winsect=0x58;
        run_command("ls\ncat ZLOG.TXT\nget ZLOG.TXT\ncrc ZLOG.TXT\ndump 0\n");
        assert(strstr(captured,"ERR") && writes==shell_fixture_writes() && flushes==shell_fixture_flushes());
        xfer_volume.wflag=0;
        end_xfer_fixture();
    }
    for(unsigned opcode=0;opcode<=1;++opcode) {
        start_xfer_fixture(0); run_command("recv IOFAIL.BIN 512\n");
        shell_fixture_fail_opcode(opcode); input_bytes(bytes,512); drive(100);
        assert(strstr(captured,opcode ? "ERR 1 write" : "ERR 1 sync"));
        assert(!strstr(captured,"DONE") && !nvme_is_ready() && cdc_connected());
        assert_quarantine(); end_xfer_fixture();
    }
    puts("PASS filexfer: CRC vectors; HS/FS binary recv/get/crc; zero/partial/overwrite/spaces; LF/CRLF; read-only observers and protected LBAs; RX/TX backpressure; oversized/overrun/timeout/quarantine; real disk-full/NVMe write+flush errors; short-write/close/read errors; reset inside write; canonical mem read/write and aliases");
}
#include "tests/nor_model.h"
static void nor_model_attach(void);
extern void shell_fixture_large(void);
static void nand_peer_setup(void);
static int wire_peer(unsigned lose_first_ver,unsigned large) {
    /* Local pipe peer for the Python helper tests; never opens a device. */
    probe_model_reset();
    if (large==2) nand_peer_setup();
    else if (large) {
        shell_fixture_large(); assert(!f_mount(&xfer_volume,"0:",1)); shell_fixture_allow_write();
        acm_ready(0); shell_init(0); drive(20); nor_model_attach(); model_full_read_pattern=1;
    } else start_xfer_fixture(0);
    captured_length=0; shell_init(0); drive(20);
    for (;;) {
        unsigned had_output=captured_length;
        unsigned off=0;
        while(off<captured_length) {
            ssize_t n=write(STDOUT_FILENO,captured+off,captured_length-off); assert(n>0); off+=(unsigned)n;
        }
        captured_length=0; captured[0]=0;
        /* File IN is autonomous after its command. A blocking stdin read here
         * used to prevent this peer testing large downloads at all. */
        struct pollfd p={STDIN_FILENO,POLLIN,0};
        int ready=poll(&p,1,had_output || shell_diag.job ? 0 : 1); assert(ready>=0);
        if(ready) {
            uint8_t data[16384]; ssize_t n=read(STDIN_FILENO,data,sizeof data);
            if(n<=0)break;
            input_bytes(data,(unsigned)n);
            if(lose_first_ver) {
                assert(n>=4 && !memcmp(data,"ver",3));lose_first_ver=0;
                setup(0x21,0x22,0,0,0);no_data_status();assert(!cdc_service());
                for(unsigned bank=2;bank<=3;++bank)if(usb.ep[bank].ending)end_event(bank);
            }
        }
        drive(8);
    }
    end_xfer_fixture(); return 0;
}
