/* Rev38 unconditional sweep; synthetic controller and console only. */
#include "nand_scan.h"
static void sweep_schedule(unsigned block) {
    nm.never=nm.guard_before=nm.guard_after=nm.content_kind=nm.fail_at=nm.clock_frozen=0;
    nm.override_stage=nm.override_value=0;nm.dma_bytes=NAND_SPAN;nm.access_us=1;nm.completion=0x8000;
    if (block==0 || block==10 || block==11 || block==511 || block==1023) {
        nm.content_kind=block==511 ? 6 : 1;nm.content_offset=block==1023 ? 2071 : 100;
    }
    if (block>=20 && block<32) nm.completion=(block&1) ? 0xc002 : 0xc000;
    if (block==32) { nm.never=1;nm.access_us=2000; }
    if (block==33) nm.guard_after=1;
    if (block==34) nm.dma_bytes=1000;
    if (block==35) nm.fail_at=nm.accesses+1;
    if (block==36) nm.clock_frozen=1;
    if (block==37) { nm.override_stage=600;nm.override_value=UINT32_MAX; }
    if (block==38) nm.content_kind=5;
    if (block==39) { nd.quarantined=nd.poison=1;nd.reason=ND_LEASE; }
}
static void sweep_direct(unsigned fs,unsigned mixed) {
    scout_setup(fs);uint8_t control[128],records[0x4000];
    memcpy(control,(const void *)&sc,sizeof control);
    memset(nand_arena+0x4000,0x67,0x4000);memcpy(records,nand_arena+0x4000,sizeof records);
    char command[]="scan 12345678";assert(nand_command(command,1,1)==0 && nand_active());
    char other[]="scan 87654321";assert(nand_command(other,1,1)==ND_BUSY && sweep.nonce==0x12345678);
    char path[100];snprintf(path,sizeof path,"build-shell/sweep-native-%u-%u.txt",fs,mixed);
    FILE *f=fopen(path,"w");assert(f);
    unsigned rec=0,hex=0,done=0,steps=0;
    while (nand_active()) {
        if (!sweep.phase) {
            assert(sweep.block==rec);
            if (mixed) sweep_schedule(sweep.block);
            /* Cancellation is not a scan exit, even after software quarantine. */
            nand_cancel_job();assert(nand_active());
        }
        char line[1024];unsigned block=sweep.block;assert(!nand_step(line,511) && sweep.block==block);
        unsigned n=nand_step(line,sizeof line);assert(n<512 && ++steps<2000);
        assert(!memcmp(control,(const void *)&sc,sizeof control));assert(!memcmp(records,nand_arena+0x4000,sizeof records));
        if (!n) continue;
        line[n]=0;assert(strstr(line,"nonce=12345678") && !strstr(line,"SCAN_ABORT") && !strstr(line,"diagnostic_only"));
        assert(fwrite(line,1,n,f)==n);
        if (!strncmp(line,"SCAN_REC ",9)) {
            if (mixed && rec>=20 && rec<=38) assert(strstr(line,"cls=ERR"));
            if (mixed && rec==39) assert(strstr(line,"cls=FF"));
            if (mixed && (rec==20 || rec==32 || rec==35)) assert(strstr(line,"crc=UNKNOWN") && strstr(line,"hdr=UNKNOWN"));
            ++rec;
        } else if (!strncmp(line,"SCAN_HEX ",9)) ++hex;
        else { assert(!strncmp(line,"SCAN_DONE ",10));++done; }
    }
    assert(!fclose(f));assert(rec==1024 && done==1 && hex==(mixed ? 5*65u : 0));
    assert(nm.row_last==0xffc0 && nm.profile_writes==4 && !nd.qualification);
    assert(sweep.ff==(mixed ? 1000u : 1024u) && sweep.content==(mixed ? 5u : 0u) && sweep.err==(mixed ? 19u : 0u));
    assert(!nand_storage_writes_allowed());
    unsigned before=nm.accesses;assert(nand_read_once(1,0,1)==ND_LADDER && nm.accesses==before);
    /* Another complete command is allowed without a new C profile install. */
    assert(nand_scan_start(0x87654321,1)==0 && !sweep.install);char line[1024];nm.content_kind=0;
    assert(nand_step(line,sizeof line)>0 && sweep.block==1 && nm.profile_writes==4);
    scout_end();
}
static void nand_sweep_tests(void) {
    for (unsigned fs=0;fs<2;++fs) for (unsigned mixed=0;mixed<2;++mixed) sweep_direct(fs,mixed);
    scout_setup(0);
    for (unsigned i=0;i<7;++i) {
        char command[64];snprintf(command,sizeof command,"scan %s",(const char *[]){"","00000000","1234567","123456789","zzzzzzzz","12345678 extra","ABCD1234"}[i]);
        assert(nand_command(command,1,1)==ND_SYNTAX && !nand_active() && !nm.accesses);
    }
    assert(nand_scan_start(1,0)==ND_BUSY && !nm.accesses);
    assert(scout_request(1,0,1)==0);unsigned a=nm.accesses;
    assert(nand_scan_start(1,1)==ND_LADDER && nm.accesses==a);scout_end();
    scout_setup(0);
    nand_wire("build-shell/sweep-console.txt","nand scan aabbccdd\n");
    assert(sweep.ff==1024 && sweep.block==1024 && nm.commands==1024);scout_end();
    /* The console pauses on loss and continues the SAME sweep on reconnect. */
    scout_setup(0);nand_wire_capture=fopen("build-shell/sweep-reconnect.partial","wb");assert(nand_wire_capture);
    run_command("nand scan 11223344\n");unsigned before=sweep.block;assert(before && before<1024);
    fresh_session();assert(nand_active() && sweep.nonce==0x11223344 && sweep.block>=before);
    uint32_t elapsed_clock=perf_clock();
    shell_init(0);assert(nand_active() && sweep.nonce==0x11223344 && perf_clock()>=elapsed_clock);
    nand_wait_done();assert(sweep.block==1024 && sweep.ff==1024 && nm.commands==1024);
    assert(!fclose(nand_wire_capture));nand_wire_capture=0;scout_end();
    FILE *f=fopen("build-shell/nand-sweep-fixtures.json","w");assert(f);
    fputs("{\"status\":\"PASS\",\"full_domains\":6,\"hs_fs\":true,\"blocks_per_sweep\":1024,\"content_blocks\":5,\"content_lines\":325,\"mixed_errors\":19,\"consecutive_errors\":19,\"quarantine_continues\":true,\"scout_records_untouched\":true,\"nonce_binding\":true,\"repeat_without_profile\":true,\"console_transport\":true,\"reconnect_continues\":true}\n",f);
    assert(!fclose(f));puts("PASS NAND sweep: six full domains, all returned errors continue, 19-ERR streak, full content, sealed scout slots, nonce and console");
}
