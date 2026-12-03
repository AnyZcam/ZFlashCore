/* Synthetic controller responses, actual shell/NF/probe code. No hardware. */
static unsigned cfg_class, cfg_features[2], cfg_busy[5], cfg_seen[5];
static uint32_t cfg_terminal[5];
static uint64_t cfg_times[5][50];
static const unsigned cfg_wait_stage[]={300,305,421,500,505};
static void cfg_hook(unsigned write,uint32_t address,uint32_t *value) {
    nf_hook(write,address,value);
    if (write) return;
    if (nf_diag.stage==111) *value=cfg_class<<30;
    if (nf_diag.stage==224) *value=cfg_features[0];
    if (nf_diag.stage==225) *value=cfg_features[1];
    for (unsigned i=0;i<5;++i) if (nf_diag.stage==cfg_wait_stage[i]) {
        assert(cfg_seen[i]<50); cfg_times[i][cfg_seen[i]]=nf_virtual_us;
        *value=cfg_seen[i]++<cfg_busy[i] ? (i==2 ? 0x02030300 : (i==0 || i==3) ? 0xabc00001 : 0) : cfg_terminal[i];
    }
}
static void cfg_setup(unsigned fs) {
    nf_setup(fs,1); assert(nf_init_run(1)==NF_OK);
    probe_model_nf_configure(); probe_model_nf_hook=cfg_hook;
    cfg_class=1; cfg_features[0]=cfg_features[1]=0x003f0018;
    memset(cfg_busy,0,sizeof cfg_busy); memset(cfg_seen,0,sizeof cfg_seen);
    cfg_terminal[0]=cfg_terminal[3]=0xabc00002;
    cfg_terminal[1]=cfg_terminal[4]=0x8000; cfg_terminal[2]=0x01030300;
}
static void cfg_exact_trace(unsigned taken) {
    static const unsigned offsets[]={0x410,0x43c,0x43c,0x43c,0x43c,0x114,0x114,0x130,0x154,0x440,0x42c,0x42c,0x100c,0x1010,
        4,8,12,0,0x1034,0x1008,0x1014,0x1018,0x101c,0x1020,0x1024,0x1028,0x102c,0x2080,0x2084,0x2000,0x2004,0x2008,0x200c,0x2010,0x1034,0x1030,0x1034,4,8,12,0};
    const uint32_t values[]={0xa0000001,0x5a000002,0x5a000000,0x5a000001,0x5a000000|taken,0,0x80000000,0xff,0xff,0x1001f,0xa5000701,0xa5000401,0xffff0002,0x800,
        1,3,0,0x40000100,0x30707,0,0x01020a03,0x0b020203,0x02020101,0x00050205,0x072e060a,0x0a0c0505,0x005b0202,0x20,0,2,0x00100004,0x00280001,0x00800000,0,0x01030300,0x400,0x03030300,0,0,0,0x40001100};
    unsigned j=0;
    for (unsigned i=0;i<probe_model_nf_count();++i) {
        struct probe_model_nf_access a=probe_model_nf_at(i);
        if (!a.write) continue;
        while ((j==3 && !(taken&1)) || (j==4 && !(taken&2))) ++j;
        assert(j<41 && a.address==0x17800000+offsets[j] && a.value==values[j]); ++j;
    }
    assert(j==41 && nf_diag.issued==39u+!!(taken&1)+!!(taken&2));
    assert(nf_diag.b_taken==taken && nf_diag.completed==31 && !nf_diag.transfer0 && !nf_diag.transfer1);
    assert(nf_diag.count<=NF_SAMPLE_MAX && nf_diag.state==NF_CONFIGURED);
    for (unsigned i=0;i<5;++i) {
        assert(nf_diag.wait_polls[i]==cfg_seen[i]);
        for (unsigned n=1;n<cfg_seen[i];++n) assert(cfg_times[i][n]-cfg_times[i][n-1]>=100000);
    }
}
static void nf_configure_tests(void) {
    unsigned faults=0,sessions=0,contexts=0,branches=0,waits=0;
    static FATFS volume;
    FILE *session=fopen("build-shell/nf-configure-session.txt","w"); assert(session);
    fputs("SYNTHETIC native NF configuration; no hardware access\n",session);
    for (unsigned fs=0;fs<2;++fs) {
        shell_fixture_init(); shell_fixture_allow_write(); assert(!f_mount(&volume,"0:",1));
        nf_setup(fs,1); assert(nf_configure_run(1)==NF_NEED_INIT && !probe_model_accesses());
        /* Merely forging the public record cannot replace this-boot init. */
        nf_diag.state=NF_OBSERVED; nf_diag.operation=NF_OP_INIT;
        assert(nf_configure_run(1)==NF_NEED_INIT && !probe_model_accesses());
        cfg_setup(fs);
        assert(nf_configure_run(0)==NF_BUSY && !probe_model_accesses());
        shell_diag.io_active=1; assert(nf_configure_run(1)==NF_BUSY); shell_diag.io_active=0;
        cdc_lease_diag.held_mask=1; assert(nf_configure_run(1)==NF_BUSY); cdc_lease_diag.held_mask=0;
        cdc_lease_diag.quarantine_mask=1; assert(nf_configure_run(1)==NF_BUSY); cdc_lease_diag.quarantine_mask=0;
        probe_boot.daif=0; assert(nf_configure_run(1)==NF_CONTEXT); probe_boot.daif=0x3c0;
        assert(!probe_model_accesses() && nf_diag.operation==NF_OP_INIT);
        run_command("nf configure extra\n"); assert(!probe_model_accesses() && strstr(captured,"ERR"));
        run_command("nf configure\n"); drive(200); cfg_exact_trace(3);
        assert(nf_diag.count==68 && strstr(captured,"NF CONFIGURE result=configured") && strstr(captured,"NF CFG completed=31") && strstr(captured,"abi=30"));
        fprintf(session,"SUCCESS %s\n%s\n",fs ? "FS" : "HS",captured);
        struct nf_diagnostics old; memcpy(&old,(const void *)&nf_diag,sizeof old);
        assert(nf_configure_run(1)==NF_SPENT && probe_model_accesses()==68);
        assert(!memcmp(&old,(const void *)&nf_diag,sizeof old));
        shell_init(0); drive(20); cdc_commit_control(0); drive(5); open_acm(); drive(20);
        run_command("nf configure\n"); drive(200);
        assert(strstr(captured,"result=refused code=2") && probe_model_accesses()==68);
        for (unsigned cls=0;cls<4;++cls) for (unsigned feat=0;feat<4;++feat) {
            cfg_setup(fs); cfg_class=cls; cfg_features[0]=cfg_features[1]=((feat&1)<<17)|((feat&2)<<15);
            assert(nf_configure_run(1)==NF_OK); cfg_exact_trace(cls==1 ? feat : 0); ++branches;
        }
        /* Separate fresh feature reads; cached latch 814 has both bits set. */
        cfg_setup(fs); cfg_features[0]=1<<17; cfg_features[1]=0;
        assert(nf_configure_run(1)==NF_OK); cfg_exact_trace(1);
        cfg_setup(fs); cfg_features[0]=0; cfg_features[1]=1<<16;
        assert(nf_configure_run(1)==NF_OK); cfg_exact_trace(2);
        for (unsigned n=1;n<=68;++n) {
            cfg_setup(fs); probe_model_abort(n,n&1);
            assert(nf_configure_run(1)==NF_FAULT && nf_diag.state==NF_POISONED && probe_model_accesses()==n);
            struct probe_model_nf_access a=probe_model_nf_at(n-1);
            assert(nf_diag.far==a.address && nf_diag.fault_address==a.address && nf_diag.fault_operation==(a.write ? NF_STORE : NF_READ));
            assert(nf_diag.esr==(0x96000010u|(a.write ? 64 : 0)|((n&1) ? 1024 : 0)));
            assert(nf_diag.issued+(a.write ? 1 : 0)==probe_model_writes());
            memcpy(&old,(const void *)&nf_diag,sizeof old); probe_reset(); shell_init(0); drive(20);
            assert(nf_configure_run(1)==NF_SPENT && probe_model_accesses()==n && !memcmp(&old,(const void *)&nf_diag,sizeof old)); ++faults;
        }
        for (unsigned n=1;n<=68;++n) {
            cfg_setup(fs); nf_session_at=n;
            assert(nf_configure_run(1)==NF_SESSION && probe_model_accesses()==n && nf_diag.state==NF_POISONED);
            for (unsigned i=0;i<5;++i) if (nf_diag.stage==cfg_wait_stage[i]) {
                uint32_t observed=i==2 ? nf_diag.phy_last : (i==0 || i==3) ? nf_diag.admission[i==3] : nf_diag.completion[i==4];
                assert(observed==cfg_terminal[i]);
            }
            assert(nf_configure_run(1)==NF_SPENT && probe_model_accesses()==n); ++sessions;
        }
        for (unsigned n=1;n<68;++n) {
            cfg_setup(fs); nf_context_at=n;
            assert(nf_configure_run(1)==NF_CONTEXT && probe_model_accesses()==n && nf_diag.state==NF_POISONED); ++contexts;
        }
        for (unsigned i=0;i<5;++i) {
            cfg_setup(fs); cfg_busy[i]=3;
            assert(nf_configure_run(1)==NF_OK && cfg_seen[i]==4); cfg_exact_trace(3); ++waits;
            cfg_setup(fs); cfg_busy[i]=UINT32_MAX; nf_spin_us=130;
            assert(nf_configure_run(1)==NF_TIMEOUT && nf_diag.stage==cfg_wait_stage[i] && cfg_seen[i]<=50);
            assert(nf_diag.count<=NF_SAMPLE_MAX && nf_diag.state==NF_POISONED); ++waits;
        }
        for (unsigned i=1;i<5;i+=3) for (unsigned k=0;k<3;++k) {
            cfg_setup(fs); cfg_terminal[i]=k==0 ? 0x4000 : k==1 ? 0xc000 : UINT32_MAX;
            assert(nf_configure_run(1)==NF_COMMAND_FAILED && nf_diag.stage==cfg_wait_stage[i]); ++waits;
        }
        cfg_setup(fs); cfg_busy[0]=cfg_busy[1]=cfg_busy[2]=40; nf_spin_us=130;
        assert(nf_configure_run(1)==NF_TIMEOUT && nf_diag.stage==421 && nf_diag.count<=176);
        assert(nf_diag.elapsed>=10*nf_diag.tick_hz && nf_diag.elapsed<=10*nf_diag.tick_hz+2); ++waits;
        cfg_setup(fs); nf_frozen=1; assert(nf_configure_run(1)==NF_CLOCK && !probe_model_writes());
        cfg_setup(fs); nf_jump=1; assert(nf_configure_run(1)==NF_CLOCK && !probe_model_writes());
        const unsigned stages[]={101,102,103,110,111,112,113,114,115,116,117,201,202,203,204,205,207,211,212,224,225};
        for (unsigned i=0;i<sizeof stages/sizeof stages[0];++i) {
            cfg_setup(fs); nf_change_stage=stages[i]; nf_change_value=UINT32_MAX;
            /* Feature/class replacements are owned by cfg_hook; test via its inputs. */
            if (stages[i]==111 || stages[i]==224 || stages[i]==225) continue;
            unsigned r=nf_configure_run(1); assert(r==NF_ONES || r==NF_GEOMETRY);
            assert(nf_diag.state==NF_POISONED);
        }
        /* Each new RMW uses its own value, not an earlier cached register. */
        cfg_setup(fs); nf_change_stage=203; nf_change_value=0x123400ff;
        assert(nf_configure_run(1)==NF_OK);
        unsigned found=0; for (unsigned i=0;i<nf_diag.count;++i) if (nf_diag.sample[i].stage==203 && nf_diag.sample[i].operation==NF_STORE) { assert(nf_diag.sample[i].value==0x123400fd); ++found; }
        assert(found==1);
        cfg_setup(fs);
        input_bytes("card push BUSY.BIN 16\n",22); drive(10);
        assert(shell_nf_configure_start()==NF_BUSY && !probe_model_accesses() && nf_diag.operation==NF_OP_INIT);
        device(1); drive(5);
        cfg_setup(fs); assert(shell_nf_configure_start()==NF_OK); device(1); drive(5);
        assert(nf_diag.state==NF_POISONED && nf_diag.reason==NF_SESSION && nf_diag.issued==41);
        assert(!f_mount(0,"0:",0)); shell_fixture_destroy();
    }
    assert(!fclose(session));
    FILE *f=fopen("build-shell/nf-configure-fixtures.json","w"); assert(f);
    fprintf(f,"{\"status\":\"PASS\",\"scope\":\"Native synthetic only\",\"fault_cases\":%u,\"session_cases\":%u,\"context_cases\":%u,\"branch_cases\":%u,\"wait_cases\":%u,\"max_stores\":41,\"sample_capacity\":176,\"hs_fs\":true}\n",faults,sessions,contexts,branches,waits); assert(!fclose(f));
    probe_model_reset(); nf_test_cold_boot();
    puts("PASS NF configure: HS/FS B/D/E/F ordered stores; fresh class and features; five bounded waits; bit14 priority; late PHY clear success; fault/session/context boundaries poison; single-shot/admission/report retention; no clock/gate/GIC/array stores");
}
