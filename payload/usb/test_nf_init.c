/* Same production shell/probe fixtures; synthetic NF registers and SOF only. */
static unsigned nf_spin_us=200, nf_frozen, nf_jump, nf_fraction;
static uint64_t nf_virtual_us, nf_poll_time[50];
static unsigned nf_poll_seen, nf_change_stage, nf_change_value, nf_session_at, nf_context_at;
static unsigned nf_freeze_stage;
static unsigned nf_bad_index, nf_bad_value;
void nf_test_spin(unsigned us) {
    assert(us==100); nf_virtual_us+=nf_spin_us;
    if (nf_frozen || (nf_freeze_stage && nf_diag.stage==nf_freeze_stage)) return;
    unsigned period=usb.speed ? 125 : 1000;
    nf_fraction+=nf_spin_us;
    unsigned ticks=nf_fraction/period; nf_fraction%=period;
    if (nf_jump) { ticks=0x2000; nf_jump=0; }
    put(DSTS,((((get(DSTS)>>3)+ticks)&0x3fff)<<3)|(usb.speed ? 0 : 1));
}
static void nf_hook(unsigned write,uint32_t address,uint32_t *value) {
    if (!write && address==0x17800118 && nf_diag.stage==NF_T2) {
        assert(nf_poll_seen<50); nf_poll_time[nf_poll_seen++]=nf_virtual_us;
    }
    if (!write && nf_diag.stage==nf_change_stage) *value=nf_change_value;
    if (!write && nf_bad_index<8 && (nf_diag.stage==NF_T4+nf_bad_index || nf_diag.stage==NF_T5+nf_bad_index)) *value=nf_bad_value;
    if (nf_session_at && probe_model_nf_count()==nf_session_at) reset_in_storage=1;
    if (nf_context_at && probe_model_nf_count()==nf_context_at) probe_boot.sctlr|=1;
}
static void nf_setup(unsigned fs,unsigned ready_after) {
    nf_test_cold_boot(); probe_model_reset(); probe_model_nf(ready_after,0,0);
    nf_spin_us=200; nf_frozen=nf_jump=nf_fraction=0; nf_virtual_us=0;
    nf_poll_seen=nf_change_stage=nf_change_value=nf_session_at=nf_context_at=nf_freeze_stage=0;
    nf_bad_index=8; nf_bad_value=0;
    reset_in_storage=0; acm_ready(fs); shell_init(0); drive(20); trace_enabled=0;
    probe_model_nf_hook=nf_hook;
}
static void nf_exact_trace(void) {
    static const uint32_t addresses[]={0x0d1520ac,0x0d1520ac,0x17a0032c,
        0x17a00300,0x17a00300,0x17a00300,0x17a00300,0x17a00300,0x17a00300};
    static const uint32_t values[]={0x800000,0x20000,1,0,0,0,1,3,7};
    unsigned writes=0;
    for (unsigned i=0;i<probe_model_nf_count();++i) {
        struct probe_model_nf_access a=probe_model_nf_at(i);
        if (a.write) {
            assert(writes<9 && a.address==addresses[writes] && a.value==values[writes]); ++writes;
        } else {
            assert(a.address!=0x0d1520ac && a.address!=0x17a0032c);
            if (a.address>=0x17800000 && a.address<0x17810000) assert(writes==9);
        }
    }
    assert(writes==9 && nf_diag.issued==9 && nf_diag.store_attempts==9);
    for (unsigned i=1;i<nf_poll_seen;++i) assert(nf_poll_time[i]-nf_poll_time[i-1]>=100000);
}
static void nf_init_tests(void) {
    static FATFS nf_volume;
    unsigned faults=0, sessions=0, mismatches=0, contexts=0;
    FILE *session=fopen("build-shell/nf-init-session.txt","w"); assert(session);
    fputs("SYNTHETIC native NF registers and SOF clock; no hardware access\n",session);
    for (unsigned fs=0;fs<2;++fs) {
        shell_fixture_init();
        shell_fixture_allow_write(); assert(!f_mount(&nf_volume,"0:",1));
        nf_setup(fs,1);
        /* No address policy remains: probe_check admits any aligned address. */
        assert(!probe_check(0x0d1520ac,4,1) && !probe_check(0x17800000,4,0));
        run_command("nf\nnf init 1\nnf S1\n");
        assert(strstr(captured,"ERR") && nf_diag.state==NF_UNUSED && !probe_model_accesses());
        assert(nf_init_run(0)==NF_BUSY && !probe_model_accesses() && nf_diag.state==NF_UNUSED);
        shell_diag.io_active=1; assert(nf_init_run(1)==NF_BUSY && !probe_model_accesses()); shell_diag.io_active=0;
        cdc_lease_diag.held_mask=1; assert(nf_init_run(1)==NF_BUSY); cdc_lease_diag.held_mask=0;
        cdc_lease_diag.quarantine_mask=1; assert(nf_init_run(1)==NF_BUSY); cdc_lease_diag.quarantine_mask=0;
        probe_ready=0; assert(nf_init_run(1)==NF_CONTEXT && !probe_model_accesses()); probe_ready=1;
        probe_boot.daif=0; assert(nf_init_run(1)==NF_CONTEXT && !probe_model_accesses()); probe_boot.daif=0x3c0;
        run_command("nf init\n"); drive(200);
        assert(nf_diag.state==NF_OBSERVED && nf_diag.stage==NF_DONE && nf_diag.reason==NF_OK);
        assert(nf_diag.polls==1 && nf_diag.count==41 && probe_model_nf_count()==40);
        assert(nf_diag.hold_slices>=500 && nf_virtual_us>=100000);
        assert(strstr(captured,"NF INIT result=observed") && strstr(captured,"NF END identity=unidentified"));
        assert(strstr(captured,"op=W addr=0x0d1520ac value=0x00800000 outcome=issued"));
        nf_exact_trace();
        fprintf(session,"SUCCESS %s\n%s\n",fs ? "FS" : "HS",captured);
        unsigned before=probe_model_accesses();
        run_command("nf init\n"); drive(200);
        assert(strstr(captured,"result=refused code=2") && probe_model_accesses()==before);
        shell_init(0); drive(20); run_command("nf init\n"); drive(200);
        assert(nf_diag.state==NF_OBSERVED && probe_model_accesses()==before);
        cdc_commit_control(0); drive(10); open_acm(); drive(20); run_command("nf init\n"); drive(200);
        assert(probe_model_accesses()==before && nf_diag.state==NF_OBSERVED);

        /* Actual shell ownership gate refuses during memory and storage jobs. */
        nf_setup(fs,1); probe_model_reset();
        input_bytes("mem read 0x40000000 1024\n",25); drive(2);
        before=probe_model_accesses(); assert(shell_nf_start()==NF_BUSY && probe_model_accesses()==before);
        drive(200); assert(nf_diag.state==NF_UNUSED);
        input_bytes("card push BUSY.BIN 16\n",22); drive(10);
        before=probe_model_accesses(); assert(shell_nf_start()==NF_BUSY && probe_model_accesses()==before);
        /* Reset abandons the synthetic file job; no init attempt was consumed. */
        device(1); drive(5);

        for (unsigned n=1;n<=40;++n) {
            nf_setup(fs,1); probe_model_abort(n,n&1);
            assert(nf_init_run(1)==NF_FAULT && nf_diag.state==NF_POISONED);
            assert(probe_model_accesses()==n && probe_model_nf_count()==n);
            struct probe_model_nf_access a=probe_model_nf_at(n-1);
            assert(nf_diag.fault_address==a.address && nf_diag.fault_operation==(a.write ? NF_STORE : NF_READ));
            assert(nf_diag.esr==(0x96000010u|(a.write ? 64 : 0)|((n&1) ? 1024 : 0)));
            assert(nf_diag.far==a.address && nf_diag.elr && nf_diag.issued+(a.write ? 1 : 0)==probe_model_writes());
            assert(nf_init_run(1)==NF_SPENT && probe_model_accesses()==n); ++faults;
        }
        /* Every access boundary can lose its USB owner; no later NF action. */
        for (unsigned n=1;n<=40;++n) {
            nf_setup(fs,1); nf_session_at=n;
            assert(nf_init_run(1)==NF_SESSION && nf_diag.state==NF_POISONED && probe_model_accesses()==n);
            assert(nf_init_run(1)==NF_SPENT && probe_model_accesses()==n); ++sessions;
        }
        for (unsigned n=1;n<40;++n) {
            nf_setup(fs,1); nf_context_at=n;
            assert(nf_init_run(1)==NF_CONTEXT && nf_diag.state==NF_POISONED && probe_model_accesses()==n); ++contexts;
        }
        const unsigned stages[]={NF_P1,NF_P2,NF_S4,NF_V5,NF_V6,NF_V7,NF_V9,NF_V10,NF_V11,
            NF_T1,NF_T2,NF_T3,NF_FINAL_READY,NF_FINAL_300,NF_FINAL_304};
        for (unsigned i=0;i<sizeof stages/sizeof stages[0];++i) {
            nf_setup(fs,1); nf_change_stage=stages[i]; nf_change_value=UINT32_MAX;
            assert(nf_init_run(1)==NF_ONES && nf_diag.state==NF_POISONED && nf_diag.stage==stages[i]);
            assert(nf_diag.issued==(i<2 ? 0 : i==2 ? 3 : i<9 ? i+1 : 9)); ++mismatches;
        }
        for (unsigned pre=0;pre<2;++pre) {
            nf_setup(fs,1); probe_model_nf(1,pre ? 0 : 7,pre ? 2 : 0);
            assert(nf_init_run(1)==NF_PREFLIGHT && !probe_model_writes() && nf_diag.state==NF_POISONED);
        }
        nf_setup(fs,1); nf_change_stage=NF_T3; nf_change_value=1;
        assert(nf_init_run(1)==NF_MISMATCH && nf_diag.count==22);
        for (unsigned i=0;i<8;++i) {
            nf_setup(fs,1); nf_change_stage=NF_T5+i; nf_change_value=0x12345678;
            assert(nf_init_run(1)==NF_CHANGED && nf_diag.count==41 && nf_diag.issued==9); ++mismatches;
        }
        const unsigned invalid[][2]={{0,0},{0,0xabffcd98},{0,0xab34cdff},{1,UINT32_MAX},
            {2,0x00800060},{2,0x80},{3,0},{3,0xffffffff},{3,8192},{4,0x01000600},{4,4096}};
        for (unsigned i=0;i<sizeof invalid/sizeof invalid[0];++i) {
            nf_setup(fs,1); nf_bad_index=invalid[i][0]; nf_bad_value=invalid[i][1];
            assert(nf_init_run(1)==NF_GEOMETRY && nf_diag.count==41 && nf_diag.issued==9);
        }
        nf_setup(fs,1); nf_frozen=1;
        assert(nf_init_run(1)==NF_CLOCK && !probe_model_writes() && nf_diag.state==NF_POISONED);
        nf_setup(fs,1); nf_jump=1;
        assert(nf_init_run(1)==NF_CLOCK && !probe_model_writes());
        nf_setup(fs,1); nf_freeze_stage=NF_S8;
        assert(nf_init_run(1)==NF_CLOCK && nf_diag.issued==6 && nf_diag.stage==NF_S8);
        for (unsigned speed=0;speed<3;++speed) {
            nf_setup(fs,4); nf_spin_us=speed==0 ? 130 : speed==1 ? 200 : 300;
            put(DSTS,(0x3ff0u<<3)|fs); /* wrap while holding; HS and FS scales */
            assert(nf_init_run(1)==NF_OK && nf_diag.polls==4); nf_exact_trace();
            nf_setup(fs,UINT32_MAX); nf_spin_us=speed==0 ? 130 : speed==1 ? 200 : 300;
            assert(nf_init_run(1)==NF_TIMEOUT && nf_diag.polls<=50 && nf_diag.issued==9);
            assert(nf_diag.stage==NF_T2 && nf_diag.count<90);
            for (unsigned i=1;i<nf_poll_seen;++i) assert(nf_poll_time[i]-nf_poll_time[i-1]>=100000);
            assert(nf_diag.elapsed<=5*nf_diag.tick_hz+3);
        }
        nf_setup(fs,50); nf_spin_us=130;
        assert(nf_init_run(1)==NF_OK && nf_diag.polls==50 && nf_diag.count==90);
        nf_exact_trace();
        /* Lost transport during report poisons retained result, never reruns. */
        nf_setup(fs,1); assert(shell_nf_start()==NF_OK); device(1); drive(5);
        assert(nf_diag.state==NF_POISONED && nf_diag.reason==NF_SESSION && nf_diag.issued==9);
        assert(!f_mount(0,"0:",0)); shell_fixture_destroy();
    }
    assert(!fclose(session));
    FILE *f=fopen("build-shell/nf-init-fixtures.json","w"); assert(f);
    fprintf(f,"{\"status\":\"PASS\",\"scope\":\"Native synthetic only\",\"fault_cases\":%u,\"session_cases\":%u,\"context_loss_cases\":%u,\"mismatch_cases\":%u,\"max_samples\":90,\"max_stores\":9,\"hs_fs\":true}\n",faults,sessions,contexts,mismatches);
    assert(!fclose(f));
    probe_model_reset(); nf_test_cold_boot();
    puts("PASS NF init: HS/FS fixed nine store-only operations; all access faults/session edges/context losses stop and poison; busy/repeat/preflight gates; unchanged generic policy; exact post-store checks; bounded SOF+spin waits/clock failure; two gated latch passes; retained reports across shell/reconnect");
}
