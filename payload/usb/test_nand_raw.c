/* Included by test_nand.c: synthetic controller, RAM-only sinks. */
static void raw_stopped(void) {
    unsigned before=nm.accesses,code=nand_diag.poison ? ND_POISON : ND_LADDER;
    uint8_t slot[4096],obs[NAND_SPAN];struct nand_diagnostics saved;
    memcpy(slot,nand_arena,4096);memcpy(obs,nand_arena+0xc600,NAND_SPAN);
    memcpy(&saved,(const void *)&nand_diag,sizeof saved);
    assert(nand_raw_once(0x76543210,1)==code && nand_read_once(2,0,1)==code);
    assert(nand_pin(1,1)==code && nand_unpin(1)==code);
    uint8_t stage[2048+24];uint32_t chain[2]={0,0};struct nand_record record;
    nand_capture(64,stage,stage+2048,chain,&record);
    assert(nand_admit_dump(0,1,1)==ND_LADDER && record.flags==(ND_POISON<<NP_REASON_SHIFT) && !record.crc && stage[0]==0xa5);
    assert(nf_init_run(1)==NF_SPENT && nf_configure_run(1)==NF_SPENT);
    assert(nm.accesses==before && !memcmp(&saved,(const void *)&nand_diag,sizeof saved));
    assert(!memcmp(slot,nand_arena,4096) && !memcmp(obs,nand_arena+0xc600,NAND_SPAN));
}
static void nand_raw_tests(void) {
    unsigned faults=0,sessions=0,contexts=0,cases=0;
    for (unsigned fs=0;fs<2;++fs) {
        nand_setup(fs);
        const char *bad[]={"nand raw\n","nand raw 00000000\n","nand raw 123\n","nand raw 1234567g\n",
            "nand raw 123456789\n","nand raw 12345678 1\n","nand raw 12345678 0x40202200\n"};
        for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) { run_command(bad[i]);assert(!nm.accesses && !nand_diag.raw_attempt); }
        assert(nand_raw_once(0,1)==ND_SYNTAX && nand_raw_once(0x12345678,0)==ND_BUSY && !nand_diag.raw_attempt);
        nm.fresh_c2=0x12080000;
        run_command("nand raw 12345678\n");
        assert(strstr(captured,"NAND RAW24 code=0") && strstr(captured,"inputs_sha256=") && strstr(captured,"STOP; cold recovery required"));
        assert(strstr(captured,"correction=0") && strstr(captured,"diagnostic-only"));
        assert(nm.commands==1 && nm.row_last==64 && nand_diag.raw_attempt==1 && nand_diag.raw_nonce==0x12345678);
        assert(nand_diag.profile==NPRO_RAW24 && !nand_diag.qualification && !nand_diag.candidate_valid && !nand_diag.pinned);
        assert(nand_diag.raw_measured==31 && nand_diag.raw_c_attempted==15 && nand_diag.raw_c_issued==15);
        assert(nand_diag.raw_r_attempted==63 && nand_diag.raw_r_issued==63 && nand_diag.raw_r[2]==64);
        assert(nand_diag.raw_c[0]==0xa5000400 && nand_diag.raw_c[1]==0xb7080000 && nand_diag.raw_check==0xb7080000);
        assert(nand_diag.raw_c[2]==0xffff0000 && nand_diag.raw_c[3]==0x800);
        assert(nand_diag.page.flags==(NP_GUARD|NP_FRESH_LEGACY) && nand_diag.retired && !nand_diag.quarantined);
        nand_snapshot_check(1);raw_stopped();
        FILE *transcript=fopen(fs ? "build-shell/raw24-fs.txt" : "build-shell/raw24-hs.txt","w");assert(transcript);
        fputs(captured,transcript);assert(!fclose(transcript));
        shell_init(0);drive(20);fresh_session();raw_stopped();
        run_command("nand raw 87654321\nnand read 1 0\nnand pin 1\nnand dump\n");
        assert(nm.commands==1 && nand_diag.raw_nonce==0x12345678 && !nand_diag.qualification);nand_end();++cases;

        nand_setup(fs);assert(nand_read_once(1,0,1)==ND_OK);unsigned a=nm.accesses;
        assert(nand_raw_once(1,1)==ND_LADDER && nm.accesses==a && !nand_diag.raw_attempt);nand_end();++cases;
        nand_setup(fs);nf_test_cold_boot();assert(nand_raw_once(1,1)==ND_CONFIG && !nm.accesses && !nand_diag.raw_attempt);nand_end();++cases;
        nand_setup(fs);assert(nand_raw_once(1,1)==ND_OK);unsigned total=nm.accesses;assert(total==34);nand_end();
        for (unsigned i=1;i<=total;++i) {
            for (unsigned fault=0;fault<3;++fault) {
                nand_setup(fs);
                if (!fault) nm.fail_at=i;else if (fault==1) nm.session_at=i;else nm.context_at=i;
                unsigned code=fault==0 ? ND_FAULT : fault==1 ? ND_SESSION : ND_CONTEXT;
                assert(nand_raw_once(1,1)==code && nm.accesses==i && nand_diag.raw_attempt && nand_diag.discovery_used==1);
                assert(nand_diag.reason==code && !nand_diag.qualification);nand_snapshot_check(0);raw_stopped();
                if (!fault) ++faults;else if (fault==1) ++sessions;else ++contexts;
                nand_end();++cases;
            }
        }
        const unsigned stage[]={600,605,630,631,640,641,644,710,700};
        for (unsigned i=0;i<sizeof stage/sizeof stage[0];++i) {
            nand_setup(fs);nm.override_stage=stage[i];nm.override_value=UINT32_MAX;
            assert(nand_raw_once(1,1)==ND_ONES && !nm.commands && nand_diag.raw_attempt);
            assert(nm.profile_writes==((stage[i]==644 || stage[i]==710 || stage[i]==700) ? 4 : stage[i]==641 ? 1 : 0));
            nand_snapshot_check(0);raw_stopped();nand_end();++cases;
        }
        for (unsigned i=0;i<5;++i) {
            nand_setup(fs);nm.override_stage=(unsigned[]){605,631,644,700,644}[i];
            nm.override_value=(unsigned[]){0x301,0xc002,1,0xc000,0x301}[i];
            assert(nand_raw_once(1,1)==ND_PREFLIGHT && !nm.commands);
            assert(nm.profile_writes==(i<2 ? 0 : 4));raw_stopped();nand_end();++cases;
        }
        for (unsigned phase=0;phase<2;++phase) {
            nand_setup(fs);nm.override_stage=phase ? 710 : 630;nm.override_value=1;
            assert(nand_raw_once(1,1)==ND_TIMEOUT && !nm.commands && nm.profile_writes==(phase ? 4 : 0));
            assert(nand_diag.page.admit_polls==100000+phase);raw_stopped();nand_end();++cases;
        }
        nand_setup(fs);nm.clock_frozen=1;assert(nand_raw_once(1,1)==ND_CLOCK && !nm.accesses && nand_diag.raw_attempt);
        raw_stopped();nand_end();++cases;
        nand_setup(fs);nm.never=1;assert(nand_raw_once(1,1)==ND_TIMEOUT && nand_diag.page.complete_polls==100000);
        raw_stopped();nand_end();++cases;
        nand_setup(fs);nm.never=1;nm.access_us=2000;assert(nand_raw_once(1,1)==ND_TIMEOUT && nand_diag.page.complete_polls<=2501);
        raw_stopped();nand_end();++cases;
        nand_setup(fs);nm.busy=0;assert(nand_raw_once(1,1)==ND_FRESHNESS);nand_snapshot_check(0);raw_stopped();nand_end();++cases;
        nand_setup(fs);nm.stale=1;assert(nand_raw_once(1,1)==ND_EXTENT);nand_snapshot_check(1);raw_stopped();nand_end();++cases;
        for (unsigned guard=1;guard<=4;++guard) {
            for (unsigned error=0;error<2;++error) {
                nand_setup(fs);if (guard<3) nm.guard_before=guard;else nm.guard_after=guard-2;
                nm.completion=error ? 0xc002 : 0x8000;
                assert(nand_raw_once(1,1)==(error ? ND_ECC : ND_GUARD));nand_snapshot_check(1);
                assert(nand_diag.canary_before+nand_diag.canary_after==1 && nand_diag.quarantined && !nand_diag.retired);
                raw_stopped();nand_end();++cases;
            }
        }
        for (unsigned ff=0;ff<4;++ff) {
            for (unsigned s=0;s<7;++s) {
                nand_setup(fs);nm.data_ff=ff&1;nm.meta_ff=ff>>1;
                nm.completion=(unsigned[]){0x8000,0x4000,0x4002,0xc000,0xc002,UINT32_MAX,0x83fe}[s];
                unsigned expected=s==0 || s==6 ? ND_OK : s==5 ? ND_ONES : s&1 ? ND_COMMAND : ND_ECC;
                assert(nand_raw_once(1,1)==expected);nand_snapshot_check(s!=5);
                assert(!(nand_diag.page.flags&(NP_VALID|NP_WEAK|NP_ALL_FF|NP_EQUAL_NEIGHBOR)) && !nand_diag.qualification);
                if (ff==3 && s!=5) assert(nand_diag.page.changed==2072 && nand_diag.page.crc==0xb4ff076d);
                if (expected) assert(nand_diag.quarantined && !nand_diag.retired);
                raw_stopped();nand_end();++cases;
            }
        }
        nand_setup(fs);nm.busy=0;nm.completion=0xc002;assert(nand_raw_once(1,1)==ND_ECC);
        nand_snapshot_check(0);raw_stopped();nand_end();++cases;
        nand_setup(fs);nm.zero_crc=1;nm.completion=0xc000;assert(nand_raw_once(1,1)==ND_COMMAND);
        assert(nand_diag.page.crc==0 && (nand_diag.measured&NM_CRC));raw_stopped();nand_end();++cases;
    }
    FILE *f=fopen("build-shell/nand-raw-fixtures.json","w");assert(f);
    fprintf(f,"{\"status\":\"PASS\",\"scenarios\":%u,\"fault_cases\":%u,\"session_cases\":%u,\"context_cases\":%u,\"hs_fs\":true,\"one_shot\":true,\"no_valid_page\":true,\"fresh_C2\":true,\"no_post_failure_MMIO\":true}\n",cases,faults,sessions,contexts);
    assert(!fclose(f));puts("PASS NAND RAW24: fixed stores, fresh C2, two quiescence gates, spent token, exclusive boot, diagnostic-only snapshots");
}
