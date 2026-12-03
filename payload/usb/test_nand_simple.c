/* Rev36 policy: bit14/bit15 wait; measured endpoints, interior A5 permitted. */
static void nand_simple_tests(void) {
    unsigned cases=0,admissions=0;
    for (unsigned fs=0;fs<2;++fs) {
        for (unsigned kind=0;kind<12;++kind) {
            scout_setup(fs);nm.busy=0;
            if (kind==1) nm.busy=3;
            if (kind==2) nm.stale=1;
            if (kind==3) nm.dma_bytes=32;
            if (kind>=4 && kind<=6) { nm.content_kind=6;nm.content_offset=kind==4 ? 100 : kind==5 ? 0 : 2071; }
            if (kind==7) nm.content_kind=4;
            if (kind>=8 && kind<=10) nm.completion=(uint32_t[]){0xc002,0xc000,UINT32_MAX}[kind-8];
            if (kind==11) nm.guard_after=1;
            unsigned expected=kind==2 || kind==3 || kind==5 || kind==6 ? ND_EXTENT :
                kind==8 || kind==10 ? ND_ECC : kind==9 ? ND_COMMAND : kind==11 ? ND_GUARD : ND_OK;
            assert(scout_request(1,0,1)==expected && expected!=ND_FRESHNESS);
            unsigned outcome=expected ? RO_ERROR_STOP : kind==4 || kind==7 ? RO_CONTENT_STOP : RO_FF_SUCCESS;
            scout_check(0,outcome);
            assert(!nd.pre_status && !nd.first_status && !nd.prior_status && !nd.transitions && !nd.status_samples && !nd.fresh_seen);
            assert(!(nd.measured&(NM_PRE|NM_TRANSITION)) && !(nd.page.flags&NP_FRESH_LEGACY));
            assert(nd.raw_r_attempted==63 && nd.raw_r_issued==63 && nm.commands==1 && nm.profile_writes==4);
            if (kind==4) assert(nd.page.changed==2071 && nd.changed_first==0 && nd.changed_last==2071);
            if (kind>=8 && kind<=10) assert(!(nd.measured&NM_RAM) && !scout_slot(0)->header.observation_present);
            uint8_t saved[4096];memcpy(saved,scout_slot(0),4096);unsigned a=nm.accesses;
            assert(scout_request(1,0,1)==ND_OK && nm.accesses==a && !memcmp(saved,scout_slot(0),4096));
            if (expected) assert(scout_request(1,1,1)==ND_POISON && nm.accesses==a);
            char name[80];snprintf(name,sizeof name,"simple-native-%s-%u",fs ? "fs" : "hs",kind);scout_export(name);
            scout_end();++cases;
        }
        for (unsigned timed=0;timed<2;++timed) {
            scout_setup(fs);nm.never=1;if (timed) nm.access_us=2000;
            assert(scout_request(1,0,1)==ND_TIMEOUT && sc.state==SS_STOP && !nd.retired && !(nd.measured&NM_RAM));
            assert(timed ? nd.page.complete_polls>=2490 && nd.page.complete_polls<=2501 : nd.page.complete_polls==100000);
            scout_end();++cases;
        }
        /* Changes during a synchronous attempt are checked only at the next
         * NEW admission. These are synthetic RAM/register-context changes. */
        for (unsigned loss=0;loss<3;++loss) {
            scout_setup(fs);
            if (loss==0) nm.session_at=1;
            if (loss==1) nm.context_at=1;
            if (loss==2) nm.ownership_at=1;
            assert(scout_request(1,0,1)==ND_OK && sc.state==SS_READY);
            uint8_t saved[4096];memcpy(saved,scout_slot(0),4096);unsigned a=nm.accesses;
            assert(scout_request(1,1,1)==(loss==0 ? ND_SESSION : loss==1 ? ND_CONTEXT : ND_LEASE));
            assert(sc.state==SS_STOP && sc.admitted==1 && nm.accesses==a && !memcmp(saved,scout_slot(0),4096));
            scout_end();++admissions;
        }
        scout_setup(fs);nm.busy=0;run_command("nand scout 00000001 0\n");
        assert(strstr(captured,"content=OBSERVED_FF") && strstr(captured,"observed_full_span_overwrite=1"));
        assert(!strstr(captured,"completion_fresh") && !strstr(captured,"slot_reusable") && !strstr(captured,"fresh_seen"));
        FILE *f=fopen(fs ? "build-shell/simple-console-fs.txt" : "build-shell/simple-console-hs.txt","w");assert(f);
        fputs(captured,f);assert(!fclose(f));scout_end();
    }
    FILE *f=fopen("build-shell/nand-simple-fixtures.json","w");assert(f);
    fprintf(f,"{\"status\":\"PASS\",\"cases\":%u,\"admission_loss\":%u,\"hs_fs\":true,\"interior_A5_allowed\":true,\"no_freshness\":true}\n",cases,admissions);
    assert(!fclose(f));puts("PASS NAND simple scout: immediate/busy completion, bit14 priority, two timeout caps, endpoint extent, interior A5, admission-only binding");
}
