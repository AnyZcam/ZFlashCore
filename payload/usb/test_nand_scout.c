#include "nand_scan.h"
/* Native fixtures only: NF/SOF/RAM DMA are modeled, no target/tty accesses. */
#include "scout.h"
static void scout_setup(unsigned fs) { nand_setup(fs);nm.all_ff=1; }
static void scout_end(void) { cdc_lease_diag.held_mask=cdc_lease_diag.quarantine_mask=0;nand_end(); }
static void scout_check(unsigned slot,unsigned outcome) {
    assert(scout_record_valid(slot));
    const struct scout_record *r=scout_slot(slot);const struct scout_record_header *h=&r->header;
    const struct nand_diagnostics *d=(const void *)r->frozen_ndr1_prefix;
    assert(h->outcome==outcome && h->ordinal==slot+1 && h->candidate_index==sc.first_index+slot);
    assert(d->bytes==0x5d0 && d->raw_attempt==1 && !d->active && !d->qualification && !d->discovery_used);
    assert(!(d->page.flags&~4u) && h->record_crc32==scout_record_crc(r));
    assert(h->raw_c_attempted==d->raw_c_attempted && h->raw_r_attempted==d->raw_r_attempted);
    if (outcome!=RO_ERROR_STOP) {
        assert(h->raw_r_issued==63 && h->raw_c_issued==(slot ? 0u : 15u));
        assert(d->raw_measured==(slot ? 9u : 11u) && d->profile==NPRO_RAW24 && d->retired);
        assert(h->observation_present && h->observation_bytes==2072 && d->page.flags==4);
        if (outcome==RO_FF_SUCCESS) assert(d->page.changed==2072 && d->page.crc==0xb4ff076d && h->content==CONTENT_ALL_FF);
    }
}
static void scout_export(const char *name) {
    char path[160];snprintf(path,sizeof path,"build-shell/%s.nsc4",name);
    FILE *f=fopen(path,"wb");assert(f);assert(fwrite((const void *)&sc,1,sizeof sc,f)==sizeof sc);assert(!fclose(f));
    for (unsigned i=0;i<sc.admitted;++i) {
        snprintf(path,sizeof path,"build-shell/%s-%u.nsr4",name,i);
        f=fopen(path,"wb");assert(f);assert(fwrite(scout_slot(i),1,4096,f)==4096);assert(!fclose(f));
    }
}
static void scout_more_tests(unsigned exhaust) {
    for (unsigned offset=0;exhaust && offset<NAND_SPAN;++offset) {
        scout_setup(0);nm.content_kind=1;nm.content_offset=offset;
        assert(scout_request(1,0,1)==ND_OK && sc.state==SS_CONTENT_STOP);
        scout_check(0,RO_CONTENT_STOP);assert(scout_slot(0)->observation[offset]==0);scout_end();
    }
    for (unsigned offset=0;exhaust && offset<4096;++offset) if (offset<64 || offset>=0x858) {
        scout_setup(0);nm.guard_byte_plus_one=offset+1;
        assert(scout_request(1,0,1)==ND_GUARD && sc.state==SS_STOP);
        scout_check(0,RO_ERROR_STOP);
        assert(nand_diag.canary_before==(offset<64) && nand_diag.canary_after==(offset>=0x858));scout_end();
    }
    for (unsigned fs=0;fs<2;++fs) {
        /* Ordinary is open in rev40; scout owner isolation is unchanged. */
        for (unsigned block=10;block<=13;++block) {
            nand_setup(fs);assert(nand_read_once(block,0,1)==ND_OK && sc.owner==SO_ORDINARY);
            assert(nand_pin(block,1)==ND_OK && nand_read_once(block,0,1)==ND_OK && nand_read_once(block,1,1)==ND_OK);
            assert(nand_diag.qualification==3 && nand_diag.qualification_reads==2 && nm.commands==3);
            unsigned accesses=nm.accesses;assert(scout_request(1,0,1)==ND_LADDER && nm.accesses==accesses);nand_end();
        }
        /* Boot attach uses the same ordinary reader. Its ownership survives DTR. */
        nand_setup(fs);
        assert(nand_read_once(5,0,1)==ND_OK && sc.owner==SO_ORDINARY);
        fresh_session();
        unsigned accesses=nm.accesses;
        assert(nand_raw_once(1,1)==ND_LADDER && nand_scan_start(1,1)==ND_LADDER);
        assert(scout_request(1,0,1)==ND_LADDER && nm.accesses==accesses && sc.owner==SO_ORDINARY);
        nand_end();
        nand_setup(fs);
        for (unsigned b=5;b<=13;++b) assert(nand_read_once(b,0,1)==ND_OK);
        assert(nand_diag.discovery_used==0x1ff0 && nm.commands==9);
        for (unsigned b=1;b<=13;++b) assert(nand_read_once(b,0,1)==ND_OK);
        assert(nand_pin(13,1)==ND_OK && nand_read_once(13,0,1)==ND_OK && nand_read_once(13,1,1)==ND_OK);
        assert(nm.commands==24 && nand_diag.qualification==3);nand_end();
        nand_setup(fs);nm.clock_frozen=1;assert(nand_read_once(13,0,1)==ND_CLOCK);
        assert(nand_diag.discovery_used==0x1000 && sc.owner==SO_ORDINARY && !nm.accesses);nand_end();
        nand_setup(fs);assert(nand_raw_once(1,1)==ND_OK);unsigned a=nm.accesses;
        assert(scout_request(1,0,1)==ND_LADDER && nm.accesses==a && sc.owner==SO_RAW_SINGLE);nand_end();

        /* Initial refusals consume nothing; read-only status cannot poison a virgin boot. */
        scout_setup(fs);char status[]="scout status";assert(nand_command(status,1,1)==0);
        nand_cancel_job();assert(!nand_diag.poison && !sc.admitted && sc.owner==SO_NONE);
        assert(scout_request(1,0,0)==ND_BUSY && !sc.admitted);
        nf_diag.generation=0;assert(scout_request(1,0,1)==ND_CONFIG && !sc.admitted && !nm.accesses);scout_end();
        scout_setup(fs);probe_boot.sctlr|=1;assert(scout_request(1,0,1)==ND_CONTEXT && !sc.admitted && !nm.accesses);scout_end();
        scout_setup(fs);nf_test_cold_boot();assert(scout_request(1,0,1)==ND_CONFIG && !sc.admitted);scout_end();
        scout_setup(fs);probe_boot.sctlr|=1;assert(scout_request(0x55aa55aa,2,1)==ND_CONTEXT && !sc.admitted && !nm.accesses);scout_end();

        for (unsigned i=0;i<8;++i) {
            scout_setup(fs);assert(scout_request(1,0,1)==ND_OK);uint8_t first[4096];memcpy(first,scout_slot(0),4096);
            nm.override_stage=620+i;nm.override_value=nand_diag.latches[i]^(i==2 ? 0x10000u : i==5 ? 1u : 0x100u);
            assert(scout_request(1,1,1)==ND_PREFLIGHT && sc.admitted==2 && nm.commands==1 && nm.profile_writes==4);
            assert(!nand_diag.raw_c_attempted && !nand_diag.raw_r_attempted && nand_diag.raw_measured==1);
            assert(nand_diag.retired && nand_diag.quarantined && !memcmp(first,scout_slot(0),4096));scout_check(1,RO_ERROR_STOP);scout_end();
        }
        /* The SOF baseline resets across host idle, never the bound session. */
        scout_setup(fs);assert(scout_request(1,0,1)==ND_OK);
        uint32_t dsts=usb_test_read(DSTS);usb_test_write(DSTS,(((((dsts>>3)+0x3000)&0x3fff)<<3)|(dsts&7)));
        assert(scout_request(1,1,1)==ND_OK && sc.state==SS_READY);scout_end();
        for (unsigned loss=0;loss<7;++loss) {
            scout_setup(fs);assert(scout_request(1,0,1)==ND_OK);uint8_t first[4096];memcpy(first,scout_slot(0),4096);a=nm.accesses;
            if (loss==0) cdc_commit_control(usb_diag.control_value^1u);
            if (loss==1) usb.speed^=1;
            if (loss==2) ++nf_diag.init_generation;
            if (loss==3) ++nf_diag.generation;
            if (loss==4) probe_boot.sctlr|=1;
            if (loss==5) cdc_lease_diag.held_mask=1;
            if (loss==6) shell_diag.io_active=1;
            nand_scout_monitor();assert(sc.state==SS_READY && nm.accesses==a);
            assert(scout_request(1,1,1)!=ND_OK);assert(sc.state==SS_STOP && sc.admitted==1 && sc.published==1 && nand_diag.retired && nand_diag.quarantined);
            assert(nm.accesses==a && !memcmp(first,scout_slot(0),4096));
            assert(scout_request(1,0,1)==ND_OK && ns.scout_reply==SQ_REPLAY);
            assert(scout_request(1,1,1)==ND_POISON && nm.accesses==a);
            unsigned reason=sc.terminal_nd_reason;scout_session_lost();assert(sc.terminal_nd_reason==reason);
            shell_diag.io_active=0;scout_end();
        }
        for (unsigned mirror=0;mirror<2;++mirror) {
            scout_setup(fs);assert(scout_request(1,0,1)==0);a=nm.accesses;
            if (mirror) ns.owner=SO_NONE;else sc.owner=SO_ORDINARY;
            nand_scout_monitor();assert(sc.state==SS_READY);assert(scout_request(1,1,1)==ND_LEASE);assert(sc.state==SS_STOP && sc.stop_reason==ST_OWNERSHIP && sc.admitted==1);
            assert(nand_diag.retired && nand_diag.quarantined && nm.accesses==a);scout_end();
        }
        scout_setup(fs);assert(scout_request(1,0,1)==0);a=nm.accesses;
        run_command("ls\n");assert(sc.state==SS_READY && nm.accesses==a);
        uint8_t retained[4096];memcpy(retained,scout_slot(0),sizeof retained);
        run_command("nand lstat\n");
        assert(!memcmp(retained,scout_slot(0),sizeof retained) && nm.accesses==a);
        assert(nand_diag.retired && !nand_diag.quarantined);scout_end();
        scout_setup(fs);char first_request[]="scout 12345678 0";assert(nand_command(first_request,1,1)==ND_OK);
        uint8_t first[4096];memcpy(first,scout_slot(0),4096);a=nm.accesses;
        unsigned slot=ns.scout_slot,reply=ns.scout_reply;
        assert(scout_request(0x12345678,1,1)==ND_BUSY && ns.scout_slot==slot && ns.scout_reply==reply);
        shell_init(0);nand_cancel_job();cdc_commit_control(usb_diag.control_value^1u);
        assert(sc.state==SS_READY && !memcmp(first,scout_slot(0),4096));
        assert(scout_request(0x12345678,1,1)==ND_SESSION && sc.state==SS_STOP);
        assert(nf_init_run(1)==NF_SPENT && nf_configure_run(1)==NF_SPENT && nm.accesses==a);scout_end();

        for (unsigned which=0;which<7;++which) {
            scout_setup(fs);nm.completion=(unsigned[]){0x8000,0xc002,0xc000,2,UINT32_MAX,0x8000,0x83fe}[which];
            if (which==5) nm.busy=0;
            unsigned code=(unsigned[]){ND_OK,ND_ECC,ND_COMMAND,ND_TIMEOUT,ND_ECC,ND_OK,ND_OK}[which];
            assert(scout_request(1,0,1)==code);
            scout_check(0,code ? RO_ERROR_STOP : RO_FF_SUCCESS);
            if (code) {
                assert(scout_slot(0)->header.content==CONTENT_UNKNOWN && !scout_slot(0)->header.hint_bits && !nand_diag.retired);
                assert(!scout_slot(0)->header.observation_present);
            }
            if (which==1 && !fs) scout_export("scout-native-error");
            scout_end();
        }
        scout_setup(fs);nm.status_before=0;nm.busy=0;assert(scout_request(1,0,1)==ND_OK);scout_end();
        for (unsigned phase=0;phase<3;++phase) for (unsigned timecap=0;timecap<2;++timecap) {
            scout_setup(fs);
            if (phase<2) { nm.override_stage=phase ? 710 : 630;nm.override_value=1; }
            else nm.never=1;
            if (timecap) nm.access_us=2000;
            assert(scout_request(1,0,1)==ND_TIMEOUT && nand_diag.quarantined && sc.admitted==1);
            unsigned polls=phase<2 ? nand_diag.page.admit_polls : nand_diag.page.complete_polls;
            assert(timecap ? polls<=2502 : polls==100000+(phase==1));scout_end();
        }
        scout_setup(fs);nm.clock_frozen=1;assert(scout_request(1,0,1)==ND_CLOCK && !nm.accesses && sc.admitted==1);
        scout_check(0,RO_ERROR_STOP);scout_end();
        for (unsigned guard=1;guard<=4;++guard) for (unsigned error=0;error<2;++error) {
            scout_setup(fs);nm.content_kind=1;
            if (guard<3) nm.guard_before=guard;else nm.guard_after=guard-2;
            if (error) nm.completion=0xc002;
            assert(scout_request(1,8,1)==(error ? ND_ECC : ND_GUARD) && sc.state==SS_STOP);
            scout_check(0,RO_ERROR_STOP);assert(nand_diag.canary_before+nand_diag.canary_after==(error ? 0u : 1u));scout_end();
        }
        scout_setup(fs);nm.content_kind=5;assert(scout_request(1,0,1)==ND_EXTENT && !nand_diag.page.changed);
        scout_check(0,RO_ERROR_STOP);scout_end();
        scout_setup(fs);nm.dma_bytes=1000;nm.content_kind=4;
        assert(scout_request(1,0,1)==ND_EXTENT && sc.state==SS_STOP && nand_diag.page.changed==1000);scout_end();
        for (unsigned start=0;start<=5;start+=5) {
            scout_setup(fs);for (unsigned i=0;i<3;++i) assert(scout_request(1,start+i,1)==0);
            nm.content_kind=1;nm.content_offset=2071;
            assert(scout_request(1,start+3,1)==0 && sc.state==SS_CONTENT_STOP && sc.stop_reason==ST_NONFF && sc.admitted==4);
            scout_check(3,RO_CONTENT_STOP);scout_end();
        }
        /* No alias/sink output on a conflicting job, and CRC failures close READY. */
        scout_setup(fs);assert(scout_request(1,0,1)==0);memcpy(first,scout_slot(0),4096);a=nm.accesses;
        ns.job_state=2;char output[1024];assert(nand_step(output,sizeof output)==0);
        assert(sc.state==SS_STOP && sc.stop_reason==ST_OWNERSHIP && !memcmp(first,scout_slot(0),4096) && nm.accesses==a);
        assert(!nand_storage_writes_allowed());scout_end();
        const unsigned corrupt[]={0,0x14,0x18,0x60,0x68,0x100,0x650,0x700,0xfff};
        for (unsigned i=0;i<sizeof corrupt/sizeof corrupt[0];++i) {
            scout_setup(fs);assert(scout_request(1,0,1)==0);a=nm.accesses;
            ((uint8_t *)scout_slot(0))[corrupt[i]]^=1;
            assert(scout_request(1,0,1)==ND_HASH && sc.state==SS_STOP && sc.stop_reason==ST_INTEGRITY && sc.admitted==1 && nm.accesses==a);
            assert(ns.scout_reply==SQ_REFUSED && ns.scout_slot==SCOUT_NONE);scout_end();
        }
        scout_setup(fs);
        FILE *log=fopen(fs ? "build-shell/scout-console-fs.txt" : "build-shell/scout-console-hs.txt","w");assert(log);
        const char *bad[]={"nand scout 12345678 00000\n","nand scout 12345678 1024\n","nand scout 12345678 -1\n",
            "nand scout 12345678 0x0\n","nand scout ABCD1234 0\n","nand scout 00000000 0\n",
            "nand scout 0x12345678 0\n","nand scout 12345678 0 1\n","nand scout record 04\n","nand scout status extra\n"};
        for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) { run_command(bad[i]);assert(strstr(captured,"REQUEST REFUSED request_code=23") && !nm.accesses && !sc.admitted); }
        run_command("nand scout record 0\n");assert(strstr(captured,"request_code=4") && !nm.accesses);
        run_command("nand scout status\n");assert(strstr(captured,"NOT_SCOUT") && !nm.accesses);
        run_command("nand scout 12345678 0\n");fputs(captured,log);
        run_command("nand scout 12345678 1\n");fputs(captured,log);a=nm.accesses;
        run_command("nand scout record 0\n");assert(strstr(captured,"REQUEST RECORD request_code=0") && strstr(captured,"block=0 page=0 row=0x00000000") && nm.accesses==a);
        fputs(captured,log);
        run_command("nand scout record 3\n");assert(strstr(captured,"REQUEST REFUSED request_code=3") && !strstr(captured,"RESULT"));
        fputs(captured,log);
        run_command("nand scout 12345678 3\n");assert(strstr(captured,"REQUEST REFUSED request_code=4") && sc.state==SS_READY && nm.accesses==a);
        run_command("nand scout status\n");assert(strstr(captured,"admitted=2 published=2") && !strstr(captured,"RESULT"));
        fputs(captured,log);
        nm.fail_at=nm.accesses+1;run_command("nand scout 12345678 2\n");fputs(captured,log);
        assert(strstr(captured,"main64_hex=UNKNOWN") && strstr(captured,"content=UNKNOWN"));
        run_command("nand scout 12345678 0\n");fputs(captured,log);
        assert(strstr(captured,"REQUEST REPLAY request_code=0") && strstr(captured,"attempt_code=0") && strstr(captured,"state=5"));
        assert(!fclose(log));
        scout_end();
    }
}
#include "test_nand_simple.c"
#include "test_nand_scan.c"
static void nand_scout_tests(void) {
    unsigned starts=0,content=0,faults=0,sessions=0,contexts=0,ownership=0,clocks=0;
    for (unsigned fs=0;fs<2;++fs) {
        const unsigned start_blocks[]={0,1,9,10,31,32,255,256,511,512,1020,1021,1022,1023};
        for (unsigned si=0;si<sizeof start_blocks/sizeof start_blocks[0];++si) {
            unsigned start=start_blocks[si];
            scout_setup(fs);nm.fresh_c2=0x12080000;
            assert(sc.magic==SCOUT_CONTROL_MAGIC && sc.bytes==0x80 && nand_diag.bytes==0x5d0 && sc.owner==SO_NONE);
            uint8_t saved[4][4096];unsigned count=1024-start<4 ? 1024-start : 4;
            for (unsigned n=0;n<count;++n) {
                assert(scout_request(0x12345678,start+n,1)==ND_OK && ns.scout_reply==SQ_NEW);
                assert(sc.admitted==n+1 && sc.published==n+1 && sc.last_slot==n && sc.active_slot==SCOUT_NONE);
                assert(nm.commands==n+1 && nm.profile_writes==4 && nand_diag.reads==n+1 && !nand_diag.discovery_used);
                scout_check(n,RO_FF_SUCCESS);memcpy(saved[n],scout_slot(n),4096);
                for (unsigned j=0;j<=n;++j) assert(!memcmp(saved[j],scout_slot(j),4096));
                unsigned accesses=nm.accesses;
                assert(scout_request(0x12345678,start,1)==ND_OK && ns.scout_reply==SQ_REPLAY && nm.accesses==accesses);
                assert(scout_request(0x99999999,start,1)==ND_LADDER && nm.accesses==accesses);
            }
            assert(sc.state==SS_DONE && sc.stop_reason==(start+count==1024 ? ST_TABLE_END : ST_BUDGET));
            assert(nm.writes==4+6*count && !nand_diag.poison && !nand_diag.quarantined);
            unsigned accesses=nm.accesses;
            assert(nand_raw_once(1,1)==ND_LADDER && nand_read_once(4,0,1)==ND_LADDER && nand_pin(4,1)==ND_LADDER);
            assert(nand_unpin(1)==ND_LADDER && nand_admit_dump(0,1,1)==ND_LADDER && nm.accesses==accesses);
            shell_init(0);drive(20);fresh_session();
            assert(sc.state==SS_DONE && !nand_diag.poison && sc.admitted==count);
            assert(scout_request(0x12345678,start,1)==ND_OK && ns.scout_reply==SQ_REPLAY && nm.accesses==accesses);
            if (!fs && !start) scout_export("scout-native-four");
            scout_end();++starts;
        }
        for (unsigned kind=1;kind<=4;++kind) {
            scout_setup(fs);nm.content_kind=kind;nm.content_offset=2048;
            assert(scout_request(UINT32_MAX,8,1)==ND_OK && sc.state==SS_CONTENT_STOP && sc.stop_reason==ST_NONFF);
            scout_check(0,RO_CONTENT_STOP);
            assert(scout_slot(0)->header.hint_bits==(kind==2 ? 5u : kind==3 ? 6u : kind==4 ? 8u : 0u));
            assert(scout_request(UINT32_MAX,8,1)==0 && ns.scout_reply==SQ_REPLAY);
            if (!fs && kind==2) scout_export("scout-native-content");
            scout_end();++content;
        }
        scout_setup(fs);assert(scout_request(1,0,1)==ND_OK);unsigned first=nm.accesses;
        assert(scout_request(1,1,1)==ND_OK);unsigned later=nm.accesses-first;assert(first==32 && later==24);scout_end();
        for (unsigned attempt=0;attempt<2;++attempt) for (unsigned kind=0;kind<1;++kind) {
            for (unsigned i=1;i<=(attempt ? later : first);++i) {
                scout_setup(fs);if (attempt) assert(scout_request(1,0,1)==ND_OK);
                uint8_t saved[4096];memcpy(saved,scout_slot(0),4096);unsigned base=nm.accesses;
                if (kind==0) nm.fail_at=base+i;
                if (kind==1) nm.session_at=base+i;
                if (kind==2) nm.context_at=base+i;
                if (kind==3) nm.ownership_at=base+i;
                if (kind==4) nm.clock_jump_at=base+i;
                unsigned code=(unsigned[]){ND_FAULT,ND_SESSION,ND_CONTEXT,ND_LEASE,ND_CLOCK}[kind];
                assert(scout_request(1,attempt,1)==code && sc.state==SS_STOP && sc.stop_reason==ST_ATTEMPT_ERROR);
                assert(nand_diag.poison && nand_diag.quarantined && sc.terminal_nd_reason==code && sc.admitted==attempt+1 && nm.accesses==base+i);
                if (attempt) assert(!memcmp(saved,scout_slot(0),4096));
                const struct scout_record_header *h=&scout_slot(attempt)->header;
                if (kind==2) assert(h->commit==RC_IN_PROGRESS && sc.published==attempt);
                else { assert(h->commit==RC_FINAL);scout_check(attempt,RO_ERROR_STOP); }
                unsigned accesses=nm.accesses;
                assert(scout_request(1,attempt+1,1)==ND_POISON && nm.accesses==accesses);
                assert(scout_request(1,attempt,1)==(kind==2 ? ND_BUSY : ND_OK) && nm.accesses==accesses);
                if (kind==0) ++faults;
                if (kind==1) ++sessions;
                if (kind==2) ++contexts;
                if (kind==3) ++ownership;
                if (kind==4) ++clocks;
                scout_end();
            }
        }
        scout_setup(fs);run_command("nand scout ffffffff 8\n");
        assert(strstr(captured,"REQUEST NEW request_code=0 nonce=0xffffffff") && strstr(captured,"content=OBSERVED_FF"));
        assert(strstr(captured,"diagnostic_only=1 array_valid=0 full_oob=0 qualification=0") && strstr(captured,"recordCRC=0x"));
        run_command("nand scout ffffffff 8\n");assert(strstr(captured,"REQUEST REPLAY request_code=0") && nm.commands==1);
        scout_end();
    }
    scout_more_tests(1);
    nand_simple_tests();
    nand_scan_tests();
    FILE *f=fopen("build-shell/nand-scout-fixtures.json","w");assert(f);
    fprintf(f,"{\"status\":\"PASS\",\"starts\":%u,\"content_cases\":%u,\"fault_cases\":%u,\"session_cases\":%u,\"context_cases\":%u,\"ownership_cases\":%u,\"clock_cases\":%u,\"single_nonFF_positions\":2072,\"guard_positions\":2024,\"ordinary_blocks\":13,\"ordinary_budget\":9,\"record_crc_corruptions\":18,\"ram_only_queries\":true}\n",starts,content,faults,sessions,contexts,ownership,clocks);
    assert(!fclose(f));puts("PASS NAND scout: scan range, four records, C once, replay/closed owners, all first/later access failure positions HS/FS");
}
