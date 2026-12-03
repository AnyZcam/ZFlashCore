/* Native rev35 cases. Countermodel timing/source-pass checks run on the ELF. */
static void freshness_check(unsigned changed,unsigned before,unsigned after) {
    scout_check(0,RO_ERROR_STOP);
    const struct scout_record *r=scout_slot(0);
    const struct nand_diagnostics *d=(const void *)r->frozen_ndr1_prefix;
    assert(d->reason==ND_FRESHNESS && d->poison==1 && d->quarantined==1 && !d->retired && !d->active);
    assert(!d->fresh_seen && !(d->page.flags&NP_FRESH) && !d->qualification);
    assert(d->stage==730 && d->raw_r_attempted==63 && d->raw_r_issued==63);
    assert((d->measured&(NM_RAM|NM_PREFILL))==(NM_RAM|NM_PREFILL) && r->header.observation_present);
    assert(d->canary_before==before && d->canary_after==after && d->page.changed==changed);
    assert(d->changed_first==(changed ? 0 : UINT32_MAX) && d->changed_last==(changed ? changed-1 : UINT32_MAX));
    assert(d->page.flags==(!before && !after ? NP_GUARD : 0));
    assert(r->header.attempt_nd_result==15 && !r->header.content && !r->header.hint_bits);
    assert(sc.state==SS_STOP && sc.admitted==1 && sc.published==1 && nm.commands==1);
    uint8_t saved[4096];memcpy(saved,r,4096);unsigned accesses=nm.accesses;
    assert(scout_request(1,0,1)==0 && ns.scout_reply==SQ_REPLAY);
    assert(scout_request(1,1,1)==ND_POISON && nm.accesses==accesses && nm.commands==1);
    assert(!memcmp(saved,r,4096));
}
static void nand_freshness_tests(void) {
    unsigned cases=0;
    for (unsigned fs=0;fs<2;++fs) for (unsigned kind=0;kind<5;++kind) {
        scout_setup(fs);nm.busy=0;
        if (kind==1) nm.dma_bytes=32;
        if (kind==2 || kind==3) nm.stale=1;
        if (kind==4) nm.content_kind=5;
        run_command("nand scout 00000001 0\n");
        assert(strstr(captured,"attempt_code=15") && strstr(captured,"content=UNKNOWN") &&
               strstr(captured,"diagnostic_only=1 array_valid=0 full_oob=0 qualification=0") &&
               strstr(captured,"continuation_allowed=0") && strstr(captured,"completion_fresh=0 slot_reusable=0"));
        assert(strstr(captured,kind==0 ? "activity=RAM_CHANGED" : kind==1 ? "activity=PARTIAL_OBSERVATION" : "activity=UNKNOWN"));
        assert(strstr(captured,kind==0 ? "observed_full_span_overwrite=1" : "observed_full_span_overwrite=0"));
        char name[80];snprintf(name,sizeof name,"freshness-native-%s-%u",fs ? "fs" : "hs",kind);
        scout_export(name);
        char path[100];snprintf(path,sizeof path,"build-shell/%s.txt",name);FILE *f=fopen(path,"w");assert(f);fputs(captured,f);assert(!fclose(f));
        if (kind==3) memset(nand_data(),255,NAND_SPAN); /* Peripheral countermodel, after FINAL. */
        freshness_check(kind==0 ? 2072 : kind==1 ? 32 : 0,0,0);
        if (kind==3) assert(scout_slot(0)->observation[0]==0xa5 && nand_data()[0]==255);
        scout_end();++cases;
    }
    /* Include 858 (not 898) and all other 2023 guard positions. */
    for (unsigned offset=0;offset<4096;++offset) if (offset<64 || offset>=0x858) {
        scout_setup(0);nm.busy=0;nm.guard_byte_plus_one=offset+1;
        assert(scout_request(1,0,1)==ND_FRESHNESS);
        freshness_check(2072,offset<64,offset>=0x858);
        scout_end();++cases;
    }
    FILE *f=fopen("build-shell/nand-freshness-fixtures.json","w");assert(f);
    fprintf(f,"{\"status\":\"PASS\",\"cases\":%u,\"guard_positions\":2024,\"hs_fs\":true,\"first_reason_preserved\":true,\"late_dma_record_immutable\":true}\n",cases);
    assert(!fclose(f));puts("PASS NAND freshness: one stopped admission; partial/unchanged/full observations; all 2024 guard positions; immutable replay");
}
