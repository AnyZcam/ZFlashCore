/* MAIN counter policy over the unchanged RAW24 primitive; synthetic only. */
static void main_pattern(unsigned kind,unsigned block,uint8_t *page) {
    memset(page,255,NAND_SPAN);nm.completion=0x8000;
    unsigned sig=kind==0 ? block==2 || block==7 || block==9 :
                 kind==3 ? block==8 || block==9 : kind==4 ? block==0 || block==1023 : kind==6 && block==0;
    unsigned other=kind==1 ? block<10 : kind==3 ? block<8 : kind==5 ? block<10 : kind==6 && block>=20;
    if (sig) memcpy(page,".__ANAND_DEVICE_DRIVER_SIG_TJ__.",33);
    else if (other) page[100]=0;
    if (kind==5 && block<2) {
        memcpy(page+(block ? 4 : 0),".__ANAND_DEVICE_DRIVER_SIG_TJ__.",33);
        if (!block) page[32]=1; /* NUL is part of the comparison. */
    }
    if (kind==6 && block>=1 && block<20) nm.completion=0xc002;
    if (kind==7) {
        char path[160];snprintf(path,sizeof path,"evidence/shell-rev39/inputs/live-prefix/block-%04u.bin",block);
        FILE *f=fopen(path,"rb");assert(f && fread(page,1,NAND_SPAN,f)==NAND_SPAN && fgetc(f)==EOF);assert(!fclose(f));
    }
}
static void nand_main_tests(void) {
    const unsigned counts[]={8,10,1024,10,1024,10,29,27};
    const unsigned nonzero[]={2,10,0,10,2,10,10,10},sigs[]={2,0,0,2,2,0,1,1};
    const unsigned stops[]={3,1,2,1,2,1,1,1};unsigned runs=0;
    for (unsigned fs=0;fs<2;++fs) for (unsigned kind=0;kind<8;++kind) {
        scout_setup(fs);uint8_t control[128],slots[16384],page[NAND_SPAN];
        memcpy(control,(const void *)&sc,128);memset(nand_arena+0x4000,0x79,sizeof slots);memcpy(slots,nand_arena+0x4000,sizeof slots);
        char command[]="scan 12345678 main";assert(nand_command(command,1,1)==0 && sweep.main_mode);
        char path[100];snprintf(path,sizeof path,"build-shell/main-native-%u-%u.txt",fs,kind);FILE *f=fopen(path,"w");assert(f);
        unsigned records=0,hex=0,done=0;
        while (nand_active()) {
            if (!sweep.phase) { assert(sweep.block==records);main_pattern(kind,sweep.block,page);nm.observation=page; }
            char line[1024];unsigned n=nand_step(line,sizeof line);assert(n<512);line[n]=0;
            if (!n) continue;
            assert(fwrite(line,1,n,f)==n);
            if (!strncmp(line,"SCAN_REC ",9)) { ++records;assert(strstr(line,"mode=main basis=raw24 cls_raw=")); }
            else if (!strncmp(line,"SCAN_HEX ",9)) ++hex;
            else { assert(!strncmp(line,"SCAN_DONE ",10) && strstr(line," stop="));++done; }
        }
        assert(!fclose(f));assert(records==counts[kind] && done==1 && hex==65*nonzero[kind]);
        assert(sweep.nonzero==nonzero[kind] && sweep.signatures==sigs[kind] && sweep.stop==stops[kind]);
        assert(nm.commands==records && nm.row_last==(records-1)*64 && nm.profile_writes==4);
        assert(!memcmp(control,(const void *)&sc,128) && !memcmp(slots,nand_arena+0x4000,sizeof slots));
        scout_end();++runs;
    }
    for (unsigned i=0;i<33;++i) {
        scout_setup(0);uint8_t page[NAND_SPAN];memset(page,255,sizeof page);memcpy(page,".__ANAND_DEVICE_DRIVER_SIG_TJ__.",33);page[i]^=1;nm.observation=page;
        char command[]="scan 12345678 main";assert(nand_command(command,1,1)==0);char line[1024];
        assert(nand_step(line,sizeof line) && sweep.cls_raw==2 && sweep.signatures==0 && sweep.nonzero==1);scout_end();
    }
    scout_setup(0);
    const char *bad[]={"scan 12345678 MAIN","scan 12345678 main extra","scan 12345678 x"};
    for (unsigned i=0;i<3;++i) { char command[64];strcpy(command,bad[i]);assert(nand_command(command,1,1)==ND_SYNTAX && !nm.accesses); }
    nand_wire("build-shell/main-console.txt","nand scan 12345678 main\n");assert(sweep.block==1024 && sweep.stop==2 && !sweep.nonzero);scout_end();
    FILE *f=fopen("build-shell/nand-main-fixtures.json","w");assert(f);
    fprintf(f,"{\"status\":\"PASS\",\"domains\":%u,\"console\":true,\"hs_fs\":true,\"prefix_positions\":33,\"prefix_offset\":0,\"signature_bytes\":33,\"stop_order\":[\"10NZ\",\"END\",\"2SIG\"],\"live_last\":26,\"error_streak_continues\":19}\n",runs);assert(!fclose(f));
    puts("PASS NAND main: 16 domains, inclusive stop/ties, all-FF/count0, 33-byte signature, error continuation and supplied live b26 replay");
}
