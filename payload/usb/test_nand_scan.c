/* Rev37 range grammar, resume and relative four-slot mask. Synthetic only. */
static void nand_scan_tests(void) {
    unsigned accepted=0,refused=0;
    const char *valid[]={"0","0000","0001","9","10","31","32","255","256","0512","1023"};
    const unsigned blocks[]={0,0,1,9,10,31,32,255,256,512,1023};
    const char *bad[]={"1024","9999","10000","00000","-1","+1","0x10","1.0","1e2","12x","1 2",""};
    for (unsigned fs=0;fs<2;++fs) {
        for (unsigned i=0;i<sizeof valid/sizeof valid[0];++i) {
            scout_setup(fs);char command[80];snprintf(command,sizeof command,"nand scout 12345678 %s\n",valid[i]);
            run_command(command);
            assert(strstr(captured,"REQUEST NEW request_code=0") && sc.first_index==blocks[i] && sc.admitted==1);
            assert(sc.candidate_table_crc32==0 && sc.candidate_count==1024 && sc.per_boot_limit==4 && sc.used_mask==1);
            assert(nm.row_last==blocks[i]*64 && scout_slot(0)->header.row==blocks[i]*64);
            assert(sc.state==(blocks[i]==1023 ? SS_DONE : SS_READY));
            scout_check(0,RO_FF_SUCCESS);scout_end();++accepted;
        }
        for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
            scout_setup(fs);char command[80];snprintf(command,sizeof command,"nand scout 12345678 %s\n",bad[i]);
            run_command(command);assert(strstr(captured,"REQUEST REFUSED request_code=23") && !nm.accesses && !sc.admitted);
            scout_end();++refused;
        }
        scout_setup(fs);
        for (unsigned slot=0;slot<4;++slot) {
            char command[80];snprintf(command,sizeof command,"nand scout 12345678 %u\n",511+slot);run_command(command);
            assert(sc.admitted==slot+1 && sc.used_mask==((1u<<(slot+1))-1) && nm.row_last==(511+slot)*64);
            unsigned before=nm.accesses;
            if (slot<3) {
                assert(scout_request(0x12345678,513+slot,1)==ND_LADDER && nm.accesses==before);
                assert(scout_request(0x12345678,510,1)==ND_LADDER && nm.accesses==before);
            }
            assert(scout_request(0x12345678,511,1)==ND_OK && ns.scout_reply==SQ_REPLAY && nm.accesses==before);
        }
        assert(sc.state==SS_DONE && sc.stop_reason==ST_BUDGET && sc.used_mask==15 && nm.writes==28);
        unsigned before=nm.accesses;assert(scout_request(0x12345678,515,1)==ND_LADDER && nm.accesses==before);
        scout_end();
        scout_setup(fs);
        run_command("nand scout 12345678 1022\n");assert(sc.state==SS_READY && sc.next_index==1023);
        run_command("nand scout 12345678 1023\n");assert(sc.state==SS_DONE && sc.stop_reason==ST_TABLE_END && sc.used_mask==3);
        assert(nm.row_last==0xffc0 && sc.admitted==2 && nm.writes==16);
        before=nm.accesses;
        run_command("nand scout 12345678 1024\n");assert(strstr(captured,"request_code=23") && nm.accesses==before);
        assert(scout_request(0x12345678,0,1)==ND_LADDER && nm.accesses==before);
        assert(scout_request(0x12345678,1022,1)==0 && ns.scout_reply==SQ_REPLAY && nm.accesses==before);
        scout_export(fs ? "scan-native-tail-fs" : "scan-native-tail-hs");scout_end();
        scout_setup(fs);nm.content_kind=1;assert(scout_request(1,1023,1)==0 && sc.state==SS_CONTENT_STOP && sc.stop_reason==ST_NONFF);
        scout_check(0,RO_CONTENT_STOP);scout_end();
    }
    FILE *f=fopen("build-shell/nand-scan-fixtures.json","w");assert(f);
    fprintf(f,"{\"status\":\"PASS\",\"accepted_grammar\":%u,\"refused_grammar\":%u,\"hs_fs\":true,\"max_row\":65472,\"relative_mask\":true,\"resume_sequential\":true,\"budget\":4}\n",accepted,refused);
    assert(!fclose(f));puts("PASS NAND scan: 0..1023 grammar, row=index<<6, resume/sequential, four-slot mask, no wrap and content priority");
}
