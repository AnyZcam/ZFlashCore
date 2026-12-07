/* Host ASan+UBSan regression & capture harness for unmodified nand_ftl.c.
 *
 * Build & run (from any directory, pointing -I at nandFt/out + sappOS/payload):
 *   gcc -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
 *       -DUSB_HOST_TEST -DUSB_SHELL -DPAYLOAD_TEXT_SHELL=1 -DPAYLOAD_MODEL_Z8 -DPAYLOAD_MILESTONE_N \
 *       -Ihost \
 *       -Ipayload \
 *       -Ipayload/fatfs \
 *       -include payload/shell_ffconf.h \
 *       host/ftl_host_test.c -o ftl_host_test
 *   ./ftl_host_test
 *   ./ftl_host_test <nand-main.bin> <nand-meta24.bin>
 *
 * Physical hooks operate purely on malloc-backed buffers; no hardware is accessed.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nand_ftl.c"

uint8_t nand_arena[65536] __attribute__((aligned(4096)));

static uint8_t *flash_main;
static uint8_t *flash_meta;
static unsigned writes_cnt, erases_cnt, clean_erased_reads;
static unsigned admit_code, fail_read_code=ND_FAULT;
static unsigned physical_reads, vector_reads, spare_odd_reads, mock_nf_ready=1, stage_opens;
static unsigned ordinals[256], ordinal_count, trace_mount, pull_requests;
static uint32_t mock_clock, clock_step=1, fail_read_row=UINT32_MAX;
volatile struct nf_diagnostics nf_diag;
unsigned nf_read_ready(void) { return mock_nf_ready; }
uint32_t nand_io_clock(void) { mock_clock+=clock_step; return mock_clock; }
#ifndef FTL_FIXTURE_CONTROL_HOOK
void patch_control_point(void) { }
#endif

static unsigned write_active_flag;
static unsigned cur_gen = 1u;
static unsigned connected = 1u, patch_checking, patch_committed;
static const char *cdc_rx_str = "";
static size_t cdc_rx_pos = 0;
static uint8_t staged_file_buf[2048];

unsigned nand_write_active(void) { return write_active_flag; }
unsigned nand_session_admit(uint32_t generation) {
    return connected && generation == cur_gen ? admit_code : ND_SESSION;
}
int shell_patch_active(void) { return patch_checking || patch_committed; }
int shell_patch_checking(void) { return patch_checking; }
int shell_patch_committed(void) { return patch_committed; }
unsigned nand_check_read_admit(void) { return admit_code; }
static int witness_present;
int patch_history_occupied(void) { return witness_present; }
unsigned nand_storage_blocked(void) { return 0; }
unsigned nand_active(void) { return 0; }
unsigned nand_scout_owned(void) { return 0; }
unsigned cdc_generation(void) { return cur_gen; }
int cdc_read(uint8_t *c) {
    if (!cdc_rx_str[cdc_rx_pos]) return 0;
    *c = (uint8_t)cdc_rx_str[cdc_rx_pos++];
    return 1;
}
int probe_number(const char *s, uint64_t *v) {
    char *end = 0;
    *v = strtoull(s, &end, 0);
    return end && end != s && *end == 0;
}
unsigned nand_hex8(const char *s, uint32_t *v) {
    if (strlen(s) != 8u) return 0;
    char *end = 0;
    *v = (uint32_t)strtoul(s, &end, 16);
    return end && *end == 0;
}
unsigned shell_nand_load_logical(const char *name, void *image) {
    (void)name; ++stage_opens;
    memcpy(image, staged_file_buf, 2048u);
    return ND_OK;
}
uint32_t crc32_update(uint32_t c, const void *p, size_t n) {
    static uint32_t table[256];
    if (!table[1]) {
        for (unsigned i = 0; i < 256; ++i) {
            uint32_t v = i;
            for (unsigned bit = 0; bit < 8; ++bit)
                v = (v >> 1) ^ ((0u - (v & 1u)) & 0xedb88320u);
            table[i] = v;
        }
    }
    const uint8_t *b = p;
    while (n--) c = (c >> 8) ^ table[(c ^ *b++) & 255u];
    return c;
}

unsigned nand_read_once(uint64_t b, uint64_t p, unsigned idle) {
    (void)idle;
    assert(b < 1024u && p < 64u);
    unsigned r = (unsigned)(b * 64u + p);
    ++physical_reads;
    if (trace_mount && b>=20 && b<24 && ordinal_count<256) ordinals[ordinal_count++]=r-20*64;
    vector_reads+=flash_meta[(size_t)r*24+1]==4;
    spare_odd_reads+=b==5 && p>1 && (p&1);
    if (r==fail_read_row) { nd.measured=0; return fail_read_code; }
    memcpy(nd_observation, flash_main + (size_t)r * 2048u, 2048u);
    memcpy(nd_observation + 2048u, flash_meta + (size_t)r * 24u, 24u);
    unsigned ff = 1u;
    for (unsigned i = 0; i < NAND_SPAN; ++i)
        if (nd_observation[i] != 0xffu) { ff = 0; break; }
    nd.measured = NM_RAM;
    nd.canary_before = nd.canary_after = 0;
    nd.data_all_ff = nd.meta_all_ff = ff;
    nd.page = (struct nand_page){
        .row = r,
        .status = ff && !clean_erased_reads ? 0xc002u : 0x8000u,
        .flags = NP_OBSERVED | NP_GUARD | (ff ? 0u : NP_VALID),
        .changed = NAND_SPAN,
    };
    nd.page.crc = crc32_update(~0u, nd_observation, NAND_SPAN) ^ ~0u;
    return ff && !clean_erased_reads ? ND_ECC : ND_OK;
}

uint32_t nand_capture(uint32_t row, uint8_t *main, uint8_t *meta, uint32_t *chain,
                      struct nand_record *rec) {
    unsigned rc = nand_read_once(row >> 6, row & 63u, 1u);
    memcpy(main, nd_observation, 2048);
    memcpy(meta, nd_observation + 2048, 24);
    *rec = (struct nand_record){.row=row, .status=nd.page.status, .crc=nd.page.crc,
        .flags=nd.page.flags | (rc << NP_REASON_SHIFT)};
    chain[0] = crc32_update(chain[0], main, 2048);
    chain[1] = crc32_update(chain[1], meta, 24);
    return rec->crc;
}
unsigned nand_lpull_start(uint32_t first, uint32_t count) {
    (void)first; (void)count;
    ++pull_requests; return ND_OK; /* This fixture exercises the logical reader directly. */
}

#ifdef FTL_HISTORY_FIXTURE
static int interrupt_upper_data;
void hist_cut_upper_data(void) { interrupt_upper_data=1; }
#endif
void nand_array_mutate(unsigned erase, uint32_t r, const uint8_t *p, struct nand_write_result *res) {
    assert(r < 65536u);
    memset(res, 0, sizeof *res);
    res->launched = 1u;
    if (erase) {
        assert((r & 63u) == 0);
        memset(flash_main + (size_t)r * 2048u, 0xff, 64u * 2048u);
        memset(flash_meta + (size_t)r * 24u, 0xff, 64u * 24u);
        ++erases_cnt;
    } else {
        for (unsigned i = 0; i < 2048u; ++i)
            assert(flash_main[(size_t)r * 2048u + i] == 0xffu);
        for (unsigned i = 0; i < 24u; ++i)
            assert(flash_meta[(size_t)r * 24u + i] == 0xffu);
        memcpy(flash_main + (size_t)r * 2048u, p, 2048u);
        memcpy(flash_meta + (size_t)r * 24u, p + 2048u, 24u);
        ++writes_cnt;
#ifdef FTL_HISTORY_FIXTURE
        /* Power loss after the upper-root data page, before its journal append. */
        if (interrupt_upper_data && p[2049]==2 && u32p(p)[513]==HISTORY_END-1) {
            interrupt_upper_data=0; res->completion=-7;
        }
#endif
    }
}

static void put_meta(unsigned row, unsigned type, uint32_t w1, uint32_t w2, uint64_t seq) {
    uint32_t w[6] = {
        0xffu | (type << 8),
        w1,
        w2,
        type == 2u ? 15u : 0u,
        (uint32_t)(seq >> 32),
        (uint32_t)seq,
    };
    memcpy(flash_meta + (size_t)row * 24u, w, 24u);
}

static void set16(uint8_t *p, unsigned v) { uint16_t a = (uint16_t)v; memcpy(p, &a, 2u); }
static void set32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4u); }

static void clean_state(struct nand_ftl *f) {
    memset(f, 0, sizeof *f);
    f->hdr_end = 10u; f->hdr_block=5; f->next_header_page=64; f->other_header=UINT16_MAX;
    f->logical_pages = 55104u;
    f->generation = cur_gen;
    memset(f->good_bitmap, 0xff, 128u);
    for (unsigned i = 0; i < 4u; ++i) f->map_blocks[i] = (uint16_t)(20u + i);
    f->pair[0] = 30u; f->pair[1] = 31u;
    f->prev[0] = f->prev[1] = 0xffffu;
    f->max_tail_old_row = UNMAPPED_ROW;
    memset(f->q, 0xff, sizeof f->q);
    f->block_state[20] = f->block_state[21] = 1u;
    f->next_seq = 300u;
}

static void init_synthetic_flash(void) {
    whiteboard_init(); physical_reads=vector_reads=spare_odd_reads=stage_opens=0;
    mock_clock=0; clock_step=1; mock_nf_ready=1; fail_read_row=UINT32_MAX; fail_read_code=ND_FAULT;
    nand_ftl_test_mounts=0; ordinal_count=0; connected=1; patch_committed=patch_checking=0;
    clean_erased_reads = 0;
    admit_code = 0;
    write_active_flag = 0;
    cur_gen = 1u;
    writes_cnt = erases_cnt = 0;
    memset(flash_main, 0xff, 65536u * 2048u);
    memset(flash_meta, 0xff, 65536u * 24u);
    memset(nand_arena, 0, sizeof nand_arena);
    ftl_ptr()->generation = cur_gen;

    uint8_t *h = flash_main + 320u * 2048u; /* b5:p0 */
    memset(h, 0, 2048u);
    memcpy(h, hdr_sig, 33u);
    set16(h + 0x2c, 1024u);
    set16(h + 0x30, 1014u);
    set16(h + 0x32, 861u);
    set16(h + 0x48, 0);
    set16(h + 0x4a, 10u);
    memset(h + 0x50, 0xff, 128u);
    for (unsigned i = 0; i < 4u; ++i) set16(h + 0xd0 + i * 2u, 20u + i);
    set32(h + 0xe0, 55104u);
    put_meta(320u, 8u, UNMAPPED_ROW, UNMAPPED_ROW, 100u);
    put_meta(321u, 9u, UNMAPPED_ROW, UNMAPPED_ROW, 101u);

    unsigned mb[4] = { 20u, 21u, 22u, 23u };
    for (unsigned i = 0; i < 115u; ++i) {
        unsigned r = mb[i / 64u] * 64u + (i % 64u);
        unsigned t = i == 0 ? 3u : i < 109u ? 4u : i < 111u ? 5u : 6u;
        memset(flash_main + (size_t)r * 2048u, i > 108u ? 0 : 0xff, 2048u);
        /* Stock 0x41191ea8 passes w1=w2=0xffffffff unconditionally for types 3..7. */
        put_meta(r, t, UNMAPPED_ROW, UNMAPPED_ROW, 102u + i);
    }
    uint8_t *cp = flash_main + 1280u * 2048u;
    set16(cp, 30u); set16(cp + 2u, 31u); cp[4] = cp[5] = 0;
    uint8_t *st = flash_main + (21u * 64u + 45u) * 2048u;
    for (unsigned b = 20u; b < 24u; ++b) set32(st + (b - 10u) * 4u, 1u);
    set32(st + (30u - 10u) * 4u, 1u);
    set32(st + (31u - 10u) * 4u, 1u);
}

static uint32_t run_direct_write(struct nand_ftl *f, uint32_t lpn, uint8_t fill) {
    f->op = OP_WRITE;
    f->req_lpn = lpn;
    memset(f->staged_main, fill, 2048u);
    assert(lookup_req_lpn(f) == ND_OK);
    assert(build_plan(f) == ND_OK);
    uint32_t r = f->new_row;
    while (f->op_index < f->op_count)
        assert(exec_one_step(f) == ND_OK);
    assert(f->mounted == 1u);
    return r;
}

static void run_command_token(const char *cmdline, char *transcript, size_t cap, int correct) {
    char mutable_cmd[128];
    assert(strlen(cmdline) < sizeof mutable_cmd);
    strcpy(mutable_cmd, cmdline);
    cdc_rx_str = ""; cdc_rx_pos = 0;
    assert(nand_ftl_command(mutable_cmd, 1u, 1u, 0) == 1u);

    size_t pos = 0;
    transcript[0] = 0;
    char chunk[1024];
    char hash_line[16];
    unsigned confirmed = 0;
    for (unsigned guard = 0; guard < 2048u && nand_ftl_active(); ++guard) {
        unsigned n = nand_ftl_step(chunk, sizeof chunk - 1u);
        chunk[n] = 0;
        if (n) {
            assert(pos + n < cap);
            memcpy(transcript + pos, chunk, n + 1u);
            pos += n;
            const char *tag = strstr(transcript, "target_crc32=");
            if (tag && !confirmed && strstr(transcript, "type the target hash again")) {
                memcpy(hash_line, tag + 13, 8u);
                if (!correct) hash_line[0] = hash_line[0] == '0' ? '1' : '0';
                hash_line[8] = '\r';
                hash_line[9] = 0;
                cdc_rx_str = hash_line;
                cdc_rx_pos = 0;
                confirmed = 1u;
            }
        }
    }
    assert(!nand_ftl_active());
}

static void run_interactive_cmd(const char *cmdline, char *out, size_t cap) {
    run_command_token(cmdline, out, cap, 1);
}

static void load_exact(const char *path, uint8_t *dst, size_t n) {
    FILE *fp = fopen(path, "rb");
    assert(fp);
    assert(fread(dst, 1u, n, fp) == n);
    fclose(fp);
}

/* Run a full journal boundary against a private memory copy of a captured
 * device. Remount after every physical mutation and restore the warm CPU state
 * so the next iteration witnesses the next possible cut of the same command. */
static unsigned count_live(struct nand_ftl *f) {
    unsigned n=0; uint32_t saved=f->req_lpn;
    for (uint32_t lpn=0;lpn<f->logical_pages;++lpn) {
        f->req_lpn=lpn; assert(lookup_req_lpn(f)==ND_OK); n+=f->old_row!=UNMAPPED_ROW;
    }
    f->req_lpn=saved; return n;
}
static void capture_rollover(struct nand_ftl *f) {
    const unsigned first = 0xa740;
    unsigned baseline=count_live(f);
    assert(f->mapped_pages==UINT32_MAX);
    assert(f->journal_used == 0 && f->cursor[1] == 64);
    for (unsigned i = 0; i < 139; ++i) run_direct_write(f, first + i, (uint8_t)i);
    assert(f->journal_used == 141 && count_live(f) == baseline + 139);
    unsigned writes_before = writes_cnt, erases_before = erases_cnt;
    char denied[1024];
    run_command_token("lwrite 42955 P.BIN", denied, sizeof denied, 0);
    assert(strstr(denied, "code=21") && writes_cnt == writes_before && erases_cnt == erases_before);
    uint16_t previous[4];
    memcpy(previous, f->map_blocks, sizeof previous);
    f->op = OP_WRITE;
    f->req_lpn = first + 139;
    memset(f->staged_main, 139, 2048);
    assert(lookup_req_lpn(f) == ND_OK && build_plan(f) == ND_OK);
    assert(f->ops[0].kind == K_MAP_ERASE);
    unsigned cuts = 0, committed = 0;
    struct nand_ftl *warm = malloc(sizeof *warm);
    assert(warm);
    while (f->op_index < f->op_count) {
        unsigned kind = f->ops[f->op_index].kind;
        assert(exec_one_step(f) == ND_OK);
        committed |= kind == K_HEADER_COMMIT;
        memcpy(warm, f, sizeof *f);
        assert(mount_ftl(f) == ND_OK);
        assert(!memcmp(f->map_blocks, committed ? warm->new_map : previous, sizeof previous));
        for (unsigned i = 0; i < 139; ++i) {
            f->req_lpn = first + i;
            assert(lookup_req_lpn(f) == 0 && f->old_row < 65536);
            const uint8_t *p = flash_main + (size_t)f->old_row * 2048;
            for (unsigned j = 0; j < 2048; ++j) assert(p[j] == (uint8_t)i);
        }
        memcpy(f, warm, sizeof *f);
        ++cuts;
    }
    assert(committed);
    free(warm);
    for (unsigned i = 140; i < 290; ++i) run_direct_write(f, first + i, (uint8_t)i);
    /* Use the public confirm/recheck flow for discards, including rollover. */
    char cmd[40], out[1024];
    for (unsigned i = 0; i < 290; ++i) {
        snprintf(cmd, sizeof cmd, "ldiscard %u", first + i);
        run_interactive_cmd(cmd, out, sizeof out);
        assert(strstr(out, "DONE NAND LDISCARD"));
    }
    assert(mount_ftl(f) == ND_OK && count_live(f) == baseline);
    for (unsigned i = 0; i < 290; ++i) {
        f->req_lpn = first + i;
        assert(lookup_req_lpn(f) == ND_OK && f->old_row == UNMAPPED_ROW);
    }
    /* Same local FTL backend used by the patch coordinator, with an unplugged
     * terminal. Direct logical verbs still require their own consent and may
     * neither export the private page nor change it while the witness exists. */
    uint8_t original[2048], observed[2048];
    memset(original, 0x6b, sizeof original);
    connected = 0; ++cur_gen;
    assert(nand_history_write(NULL, first, original) == ND_SESSION);
    patch_committed = 1;
    assert(nand_history_mount(NULL) == ND_OK);
    assert(nand_history_write(NULL, first, original) == ND_OK);
    assert(nand_history_write(NULL, first-1, original) != ND_OK);
    unsigned mapped;
    assert(nand_history_read(NULL, first, observed, &mapped) == ND_OK && mapped);
    assert(!memcmp(original, observed, sizeof original));
    patch_committed = 0; connected = witness_present = 1;
    unsigned mutations = writes_cnt + erases_cnt;
    const char *public_verbs[] = {"lread 42816", "lpull 42816 42816", "ldiscard 42816"};
    for (unsigned i=0; i<3; ++i) {
        run_interactive_cmd(public_verbs[i], out, sizeof out);
        assert(strstr(out, "ERR NAND FTL") && !strstr(out, "NAND LREAD"));
    }
    assert(writes_cnt + erases_cnt == mutations);
    patch_committed = 1; connected = 0;
    assert(nand_history_write(NULL, first, NULL) == ND_OK);
    assert(nand_history_mount(NULL) == ND_OK);
    assert(nand_history_read(NULL, first, NULL, &mapped) == ND_OK && !mapped);
    assert(count_live(f) == baseline);
    witness_present = patch_committed = 0; connected = 1;
    printf("capture rollover: %u cut/remounts, 290 writes and discards, mapped=%u\n", cuts, baseline);
}

/* Physical reads, attach entries and mapping reads are counted independently.
 * USB changes only RAM here. The medium uses the ordinary synthetic page reader. */
static void attach_contract(void) {
    char out[8192];
    init_synthetic_flash();
    clean_erased_reads=1; connected=0; trace_mount=1;
    nand_ftl_boot_mount(0);
    trace_mount=0;
    assert(whiteboard_get()->info.boot_mount==WB_READY && nand_ftl_test_mounts==1);
    unsigned expected[]={0,109,110,111,112,113,114,115};
    assert(ordinal_count==8 && !memcmp(ordinals,expected,sizeof expected));
    assert(!spare_odd_reads && !vector_reads && !writes_cnt && !erases_cnt);
    unsigned attach_reads=physical_reads;
    for (unsigned i=0;i<2;++i) {
        connected=1; ++cur_gen;
        run_interactive_cmd("lstat",out,sizeof out);
        assert(strstr(out,"mapped_pages=unknown") && strstr(out,"history_mapped=unknown"));
        assert(nand_ftl_test_mounts==1 && physical_reads==attach_reads);
        connected=0;
    }
    connected=1;
    unsigned previous_generation=ftl_ptr()->generation;
    ++cur_gen; admit_code=ND_BUSY;
    run_interactive_cmd("lstat",out,sizeof out);
    assert(strstr(out,"ERR NAND FTL") && ftl_ptr()->generation==previous_generation);
    assert(nand_ftl_patch_open(HISTORY_END)==ND_BUSY && nand_ftl_test_mounts==1 && physical_reads==attach_reads);
    admit_code=0;
    assert(nand_ftl_patch_open(HISTORY_END)==ND_OK && physical_reads==attach_reads);
    assert(nand_history_mapped()==0 && vector_reads==25);
    unsigned before=physical_reads;
    assert(nand_history_mapped()==0 && physical_reads==before);
    run_interactive_cmd("lstat",out,sizeof out);
    assert(strstr(out,"history_mapped=0") && physical_reads==before);
    /* Both consumers hit the same cache across a vector boundary. */
    struct nand_ftl *f=ftl_ptr();
    f->req_lpn=511; assert(!lookup_req_lpn(f));
    f->req_lpn=512; assert(!lookup_req_lpn(f));
    before=physical_reads;
    uint8_t page[2048]; uint32_t chain=UINT32_MAX; struct nand_record r;
    nand_ftl_lpull_page(512,page,&chain,&r);
    assert((r.flags&NP_UNMAPPED) && physical_reads==before);
    run_interactive_cmd("lpull 0 1",out,sizeof out);
    assert(pull_requests && nand_ftl_test_mounts==1);
    nand_ftl_media_changed(2);
    assert(whiteboard_get()->info.mount_reason==2 && f->cached_vec==UINT16_MAX);
    assert(f->history_mapped==UINT32_MAX && f->mapped_pages==UINT32_MAX);
    run_interactive_cmd("lstat",out,sizeof out);
    assert(nand_ftl_test_mounts==2 && whiteboard_get()->info.boot_mount==WB_READY);
    ++cur_gen; run_interactive_cmd("lstat",out,sizeof out); assert(nand_ftl_test_mounts==2);

    const char *first_commands[]={"lread 101","lwrite 101 P.BIN","ldiscard 101","lpull 0 1"};
    for (unsigned i=0;i<sizeof first_commands/sizeof first_commands[0];++i) {
        init_synthetic_flash(); clean_erased_reads=1; connected=0;
        nand_ftl_boot_mount(0);
        assert(nand_ftl_test_mounts==1 && vector_reads==0);
        connected=1; ++cur_gen;
        run_interactive_cmd(first_commands[i],out,sizeof out);
        assert(!strstr(out,"ERR") && nand_ftl_test_mounts==1);
    }

    for (unsigned fault=0;fault<6;++fault) {
        init_synthetic_flash(); connected=0;
        if (fault==0) mock_nf_ready=0;
        if (fault==1) fail_read_row=1280+115;
        if (fault==2) { memset(flash_main,255,65536u*2048u); memset(flash_meta,255,65536u*24u); clock_step=8000; }
        if (fault==3) { clock_step=0; fail_read_row=1280+115; fail_read_code=ND_CLOCK; }
        if (fault==4) admit_code=ND_BUSY;
        nand_ftl_boot_mount(fault==5 ? 2 : 0);
        unsigned state=whiteboard_get()->info.mount, reason=whiteboard_get()->info.mount_reason;
        unsigned reasons[]={NF_NEED_INIT,ND_FAULT,ND_TIMEOUT,ND_CLOCK,ND_BUSY,2};
        assert(state==(fault==0 ? WB_NF_UNAVAILABLE : fault==5 ? WB_ARENA_UNAVAILABLE : WB_FAILED));
        assert(reason==reasons[fault] && nand_ftl_test_mounts<=1);
        before=physical_reads;
        unsigned attempts=nand_ftl_test_mounts;
        connected=1; ++cur_gen;
        nand_ftl_boot_mount(0); assert(nand_ftl_test_mounts==attempts);
        assert(nand_ftl_patch_open(HISTORY_END)!=ND_OK);
        if (fault!=5) {
            const char *failed_commands[]={"lstat","lread 1","lwrite 1 F.BIN","ldiscard 1","lpull 0 1"};
            for(unsigned k=0;k<sizeof failed_commands/sizeof failed_commands[0];++k) {
                run_interactive_cmd(failed_commands[k],out,sizeof out);
                assert(strstr(out,"ERR NAND FTL") && nand_ftl_test_mounts==attempts);
            }
        }
        assert(physical_reads==before && !stage_opens && !writes_cnt && !erases_cnt);
    }
    /* A physically erased even header with a programmed odd mate is abandoned. */
    init_synthetic_flash(); clean_erased_reads=1; nand_ftl_boot_mount(0);
    assert(f->next_header_page==2);
    put_meta(5*64+3,9,UNMAPPED_ROW,UNMAPPED_ROW,200);
    for (unsigned p=0;p<2;p++) for(unsigned k=0;k<6;k++) f->q[p][k]=40+k*2+p;
    f->journal_used=141; f->op=OP_WRITE; f->req_lpn=9;
    assert(lookup_req_lpn(f)==ND_OK && build_plan(f)==ND_OK);
    assert(f->publish_row==5*64+4 && !writes_cnt && !erases_cnt);
    printf("boot attach: %u reads, 8 map ordinals, 0 type-4 or spare odd reads; reconnect lstat 0 reads; private census 25 vectors\n",attach_reads);
}
int main(int argc, char **argv) {
    flash_main = (uint8_t *)malloc(65536u * 2048u);
    flash_meta = (uint8_t *)malloc(65536u * 24u);
    assert(flash_main && flash_meta);
    struct nand_ftl *f = ftl_ptr();

    if (argc == 4 && !strcmp(argv[1], "--rollover")) {
        load_exact(argv[2], flash_main, 65536u * 2048u);
        load_exact(argv[3], flash_meta, 65536u * 24u);
        f->generation = cur_gen;
        assert(mount_ftl(f) == ND_OK);
        capture_rollover(f);
        free(flash_main);
        free(flash_meta);
        return 0;
    }
    if (argc == 3) {
        load_exact(argv[1], flash_main, 65536u * 2048u);
        load_exact(argv[2], flash_meta, 65536u * 24u);
        f->generation = cur_gen = 1u;
        unsigned rc = mount_ftl(f);
        assert(rc == ND_OK);
        printf("capture header=%u:%u journal=%u mapped=%u pair=%u,%u cursor=%u,%u arena_size=%zu\n",
               f->hdr_block, f->hdr_page, f->journal_used, count_live(f),
               f->pair[0], f->pair[1], f->cursor[0], f->cursor[1], sizeof *f);
        free(flash_main);
        free(flash_meta);
        return 0;
    }

    attach_contract();
    /* T1: op3 8-bit wear wrap + 0x7ff8 middle-bit preservation + op6 stop + op3/op4 stock semantics */
    clean_state(f);
    f->block_state[14u - 10u] = 0x8u;
    uint32_t jpage[512] = { 3u | (14u << 16), 0x00800100u, 6u, 3u | (14u << 16), 0xffffffffu };
    assert(replay_journal_page(f, (const uint8_t *)jpage) == ND_OK);
    assert(f->block_state[14u - 10u] == 0x9u);
    jpage[0] = 3u | (9u << 16);
    assert(replay_journal_page(f, (const uint8_t *)jpage) == ND_HASH);

    /* Stock 0x41192194 installs decoded halfwords without inline valid_pair; historical op4
     * targeting map blocks (20,21) overwritten by valid op4 (32,33) succeeds, whereas final
     * header/map pairs are rejected at replay_pair_tail and <hdr_end prev is rejected on release. */
    clean_state(f);
    memset(jpage, 0, sizeof jpage);
    jpage[0] = 4u | (20u << 16); jpage[1] = 21u << 16;
    jpage[2] = 4u | (32u << 16); jpage[3] = 33u << 16;
    assert(replay_journal_page(f, (const uint8_t *)jpage) == ND_OK);
    assert(f->pair[0] == 32u && f->pair[1] == 33u && f->prev[0] == 20u && f->prev[1] == 21u);

    clean_state(f);
    memset(jpage, 0, sizeof jpage);
    jpage[0] = 4u | (8u << 16); jpage[1] = 9u << 16;
    assert(replay_journal_page(f, (const uint8_t *)jpage) == ND_OK);
    assert(f->pair[0] == 8u && f->pair[1] == 9u && f->prev[0] == 30u && f->prev[1] == 31u);
    assert(replay_pair_tail(f, nd_observation) == ND_HASH);
    jpage[0] = 4u | (32u << 16); jpage[1] = 33u << 16;
    assert(replay_journal_page(f, (const uint8_t *)jpage) == ND_HASH); /* release_if_dead(8) -> ND_HASH */
    puts("T1 codec op3/op6/op4 + mount pair gate: PASS");

    /* T2: op1 LPN=0xfffff orphan-row sentinel + 64-entry kill-list saturation */
    clean_state(f);
    f->block_state[0] = 1u;
    f->live_bitmap[0] = 1u;
    memset(jpage, 0, sizeof jpage);
    append_op1_words(jpage, 0xfffffu, 640u, UNMAPPED_ROW);
    assert(replay_journal_page(f, (const uint8_t *)jpage) == ND_OK);
    assert(f->kill_count == 1u && f->kill_rows[0] == 640u && f->live_bitmap[0] == 0 && f->block_state[0] == 4u);
    for (unsigned k = 0; k < 70u; ++k) {
        memset(jpage, 0, sizeof jpage);
        append_op1_words(jpage, 0xfffffu, 704u + k, UNMAPPED_ROW);
        assert(replay_journal_page(f, (const uint8_t *)jpage) == ND_OK);
    }
    assert(f->kill_count == KILL_CAP);
    puts("T2 op1 sentinel + kill-list cap 64: PASS");

    /* T3: Selector 0x4118cba4 mode 0 & mode 1 + prev_pair exclusion/reset */
    clean_state(f);
    for (unsigned b = 10u; b < 1024u; ++b) f->block_state[b - 10u] = 1u;
    f->block_state[10u - 10u] = 5u << 15; /* free even, wear=5 */
    f->block_state[12u - 10u] = 1u << 15; /* free even, wear=1 */
    f->block_state[14u - 10u] = 0u;       /* free even, wear=0 */
    f->prev[0] = 14u;
    assert(f->alloc_mode == 0u);
    assert(find_candidate(f, 0, f->q[0]) == 12u); /* mode 0 excludes prev=14, picks min wear=1 (12) over wear=5 (10) */
    f->prev[0] = 0xffffu;
    assert(find_candidate(f, 0, f->q[0]) == 14u); /* after 0x41189200 reset, picks wear=0 (14) */
    f->prev[0] = 10u;
    f->alloc_mode = 1u; /* stock 0x4118cc50 mode 1: picks first non-queued free block BEFORE prev/wear */
    assert(find_candidate(f, 0, f->q[0]) == 10u);
    f->q[0][0] = 10u;
    assert(find_candidate(f, 0, f->q[0]) == 12u); /* queued entries still excluded in mode 1 */
    puts("T3 selector mode 0 + mode 1 + prev-pair reset: PASS");

    /* T4: Header discovery fallback + odd-page commit type==9 without good_byte==0xff restriction */
    init_synthetic_flash();
    memcpy(flash_main + (7u * 64u) * 2048u, flash_main + 320u * 2048u, 2048u);
    put_meta(7u * 64u, 8u, UNMAPPED_ROW, UNMAPPED_ROW, 999u); /* higher page-0 seq, uncommitted */
    flash_meta[321u * 24u] = 0x00u; /* odd commit page b5:p1 has meta[0]!=0xff, meta[1]==9 */
    assert(mount_ftl(f) == ND_OK);
    assert(f->hdr_block == 5u && f->hdr_page == 0u && f->alloc_mode == 0u);
    puts("T4 header fallback + odd-page type-9 commit check: PASS");

    /* T5: plan rollover only when this operation would exceed the current map. */
    for (unsigned i = 0; i < 4u; ++i) {
        clean_state(f);
        f->op = OP_WRITE;
        f->old_row = UNMAPPED_ROW;
        f->pair[0] = 30u; f->pair[1] = 31u;
        f->journal_used = (unsigned[]){ 139u, 140u, 140u, 141u }[i];
        unsigned need_pair = (unsigned[]){ 1u, 0u, 1u, 0u }[i];
        f->cursor[0] = f->cursor[1] = need_pair ? 64u : 0u;
        for (unsigned k = 0; k < 6u; ++k) {
            f->q[0][k] = (uint16_t)(40u + k * 2u);
            f->q[1][k] = (uint16_t)(41u + k * 2u);
        }
        unsigned rc = build_plan(f);
        assert(rc == ND_OK);
        assert((f->ops[0].kind == K_MAP_ERASE) == (i >= 2u));
        assert(f->op_count <= OPS_CAP);
    }
    puts("T5 build_plan 141 rollover boundaries: PASS");

    /* Overlay saturation also triggers a checkpoint. Low space and an
     * unreadable old vector must never publish a partial replacement map. */
    init_synthetic_flash();
    assert(mount_ftl(f) == ND_OK && f->next_header_page == 64);
    clean_erased_reads = 1;
    assert(mount_ftl(f) == ND_OK && f->next_header_page == 2);
    for (uint32_t i = 0; i < OVL_CAP; ++i) assert(ovl_put(f, i, UNMAPPED_ROW) == ND_OK);
    f->req_lpn = OVL_CAP;
    f->op = OP_WRITE;
    assert(lookup_req_lpn(f) == ND_OK && build_plan(f) == ND_OK);
    assert(f->ops[0].kind == K_MAP_ERASE && f->publish_row == 322);
    uint16_t saved_head = f->q[0][0];
    f->q[0][0] = UINT16_MAX;
    assert(build_plan(f) == ND_RANGE && writes_cnt == 0 && erases_cnt == 0);
    f->q[0][0] = saved_head;
    assert(build_plan(f) == ND_OK);
    unsigned damaged_row = map_row_of(f->map_blocks, 2);
    flash_meta[damaged_row * 24 + 1] = 5;
    unsigned err = ND_OK;
    while (!err && f->op_index < f->op_count) err = exec_one_step(f);
    assert(err == ND_HASH && !f->mounted && flash_meta[323 * 24 + 1] == 0xff);
    flash_meta[damaged_row * 24 + 1] = 4;
    assert(mount_ftl(f) == ND_OK && f->hdr_seq == 101 && f->map_blocks[0] == 20);
    puts("T5b overlay checkpoint, clean append cursor, low-free refusal, damaged vector: PASS");

    /* T6: Interactive A0/B0/A1/B1 writes + ldiscard + cold remount equivalence */
    init_synthetic_flash();
    char out[32768];
    uint32_t exp_rows[4] = { 1920u, 1984u, 1921u, 1985u };
    for (unsigned i = 0; i < 4u; ++i) {
        memset(staged_file_buf, (int)(0x40u + i), 2048u);
        char cmd[64];
        snprintf(cmd, sizeof cmd, "lwrite %u P.BIN", 100u + i);
        run_interactive_cmd(cmd, out, sizeof out);
        assert(strstr(out, "DONE NAND LWRITE") != 0);
        assert(f->new_row == exp_rows[i]);
    }
    assert(f->cursor[0] == 2u && f->cursor[1] == 2u);
    struct nand_ftl warm_snap = *f;
    assert(mount_ftl(f) == ND_OK);
    assert(f->cursor[0] == 2u && f->cursor[1] == 2u && f->mapped_pages==UINT32_MAX && count_live(f)==4u);
    assert(memcmp(f->block_state, warm_snap.block_state, 1014u * sizeof(uint32_t)) == 0);
    assert(memcmp(f->live_bitmap, warm_snap.live_bitmap, sizeof f->live_bitmap) == 0);
    run_interactive_cmd("ldiscard 101", out, sizeof out);
    assert(strstr(out, "DONE NAND LDISCARD") != 0);
    run_interactive_cmd("lread 101", out, sizeof out);
    assert(strstr(out, "unmapped=1") != 0);
    puts("T6 interactive A0/B0/A1/B1 + ldiscard + cold remount: PASS");

    /* T7: Pending alternating tail A0/B0 + buffered op1 prefix flush */
    init_synthetic_flash();
    memset(flash_main + 1920u * 2048u, 0xaa, 2048u);
    put_meta(1920u, 2u, 42u, UNMAPPED_ROW, 300u);
    memset(flash_main + 1984u * 2048u, 0xbb, 2048u);
    put_meta(1984u, 2u, 42u, 1920u, 301u);
    assert(mount_ftl(f) == ND_OK);
    f->req_lpn = 42u;
    assert(lookup_req_lpn(f) == ND_OK);
    assert(f->old_row == 1984u && f->cursor[0] == 1u && f->cursor[1] == 1u && f->tail_jwords == 4u);
    run_direct_write(f, 43u, 0xcc);
    assert(mount_ftl(f) == ND_OK);
    f->req_lpn = 42u;
    assert(lookup_req_lpn(f) == ND_OK && f->old_row == 1984u);
    puts("T7 pending tail A0/B0 + op1 prefix flush: PASS");

    /* T8 (R1 regression): Stock 0x411910d0 (ZR 0x4138dbd8) post-queue final release of max_tail_old_row */
    init_synthetic_flash();
    uint32_t old_r = 40u * 64u; /* row 2560 in block 40 */
    set32(flash_main + 1281u * 2048u + 42u * 4u, old_r);
    set32(flash_main + (21u * 64u + 45u) * 2048u + (40u - 10u) * 4u, 1u);
    flash_main[(21u * 64u + 47u) * 2048u + (old_r - 640u) / 8u] = 1u;
    memset(flash_main + (size_t)old_r * 2048u, 0x11, 2048u);
    put_meta(old_r, 2u, 42u, UNMAPPED_ROW, 90u);
    memset(flash_main + 1920u * 2048u, 0x22, 2048u);
    put_meta(1920u, 2u, 42u, old_r, 300u);

    assert(mount_ftl(f) == ND_OK);
    assert(f->cursor[0] == 1u && f->cursor[1] == 0u && f->tail_jwords == 2u);
    /* Temporary restore in 0x4118f320 excluded block 40 during 0x4118c870 queue fill: */
    for (unsigned i = 0; i < 6u; ++i) assert(f->q[0][i] != 40u);
    /* Post-queue 0x411910d0 released dead block 40 to state 4 (not stranded at 1): */
    assert(f->block_state[40u - 10u] == 4u && blk_live(f, 40u) == 0u);
    run_direct_write(f, 43u, 0x33);
    uint32_t warm_st40 = f->block_state[40u - 10u];
    struct nand_ftl r1_warm = *f;
    assert(mount_ftl(f) == ND_OK);
    uint32_t cold_st40 = f->block_state[40u - 10u];
    assert(warm_st40 == 4u && cold_st40 == 4u);
    assert(memcmp(f->block_state, r1_warm.block_state, 1014u * sizeof(uint32_t)) == 0);
    assert(memcmp(f->live_bitmap, r1_warm.live_bitmap, sizeof f->live_bitmap) == 0);
    puts("T8 (R1) post-tail 0x411910d0 final release + warm==cold equivalence: PASS");

    /* T9 (R2 regression): Admission failure / cancel between PH_EXEC steps invalidates cached mount */
    init_synthetic_flash();
    f->generation = cur_gen = 1u;
    assert(mount_ftl(f) == ND_OK);
    f->op = OP_WRITE;
    f->req_lpn = 100u;
    assert(lookup_req_lpn(f) == ND_OK);
    assert(build_plan(f) == ND_OK);
    memset(f->staged_main, 0x55, 2048u);
    f->state = PH_EXEC;
    char step_out[1024];
    assert(nand_ftl_step(step_out, sizeof step_out) == 0u);
    assert(f->op_index == 1u && flash_meta[1920u * 24u + 1u] == 2u);
    /* Inject transient ND_BUSY before journal step in same CDC generation: */
    admit_code = ND_BUSY;
    assert(nand_ftl_step(step_out, sizeof step_out) > 0u);
    admit_code = 0;
    assert(f->state == PH_IDLE && f->mounted == 0u);
    /* Same-generation lread must remount, tail-replay A0 (row 1920), and NOT report unmapped: */
    run_interactive_cmd("lread 100", out, sizeof out);
    assert(f->old_row == 1920u && strstr(out, "row=1920") != 0 && strstr(out, "unmapped=1") == 0);
    /* Subsequent write flushes recovered tail_jw cleanly: */
    memset(staged_file_buf, 0x66, 2048u);
    run_interactive_cmd("lwrite 101 P.BIN", out, sizeof out);
    assert(strstr(out, "DONE NAND LWRITE") != 0);
    assert(mount_ftl(f) == ND_OK);
    f->req_lpn = 100u; assert(lookup_req_lpn(f) == ND_OK && f->old_row == 1920u);
    f->req_lpn = 101u; assert(lookup_req_lpn(f) == ND_OK && f->old_row == 1984u);

    /* Also verify nand_ftl_cancel() and op_index==0 admission failure in PH_EXEC clear mounted: */
    f->state = PH_EXEC; f->op_index = 0;
    nand_ftl_cancel();
    assert(f->state == PH_IDLE && f->mounted == 0u);
    assert(mount_ftl(f) == ND_OK && f->mounted == 1u);
    f->state = PH_EXEC; f->op_index = 0;
    admit_code = ND_BUSY;
    assert(nand_ftl_step(step_out, sizeof step_out) > 0u);
    admit_code = 0;
    assert(f->state == PH_IDLE && f->mounted == 0u);
    puts("T9 (R2) mid-PH_EXEC admission failure & cancel mount invalidation: PASS");

    /* Remount and read across a CDC generation change. Real FTL admission
     * for staging a mutation must still reject the disconnected session. */
    uint8_t bytes[2048];
    unsigned mapped, old_writes = writes_cnt, old_erases = erases_cnt;
    patch_checking = 1; connected = 0; ++cur_gen;
    assert(nand_ftl_patch_open(102) == ND_OK);
    assert(nand_ftl_patch_page(100, bytes, &mapped) == ND_OK && mapped);
    assert(!memcmp(bytes, flash_main + 1920u * 2048, sizeof bytes));
    assert(nand_ftl_patch_page(2, bytes, &mapped) == ND_OK && !mapped);
    assert(nand_history_write(NULL, HISTORY_FIRST, bytes) == ND_SESSION);
    assert(writes_cnt == old_writes && erases_cnt == old_erases);
    puts("T10 detached patch check: mount, mapped/unmapped reads, mutation refused: PASS");

    /* T11: --no-confirm on lwrite / ldiscard skips PH_CONFIRM+PH_RECHECK while keeping
     * PH_CHECK blank checks, defer_jrn=0 journal durability, and non-sticky default consent. */
    patch_checking = 0; connected = 1;
    init_synthetic_flash();
    assert(mount_ftl(f) == ND_OK);
    memset(staged_file_buf, 0x7c, 2048u);
    run_command_token("lwrite --no-confirm 105 P.BIN", out, sizeof out, 0);
    assert(strstr(out, "type the target hash") == 0 && strstr(out, "DONE NAND LWRITE") != 0);
    assert(mount_ftl(f) == ND_OK);
    f->req_lpn = 105u; assert(lookup_req_lpn(f) == ND_OK && f->old_row != UNMAPPED_ROW);
    assert(flash_main[(size_t)f->old_row * 2048u] == 0x7cu);
    /* Non-sticky: next default lwrite still emits confirmation prompt and rejects wrong hash. */
    run_command_token("lwrite 106 P.BIN", out, sizeof out, 0);
    assert(strstr(out, "type the target hash") != 0 && strstr(out, "ERR NAND FTL") != 0);
    /* ldiscard --no-confirm skips confirm and durably unmaps LPN 105. */
    run_command_token("ldiscard --no-confirm 105", out, sizeof out, 0);
    assert(strstr(out, "type the target hash") == 0 && strstr(out, "DONE NAND LDISCARD") != 0);
    assert(mount_ftl(f) == ND_OK);
    f->req_lpn = 105u; assert(lookup_req_lpn(f) == ND_OK && f->old_row == UNMAPPED_ROW);
    /* Read-only lread --no-confirm and duplicate flag rejected cleanly. */
    run_command_token("lread --no-confirm 105", out, sizeof out, 0);
    assert(strstr(out, "ERR NAND FTL") != 0);
    run_command_token("ldiscard --no-confirm --no-confirm 105", out, sizeof out, 0);
    assert(strstr(out, "ERR NAND FTL") != 0);
    puts("T11 dev lwrite/ldiscard --no-confirm bypass, non-sticky default, bad-flag refusal: PASS");

    printf("ALL HOST C SANITIZER TESTS PASSED (sizeof(nand_ftl)=0x%zx, arena_end=0x%zx)\n",
           sizeof *f, (size_t)NAND_FTL_ARENA_OFFSET + sizeof *f);
    free(flash_main);
    free(flash_meta);
    return 0;
}

#ifdef FTL_HISTORY_FIXTURE
/* Native history tests use the very same planner and physical NAND mock as
 * the command tests above. No path writes a capture back to a host file. */
static int fail_write_after = -1, cut_after_write;
static uint32_t bad_read_row = UINT32_MAX;
int hist_media_mount(void *unused) {
    (void)unused;
    struct nand_ftl *f = ftl_ptr();
    nand_ftl_invalidate();
    f->generation = cur_gen;
    return (int)mount_ftl(f);
}
void hist_fixture_consent(unsigned value) { patch_committed=value; }
int hist_media_reset(const char *main_file, const char *meta_file) {
    if (!flash_main) flash_main = malloc(65536u * 2048u);
    if (!flash_meta) flash_meta = malloc(65536u * 24u);
    assert(flash_main && flash_meta);
    load_exact(main_file, flash_main, 65536u * 2048u);
    load_exact(meta_file, flash_meta, 65536u * 24u);
    fail_write_after = -1; bad_read_row = UINT32_MAX;
    cur_gen = connected = 1; writes_cnt = erases_cnt = 0;
    memset(nand_arena, 0, sizeof nand_arena);
    return hist_media_mount(NULL);
}
int hist_media_read(void *unused, uint32_t lpn, uint8_t *data, unsigned *mapped) {
    (void)unused;
    struct nand_ftl *f = ftl_ptr();
    f->req_lpn = lpn;
    if (!f->mounted || lookup_req_lpn(f)) return 1;
    *mapped = f->old_row != UNMAPPED_ROW;
    if (!data || !*mapped) return 0;
    if (f->old_row == bad_read_row) return 1;
    return nand_ftl_patch_page(lpn, data, mapped);
}
int hist_media_write(void *unused, uint32_t lpn, const uint8_t *data) {
    (void)unused;
    if (!history_lpn(lpn)) return 1;
    int cut = fail_write_after >= 0 && fail_write_after-- == 0;
    if (cut && !cut_after_write) return 1;
    struct nand_ftl *f = ftl_ptr();
    f->op = data ? OP_WRITE : OP_DISCARD;
    f->req_lpn = lpn;
    if (data) memcpy(f->staged_main, data, 2048);
    if (lookup_req_lpn(f) || build_plan(f)) return 1;
    while (f->op_index < f->op_count) if (exec_one_step(f)) return 1;
    f->cached_vec = UINT16_MAX;
    return cut;
}
void hist_media_cut(int after, int committed) { fail_write_after = after; cut_after_write = committed; }
uint8_t *hist_media_page(uint32_t lpn) {
    struct nand_ftl *f = ftl_ptr();
    f->req_lpn = lpn;
    if (lookup_req_lpn(f) || f->old_row == UNMAPPED_ROW) return NULL;
    return flash_main + (size_t)f->old_row * 2048;
}
void hist_media_bad(uint32_t lpn) {
    struct nand_ftl *f = ftl_ptr();
    if (lpn == UINT32_MAX) { bad_read_row = UINT32_MAX; return; }
    f->req_lpn = lpn;
    assert(!lookup_req_lpn(f));
    bad_read_row = f->old_row;
}
uint64_t hist_fixture_header_sequence(void) { return ftl_ptr()->hdr_seq; }
void hist_traffic(uint32_t out[5]) {
    out[0]=physical_reads; out[1]=vector_reads; out[2]=nand_ftl_test_mounts;
    out[3]=writes_cnt; out[4]=erases_cnt;
}
void hist_media_counts(uint32_t out[4]) {
    struct nand_ftl *f = ftl_ptr();
    out[0]=count_live(f); out[1]=nand_history_mapped();
    out[2] = writes_cnt; out[3] = erases_cnt;
}
/* Read-only adapter for the independent stock replay model in ftl_fixture.py. */
void hist_fixture_raw(uint32_t row, uint8_t *main, uint8_t *meta) {
    assert(row < 65536);
    memcpy(main, flash_main + (size_t)row * 2048, 2048);
    memcpy(meta, flash_meta + (size_t)row * 24, 24);
}
void hist_fixture_l2p(uint32_t *out, uint32_t n) {
    struct nand_ftl *f = ftl_ptr();
    assert(n == f->logical_pages && f->mounted);
    for (uint32_t i = 0; i < n; ++i) {
        f->req_lpn = i;
        assert(lookup_req_lpn(f) == ND_OK);
        out[i] = f->old_row;
    }
}
/* SHA all ordinary mapped pages and their LPNs, so comparing before/after
 * also catches changed unrelated bytes with unchanged aggregate counts. */
void hist_media_baseline(uint8_t out[32]) {
    struct nand_ftl *f = ftl_ptr();
    sha256_ctx h;
    sha256_init(&h);
    for (uint32_t i = 0; i < f->logical_pages; ++i) {
        if (history_lpn(i)) continue;
        uint8_t *page = hist_media_page(i);
        if (!page) continue;
        sha256_update(&h, &i, sizeof i);
        sha256_update(&h, page, 2048);
    }
    sha256_final(&h, out);
}
#endif
