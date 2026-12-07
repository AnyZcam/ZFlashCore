#include "nor_model.h"
#include "whiteboard.h"
#include "crc32.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static int committed;
int shell_patch_committed(void) { return committed; }
static unsigned writes(uint32_t address,uint32_t *out) {
    unsigned n=0;
    for (unsigned i=0;i<nor_trace_count;++i) if (nor_trace[i].op=='W' && nor_trace[i].address==address) out[n++]=nor_trace[i].value;
    return n;
}
static void test_zero_to_one_refused_before_mutation(void) {
    const uint32_t offset = MODEL_FLASH_BYTES - NOR_DATA_MAX;
    const uint32_t last = offset + NOR_DATA_MAX - 1;
    uint8_t requested[NOR_DATA_MAX], original[NOR_DATA_MAX];

    nor_model_reset();
    nor_flash[last] = 0x7f;
    memcpy(original, nor_flash + offset, sizeof original);
    memset(requested, 0x55, sizeof requested);
    requested[sizeof requested - 1] = 0xff;

    assert(nor_program(offset, requested, sizeof requested) == NOR_NOT_ERASED);
    assert(nor_diag.mismatch == last && nor_diag.expected == 0xff && nor_diag.actual == 0x7f);
    assert(model_reg_writes == 0 && model_array_writes == 0 && model_mutations == 0);
    assert(memcmp(original, nor_flash + offset, sizeof original) == 0);
    puts("PASS NOR final-byte 0->1 request is refused before any part of the range is programmed");
}
static void test_danger_unit_strict_subset(void) {
    const uint32_t off = 0x3498;
    const uint8_t requested[4] = {0xd3,0x06,0x00,0x36};

    nor_model_reset();
    nor_flash[off+3] = 0x37;
    assert(nor_program(off, requested, sizeof requested) == NOR_OK);
    assert(nor_flash[off+3] == 0x36 && nor_flash[off] == 0xd3 &&
           nor_flash[off+1] == 0x06 && nor_flash[off+2] == 0x00);
    puts("PASS NOR danger unit accepts strict 1->0 subset write");
}
static void test_danger_unit_zero_to_one_refused(void) {
    const uint32_t off = 0x3498;
    const uint8_t requested[4] = {0xd3,0x06,0x00,0x37};
    uint8_t original[4];

    nor_model_reset();
    nor_flash[off+3] = 0x36;
    memcpy(original, nor_flash + off, sizeof original);
    assert(nor_program(off, requested, sizeof requested) == NOR_NOT_ERASED);
    assert(nor_diag.mismatch == off+3 && nor_diag.expected == 0x36 && nor_diag.actual == 0x36);
    assert(model_mutations == 0);
    assert(memcmp(original, nor_flash + off, sizeof original) == 0);
    puts("PASS NOR danger unit refuses 0->1 transition");
}
#ifdef PAYLOAD_NOR_RW265
static void test_sfdp_probe(void) {
    struct nor_sfdp_sample s;
    uint32_t commands[16], addresses[16];
    for (unsigned frame=NOR_PROBE_DDR; frame<=NOR_PROBE_SDR4; ++frame) {
        nor_model_reset(); nor_trace_enabled=1; model_framing=frame;
        model_vcr0=frame==NOR_PROBE_DDR ? 0xe7 : 0xff;
        assert(nor_sfdp_probe(frame,&s)==NOR_OK && s.qualified);
        assert(s.header[0]==0x50444653 && s.burst[1]==0xff010106 && s.density==0x3fffffff);
        assert(s.jedec==0x101b5b2c && (s.vcr0&255)==model_vcr0);
        assert(writes(NOR_CONTROL+0x94,addresses)==7);
        assert(!memcmp(addresses,(uint32_t[]){0,4,0,8,12,0x54,0},7*sizeof(*addresses)));
        assert(writes(NOR_CONTROL+0x90,commands)==8);
        assert(commands[0]==(frame==NOR_PROBE_DDR ? 0x5abb0401u : 0x5aba0401u));
        assert(commands[2]==(commands[0]|0x00400000u));
        assert(commands[6]==(frame==NOR_PROBE_SDR3 ? 0x859a0401u : 0x859b0401u));
        assert(commands[7]==(frame==NOR_PROBE_DDR ? 0x9fb30401u : 0x9fb30001u));
        assert(!model_mutations && model_reg_writes==15 && !model_array_reads && !model_array_writes);
    }
    /* GigaDevice GD25LX/GD55LX 1Gbit (Zf): manufacturer 0xc8, type 0x68, capacity 0x1b. */
    nor_model_reset(); nor_trace_enabled=1; model_framing=NOR_PROBE_DDR;
    model_vcr0=0xe7; model_jedec=0x101b68c8u;
    assert(nor_sfdp_probe(NOR_PROBE_DDR,&s)==NOR_OK && s.qualified && s.jedec==0x101b68c8u);
    nor_model_reset(); nor_trace_enabled=1;
    assert(nor_sfdp_probe(NOR_PROBE_SDR3,&s)==NOR_OK && !s.qualified && !s.density_read);
    assert(writes(NOR_CONTROL+0x90,commands)==7 && commands[6]==0x9fb30001u);
    nor_model_reset(); model_sfdp[3]=0xff0007fc;
    assert(nor_sfdp_probe(NOR_PROBE_DDR,&s)==NOR_OK && !s.qualified && !s.density_read);
    nor_model_reset(); model_vcr0=0xff;
    assert(nor_sfdp_probe(NOR_PROBE_DDR,&s)==NOR_OK && !s.qualified && !nor_diag.poisoned);
    nor_model_reset(); model_jedec=UINT32_MAX;
    assert(nor_sfdp_probe(NOR_PROBE_DDR,&s)==NOR_OK && !s.qualified);
    nor_model_reset(); nor_trace_enabled=1; model_fail_address=NOR_CONTROL+0xa4;
    assert(nor_sfdp_probe(NOR_PROBE_DDR,&s)==NOR_BUS && !s.qualified && nor_diag.phase==0x5a);
    assert(writes(NOR_CONTROL+0x90,commands)==3);
    nor_model_reset(); nor_trace_enabled=1; model_cancel_after=1;
    assert(nor_sfdp_probe(NOR_PROBE_DDR,&s)==NOR_CANCEL && writes(NOR_CONTROL+0x90,commands)==1);
    puts("PASS RW265 SFDP/VCR0/9F framing, fresh observations, bounds, fault and cancellation");
}
#endif
static void test_shared_flash_ops(void) {
    const unsigned ord = NOR_BOOT_END / NOR_UNIT;
    static uint8_t unit_buf[NOR_UNIT], read_buf[8692];
    uint32_t values[32];

    /* Uncommitted & danger-unit refusals before any controller access. */
    nor_model_reset(); whiteboard_init(); committed = 0;
    memset(unit_buf, 0x5a, sizeof unit_buf);
    assert(nor_flash_erase(ord) == NOR_ARGUMENT && !model_reg_writes && !model_mutations);
    assert(nor_flash_program(ord, unit_buf, NOR_UNIT) == NOR_ARGUMENT && !model_reg_writes && !model_mutations);
    committed = 1;
    assert(nor_flash_erase(0) == NOR_ARGUMENT && !model_reg_writes && !model_mutations);
    assert(nor_flash_program(0, unit_buf, NOR_UNIT) == NOR_ARGUMENT && !model_reg_writes && !model_mutations);
    /* Tail calibration/identity units [NOR_EG_END/NOR_UNIT, NOR_BOUND/NOR_UNIT) refused with zero MMIO. */
    const unsigned tail = NOR_EG_END / NOR_UNIT;
    const unsigned last_u = NOR_BOUND / NOR_UNIT - 1u;
    assert(nor_flash_erase(tail) == NOR_ARGUMENT && !model_reg_writes && !model_mutations);
    assert(nor_flash_program(tail, unit_buf, NOR_UNIT) == NOR_ARGUMENT && !model_reg_writes && !model_mutations);
    assert(nor_flash_erase(last_u) == NOR_ARGUMENT && !model_reg_writes && !model_mutations);
    assert(nor_flash_program(last_u, unit_buf, NOR_UNIT) == NOR_ARGUMENT && !model_reg_writes && !model_mutations);
    assert(nor_flash_program(ord, unit_buf, NOR_UNIT - 4) == NOR_ARGUMENT && !model_reg_writes);

    /* Shared erase skips redundant internal readback verify. */
    memset(nor_flash + ord * NOR_UNIT, 0x33, NOR_UNIT);
    assert(nor_flash_erase(ord) == NOR_OK);
    assert(model_mutations == 1 && model_array_reads == 0);
    for (unsigned i = 0; i < NOR_UNIT; ++i) assert(nor_flash[ord * NOR_UNIT + i] == 0xff);

    /* Whole all-FF unit skips WREN/setup/program completely. */
    nor_model_reset(); committed = 1;
    memset(unit_buf, 0xff, sizeof unit_buf);
    assert(nor_flash_program(ord, unit_buf, NOR_UNIT) == NOR_OK);
    assert(!model_reg_writes && !model_array_writes && !model_mutations);

    /* Mixed unit skips all-FF 256B pages and programs non-FF pages in one WREN session. */
    nor_model_reset(); nor_trace_enabled = 1; committed = 1;
    memset(unit_buf, 0xff, sizeof unit_buf);
    for (unsigned i = 0; i < 256; ++i) {
        unit_buf[256 + i] = (uint8_t)(i ^ 0x55);
        unit_buf[NOR_UNIT - 256 + i] = (uint8_t)(i ^ 0xaa);
    }
    assert(nor_flash_program(ord, unit_buf, NOR_UNIT) == NOR_OK);
    assert(model_array_writes == 2u * (256u / 4u) && model_array_reads == 0);
    assert(writes(NOR_CONTROL + 0x1c, values) == 2);
    assert(values[0] == ord * NOR_UNIT + 256u && values[1] == (ord + 1u) * NOR_UNIT - 256u);
    assert(writes(NOR_CONTROL + 0x90, values) == 2 && values[0] == 0x06000001u && values[1] == 0x04000001u);
    assert(memcmp(nor_flash + ord * NOR_UNIT, unit_buf, NOR_UNIT) == 0);

    /* Shared read & CRC read over multi-4KiB window + non-4KiB tail. */
    nor_model_reset(); whiteboard_init(); committed = 0;
    for (unsigned i = 0; i < sizeof read_buf; ++i)
        nor_flash[ord * NOR_UNIT + i] = (uint8_t)((i * 37u + 11u) & 0xffu);
    uint32_t crc = UINT32_MAX;
    assert(nor_flash_read(ord * NOR_UNIT, read_buf, sizeof read_buf) == NOR_OK);
    assert(memcmp(read_buf, nor_flash + ord * NOR_UNIT, sizeof read_buf) == 0);
    memset(read_buf, 0, sizeof read_buf);
    assert(nor_flash_crc_read(ord * NOR_UNIT, read_buf, sizeof read_buf, &crc) == NOR_OK);
    assert(memcmp(read_buf, nor_flash + ord * NOR_UNIT, sizeof read_buf) == 0);
    assert(crc == crc32_update(UINT32_MAX, nor_flash + ord * NOR_UNIT, sizeof read_buf));
    assert(nor_flash_read(0, read_buf, 0) == NOR_ARGUMENT);
    assert(nor_flash_crc_read(0, read_buf, 4, NULL) == NOR_ARGUMENT);

    /* Cancellation policy: uncommitted cancels; committed patch/revert finishes atomic read;
     * committed flash (flash.kind != 0) cancels promptly. */
    nor_model_reset(); whiteboard_init();
    whiteboard_begin(1, 1);
    assert(whiteboard_cancel(whiteboard_get()->job.job_serial));
    committed = 0;
    assert(nor_flash_read(ord * NOR_UNIT, read_buf, 512) == NOR_CANCEL && model_array_reads == 0);
    committed = 1;
    assert(nor_flash_read(ord * NOR_UNIT, read_buf, 512) == NOR_OK && model_array_reads == 128);
#if PAYLOAD_FLASH_SCRATCH_TRIAL || PAYLOAD_FLASH_FILE
    whiteboard_writer()->flash.kind = 3;
    unsigned before_reads = model_array_reads;
    assert(nor_flash_read(ord * NOR_UNIT, read_buf, 512) == NOR_CANCEL && model_array_reads == before_reads);
#endif
    committed = 0;
    whiteboard_init();
    puts("PASS shared nor_flash_{erase,program,read,crc_read}: gating, all-FF skip, single-session batch, cancel policy");
}
int main(void) {
    test_zero_to_one_refused_before_mutation();
    test_danger_unit_strict_subset();
    test_danger_unit_zero_to_one_refused();
    test_shared_flash_ops();
#ifdef PAYLOAD_NOR_RW265
    test_sfdp_probe();
#endif
    uint32_t id,values[40]; uint8_t data[264];
    const unsigned ord=NOR_BOOT_END/NOR_UNIT; /* First non-danger unit on every model. */
    for (unsigned i=0;i<sizeof data;++i) data[i]=(uint8_t)i;
    nor_model_reset(); nor_trace_enabled=1;
    assert(!nor_id(&id) && id==0x563412 && !model_mutations && model_pauses);
    assert(writes(NOR_CONTROL+0x90,values)==1 && values[0]==0x9eb30401);
    nor_model_export("build-shell/nor-id-trace.tsv");
    for (unsigned geometry=0x10000;geometry<=NOR_UNIT;geometry*=2) {
        nor_model_reset(); model_geometry=geometry; nor_trace_enabled=1;
        unsigned test_unit=NOR_BOOT_END/NOR_UNIT; /* first non-danger unit */
        memset(nor_flash+test_unit*NOR_UNIT,0,NOR_UNIT);
        assert(!nor_erase(test_unit));
        assert(model_mutations==NOR_UNIT/geometry && model_array_reads==NOR_UNIT/4);
        assert(nor_diag.geometry==geometry && model_pauses>=NOR_SETTLE_SLICES);
        unsigned n=writes(NOR_CONTROL+0x94,values);
        assert(n==NOR_UNIT/geometry && values[0]==test_unit*NOR_UNIT);
        if (n==2) assert(values[1]==test_unit*NOR_UNIT+geometry);
        nor_model_export(geometry==0x10000 ? "build-shell/nor-erase64-trace.tsv" : "build-shell/nor-erase128-trace.tsv");
    }
    /* Stride guard: reject incompatible geometry before any erase launch. */
    if (NOR_UNIT < 0x20000) {
        unsigned test_unit=NOR_BOOT_END/NOR_UNIT;
        nor_model_reset(); model_geometry=0x20000; nor_trace_enabled=1;
        assert(nor_erase(test_unit)==NOR_ARGUMENT && model_mutations==0);
    }
    nor_model_reset(); nor_trace_enabled=1;
    assert(!nor_program(ord*NOR_UNIT+252,data,sizeof data));
    assert(!memcmp(nor_flash+ord*NOR_UNIT+252,data,sizeof data));
    assert(writes(NOR_CONTROL+0x1c,values)==3 && values[0]==ord*NOR_UNIT+252 && values[1]==ord*NOR_UNIT+256 && values[2]==ord*NOR_UNIT+512);
    assert(writes(NOR_CONTROL+0x7c,values)==3 && values[0]==4 && values[1]==256 && values[2]==4);
    assert(writes(NOR_CONTROL+0x70,values)==6);
    for (unsigned i=0;i<6;i+=2) assert(values[i]==1 && values[i+1]==0x121); /* Fresh ack read sees extra bit8. */
    nor_model_export("build-shell/nor-program-trace.tsv");
    unsigned before=model_reg_writes;
    assert(nor_program(ord*NOR_UNIT+252,data,4)==NOR_NOT_ERASED && model_reg_writes==before);
    assert(nor_program(3,data,4)==NOR_ARGUMENT && nor_program(0,data,3)==NOR_ARGUMENT);
    assert(nor_program(NOR_UNIT-4,data,8)==NOR_ARGUMENT && nor_erase(NOR_BOUND/NOR_UNIT)==NOR_ARGUMENT);
    assert(model_reg_writes==before);
    assert(!nor_span(UINT32_MAX,1) && !nor_span(NOR_BOUND,1) && !nor_span(0,0));
    assert(nor_span(NOR_BOUND-1,1) && !nor_span(NOR_BOUND-1,2));
    for (unsigned i=0;i<=NOR_BOUND/NOR_UNIT;++i) {
        int want = (i < NOR_BOOT_END/NOR_UNIT) || (i >= NOR_EG_END/NOR_UNIT);
        assert(nor_danger(i) == want);
    }
    assert(nor_danger(UINT32_MAX) == 1);
    assert(!strcmp(nor_danger_label(0), "firststage/bootloader"));
#ifdef PAYLOAD_MODEL_Z9
    assert(!strcmp(nor_danger_label(0x080000u / NOR_UNIT), "boot parameters"));
    assert(!strcmp(nor_danger_label(0x090000u / NOR_UNIT), "boot parameters"));
#else
    assert(!strcmp(nor_danger_label(0xe0000u / NOR_UNIT), "boot parameters"));
#endif
    assert(!strcmp(nor_danger_label(1), "bootloader"));
    assert(nor_danger_label(NOR_BOOT_END / NOR_UNIT) == NULL);
    assert(nor_danger_label(NOR_EG_END / NOR_UNIT - 1u) == NULL);
    assert(!strcmp(nor_danger_label(NOR_EG_END / NOR_UNIT), "calibration/identity tail"));
    assert(!strcmp(nor_danger_label(NOR_BOUND / NOR_UNIT - 1u), "calibration/identity tail"));
    assert(nor_danger_label(NOR_BOUND / NOR_UNIT) == NULL);
    puts("PASS NOR sequences: ID;64/128KiB erase geometry;256B first/full/tail program; fresh acknowledgments; strict spans; all-FF precondition; whole-unit readback; zero GIC writes");
    uint32_t failures[]={0x9eb30401,0x06000001,0x50000001,0xdc0b0001,0x05930401,0x70930401,0x04000001};
    for (unsigned i=0;i<sizeof failures/sizeof failures[0];++i) {
        nor_model_reset(); model_cmd_busy=0; model_fail_command=failures[i];
        int r=i==0 ? nor_id(&id) : nor_erase(11);
        assert(r==NOR_TIMEOUT && nor_diag.poisoned && model_pauses<200);
        uint32_t cause=nor_diag.poison_result,cleanup=nor_diag.poison_cleanup,phase=nor_diag.poison_phase;
        assert(cause==NOR_TIMEOUT || cleanup==NOR_TIMEOUT);
        before=model_reg_writes;
        uint8_t bytes[1]; assert(!nor_read(0,bytes,1) && before==model_reg_writes);
        assert(!nor_stat() && before==model_reg_writes); /* Passive snapshots only. */
        /* Model transient fault clears without reset of flash, diagnostics or
         * connection. Retrying is an explicit caller operation, never automatic. */
        model_fail_command=0;
        assert(!nor_id(&id) && !nor_erase(11) && !nor_program(ord*NOR_UNIT,data,4));
        assert(nor_diag.poisoned && nor_diag.poison_result==cause && nor_diag.poison_cleanup==cleanup && nor_diag.poison_phase==phase);
        assert(!nor_diag.result && !nor_diag.cleanup);
        before=model_reg_writes;
        assert(nor_program(ord*NOR_UNIT,data,4)==NOR_NOT_ERASED && model_reg_writes==before);
    }
    nor_model_reset(); model_stall_program=1; assert(nor_program(11*NOR_UNIT,data,4)==NOR_TIMEOUT && nor_diag.poisoned);
    nor_model_reset(); model_stall_wip=1; model_cmd_busy=0;
    assert(nor_erase(11)==NOR_TIMEOUT && model_pauses<NOR_ERASE_SLICES+20); /* Shared deadline even for immediate command completion. */
    nor_model_reset(); model_error70=1; assert(nor_erase(11)==NOR_FLASH_ERROR && nor_diag.poisoned);
    nor_model_reset(); model_bad_program=1; assert(nor_program(11*NOR_UNIT,data,4)==NOR_VERIFY && nor_diag.poisoned);
    nor_model_reset(); model_bad_erase=1; assert(nor_erase(11)==NOR_VERIFY && nor_diag.mismatch==12*NOR_UNIT-1);
    nor_model_reset(); model_fail_command=0x04000001; model_stall_program=1;
    assert(nor_program(11*NOR_UNIT,data,4)==NOR_TIMEOUT && nor_diag.cleanup==NOR_TIMEOUT);
    nor_model_reset(); model_fail_address=NOR_CONTROL+0x58; model_fail_write=1; model_fail_occurrence=2;
    assert(nor_program(11*NOR_UNIT,data,4)==NOR_BUS && nor_diag.cleanup==NOR_BUS && nor_diag.poisoned);
    assert(nor_diag.poison_result==0 && nor_diag.poison_cleanup==NOR_BUS);
    nor_model_reset(); model_fail_address=NOR_BASE+11*NOR_UNIT; model_fail_write=1;
    assert(nor_program(11*NOR_UNIT,data,4)==NOR_BUS && nor_diag.poisoned);
    /* Multi-stride cancellation: only applies when geometry < NOR_UNIT. */
#if NOR_UNIT >= 0x20000
    nor_model_reset(); model_geometry=0x10000; model_cancel_after=4;
    assert(nor_erase(11)==NOR_CANCEL && model_mutations==1 && nor_diag.poisoned);
#else
    nor_model_reset(); model_cancel_after=4;
    assert(nor_erase(22)==NOR_CANCEL && model_mutations==1 && nor_diag.poisoned);
#endif
    nor_model_reset(); model_cancel_after=1;
    assert(nor_program(11*NOR_UNIT,data,4)==NOR_CANCEL && !model_reg_writes && !model_mutations);
    nor_model_reset(); model_fail_address=NOR_CONTROL+0x90;
    assert(nor_id(&id)==NOR_BUS && nor_diag.poisoned && !model_reg_writes);
    nor_model_reset(); model_fail_address=NOR_CONTROL+0x70;
    assert(nor_stat()==NOR_BUS && nor_diag.poisoned && !model_reg_writes);
    nor_model_reset(); assert(!nor_hw_write(NOR_CONTROL+0x90,2)); before=model_reg_writes;
    assert(nor_id(&id)==NOR_BUSY && nor_diag.poisoned && model_reg_writes==before);
    assert(!nor_read(0,data,4));
    assert(nor_id(&id)==NOR_BUSY && model_reg_writes==before); /* Hardware still busy, not a software latch refusal. */
    model_fail_address=NOR_BASE;
    assert(nor_read(0,data,4)==NOR_BUS && nor_diag.poison_result==NOR_BUSY); /* First cause survives later failure. */
    nor_model_reset(); model_connected=0; model_cancel_after=1;
    committed=1;
    assert(nor_erase(11)==NOR_OK && nor_program(11*NOR_UNIT,data,sizeof data)==NOR_OK);
    model_fail_address=NOR_CONTROL+0x90;
    assert(nor_erase(11)==NOR_BUS);
    committed=0;
    assert(nor_erase(11)==NOR_CANCEL);
    puts("PASS confirmed local erase/program after disconnect, hardware faults retained");
    puts("PASS NOR failures: bounded command/bit5/WIP polls; all command phases; primary+cleanup errors; readback mismatch; bus faults; cancellation; free reads/status; explicit recovery attempts preserve first poison cause; dead controller still fails");
    return 0;
}
