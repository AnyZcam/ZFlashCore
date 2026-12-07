/* Z8-profile NOR tests: 64 KiB erase-unit geometry fixtures.
 * Compiled only with -DPAYLOAD_MODEL_Z8 (NOR_UNIT=0x10000). */
#ifdef PAYLOAD_MODEL_Z8
extern uint8_t nor_upload_buffer[NOR_UNIT];
static void z8_nor_tests(void) {
    char cmd[128];
    /* Verify compile-time geometry. */
    assert(NOR_UNIT == 0x10000);
    assert(NOR_BOOT_END / NOR_UNIT == 22);
    assert(NOR_EG_END / NOR_UNIT == 1432);
    assert(NOR_BOUND / NOR_UNIT == 2048);

    for (unsigned fs = 0; fs < 2; ++fs) {
        start_xfer_fixture(fs); nor_model_attach();
#ifdef PAYLOAD_SAPPATCH
        patch_check_shell_test();
#endif
#ifdef PAYLOAD_NOR_RW265
        run_nor("nor sfdp\n");
        assert(strstr(captured,"header=50444653/ff010106 burst=50444653/ff010106") &&
               strstr(captured,"density=3fffffff vcr0=e7e7 id9f=101b5b2c mode=octal-ddr"));
        run_nor("nor sfdp sdr3\n");
        assert(strstr(captured,"density=unread") && strstr(captured,"mode=inconclusive"));
        unsigned commands_before=model_reg_writes;
        run_nor("nor sfdp bad\n");
        assert(strstr(captured,"use nor sfdp") && model_reg_writes==commands_before);
#else
        run_nor("nor sfdp\n");
        assert(strstr(captured,"unknown nor verb") && !model_reg_writes);
#endif

        /* Stat reports 64 KiB geometry. */
        run_nor("nor stat\n");
        assert(strstr(captured, "geometry=00010000"));

        /* Per-model danger table: 0..21 boot, 22..1431 EG writable, 1432..2047 tail, >=2048 fail-closed. */
        for (unsigned u = 0; u <= 2048; ++u)
            assert(nor_danger(u) == (u < 22 || u >= 1432));
        assert(!strcmp(nor_danger_label(1432), "calibration/identity tail"));
        assert(!strcmp(nor_danger_label(2047), "calibration/identity tail"));
        assert(nor_danger_label(1431) == NULL);

        /* Tail units 1432..2047 refuse --no-confirm with tail label and require interactive confirmation. */
        unsigned tail_mut = model_mutations;
        run_nor("nor erase --no-confirm 1432\n");
        assert(strstr(captured, "WARNING calibration/identity tail") &&
               strstr(captured, "danger/poisoned unit requires confirmation") &&
               model_mutations == tail_mut);
        run_nor("nor program --no-confirm 0x5980000 aabbccdd\n");
        assert(strstr(captured, "WARNING calibration/identity tail") &&
               strstr(captured, "danger/poisoned unit requires confirmation") &&
               model_mutations == tail_mut);
        run_nor("nor erase 1432 deab7e4e\n");
        assert(strstr(captured, "WARNING calibration/identity tail") &&
               strstr(captured, "type the unit hash again to confirm:") &&
               model_mutations == tail_mut);
        run_nor("help\n");
        assert(strstr(captured, "confirmation cancelled") && model_mutations == tail_mut);

        /* Unit 22 is the first non-danger (byte 0x160000). */
        unsigned first_free = 22;
        run_nor("nor hash 0x160000 0x10000\n");
        snprintf(cmd, sizeof cmd, "NOR CRC %08x", unit_hash(first_free));
        assert(strstr(captured, cmd));

        /* The ordinary program supplies the current 64 KiB unit hash once. */
        run_nor("nor program 0x160000 01020304\n");
        assert(strstr(captured,"unit hash required") && !model_mutations);
        snprintf(cmd, sizeof cmd, "nor program 0x160000 01020304 %08x\n",unit_hash(first_free));
        run_nor(cmd);
        assert(strstr(captured, "OK NOR verified") && !strstr(captured, "confirm:"));
        assert(!memcmp(nor_flash + first_free * NOR_UNIT, "\1\2\3\4", 4));

        /* Non-danger erase at unit 22. */
        snprintf(cmd, sizeof cmd, "nor erase 22 %08x\n", unit_hash(first_free));
        run_nor(cmd);
        assert(strstr(captured, "OK NOR verified") && !strstr(captured, "confirm:"));
        assert(nor_flash[first_free * NOR_UNIT] == 255);

        /* Danger unit 11 (byte 0xb0000) requires confirmation. */
        expect_confirmation(11, "erase");
        run_nor("help\n");
        assert(strstr(captured, "confirmation cancelled"));

        /* Danger unit 21 is last danger, unit 22 is first free. */
        expect_confirmation(21, "erase");
        snprintf(cmd, sizeof cmd, "%08x\n", unit_hash(21));
        run_nor(cmd);
        assert(strstr(captured, "OK NOR verified"));

        /* DRAM-save label: units 14 and 15 (bytes [0xe0000, 0x100000)) get
         * "WARNING boot parameters" not "WARNING bootloader". */
        nor_model_attach();
        expect_confirmation(14, "erase");
        assert(strstr(captured, "boot parameters"));
        run_nor("help\n");
        expect_confirmation(15, "erase");
        assert(strstr(captured, "boot parameters"));
        run_nor("help\n");
        /* Unit 13 (0xd0000) is danger but not boot-parameters. */
        expect_confirmation(13, "erase");
        assert(strstr(captured, "bootloader") && !strstr(captured, "boot parameters"));
        run_nor("help\n");

        /* Last legal unit: 2047. Erase offset = 2047*0x10000 = 0x7ff0000.
         * The model flash array is too small for this, but the argument
         * validation (unit < NOR_BOUND/NOR_UNIT) must accept it. */
        nor_model_attach();
        snprintf(cmd, sizeof cmd, "nor erase 2048 %08x\n", 0u);
        run_nor(cmd);
        assert(strstr(captured, "ERR")); /* 2048 out of range */

        /* Erase count: one hardware erase per 64 KiB unit (model_geometry = NOR_UNIT). */
        nor_model_attach();
        memset(nor_flash + first_free * NOR_UNIT, 0, NOR_UNIT);
        unsigned before = model_mutations;
        snprintf(cmd, sizeof cmd, "nor erase 22 %08x\n", unit_hash(first_free));
        run_nor(cmd);
        assert(strstr(captured, "OK NOR verified"));
        assert(model_mutations == before + 1); /* exactly one hardware erase */

        /* Stride guard: geometry 0x20000 under z8 profile rejected. */
        nor_model_attach();
        model_geometry = 0x20000;
        before = model_mutations;
        snprintf(cmd, sizeof cmd, "nor erase 22 %08x\n", unit_hash(first_free));
        run_nor(cmd);
        assert(strstr(captured, "ERR NOR 1") && model_mutations == before);

        /* Non-danger write at unit 22 with ranged write. */
        nor_model_attach();
        snprintf(cmd, sizeof cmd, "nor write 0x160004 4 11223344 %08x\n", unit_hash(first_free));
        run_nor(cmd);
        assert(strstr(captured, "OK NOR verified") && !strstr(captured, "confirm:"));
        assert(!memcmp(nor_flash + first_free * NOR_UNIT + 4, "\x11\x22\x33\x44", 4));

        /* Ranged write crossing a 64 KiB boundary rejected (off+len spans two units). */
        nor_model_attach();
        snprintf(cmd, sizeof cmd, "nor write 0x16fffc 8 1122334455667788 %08x\n", unit_hash(first_free));
        run_nor(cmd);
        assert(strstr(captured, "ERR")); /* crosses unit boundary */

        nor_model_attach(); end_xfer_fixture();
    }
    puts("PASS Z8 NOR shell: 64KiB unit; danger 0..21; unit 22 first free; DRAM-save label units 14-15; erase count=1; stride guard rejects 128KiB; boundary-crossing write rejected");
}

static uint8_t z8_nor_stream_body[NOR_UNIT + 32];
static uint32_t z8_stream_crc(unsigned n) { return crc32_update(UINT32_MAX, z8_nor_stream_body, n) ^ UINT32_MAX; }
static void z8_stream_begin(const char *verb, unsigned off, unsigned length, uint32_t current, uint32_t payload, const char *eol) {
    char line[128];
    snprintf(line, sizeof line, "nor %s 0x%x %u %08x crc=%08x%s", verb, off, length, current, payload, eol);
    run_nor(line);
}

static void z8_nor_stream_tests(void) {
    char cmd[128];
    unsigned first_free = 22; /* first non-danger unit on z8 */
    for (unsigned i = 0; i < sizeof z8_nor_stream_body; i++) z8_nor_stream_body[i] = (uint8_t)(i * 37 + 11);

    for (unsigned fs = 0; fs < 2; ++fs) {
        start_xfer_fixture(fs); nor_model_attach();

        /* Push: 65536-byte (NOR_UNIT) body accepted on z8. */
        memset(nor_flash + first_free * NOR_UNIT, 0x55, NOR_UNIT);
        unsigned before = model_mutations;
        uint32_t crc = z8_stream_crc(NOR_UNIT);
        z8_stream_begin("push", first_free * NOR_UNIT, NOR_UNIT, unit_hash(first_free), crc, "\n");
        char ready[40]; snprintf(ready, sizeof ready, "READY %u\r\n", NOR_UNIT);
        assert(strstr(captured, ready) && !strstr(captured, "confirm") && model_mutations == before);
        input_bytes(z8_nor_stream_body, NOR_UNIT);
        drive(1200);
        char done[40]; snprintf(done, sizeof done, "DONE %08x\r\n> ", crc);
        assert(strstr(captured, done) && !memcmp(nor_flash + first_free * NOR_UNIT, z8_nor_stream_body, NOR_UNIT));
        assert(model_mutations == before + 1 + NOR_UNIT / 4);

        /* Push: 131072 bytes rejected on z8 (too large for NOR_UNIT). */
        before = model_mutations;
        z8_stream_begin("push", first_free * NOR_UNIT, 131072, unit_hash(first_free), 0, "\n");
        assert(strstr(captured, "ERR") && model_mutations == before);

        /* Push at odd 64 KiB-aligned offset (0x170000 = unit 23). */
        nor_model_attach();
        memset(nor_flash + 23 * NOR_UNIT, 0x55, NOR_UNIT);
        before = model_mutations;
        crc = z8_stream_crc(NOR_UNIT);
        z8_stream_begin("push", 23 * NOR_UNIT, NOR_UNIT, unit_hash(23), crc, "\n");
        assert(strstr(captured, ready) && model_mutations == before);
        input_bytes(z8_nor_stream_body, NOR_UNIT);
        drive(1200);
        assert(strstr(captured, done));

        /* Ranged write: 520 bytes within unit 22, accepted. */
        nor_model_attach();
        memset(nor_flash + first_free * NOR_UNIT, 0x55, NOR_UNIT);
        before = model_mutations;
        z8_stream_begin("write", first_free * NOR_UNIT + 252, 520, unit_hash(first_free), z8_stream_crc(520), "\n");
        assert(strstr(captured, "READY 520") && model_mutations == before);
        input_bytes(z8_nor_stream_body, 520);
        drive(1000);
        assert(strstr(captured, "DONE ") && !memcmp(nor_flash + first_free * NOR_UNIT + 252, z8_nor_stream_body, 520));

        /* Ranged write crossing 64 KiB boundary rejected. */
        before = model_mutations;
        z8_stream_begin("write", first_free * NOR_UNIT + NOR_UNIT - 4, 8, unit_hash(first_free), z8_stream_crc(8), "\n");
        assert(strstr(captured, "ERR") && model_mutations == before);

        /* All-FF whole-unit CRC32 for z8 (64 KiB of 0xFF). */
        nor_model_attach();
        uint32_t ff_crc = crc32_update(UINT32_MAX, nor_flash + first_free * NOR_UNIT, NOR_UNIT) ^ UINT32_MAX;
        assert(ff_crc == 0xdeab7e4eu);

        /* Danger unit 11 with stream push: needs confirmation. */
        nor_model_attach();
        before = model_mutations;
        z8_stream_begin("write", 11 * NOR_UNIT, 4, unit_hash(11), z8_stream_crc(4), "\n");
        assert(strstr(captured, "bootloader") && strstr(captured, "type the unit hash") && !strstr(captured, "READY"));
        snprintf(cmd, sizeof cmd, "%08x\n", unit_hash(11));
        run_nor(cmd);
        assert(strstr(captured, "READY 4") && model_mutations == before);
        input_bytes(z8_nor_stream_body, 4);
        drive(1000);
        assert(strstr(captured, "DONE "));

        /* DRAM-save units 14-15 with stream: "boot parameters" label. */
        nor_model_attach();
        z8_stream_begin("write", 14 * NOR_UNIT, 4, unit_hash(14), z8_stream_crc(4), "\n");
        assert(strstr(captured, "boot parameters") && !strstr(captured, "READY"));
        run_nor("help\n"); /* cancel */
        z8_stream_begin("write", 15 * NOR_UNIT, 4, unit_hash(15), z8_stream_crc(4), "\n");
        assert(strstr(captured, "boot parameters") && !strstr(captured, "READY"));
        run_nor("help\n");

        nor_model_attach(); end_xfer_fixture();
    }
    puts("PASS Z8 NOR stream: 64KiB push accepted; 128KiB push rejected; odd 64KiB offset; ranged write; boundary-crossing rejected; all-FF CRC=deab7e4e; danger confirmation units 11/14/15; DRAM-save label at 14-15");
}
#endif /* PAYLOAD_MODEL_Z8 */
