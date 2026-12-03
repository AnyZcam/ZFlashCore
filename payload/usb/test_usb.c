/* Native fixtures execute the production USB C with synthetic MMIO/DMA.
 * No USB library, device nodes, hardware commands, card or target execution.
 */
#include "internal.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

_Alignas(4096) static uint8_t backing[USB_ARENA_SIZE + 8192];
static struct { uintptr_t address; uint32_t value; } regs[128];
static unsigned nregs, producer, barriers, writes, commands, starts[USB_SLOTS], ends[USB_SLOTS];
static unsigned phy_phase, clear_pending_on_ack, fail_command, fail_status, fail_reset;
static unsigned fail_phy, stale_phase, ack_stuck, overwrite_after_ack, append_after_ack;
static uint64_t simulated_us, phase1_us, phase2_us;
static struct { char op; uintptr_t addr; uint32_t value; } trace[30000];
static unsigned ntrace;
static int trace_enabled;
static struct usb_memory memory;

static void record(char op, uintptr_t address, uint32_t value) {
    if (!trace_enabled) return;
    assert(ntrace < sizeof trace / sizeof trace[0]);
    trace[ntrace].op = op; trace[ntrace].addr = address; trace[ntrace++].value = value;
}
static uint32_t *regptr(uintptr_t address) {
    assert(!(address & 3));
    for (unsigned i = 0; i < nregs; ++i) if (regs[i].address == address) return &regs[i].value;
    assert(nregs < sizeof regs / sizeof regs[0]);
    regs[nregs].address = address; regs[nregs].value = 0;
    return &regs[nregs++].value;
}
static uint32_t get(uintptr_t address) { return *regptr(address); }
static void put(uintptr_t address, uint32_t value) { *regptr(address) = value; }
static unsigned bulk_in_start_ticks;
static void advance_sof(unsigned ticks) {
    uint32_t dsts=get(DSTS), frame=((dsts>>3)+ticks)&0x3fff;
    put(DSTS,(dsts&~(0x3fffu<<3))|(frame<<3));
}
static void push_word(uint32_t word) {
    unsigned count = get(EVENT_COUNT) & 0xffff;
    assert(count + 4 <= USB_EVENT_SIZE);
    for (unsigned i = 0; i < 4; ++i)
        memory.cpu[USB_EVENT_OFF + ((producer + i) & 0xfff)] = (uint8_t)(word >> (8 * i));
    producer = (producer + 4) & 0xfff;
    put(EVENT_COUNT, count + 4);
}
uint32_t usb_test_read(uintptr_t address) {
    uint32_t v = get(address);
    record('R', address, v);
    return v;
}
void usb_test_write(uintptr_t address, uint32_t value) {
    assert(address < 0x0d000000 || address >= 0x0d100000); /* ALL GIC writes forbidden. */
    ++writes; record('W', address, value);
    if (address == EVENT_COUNT) {
        unsigned consumed = value & 0xffff, count = get(EVENT_COUNT) & 0xffff;
        assert(consumed <= count && !(consumed & 3));
        put(address, count - consumed);
        if (overwrite_after_ack && consumed) {
            /* Check event/SETUP/TRB inputs were copied before consume. */
            overwrite_after_ack = 0;
            memset((void *)memory.cpu, 0xee, 8);
            memset((void *)(memory.cpu + USB_EVENT_OFF), 0xff, USB_EVENT_SIZE);
            usb_trb(0)[2] = 0xabcdef;
#if PAYLOAD_USB_WCID
            if (usb.ep[1].active && usb.ep[1].count == 2) {
                usb_trb(1)[2] = usb_trb(1)[6] = 0xabcdef;
                usb_trb(1)[3] = usb_trb(1)[7] = 1;
            }
#endif
#ifdef USB_SHELL
            memset((void *)(memory.cpu + USB_CTRL_OFF), 0xee, 7);
            memset((void *)(memory.cpu + USB_BOUNCE_OFF + 3*4096), 0xee, 512);
#endif
        }
        if (append_after_ack && consumed) { append_after_ack = 0; push_word(0x701); }
        return;
    }
    if (address == 0x17a40008) {
        if (clear_pending_on_ack && !(stale_phase && phy_phase == 1) &&
            !(ack_stuck && phy_phase == 2)) {
            put(PHY_PENDING, 0);
            if (phy_phase == 2) phy_phase = 3;
        }
    }
    if (address == 0x17a40004) {
        phy_phase = 1; phase1_us = simulated_us; put(PHY_PENDING, PHY_BIT);
    }
    if (address == 0x17a40014) {
        assert(simulated_us - phase1_us >= 10000);
        assert(!(get(PHY_PENDING) & PHY_BIT));
        phy_phase = 2; phase2_us = simulated_us;
    }
    if (address == DCTL && (value & 0x40000000) && !fail_reset) value &= ~0x40000000;
    if (address >= EPCMD(0) && address <= EPCMD(8) && (address - EPCMD(0)) % 16 == 0) {
        unsigned bank = (address - EPCMD(0)) / 16, cmd = value & 15;
        ++commands;
        if (cmd == 6) {
            ++starts[bank];
            if (bank==2 && bulk_in_start_ticks) advance_sof(bulk_in_start_ticks);
            uint64_t address64 = ((uint64_t)get(PAR0(bank)) << 32) | get(PAR1(bank));
            assert(address64 == memory.dma + USB_TRB_OFF + bank * USB_TRB_STRIDE);
            assert(get(PAR2(bank)) == 0 && (usb_trb(bank)[3] & 1));
            assert(usb_trb(bank)[1] == memory.dma >> 32);
        }
        if (cmd == 8) { ++ends[bank]; assert((value >> 16) == bank + 3); }
        if (cmd != fail_command) value &= ~0x400;
        if (cmd == fail_status) value |= 0x1000;
        if (cmd == 6) value = (value & 0xffff) | ((bank + 3) << 16);
    }
    put(address, value);
}
void usb_test_barrier(void) { ++barriers; record('B', 0, 0); }
void usb_test_delay(unsigned us) {
    assert(us <= 30000);
    simulated_us += us; record('D', 0, us);
    if (phy_phase == 2 && !fail_phy && simulated_us - phase2_us >= 10000)
        put(PHY_PENDING, PHY_BIT);
}

static void fresh(void) {
    memset(&usb, 0, sizeof usb); memset((void *)&usb_diag, 0, sizeof usb_diag);
    memset(backing, 0xa7, sizeof backing); memset(regs, 0, sizeof regs);
    nregs = producer = barriers = writes = commands = 0;
    memset(starts, 0, sizeof starts); memset(ends, 0, sizeof ends);
    phy_phase = fail_command = fail_status = fail_reset = fail_phy = 0;
    stale_phase = ack_stuck = overwrite_after_ack = append_after_ack = 0;
    clear_pending_on_ack = 1; simulated_us = phase1_us = phase2_us = 0;
    ntrace = 0; trace_enabled = 0;
    memory.cpu = backing + 4096; memory.dma = 0x840230000ULL; memory.size = USB_ARENA_SIZE;
    put(0x17a00010, 0x12345670); put(0x17a00014, 0x23456789);
    put(0x17a00018, 0x34567890); put(0x17a0001c, 0x456789ab);
    put(GCTL, 0xa5a5a5a5); put(GUCTL1, 0x5a5a5a5a);
    put(DCFG, 0xa5a5a5a5); put(DEVTEN, 0x1234c1a0);
    put(USB2PHY, 0x12340140);
}
static void guards(void) {
    for (unsigned i = 0; i < 4096; ++i) {
        assert(backing[i] == 0xa7);
        assert(backing[4096 + USB_ARENA_SIZE + i] == 0xa7);
    }
}
static void pump(void) { assert(usb_pump() == 0); guards(); }
static void device(unsigned type) { push_word(1 | (type << 8)); pump(); }
static void ready(void) {
    fresh(); assert(usb_init(&memory, 0) == 0);
    assert(starts[0] == 1 && starts[1] == 0 && usb.state == EP0_SETUP);
    assert(get(EVENT_LO) == (uint32_t)(memory.dma + USB_EVENT_OFF));
    assert(get(EVENT_HI) == (memory.dma >> 32));
    device(1); assert(starts[0] == 1); /* reset preserves armed SETUP */
    device(2); assert(usb.mps == 64 && usb.speed == 1);
}
static void complete(unsigned bank, unsigned residual, unsigned trb_status) {
    assert(usb.ep[bank].active);
    usb_trb(bank)[2] = residual | (trb_status << 28); usb_trb(bank)[3] &= ~1u;
    push_word((bank << 1) | (1 << 6)); pump();
}
static void not_ready(unsigned bank, unsigned phase) {
    push_word((bank << 1) | (3 << 6) | (phase << 12)); pump();
}
static void setup(unsigned bm, unsigned request, unsigned value, unsigned index, unsigned length) {
    assert(usb.state == EP0_SETUP && usb.ep[0].active);
    uint8_t s[8] = {bm, request, value, value >> 8, index, index >> 8, length, length >> 8};
    for (unsigned i = 0; i < 8; ++i) memory.cpu[i] = s[i];
    complete(0, 0, 0);
}
static void no_data_status(void) {
    assert(usb.state == EP0_WAIT_STATUS);
    not_ready(1, 2);
    assert(usb.state == EP0_STATUS_IN && usb_trb(1)[3] == 0x833);
    assert(usb_trb(1)[2] == 0);
    complete(1, 0, 0); assert(usb.state == EP0_SETUP);
}
static void read_status(void) {
    assert(usb.state == EP0_DATA_IN);
    complete(1, 0, 0); assert(usb.state == EP0_WAIT_STATUS);
    not_ready(0, 2);
    assert(usb.state == EP0_STATUS_OUT && usb_trb(0)[3] == 0x843);
    complete(0, 0, 0); assert(usb.state == EP0_SETUP);
}
static void addressed(void) {
    setup(0, 5, 7, 0, 0);
    assert(usb.address == 0 && ((get(DCFG) >> 3) & 127) == 7);
    no_data_status(); assert(usb.address == 7);
}
static void configured(void) {
    unsigned before = usb_diag.configured_count;
    addressed(); setup(0, 9, 1, 0, 0);
    assert(usb.configuration == 0);
    no_data_status(); assert(usb.configuration == 1 && usb_diag.configured_count == before + 1);
}
static void sticky(unsigned stage) {
    assert(usb_diag.failure == stage);
    unsigned before = writes;
    assert(usb_pump() == -(int)stage && usb_tick(100) == -(int)stage);
    assert(usb_command(0, 9, 0) == -(int)stage && usb_init(&memory, 0) == -(int)stage);
    assert(writes == before); guards();
}

static void test_initialization(void) {
    fresh(); trace_enabled = 1;
    assert(usb_init(&memory, 0) == 0);
    FILE *f = fopen("build-usb/cold-trace.tsv", "w"); assert(f);
    for (unsigned i = 0; i < ntrace; ++i)
        fprintf(f, "%c\t%lx\t%x\n", trace[i].op, (unsigned long)trace[i].addr, trace[i].value);
    assert(fclose(f) == 0); trace_enabled = 0;
    assert(commands == 6 && starts[0] == 1 && barriers > 20);
    assert(get(0x17a40014) == 0x11 && simulated_us >= 25000);
    assert(get(USB2PHY) == 0x12340140 && get(DEVTEN) == ((0x1234c1a0 & 0xc1a0) | 0x25f));
    assert((get(DCFG) & 7) == 0 && get(DALEPENA) == 3);
    assert(usb_trb(0)[0] == (uint32_t)memory.dma && usb_trb(0)[1] == 8);
    assert(usb_trb(0)[2] == 8 && usb_trb(0)[3] == 0x823);
    fresh(); assert(usb_init(&memory, 1) == 0 && get(0x17a40014) == 0x15);
    /* The already-recorded trace uses its historical synthetic DMA base.
     * Exercise the bus addresses in both current link maps independently. */
    const uint64_t bases[] = { 0x800700000ULL, 0x840700000ULL };
    for (unsigned i = 0; i < sizeof bases / sizeof bases[0]; ++i) {
        fresh();
        memory.dma = bases[i];
        assert(usb_init(&memory, 0) == 0 && starts[0] == 1);
        assert(get(EVENT_LO) == (uint32_t)(bases[i] + USB_EVENT_OFF));
        assert(get(EVENT_HI) == bases[i] >> 32);
        assert(get(PAR1(0)) == (uint32_t)(bases[i] + USB_TRB_OFF));
        assert(get(PAR0(0)) == bases[i] >> 32);
        assert(usb_trb(0)[0] == (uint32_t)bases[i] && usb_trb(0)[1] == bases[i] >> 32);
        guards();
    }
    puts("PASS initialization: replay operands, both explicit port inputs, separate CPU/DMA addresses, guards");
}
static void test_init_failures(void) {
    fresh(); memory.cpu++; assert(usb_init(&memory, 0) == -USB_E_MEMORY); sticky(USB_E_MEMORY);
    fresh(); memory.dma++; assert(usb_init(&memory, 0) == -USB_E_MEMORY);
    fresh(); memory.size--; assert(usb_init(&memory, 0) == -USB_E_MEMORY);
    fresh(); memory.dma = UINT64_MAX & ~4095ULL; assert(usb_init(&memory, 0) == -USB_E_MEMORY);
    fresh(); assert(usb_init(&memory, 2) == -USB_E_MEMORY);
    fresh(); put(0x0d000310, PHY_BIT); assert(usb_init(&memory, 0) == -USB_E_GIC_ACTIVE); sticky(USB_E_GIC_ACTIVE);
    fresh(); put(0x0d000c20, 1u << 27); assert(usb_init(&memory, 0) == -USB_E_GIC_ACTIVE);
    fresh(); clear_pending_on_ack = 0; put(PHY_PENDING, PHY_BIT);
    assert(usb_init(&memory, 0) == -USB_E_PHY_STALE && phy_phase == 0); sticky(USB_E_PHY_STALE);
    fresh(); stale_phase = 1;
    assert(usb_init(&memory, 0) == -USB_E_PHY_STALE && phy_phase == 1);
    fresh(); fail_phy = 1;
    assert(usb_init(&memory, 0) == -USB_E_PHY_TIMEOUT && commands == 0); sticky(USB_E_PHY_TIMEOUT);
    fresh(); ack_stuck = 1;
    assert(usb_init(&memory, 0) == -USB_E_PHY_ACK && commands == 0); sticky(USB_E_PHY_ACK);
    fresh(); fail_reset = 1;
    assert(usb_init(&memory, 0) == -USB_E_RESET && commands == 0); sticky(USB_E_RESET);
    fresh(); put(GCTL, 2);
    assert(usb_init(&memory, 0) == -USB_E_HIBERNATION && commands == 0); sticky(USB_E_HIBERNATION);
    fresh(); fail_command = 9;
    assert(usb_init(&memory, 0) == -USB_E_COMMAND_TIMEOUT && commands == 1);
    assert(get(USB2PHY) == 0x12340140 && usb_diag.wait_samples == 1000); sticky(USB_E_COMMAND_TIMEOUT);
    fresh(); fail_status = 9;
    assert(usb_init(&memory, 0) == -USB_E_COMMAND_STATUS && commands == 1);
    assert(get(USB2PHY) == 0x12340140); sticky(USB_E_COMMAND_STATUS);
    puts("PASS initialization faults: memory, active/edge GIC, stale PHY phases, missing/uncleared notification, reset, hibernation, commands");
}
static void test_enumeration(void) {
    ready();
    static const unsigned types[] = {1, 2, 3, 6, 7};
    static const unsigned sizes[] = {18, 18, 4, 10, 18};
    static const unsigned lengths[] = {0, 1, 8, 9, 18, 64, 255, 65535};
    for (unsigned t = 0; t < 5; ++t) for (unsigned n = 0; n < 8; ++n) {
        unsigned len = lengths[n], expected = sizes[t] < len ? sizes[t] : len;
        setup(0x80, 6, types[t] << 8, 0, len);
        if (!len) { no_data_status(); continue; }
        assert(usb_trb(1)[2] == expected && usb_trb(1)[3] == 0x853);
        if (len > 1) assert(memory.cpu[USB_CTRL_OFF + 1] == types[t]);
        if (t == 0 && len >= 18) {
            assert(memory.cpu[USB_CTRL_OFF + 8] == 9 && memory.cpu[USB_CTRL_OFF + 9] == 0x12);
            assert(memory.cpu[USB_CTRL_OFF + 10] == 1 && memory.cpu[USB_CTRL_OFF + 11] == 0);
        }
        read_status();
    }
    configured();
    setup(0x80, 8, 0, 0, 1); assert(memory.cpu[USB_CTRL_OFF] == 1); read_status();
    setup(0x80, 0, 0, 0, 2); assert(memory.cpu[USB_CTRL_OFF] == 1); read_status();
    setup(0x81, 0, 0, 0, 2); assert(memory.cpu[USB_CTRL_OFF] == 0); read_status();
    setup(0x82, 0, 0, 0x80, 2); assert(memory.cpu[USB_CTRL_OFF] == 0); read_status();
    setup(0x81, 10, 0, 0, 1); assert(memory.cpu[USB_CTRL_OFF] == 0); read_status();
    setup(1, 11, 0, 0, 0); no_data_status();
    setup(0, 9, 1, 0, 0); no_data_status(); assert(usb_diag.configured_count == 2);
    setup(0, 9, 0, 0, 0); assert(usb.configuration == 1); no_data_status();
    assert(usb.configuration == 0 && get(DALEPENA) == 3);
    setup(0x80, 8, 0, 0, 1); assert(memory.cpu[USB_CTRL_OFF] == 0); read_status();
    unsigned start = starts[0]; device(1); assert(starts[0] == start && usb.address == 0);
    put(DSTS, 1); device(2); assert(usb.speed == 0 && usb.mps == 64);
    configured();
    puts("PASS complete FS/HS enumeration: all five descriptors/clamps, status gating, address/config commit, repeat/unconfigure, status/interface");
}
static void test_bad_requests(void) {
    ready(); addressed();
    static const uint16_t bad[][5] = {
        {0x80,6,0x101,0,18}, {0x80,6,0x100,1,18}, {0x80,6,0xf00,0,18},
        {0x80,6,0x301,0x409,10}, {0,5,128,0,0}, {0,5,1,1,0}, {0,5,1,0,1},
        {0,9,2,0,0}, {0,9,1,1,0}, {0x80,8,1,0,1}, {0x80,8,0,0,2},
        {0x82,0,0,0x81,2}, {0x81,0,0,0,2}, {0x81,10,0,0,1}, {1,11,0,0,0},
        {0x40,1,0,0,65535}, {0,0x30,0,0,1025}, {0,0x30,0,0,1024},
        {0x21,0x20,0,0,7}, {0,3,1,0,0}, {2,1,0,0x81,0}, {2,3,0,0x80,0}
    };
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        unsigned before = usb_diag.stalls, in = starts[1];
        setup(bad[i][0],bad[i][1],bad[i][2],bad[i][3],bad[i][4]);
        assert(usb.state == EP0_SETUP && usb_diag.stalls == before + 1 && starts[1] == in);
    }
    for (unsigned type = 0; type < 256; ++type) {
        if (type == 0x80) continue;
        unsigned before = usb_diag.stalls;
        setup(type, 6, 0x100, 0, 18);
        assert(usb.state == EP0_SETUP && usb_diag.stalls == before + 1);
    }
    setup(0x80, 6, 0x100, 0, 18); read_status(); /* control stall recovered */
    puts("PASS malformed/unsupported SETUP: 22 boundary cases + all 255 wrong request types; no OUT DMA or data endpoints");
}
static void end_event(unsigned bank) { push_word((bank << 1) | (7 << 6) | (8u << 24)); pump(); }
static void test_reset_cancel(void) {
    ready(); setup(0x80, 6, 0x100, 0, 18);
    unsigned start = starts[0]; device(1);
    assert(usb.state == EP0_CANCEL && usb.ep[1].active && usb.ep[1].ending && starts[0] == start);
    push_word((1 << 1) | (1 << 6)); pump(); /* late completion cannot release END ownership */
    assert(usb.ep[1].active && starts[0] == start);
    end_event(1); assert(usb.state == EP0_SETUP && starts[0] == start + 1);
    device(2); addressed();
    setup(0x80, 6, 0x100, 0, 18);
    not_ready(0, 1); /* wrong data direction -> END, then STALL/rearm */
    assert(usb.state == EP0_CANCEL && usb.ep[1].ending);
    end_event(1); assert(usb.state == EP0_SETUP);
    setup(0, 5, 9, 0, 0); not_ready(1, 2);
    complete(1, 0, 2); /* SETUP_PENDING preemption; address never commits */
    assert(usb.address == 7 && ((get(DCFG) >> 3) & 127) == 7 && usb.state == EP0_SETUP);
    setup(0x80, 6, 0x100, 0, 18);
    not_ready(0, 2); /* early status-ready is latched, not started over active data */
    assert(usb.state == EP0_DATA_IN && !usb.ep[0].active);
    complete(1, 0, 0); assert(usb.state == EP0_STATUS_OUT);
    device(1); assert(usb.ep[0].ending); end_event(0);
    assert(usb.state == EP0_SETUP && usb.address == 0);
    device(2); setup(0x80, 6, 0x100, 0, 18);
    complete(1, 1, 0); assert(usb.state == EP0_SETUP); /* short IN stalls */
    puts("PASS reset/cancel: active IN/OUT retirement, stale completion, preempted SET_ADDRESS rollback, wrong direction, early status-ready, short IN");
}
static void test_ring(void) {
    ready(); unsigned before = writes; pump(); assert(writes == before); /* zero count */
    usb.consumer = producer = 0xffc;
    unsigned events = usb_diag.events;
    push_word(0xc01); push_word(0x40); push_word(0x1040); pump();
    assert(usb.consumer == 8 && usb_diag.events == events + 1 && get(EVENT_COUNT) == 0);
    assert(usb_diag.event[1] == 0x40 && usb_diag.event[2] == 0x1040);
    push_word(0x701); append_after_ack = 1; pump(); assert(get(EVENT_COUNT) == 4);
    pump(); assert(get(EVENT_COUNT) == 0);
    overwrite_after_ack = 1; setup(0x80, 6, 0x100, 0, 18);
    assert(usb.state == EP0_DATA_IN && memory.cpu[USB_CTRL_OFF] == 18); read_status();
    /* A reset and connectdone already queued: each call reads a fresh count. */
    push_word(0x101); push_word(0x201); pump(); assert(get(EVENT_COUNT) == 4);
    pump(); assert(get(EVENT_COUNT) == 0 && usb.speed == 1);
    for (unsigned n = 0; n < 1024; ++n) push_word(0x701);
    for (unsigned n = 0; n < 1024; ++n) pump();
    assert(get(EVENT_COUNT) == 0);
    ready(); put(EVENT_COUNT, 3); assert(usb_pump() == -USB_E_EVENT); sticky(USB_E_EVENT);
    ready(); put(EVENT_COUNT, 0x1004); assert(usb_pump() == -USB_E_EVENT);
    ready(); push_word(0xc01); assert(usb_pump() == -USB_E_EVENT && get(EVENT_COUNT) == 4);
    ready(); push_word((31 << 1) | (1 << 6)); assert(usb_pump() == -USB_E_EVENT);
    ready(); put(EVENT_HI, 0); assert(usb_pump() == -USB_E_EVENT);
    ready(); usb.pumping = 1; assert(usb_pump() == -USB_E_EVENT);
    ready(); push_word(0x707); pump(); /* non-device class consumed, not dispatched */
    puts("PASS event ring: zero/full/count bounds, 12-byte wrap, copy-before-ack, new arrivals, reset/count refresh, subtype, non-recursion");
}
static void test_runtime_failures(void) {
    ready(); put(DSTS, 4); push_word(0x201); assert(usb_pump() == -USB_E_SPEED); sticky(USB_E_SPEED);
    ready(); push_word(0x901); assert(usb_pump() == -USB_E_CONTROLLER); sticky(USB_E_CONTROLLER);
    ready(); push_word(0xb01); assert(usb_pump() == -USB_E_CONTROLLER);
    ready(); push_word(0x501); assert(usb_pump() == -USB_E_HIBERNATION);
    ready(); push_word(0x40); assert(usb_pump() == -USB_E_TRANSFER); /* HWO still set */
    ready(); usb_trb(0)[3] &= ~1u; usb_trb(0)[2] = 9;
    push_word(0x40); assert(usb_pump() == -USB_E_TRANSFER); sticky(USB_E_TRANSFER);
    ready(); assert(usb_tick(29999999) == 0 && usb_tick(1) == -USB_E_ENUM_TIMEOUT); sticky(USB_E_ENUM_TIMEOUT);
    ready(); configured(); assert(usb_tick(UINT32_MAX) == 0); /* configured has no idle deadline */
    ready(); setup(0x80, 6, 0x100, 0, 18); not_ready(0, 1);
    assert(usb_tick(99999) == 0 && usb_tick(1) == -USB_E_END_TIMEOUT); sticky(USB_E_END_TIMEOUT);
    ready(); configured();
    push_word(1); push_word(0x40); /* stale EP event must not run after disconnect reinit */
    assert(usb_pump() == -USB_E_DISCONNECTED);
    assert(!(get(DCTL) & 0x80000000) && !usb.ep[0].active && !usb.ep[1].active);
    assert(!usb.configuration && usb.consumer == 0); sticky(USB_E_DISCONNECTED);
    ready(); device(6); assert(get(USB2PHY) & 0x40);
    device(4); assert(!(get(USB2PHY) & 0x40));
    puts("PASS runtime faults and stop discipline: unsupported speed, controller, overflow, hibernation, HWO/residual, deadlines, disconnect, suspend/wake");
}
int main(void) {
    test_initialization(); test_init_failures(); test_enumeration(); test_bad_requests();
    test_reset_cancel(); test_ring(); test_runtime_failures();
    puts("ALL USB OFFLINE FIXTURES PASS");
    return 0;
}
