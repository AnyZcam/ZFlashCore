#include "internal.h"
#include <string.h>
#ifdef USB_SHELL
#include "perf.h"
#endif

struct usb_controller usb;
volatile struct usb_diagnostics usb_diag;

uint32_t usb_read(uintptr_t reg) {
#ifdef USB_HOST_TEST
    uint32_t v = usb_test_read(reg);
#else
    uint32_t v = *(volatile uint32_t *)reg;
#endif
    usb_diag.last_register = reg; usb_diag.last_value = v;
    return v;
}
void usb_write(uintptr_t reg, uint32_t v) {
    usb_diag.last_register = reg; usb_diag.last_value = v;
#ifdef USB_HOST_TEST
    usb_test_write(reg, v);
#else
    *(volatile uint32_t *)reg = v;
#endif
}
void usb_rmw(uintptr_t reg, uint32_t mask, uint32_t value) {
    usb_write(reg, (usb_read(reg) & mask) | value);
}
int usb_fail(unsigned stage) {
    if (!usb_diag.failure) usb_diag.failure = stage;
    return -(int)usb_diag.failure;
}
int usb_poll(uintptr_t reg, uint32_t mask, uint32_t expect,
             unsigned samples, unsigned delay_us, unsigned failure) {
    for (unsigned i = 0; i < samples; ++i) {
        usb_delay(delay_us);
        usb_diag.wait_samples = i + 1;
        if ((usb_read(reg) & mask) == expect) { usb_barrier(); return 0; }
    }
    return usb_fail(failure);
}

int usb_command(unsigned bank, unsigned command, unsigned parameter) {
    if (usb_diag.failure) return -(int)usb_diag.failure;
    /* CMD7 is unused: each bounded chain has its own START/complete. */
    if (bank > USB_LAST_BANK || parameter > 0xffff ||
        !(command == 1 || command == 2 || command == 4 || command == 5 ||
          command == 6 || command == 8 || command == 9))
        return usb_fail(USB_E_COMMAND_STATUS);
#ifdef USB_SHELL
    uint32_t command_begin=perf_extra_start();
#endif
    usb_diag.row = 104;
#if PAYLOAD_USB_SS
    /* Z9 MAIN 0x40c70934..0x40c70a94: skip USB2PHY save/clear/restore on SS/SS+. */
    unsigned ss = usb_is_ss();
    uint32_t saved = 0;
    if (!ss) {
        saved = usb_read(USB2PHY);
        usb_write(USB2PHY, saved & 0xfffffebf); /* FACT initial99 and all FS/HS. */
    }
#else
    uint32_t saved = usb_read(USB2PHY);
    usb_write(USB2PHY, saved & 0xfffffebf); /* FACT initial99 and all FS/HS. */
#endif
    if (command == 6) {
        uint32_t link = usb_read(DSTS), run = usb_read(DCTL);
        if ((link & 0x003c0000) && (run & 0x80000000))
            usb_rmw(DCTL, 0xdfff1e1e, 0x100);
    }
    uint32_t word = (parameter << 16) | command | 0x400;
    if (command == 8
#if PAYLOAD_USB_SS
        || (command == 5 && ss)
#endif
    ) word |= 0x800;
    if (usb_read(DCTL) & 0x80000000) word |= 0x100;
    usb_diag.row = 110; usb_diag.command = word;
    usb_barrier(); usb_write(EPCMD(bank), word); usb_barrier();
    int result = 0;
    uint32_t value = 0;
    /* FACT <=1000 fresh reads. INFERENCE 10us counted delay/read supplies
     * a finite ~10ms spin budget even with CNTPCT frozen. */
    for (unsigned i = 0; i < 1000; ++i) {
        value = usb_read(EPCMD(bank));
        usb_diag.wait_samples = i + 1;
        if (!(value & 0x400)) break;
        usb_delay(10);
    }
    usb_diag.command_result = value;
    if (value & 0x400) result = usb_fail(USB_E_COMMAND_TIMEOUT);
    else if (value & 0xf000) result = usb_fail(USB_E_COMMAND_STATUS);
    usb_barrier();
    /* FACT restore the saved value, including on every error path. */
#if PAYLOAD_USB_SS
    if (!ss) { usb_write(USB2PHY, saved); usb_barrier(); }
#else
    usb_write(USB2PHY, saved); usb_barrier();
#endif
#ifdef USB_SHELL
    perf_extra_add(PX_USB_COMMAND,command_begin);
#endif
    return result;
}
int usb_param_command(unsigned bank, unsigned cmd, unsigned parameter,
                      uint32_t p0, uint32_t p1, uint32_t p2) {
    if (usb_diag.failure) return -(int)usb_diag.failure;
    if (bank > USB_LAST_BANK) return usb_fail(USB_E_COMMAND_STATUS);
    usb_diag.row = 98;
    usb_write(PAR0(bank), p0); usb_write(PAR1(bank), p1); usb_write(PAR2(bank), p2);
    (void)usb_read(PAR0(bank)); (void)usb_read(PAR1(bank)); (void)usb_read(PAR2(bank));
    return usb_command(bank, cmd, parameter);
}
#if PAYLOAD_USB_SS
int usb_dgcmd(unsigned command, uint32_t parameter) {
    /* Z9 MAIN 0x40c70afc..0x40c70bc0: device generic command (DGCMDPAR/DGCMD). */
    if (usb_diag.failure) return -(int)usb_diag.failure;
    usb_write(DGCMDPAR, parameter);
    uint32_t word = (command & 0xffu) | 0x400u;
    if (usb_read(DCTL) & 0x80000000u) word |= 0x100u;
    usb_diag.command = word;
    usb_barrier(); usb_write(DGCMD, word); usb_barrier();
    uint32_t value = 0;
    for (unsigned i = 0; i < 1000u; ++i) {
        value = usb_read(DGCMD);
        usb_diag.wait_samples = i + 1;
        if (!(value & 0x400u)) break;
        usb_delay(10);
    }
    usb_diag.command_result = value;
    if (value & 0x400u) return usb_fail(USB_E_COMMAND_TIMEOUT);
    if (value & 0xf000u) return usb_fail(USB_E_COMMAND_STATUS);
    usb_barrier();
    return 0;
}
#endif
int usb_ep_config(unsigned bank, unsigned action) {
    /* FACT rows79/80,122/123: control type0, FIFO0, event flags0x500. */
    return usb_param_command(bank, 1, 0, (action << 30) | (usb.mps << 3),
                             (bank << 25) | 0x500, 0);
}
static int start_control(unsigned bank, unsigned offset, unsigned length, uint32_t control,
                         unsigned data_zlp) {
    if (bank > 1 || offset >= USB_ARENA_SIZE || length > USB_CTRL_CAP ||
        length > USB_ARENA_SIZE - offset || usb.ep[bank].active)
        return usb_fail(USB_E_TRANSFER);
    volatile uint32_t *trb = usb_trb(bank);
    uint64_t buffer = usb_dma(offset), descriptor = usb_dma(USB_TRB_OFF + bank * USB_TRB_STRIDE);
#if PAYLOAD_USB_WCID
    usb.ep[bank].count = data_zlp ? 2 : 1;
    if (data_zlp) {
        trb[4] = (uint32_t)buffer; trb[5] = (uint32_t)(buffer >> 32);
        trb[6] = 0; trb[7] = control;  /* terminal CONTROL_DATA, LST and IOC */
        control = 0x55;                 /* CONTROL_DATA, HWO and CHN */
    }
#else
    (void)data_zlp;
#endif
    trb[0] = (uint32_t)buffer; trb[1] = (uint32_t)(buffer >> 32);
    trb[2] = length; trb[3] = control;
    usb_barrier(); /* INFERENCE publication before START; D-cache is off. */
    /* Even a failed command can own the descriptor: never reuse on failure. */
    usb.ep[bank].active = 1; usb.ep[bank].programmed = length;
    USB_TRY(usb_param_command(bank, 6, 0, (uint32_t)(descriptor >> 32), (uint32_t)descriptor, 0));
    usb.ep[bank].resource = (usb_read(EPCMD(bank)) >> 16) & 0x7f;
    return 0;
}
int usb_start(unsigned bank, unsigned offset, unsigned length, uint32_t control) {
    return start_control(bank, offset, length, control, 0);
}
#if PAYLOAD_USB_WCID
int usb_ep0_start_zlp(unsigned length) {
    return start_control(1, USB_CTRL_OFF, length, 0x853, 1);
}
#endif
int usb_end(unsigned bank) {
    if (bank > USB_LAST_BANK) return usb_fail(USB_E_TRANSFER);
    if (!usb.ep[bank].active || usb.ep[bank].ending) return 0;
    usb.ep[bank].ending = 1;
    USB_TRY(usb_param_command(bank, 8, usb.ep[bank].resource, 0, 0, 0));
    usb_delay(1000); /* FACT row131. */
    /* INFERENCE: CMDACT alone is not retirement proof on unknown revisions.
     * Wait for IOC END8 event in the main pump before reusing DMA. No GUCTL2
     * write borrowed from STM32MP2. Disconnect instead retires by core reset. */
    return 0;
}
void usb_no_lpm(void) {
#if PAYLOAD_USB_SS
    if (!usb_is_ss()) usb_rmw(USB2PHY, 0xfffffeff, 0);
#else
    usb_rmw(USB2PHY, 0xfffffeff, 0);
#endif
    usb_rmw(DCFG, 0xffbfffff, 0);
    usb_barrier();
}
void usb_resume_phys(void) {
    if (usb_read(USB3PIPE) & 0x20000) usb_rmw(USB3PIPE, 0xfffdffff, 0);
    if (usb_read(USB2PHY) & 0x40) usb_rmw(USB2PHY, 0xffffffbf, 0);
    usb_barrier();
}
int usb_core_configure(void) {
    USB_TRY(usb_core_reset());
    usb_diag.row = 67;
    uint64_t ring = usb_dma(USB_EVENT_OFF);
    usb_write(EVENT_LO, (uint32_t)ring); usb_write(EVENT_HI, (uint32_t)(ring >> 32));
    usb_rmw(EVENT_SIZ, 0x7fff0000, USB_EVENT_SIZE);
    usb_rmw(EVENT_COUNT, 0x7fff0000, 0); /* FACT init, NOT a stale-count drain. */
    usb.consumer = 0; usb_diag.consumer = 0;
    usb_rmw(GCTL, 0x00060dc7, 0x30c02000);
    usb_rmw(GUCTL1, 0xfeff87ff, 0x01000000);
    usb_rmw(DCFG, 0xffc1ffff, 0x001e0000);
#if PAYLOAD_USB_SS
    usb_rmw(DCFG, 0xffbffc00, 4); /* SuperSpeed 5 Gbit/s (DEVSPD=4 -> 0x001e0804). */
#else
    usb_rmw(DCFG, 0xffbffc00, 0); /* FACT (R&~7)|0 then &ffbffc07: public2/internal1. */
#endif
    usb_rmw(DEVTEN, 0x0000c1a0, 0x0000025f);
    usb_barrier();
    usb_diag.row = 77;
    if (usb_read(GCTL) & 2) return usb_fail(USB_E_HIBERNATION);
    usb.mps = 512; usb.speed = 99; usb_diag.mps = 512; usb_diag.speed = 99;
    USB_TRY(usb_command(0, 9, 0)); /* FACT no PAR writes for STARTCONFIG. */
    USB_TRY(usb_ep_config(0, 0)); USB_TRY(usb_ep_config(1, 0));
    /* FACT rows81..88 use literal writes and CMD, not PARAMCMD readbacks. */
    for (unsigned bank = 0; bank < 2; ++bank) {
        usb_write(PAR0(bank), 1); usb_write(PAR1(bank), 1); usb_write(PAR2(bank), 1);
        USB_TRY(usb_command(bank, 2, 0));
    }
    return 0;
}

int usb_init(const struct usb_memory *mem, unsigned portparam) {
    if (usb.initialized || usb_diag.failure) return usb_fail(USB_E_MEMORY);
    if (!mem || !mem->cpu || mem->size < USB_ARENA_SIZE ||
        ((uintptr_t)mem->cpu & 4095) || (mem->dma & 4095) ||
        mem->dma > UINT64_MAX - USB_ARENA_SIZE ||
        (uintptr_t)mem->cpu > UINTPTR_MAX - USB_ARENA_SIZE || portparam > 1)
        return usb_fail(USB_E_MEMORY);
    usb.mem = *mem; usb.initialized = 1;
    usb_diag.cpu_base = (uintptr_t)mem->cpu; usb_diag.dma_base = mem->dma;
    usb_diag.portparam = portparam;
#ifdef USB_SHELL
    cdc_lease_init();
    usb_data_init();
#endif
    USB_TRY(usb_board_init(portparam));
    USB_TRY(usb_core_configure());
    USB_TRY(usb_ep0_arm());
    usb_diag.row = 95;
    usb_rmw(DALEPENA, 0xffffffff, 1); usb_rmw(DALEPENA, 0xffffffff, 2);
    usb_rmw(DCTL, 0x5fff1ffe, 0x80000000); usb_barrier();
    return 0;
}

static int disconnect(void) {
    usb_diag.row = 140;
    usb_rmw(EVENT_SIZ, 0xffffffff, 0x80000000); usb_barrier();
#ifdef USB_SHELL
    for (unsigned bank = 0; bank <= USB_LAST_BANK; ++bank) USB_TRY(usb_end(bank));
#else
    USB_TRY(usb_end(1)); USB_TRY(usb_end(0)); /* INFERENCE also retire OUT. */
#endif
    usb_delay(10000);
    usb_rmw(DCTL, 0x5fff1ffe, 0); usb_barrier();
    uint32_t count = usb_read(EVENT_COUNT) & 0xffff;
    if (count > USB_EVENT_SIZE || (count & 3)) return usb_fail(USB_E_EVENT);
    if (count) usb_write(EVENT_COUNT, count);
    usb_barrier(); usb_delay(30000);
    USB_TRY(usb_core_reset()); /* FACT V resets, then init resets again. */
    memset(usb.ep, 0, sizeof usb.ep); /* Only after reset relinquishes DMA. */
    for (unsigned i = 0; i < USB_EVENT_SIZE; ++i) usb.mem.cpu[USB_EVENT_OFF + i] = 0;
#ifdef USB_SHELL
    usb_data_init();
#endif
    usb.address = usb.configuration = usb.pending = usb.cancelling = 0;
    usb_diag.address = usb_diag.configuration = 0;
    usb_state(EP0_OFF); usb_barrier();
    USB_TRY(usb_core_configure());
    /* Explicit coordinator cold restart required; no automatic connect loop. */
    return usb_fail(USB_E_DISCONNECTED);
}

static int device_event(uint32_t word) {
    unsigned type = (word >> 8) & 15;
    if (word & 0xfe) return 0; /* INFERENCE unknown class: consume only. */
    switch (type) {
    case 0: return disconnect();
    case 1:
        ++usb_diag.resets;
        return usb_ep0_reset();
    case 2: {
        ++usb_diag.connects; usb_diag.row = 121;
        uint32_t dsts = usb_read(DSTS);
#if defined(PAYLOAD_MODEL_Z9) && !defined(USB_HOST_TEST)
        z9_bisect_diag.conn_dsts = dsts;
#endif
        unsigned speed = dsts & 7;
#if PAYLOAD_USB_SS
        if (speed == 0 || speed == 1) {
            usb.speed = speed == 0 ? 1 : 0; usb.mps = 64;
        } else if (speed == 4 || speed == 5) {
            usb.speed = speed == 4 ? 2 : 3; usb.mps = 512;
        } else {
            return usb_fail(USB_E_SPEED);
        }
        usb_diag.speed = usb.speed; usb_diag.mps = usb.mps;
        USB_TRY(usb_ep_config(0, 2)); USB_TRY(usb_ep_config(1, 2));
        if (usb_is_ss()) {
            /* Z9 MAIN 0x40c6e5a0..0x40c6e5e8: keep U1/U2 disabled, suspend USB2PHY. */
            usb_rmw(DCTL, 0xe0fff5ffu & 0xdfff1e1eu, 0);
            if (!(usb_read(USB2PHY) & 0x40)) usb_rmw(USB2PHY, 0xffffffff, 0x40);
        } else {
            usb_rmw(DCTL, 0xe0ffffffu & 0xdfff1e1eu, 0);
            if (!(usb_read(USB3PIPE) & 0x20000)) usb_rmw(USB3PIPE, 0xffffffff, 0x20000);
        }
#else
        if (speed != 0 && speed != 1) return usb_fail(USB_E_SPEED);
        usb.speed = speed == 0 ? 1 : 0; usb.mps = 64;
        usb_diag.speed = usb.speed; usb_diag.mps = usb.mps;
        USB_TRY(usb_ep_config(0, 2)); USB_TRY(usb_ep_config(1, 2));
        usb_rmw(DCTL, 0xe0ffffff & 0xdfff1e1e, 0);
        if (!(usb_read(USB3PIPE) & 0x20000)) usb_rmw(USB3PIPE, 0xffffffff, 0x20000);
#endif
        usb_barrier(); return 0;
    }
    case 3:
        if (((word >> 16) & 15) != 0 && ((word >> 16) & 15) != 15) return 0;
#if PAYLOAD_USB_SS
        /* Z9 MAIN 0x40c6d928 / 0x40c718c4: resume active PHY on U0/On or Resume. */
        if (usb_is_ss() || (word & 0x100000u)) {
            if (usb_read(USB3PIPE) & 0x20000) usb_rmw(USB3PIPE, 0xfffdffff, 0);
            usb_barrier(); return 0;
        }
#endif
        /* fall through */
    case 4:
#if PAYLOAD_USB_SS
        if (usb_is_ss()) {
            if (usb_read(USB3PIPE) & 0x20000) usb_rmw(USB3PIPE, 0xfffdffff, 0);
            usb_barrier(); return 0;
        }
#endif
        if (usb_read(USB2PHY) & 0x40) usb_rmw(USB2PHY, 0xffffffbf, 0);
        usb_barrier(); return 0;
    case 5: return usb_fail(USB_E_HIBERNATION);
    case 6:
#if PAYLOAD_USB_SS
        /* Z9 MAIN 0x40c6d9ac..0x40c6d9d0: suspend active PHY on Suspend event. */
        if (usb_is_ss()) {
            if (!(usb_read(USB3PIPE) & 0x20000)) usb_rmw(USB3PIPE, 0xffffffff, 0x20000);
            usb_barrier(); return 0;
        }
#endif
        if (!(usb_read(USB2PHY) & 0x40)) usb_rmw(USB2PHY, 0xffffffff, 0x40);
        usb_barrier(); return 0;
    case 9: case 11: return usb_fail(USB_E_CONTROLLER);
    default: return 0; /* Includes 12-byte vendor test records. */
    }
}

static uint32_t ring_word(unsigned pos) {
    /* Byte reads also handle the 12-byte record wrapping at +0xffc. */
    uint32_t v = 0;
    for (unsigned i = 0; i < 4; ++i)
        v |= (uint32_t)usb.mem.cpu[USB_EVENT_OFF + ((pos + i) & 0xfff)] << (8 * i);
    return v;
}
static int pump_one(void) {
    usb_diag.row = 115;
    uint64_t ring = usb_read(EVENT_LO);
    ring |= (uint64_t)usb_read(EVENT_HI) << 32;
    if (ring != usb_dma(USB_EVENT_OFF)) return usb_fail(USB_E_EVENT);
    uint32_t count = usb_read(EVENT_COUNT) & 0xffff;
    usb_diag.count = count;
    if (!count) return 0;
    if (count > USB_EVENT_SIZE || (count & 3)) return usb_fail(USB_E_EVENT);
    usb_barrier();
#ifdef USB_SHELL
    struct usb_event event;
    (void)PERF_EXTRA(PX_USB_CLEAR,memset(&event,0,sizeof event));
#else
    struct usb_event event = {0};
#endif
    event.word[0] = ring_word(usb.consumer);
    event.size = (event.word[0] & 1) && ((event.word[0] >> 8) & 15) == 12 ? 12 : 4;
    if (event.size > count) return usb_fail(USB_E_EVENT);
    for (unsigned i = 4; i < event.size; i += 4)
        event.word[i / 4] = ring_word(usb.consumer + i);
    if (!(event.word[0] & 1)) {
        unsigned bank = (event.word[0] >> 1) & 31;
        if (bank >= USB_SLOTS) return usb_fail(USB_E_EVENT);
#ifdef USB_SHELL
        if (bank >= 2 && bank <= USB_LAST_BANK && ((event.word[0] >> 6) & 15) == 1) {
            if (usb.ep[bank].count > 65) return usb_fail(USB_E_TRANSFER);
            for (unsigned i = 0; i < usb.ep[bank].count; ++i) {
                event.sizes[i] = usb_trb(bank)[4*i + 2];
                event.controls[i] = usb_trb(bank)[4*i + 3];
            }
            /* Stream DMA is owned until CDC releases the completed slot;
             * event acknowledgement cannot make that buffer reusable. */
            if (bank == 3 && !usb.ep[bank].stream) {
                unsigned copy = usb.ep[bank].mps;
                if (copy > sizeof event.data) copy = sizeof event.data;
                for (unsigned i = 0; i < copy; ++i)
                    event.data[i] = usb.mem.cpu[USB_BOUNCE_OFF + bank*4096 + i];
            }
        }
#endif
        if (bank < 2 && ((event.word[0] >> 6) & 15) == 1) {
            event.trb_size = usb_trb(bank)[2]; event.trb_control = usb_trb(bank)[3];
#if PAYLOAD_USB_WCID
            if (bank == 1 && usb.ep[bank].count == 2) {
                event.sizes[1] = usb_trb(bank)[6]; event.controls[1] = usb_trb(bank)[7];
            }
#endif
            if (bank == 0 && usb.state == EP0_SETUP)
                for (unsigned i = 0; i < 8; ++i) event.setup[i] = usb.mem.cpu[i];
#if defined(USB_SHELL) || PAYLOAD_USB_SS
            if (bank == 0 && usb.state == EP0_DATA_OUT)
                for (unsigned i = 0; i < 7; ++i) event.data[i] = usb.mem.cpu[USB_CTRL_OFF + i];
#endif
        }
    }
    /* INFERENCE one complete record per pump (TF-A scheduling shape), not
     * the entire batch. All handler inputs copied BEFORE releasing bytes.
     * New events remain pending. Reset/reinit cannot reuse a saved count. */
    usb.consumer = (usb.consumer + event.size) & 0xfff;
    usb_diag.consumer = usb.consumer;
    for (unsigned i = 0; i < 3; ++i) usb_diag.event[i] = event.word[i];
    ++usb_diag.events;
    usb_barrier(); usb_write(EVENT_COUNT, event.size); usb_barrier();
    usb_rmw(EVENT_SIZ, 0x7fffffff, 0); usb_barrier();
#ifdef USB_SHELL
    if (!(event.word[0] & 1) && ((event.word[0] >> 1) & 31) >= 2)
        return usb_data_event(&event);
#endif
    return event.word[0] & 1 ? device_event(event.word[0]) : usb_ep0_event(&event);
}
int usb_pump(void) {
    if (usb_diag.failure) return -(int)usb_diag.failure;
    if (!usb.initialized || usb.pumping) return usb_fail(USB_E_EVENT);
    usb.pumping = 1;
    int result = pump_one();
    usb.pumping = 0;
    return result;
}
int usb_tick(unsigned us) {
    if (usb_diag.failure) return -(int)usb_diag.failure;
#ifdef USB_SHELL
    unsigned ending = 0;
    for (unsigned bank = 0; bank <= USB_LAST_BANK; ++bank) ending |= usb.ep[bank].ending;
    if (ending) {
#else
    if (usb.ep[0].ending || usb.ep[1].ending) {
#endif
        if (us >= 100000u - usb.end_us) return usb_fail(USB_E_END_TIMEOUT);
        usb.end_us += us;
    } else usb.end_us = 0;
    if (!usb.configuration) {
        if (us >= 30000000u - usb.enum_us) return usb_fail(USB_E_ENUM_TIMEOUT);
        usb.enum_us += us;
    } else usb.enum_us = 0;
    return 0;
}
unsigned usb_configuration(void) { return usb.configuration; }
