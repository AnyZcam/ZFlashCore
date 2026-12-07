/* Synthetic register/flash model. No device access, capacity/timing evidence,
 * electrical protocol or hidden hardware behavior is claimed. */
#include "nor_model.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
struct nor_trace nor_trace[10000];
unsigned nor_trace_count, nor_trace_enabled;
uint8_t nor_flash[MODEL_FLASH_BYTES];
unsigned model_geometry, model_epoch, model_connected;
unsigned model_pauses, model_cancel_after, model_cmd_busy, model_program_busy, model_wip;
unsigned model_mutations, model_array_reads, model_array_writes, model_reg_writes;
unsigned model_full_read_pattern;
#ifdef PAYLOAD_NOR_RW265
enum nor_probe_framing model_framing;
uint32_t model_sfdp[512], model_vcr0, model_jedec;
#endif
uint32_t model_fail_command, model_fail_address;
unsigned model_fail_occurrence, model_fail_seen;
int model_fail_write, model_stall_program, model_stall_wip, model_error70, model_bad_program, model_bad_erase;
void (*model_pause_hook)(void);
unsigned (*model_epoch_hook)(void);
int (*model_connected_hook)(void);
static uint32_t reg[64], command_word, command_left, program_left, page_bytes, page_written;
static int enabled;
static void trace(char op,uint32_t address,uint32_t value) {
    if (!nor_trace_enabled || (address>=NOR_BASE && address<NOR_BASE+NOR_BOUND)) return;
    assert(nor_trace_count<sizeof nor_trace/sizeof nor_trace[0]);
    nor_trace[nor_trace_count++]=(struct nor_trace){op,address,value};
}
void nor_model_reset(void) {
    memset(&nor_diag,0,sizeof nor_diag); memset(reg,0,sizeof reg); memset(nor_flash,255,sizeof nor_flash);
    nor_trace_count=0; nor_trace_enabled=0; model_geometry=NOR_UNIT; model_epoch=model_connected=1;
    model_full_read_pattern=0;
#ifdef PAYLOAD_NOR_RW265
    model_framing=NOR_PROBE_DDR; model_vcr0=0xe7; model_jedec=0x101b5b2c;
    memset(model_sfdp,255,sizeof model_sfdp);
    model_sfdp[0]=0x50444653; model_sfdp[1]=0xff010106;
    model_sfdp[2]=0x10010600; model_sfdp[3]=0xff000050;
    model_sfdp[0x54/4]=0x3fffffff; /* Deliberately different BFPT offset from the bench chip. */
#endif
    model_pauses=model_cancel_after=model_mutations=model_array_reads=model_array_writes=model_reg_writes=0;
    model_cmd_busy=33; model_program_busy=33; model_wip=2;
    model_fail_command=model_fail_address=model_fail_seen=0; model_fail_occurrence=1;
    model_fail_write=model_stall_program=model_stall_wip=model_error70=model_bad_program=model_bad_erase=0;
    model_pause_hook=0; model_epoch_hook=0; model_connected_hook=0;
    command_word=command_left=program_left=page_bytes=page_written=0; enabled=0;
    reg[0]=0x030000c9; reg[0x40/4]=0x80;
}
static int fault(uint32_t address,int write) {
    return address==model_fail_address && write==model_fail_write && ++model_fail_seen==model_fail_occurrence;
}
int nor_hw_read(uint32_t address,uint32_t *value) {
    assert(!(address&3)); if (fault(address,0)) return 1;
    if (address==NOR_STRAP_ADDR) { *value=model_geometry==0x20000 ? (1u << (16u - NOR_STRAP_SHIFT)) : 0; }
    else if (model_full_read_pattern && address>=NOR_BASE && address<=NOR_BASE+NOR_BOUND-4) {
        *value=((address-NOR_BASE)/4)*UINT32_C(2654435761)^UINT32_C(0xa5c35a3c);
        ++model_array_reads; return 0;
    } else if (address>=NOR_BASE && address<=NOR_BASE+MODEL_FLASH_BYTES-4) {
        memcpy(value,nor_flash+address-NOR_BASE,4); ++model_array_reads; return 0;
    } else if (address>=NOR_BASE && address<=NOR_BASE+NOR_BOUND-4) {
        /* Boot identity metadata outside the backed fixture units is erased. */
        *value=UINT32_MAX; ++model_array_reads; return 0;
    } else {
        assert(address>=NOR_CONTROL && address<NOR_CONTROL+sizeof reg);
        unsigned off=address-NOR_CONTROL; *value=reg[off/4];
        if (off==0x90) {
            if (command_word==model_fail_command && command_word) *value|=2;
            else if (command_left) { --command_left; *value|=2; }
        } else if (off==0x70 && page_bytes && page_written==page_bytes) {
            if (model_stall_program) *value=1;
            else if (program_left) { --program_left; *value=1; }
            else { *value=reg[off/4]|0x20; reg[off/4]|=0x100; }
        }
    }
    trace('R',address,*value); return 0;
}
int nor_hw_write(uint32_t address,uint32_t value) {
    assert(!(address&3)); if (fault(address,1)) return 1;
    if (address>=NOR_BASE && address<=NOR_BASE+MODEL_FLASH_BYTES-4) {
        uint32_t off=address-NOR_BASE;
        assert(enabled && reg[0]==0x010000c9 && (reg[0x70/4]&1));
        assert(reg[0x1c/4]==reg[0x78/4] && off==reg[0x78/4]+page_written);
        assert(page_written+4<=page_bytes && (off&255)+4<=256);
        for (unsigned i=0;i<4;++i) nor_flash[off+i]&=(uint8_t)(value>>(i*8));
        if (model_bad_program) nor_flash[off]^=1;
        ++model_array_writes; ++model_mutations; page_written+=4; return 0;
    }
    assert(address>=NOR_CONTROL && address<NOR_CONTROL+sizeof reg); /* Includes zero GIC writes. */
    trace('W',address,value); ++model_reg_writes;
    unsigned off=address-NOR_CONTROL; reg[off/4]=value;
    if (off==0x70 && value==1) {
        page_bytes=reg[0x7c/4]; page_written=0; program_left=model_program_busy;
        assert(page_bytes && page_bytes<=256 && !(page_bytes&3) && reg[0x80/4]==6);
    }
    if (off==0x90 && (value&1)) {
        command_word=value; command_left=model_cmd_busy;
        switch (value>>24) {
        case 0x06: enabled=1; break;
        case 0x04: enabled=0; break;
        case 0x50: assert(enabled); break;
        case 0x9e: reg[0xa0/4]=0x563412; break;
#ifdef PAYLOAD_NOR_RW265
        case 0x5a: {
            unsigned at=reg[0x94/4], width=model_framing==NOR_PROBE_DDR ? 4 : 3;
            unsigned n=1+((value>>20)&7);
            assert((n==4 || n==8) && !(at&3) && at+n<=sizeof model_sfdp);
            uint32_t expected=0x5a880401 | ((width-1)<<16) | ((n-1)<<20);
            reg[0xa0/4]=value==expected ? model_sfdp[at/4] : UINT32_MAX;
            if (n==8) reg[0xa4/4]=value==expected ? model_sfdp[at/4+1] : UINT32_MAX;
            break;
        }
        case 0x85: {
            unsigned width=model_framing==NOR_PROBE_SDR3 ? 3 : 4;
            assert(!reg[0x94/4]);
            reg[0xa0/4]=value==(0x85980401 | ((width-1)<<16)) ? model_vcr0*0x101u : UINT32_MAX;
            break;
        }
        case 0x9f:
            reg[0xa0/4]=value==(model_framing==NOR_PROBE_DDR ? 0x9fb30401 : 0x9fb30001) ? model_jedec : UINT32_MAX;
            break;
#endif
        case 0xdc: {
            uint32_t offset=reg[0x94/4]; assert(enabled && offset%model_geometry==0 && offset+model_geometry<=MODEL_FLASH_BYTES);
            memset(nor_flash+offset,255,model_geometry); if (model_bad_erase) nor_flash[offset+model_geometry-1]=0;
            ++model_mutations; break;
        }
        case 0x05: reg[0xa0/4]=model_stall_wip || model_wip; if (model_wip) --model_wip; break;
        case 0x70: reg[0xa0/4]=model_error70 ? 0x20 : 0; break;
        default: assert(!"unexpected controller command");
        }
    }
    return 0;
}
void nor_hw_pause(void) {
    ++model_pauses;
    if (model_cancel_after && model_pauses==model_cancel_after) ++model_epoch;
    if (model_pause_hook) model_pause_hook();
}
unsigned nor_hw_epoch(void) { return model_epoch_hook ? model_epoch_hook() : model_epoch; }
int nor_hw_connected(void) { return model_connected_hook ? model_connected_hook() : (int)model_connected; }
void nor_model_export(const char *path) {
    FILE *f=fopen(path,"w"); assert(f);
    for (unsigned i=0;i<nor_trace_count;++i)
        fprintf(f,"%c\t%08x\t%08x\n",nor_trace[i].op,nor_trace[i].address,nor_trace[i].value);
    assert(!fclose(f));
}
