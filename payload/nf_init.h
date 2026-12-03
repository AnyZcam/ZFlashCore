#ifndef ZFLASH_NF_INIT_H
#define ZFLASH_NF_INIT_H
#include <stdint.h>
enum { NF_UNUSED, NF_RUNNING, NF_OBSERVED, NF_POISONED, NF_CONFIGURED };
enum { NF_OK, NF_BUSY, NF_SPENT, NF_CONTEXT, NF_SESSION, NF_FAULT,
       NF_PREFLIGHT, NF_MISMATCH, NF_ONES, NF_TIMEOUT, NF_CLOCK,
       NF_CHANGED, NF_GEOMETRY, NF_ORDER, NF_NEED_INIT, NF_COMMAND_FAILED };
enum { NF_OP_INIT=1, NF_OP_CONFIGURE };
enum { NF_READ=1, NF_STORE, NF_HOLD };
enum { NF_SAMPLE_OBSERVED=1, NF_SAMPLE_ISSUED=2, NF_SAMPLE_FAULT=4 };
enum { NF_P1=1, NF_P2, NF_S1=11, NF_S2, NF_S3, NF_S4, NF_S5, NF_S6,
       NF_S7, NF_S8, NF_S9, NF_S10, NF_S11,
       NF_V5=25, NF_V6, NF_V7, NF_V9=29, NF_V10, NF_V11,
       NF_T1=40, NF_T2, NF_T3, NF_T4=50, NF_T5=60,
       NF_FINAL_READY=68, NF_FINAL_300, NF_FINAL_304, NF_DONE=80 };
enum { NF_CFG_300=101, NF_CFG_304, NF_CFG_READY, NF_CFG_LATCH=110,
       NF_B1=201, NF_B_FEATURE4=224, NF_B_FEATURE5,
       NF_D_ADMIT=300, NF_D1, NF_D_COMPLETE=305,
       NF_E1=401, NF_E_READBACK=420, NF_E_WAIT,
       NF_F_ADMIT=500, NF_F1, NF_F_COMPLETE=505, NF_CFG_DONE=580 };
enum { NF_WAIT_D_ADMIT, NF_WAIT_D_COMPLETE, NF_WAIT_PHY, NF_WAIT_F_ADMIT, NF_WAIT_F_COMPLETE, NF_WAIT_COUNT };
enum { NF_DONE_LATCH=1, NF_DONE_B=2, NF_DONE_D=4, NF_DONE_E=8, NF_DONE_F=16 };
#define NF_SAMPLE_MAX 176u
struct nf_sample { uint16_t stage; uint8_t operation, outcome; uint32_t address, value; };
/* NFD0 / ABI30. Header prefix and scalar fault offsets remain at their rev29
 * offsets; sample records are now12B. Failed-read value0 is not observed data.
 * A faulting store's hardware outcome is unknown. No shell/USB reset rearms. */
struct nf_diagnostics {
    uint32_t magic, bytes, state, reason, stage, generation, count, polls;
    uint32_t store_attempts, issued, tick_hz, elapsed, hold_slices, wait_slices;
    uint32_t fault_stage, fault_address, fault_value, fault_operation;
    uint64_t esr, far, elr;
    uint32_t operation, init_state, init_generation, completed, class_boolean, b_taken;
    uint32_t wait_polls[NF_WAIT_COUNT], admission[2], completion[2], transfer0, transfer1, phy_last;
    struct nf_sample sample[NF_SAMPLE_MAX];
};
extern volatile struct nf_diagnostics nf_diag;
#ifdef PAYLOAD_MILESTONE_N
void nf_boot_configure(void);
#endif
unsigned nf_init_run(unsigned shell_idle);
unsigned nf_read_ready(void);
unsigned nf_configure_run(unsigned shell_idle);
void nf_init_session_lost(void);
unsigned nf_init_line(unsigned row, unsigned result, char *buffer, unsigned capacity);
#ifdef USB_HOST_TEST
void nf_test_spin(unsigned us);
void nf_test_cold_boot(void);
#endif
#endif
