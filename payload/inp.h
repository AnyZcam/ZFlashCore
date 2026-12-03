#ifndef PAYLOAD_INP_H
#define PAYLOAD_INP_H
#include <stdint.h>
/* Physical-input driver: buttons, dials, joystick via the MCU serial
 * link. Single-threaded, cooperative; all MMIO via checked probe_*. */
enum { INP_OK=0, INP_E_BUS=-1, INP_E_TIMEOUT=-2, INP_E_STATE=-3,
       INP_E_PARKED=-4, INP_E_FRAME=-5 };
int  inp_init(void);          /* serial+pad setup and report-enable handshake */
int  inp_poll(void);          /* drain+decode one report if one is pending */
uint64_t inp_switches(void);  /* packed SW0[63:32]|SW1[31:16]|SW2[15:0] or impl-defined */
int  inp_dial(unsigned which);/* signed dial deltas since last poll; -1 on none */
unsigned inp_regs(uint32_t *out, unsigned cap); /* diagnostic reg snapshot */
#endif
