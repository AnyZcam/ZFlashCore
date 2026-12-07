#ifndef SAPP_CPU_ZR_H
#define SAPP_CPU_ZR_H
#include "model_profile.h"

/* SMP secondary-core release on ZR, Z8, Z6III, Zf, Z5II, Z9, and Z50II Milestone C/N
 * (parallel flash-both / mixed-patch worker + dev arrival proof). Hardware AArch64 only. */
#if (defined(PAYLOAD_MODEL_ZR) || defined(PAYLOAD_MODEL_Z8) || defined(PAYLOAD_MODEL_Z6III) || defined(PAYLOAD_MODEL_ZF) || defined(PAYLOAD_MODEL_Z5II) || defined(PAYLOAD_MODEL_Z9) || defined(PAYLOAD_MODEL_Z50II)) && \
    defined(PAYLOAD_MILESTONE_C) && \
    !defined(USB_HOST_TEST) && !defined(NOR_HOST_TEST) && \
    (PAYLOAD_DEV_EXTRACT || PAYLOAD_FLASH_FILE)
#define ZR_SMP 1
#else
#define ZR_SMP 0
#endif

/* Interactive `cpu info` / `cpu kick [1|2|3]` shell verb on ZR/Z8/Z6III dev builds. */
#if ZR_SMP && PAYLOAD_DEV_EXTRACT
#define ZR_CPU_PROOF 1
#else
#define ZR_CPU_PROOF 0
#endif

/* Shared between the boot CPU and the secondary-core entry/wait stub. */
#define CPU_SLOT_SHIFT    6
#define CPU_SLOT_ARMED    1
#define CPU_SLOT_ARRIVED  2
#define CPU_SLOT_MPIDR    8
#define CPU_SLOT_EL       16
#define CPU_SLOT_SCTLR    24
#define CPU_SLOT_WORK_FN  32
#define CPU_SLOT_WORK_ARG 40
#define CPU_SLOT_STACK    48
#define CPU_SLOT_VBAR     56

#ifndef __ASSEMBLER__
#include <stdint.h>

#if ZR_CPU_PROOF
void cpu_proof(unsigned core); /* 0 = read-only info; 1..3 = kick */
#endif

#if ZR_SMP && PAYLOAD_FLASH_FILE
int cpu_dispatch_core1(void (*fn)(void *), void *arg);
int cpu_core1_idle(void);
#endif
#endif
#endif
