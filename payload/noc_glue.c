/* Shell-verb fragment `noc replay` (ZR milestone-C only): applies the
 * recovered fixed register-init table once, in order, with native store
 * widths, then reports. Guard 0x1180002c must be nonzero (selects the
 * profile this table belongs to). One-shot semantics are the caller's
 * discipline: run on a fresh boot before any disp init. */
#include <stdint.h>
#include "shell.h"
#include "regtable.h"

#ifndef PAYLOAD_MODEL_ZR
#error "noc_glue.c is ZR-only"
#endif

static int nsame(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

int noc_replay(void) {
    uint32_t guard = *(volatile uint32_t *)0x1180002cu;
    shell_out("guard=0x"); shell_hex8(guard);
    if (!guard) {
        shell_out(" abort\r\n");
        return 1;
    }
    regtable_apply();
    shell_out(" applied="); shell_hex8((uint32_t)regtable_count());
    shell_out("\r\n");
    return 0;
}

void noc_command(char *arg) {
    while (*arg == ' ') ++arg;
    if (!nsame(arg, "replay")) {
        shell_out("use noc replay\r\n");
        return;
    }
    (void)noc_replay();
}
