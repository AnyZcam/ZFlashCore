/* Shell-verb fragment for physical input (`inp init`, `inp once`, `inp regs`).
 * Drop `#include "inp_glue.c"` into shell.c above `command()` and dispatch:
 *   else if (same(cmd, "inp")) inp_command(arg);
 * Also compiles standalone when BUILD_ID is not defined (routes output via
 * `extern void inp_shell_putc(char c)`). */
#include "inp.h"
#include "sap1_registry.h"
#include "model_profile.h"

#if (defined(PAYLOAD_MODEL_ZR) + defined(PAYLOAD_MODEL_Z8)) != 1
#error "inp_glue.c requires exactly one of PAYLOAD_MODEL_ZR or PAYLOAD_MODEL_Z8"
#endif

#ifndef BUILD_ID
extern void inp_shell_putc(char c);
static void append(char c) { inp_shell_putc(c); }
static void string(const char *s) { while (*s) append(*s++); }
static void decimal(uint64_t n) {
    char digits[20];
    unsigned count = 0;
    do { digits[count++] = (char)('0' + n % 10u); n /= 10u; } while (n);
    while (count) append(digits[--count]);
}
static void hex(uint64_t n, unsigned digits) {
    while (digits) {
        --digits;
        append("0123456789abcdef"[(n >> (4u * digits)) & 15u]);
    }
}
static void error(const char *s, unsigned code) {
    string("ERR "); string(s); string(" ("); decimal(code); string(")\r\n");
}
static int same(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static char *token(char **p) {
    while (**p == ' ') ++*p;
    if (!**p) return 0;
    char *s = *p;
    while (**p && **p != ' ') ++*p;
    if (**p) *(*p)++ = 0;
    return s;
}
#define INP_GLUE_SCOPE
#else
#define INP_GLUE_SCOPE static
#endif

struct inp_key_label {
    uint8_t word_idx;
    uint8_t bit_pos;
    const char *name;
};

static const struct inp_key_label k_inp_labels[] = {
    { 0u, 31u, "S1" },
    { 0u, 30u, "S2" },
    { 0u, 21u, "AF_ON" },
    { 0u, 23u, "BKT" },
#ifdef PAYLOAD_MODEL_ZR
    { 0u, 16u, "PWR" },
#endif
    { 0u, 14u, "FN1" },
    { 0u, 13u, "AEAF_L" },
    { 0u, 11u, "MODE" },
    { 0u, 10u, "EXP" },
    { 0u,  9u, "MAIN" },
    { 0u,  8u, "LAMP" },
    { 0u,  7u, "RIGHT" },
    { 0u,  6u, "LEFT" },
    { 0u,  5u, "UP" },
    { 0u,  4u, "DOWN" },
    { 0u,  3u, "RU" },
    { 0u,  2u, "RD" },
    { 0u,  1u, "LU" },
    { 0u,  0u, "LD" },
    { 0u, 20u, "VG_AF" },
    { 0u, 27u, "10P_S1" },
    { 0u, 26u, "10P_S2" },

    { 1u, 30u, "WB" },
    { 1u, 29u, "ISO" },
    { 1u, 28u, "AF_MODE" },
    { 1u, 27u, "REL_MODE" },
    { 1u, 25u, "VG_FN" },
    { 1u, 24u, "10P_FN" },
    { 1u, 15u, "MENU" },
    { 1u, 14u, "DEL" },
    { 1u, 13u, "REC" },
    { 1u, 11u, "PIC_CTL" },
#ifdef PAYLOAD_MODEL_ZR
    { 1u, 10u, "MENU/I" },
#else
    { 1u, 10u, "I" },
#endif
    { 1u,  8u, "VG_C" },
    { 1u,  5u, "PROT" },
    { 1u,  3u, "ZOOM+" },
    { 1u,  2u, "ZOOM-" },
    { 1u,  1u, "PLAY" },
    { 1u,  0u, "OK" },
    { 1u, 23u, "VG_R" },
    { 1u, 22u, "VG_L" },
    { 1u, 21u, "VG_U" },
    { 1u, 20u, "VG_D" },

    { 2u, 20u, "DISP" },
    { 2u, 18u, "FOCUS" },
    { 2u, 15u, "JOY_C" },
    { 2u, 14u, "FN2" },
#ifdef PAYLOAD_MODEL_ZR
    { 2u, 13u, "DISP/FN3" },
#else
    { 2u, 13u, "FN3" },
#endif
    { 2u,  7u, "JOY_R" },
    { 2u,  6u, "JOY_L" },
    { 2u,  5u, "JOY_U" },
    { 2u,  4u, "JOY_D" },
    { 2u,  3u, "JOY_RU" },
    { 2u,  2u, "JOY_RD" },
    { 2u,  1u, "JOY_LU" },
    { 2u,  0u, "JOY_LD" },
};

static void inp_signed_dec(int v) {
    if (v < 0) {
        append('-');
        decimal((uint64_t)(unsigned)(-v));
    } else {
        append('+');
        decimal((uint64_t)(unsigned)v);
    }
}

static const char *inp_err_name(int r) {
    switch (r) {
    case INP_OK:        return "ok";
    case INP_E_BUS:     return "bus/policy";
    case INP_E_TIMEOUT: return "timeout";
    case INP_E_STATE:   return "not initialized";
    case INP_E_PARKED:  return "ex parked (3.2=0)";
    case INP_E_FRAME:   return "bad frame/checksum";
    default:            return "unknown";
    }
}

static int inp_print_regs(void) {
    uint32_t r[21];
    unsigned n = inp_regs(r, 21u);
    if (n < 21u) {
        error("inp regs snapshot short", n);
        return INP_E_STATE;
    }
    string("INP state=0x"); hex(r[0], 8);
    string(" rx=0x"); hex(r[1], 8);
    string(" c2s1=0x"); hex(r[2], 8);
    string(" hdr=0x"); hex(r[7], 8); string("\r\n");

    string("INP sw0=0x"); hex(r[3], 8);
    string(" sw1=0x"); hex(r[4], 8);
    string(" sw2=0x"); hex(r[5], 8);
    string(" dials=0x"); hex(r[6], 8); string("\r\n");

    string("GPIO pdr3=0x"); hex(r[8], 8);
    string(" ddr3=0x"); hex(r[9], 8);
    string(" pdr4=0x"); hex(r[10], 8);
    string(" ddr4=0x"); hex(r[11], 8);
    string(" pfr4=0x"); hex(r[12], 8); string("\r\n");

    string("STX  0c=0x"); hex(r[13], 8);
    string(" 14=0x"); hex(r[14], 8);
    string(" 3c=0x"); hex(r[15], 8);
    string(" 60=0x"); hex(r[16], 8); string("\r\n");

    string("SRX  0c=0x"); hex(r[17], 8);
    string(" 14=0x"); hex(r[18], 8);
    string(" 3c=0x"); hex(r[19], 8);
    string(" 60=0x"); hex(r[20], 8); string("\r\n");
    return INP_OK;
}

static int inp_print_once(void) {
    uint32_t r[8];
    uint64_t sw;
    unsigned any = 0;
    int rc = inp_poll();
    if (rc != INP_OK) {
        error(inp_err_name(rc), (unsigned)(-rc));
        return rc;
    }
    sw = inp_switches();
    (void)inp_regs(r, 8u);

    string("INP sw=0x"); hex(sw, 16);
    string(" sw0=0x"); hex(r[3], 8);
    string(" sw1=0x"); hex(r[4], 8);
    string(" sw2=0x"); hex(r[5], 8);
    string(" d0="); inp_signed_dec(inp_dial(0u));
    string(" d1="); inp_signed_dec(inp_dial(1u));
#ifdef PAYLOAD_MODEL_Z8
    string(" d2="); inp_signed_dec(inp_dial(2u));
    string(" d3="); inp_signed_dec(inp_dial(3u));
#endif
    string(" pv="); decimal((r[0] >> 16) & 0xffu);
#ifdef PAYLOAD_MODEL_ZR
    string(" zm="); decimal((r[0] >> 24) & 0xffu);
#endif
    string(" c2="); decimal(r[2]);
    string(" keys=");
    for (unsigned i = 0; i < sizeof(k_inp_labels) / sizeof(k_inp_labels[0]); ++i) {
        uint32_t w = r[3u + k_inp_labels[i].word_idx];
        if (w & (1u << k_inp_labels[i].bit_pos)) {
            if (any++) append(',');
            string(k_inp_labels[i].name);
        }
    }
    if (!any) string("none");
    string("\r\n");
    return INP_OK;
}

int inp_action(unsigned op) {
    if (op == SAP1_OP_INP_INIT) {
        int r = inp_init();
        if (r == INP_OK) {
            string("OK inp init " PAYLOAD_MODEL_NAME "\r\n");
        } else if (r == INP_E_PARKED) {
            /* Plain status data under held-chord PE1=1 boot, not a fault. */
            string("INP parked (-4) " PAYLOAD_MODEL_NAME " 3.2=0\r\n");
        } else {
            error(inp_err_name(r), (unsigned)(-r));
        }
        return r == INP_E_PARKED ? INP_OK : r;
    }
    if (op == SAP1_OP_INP_ONCE) return inp_print_once();
    return inp_print_regs();
}

INP_GLUE_SCOPE void inp_command(char *arg) {
    char *op = token(&arg);
    if (!op || token(&arg)) {
        error("use inp init, inp once or inp regs", 100u);
        return;
    }
    if (same(op, "init")) (void)inp_action(SAP1_OP_INP_INIT);
    else if (same(op, "once")) (void)inp_action(SAP1_OP_INP_ONCE);
    else if (same(op, "regs")) (void)inp_action(SAP1_OP_INP_REGS);
    else error("use inp init, inp once or inp regs", 100u);
}
