#ifndef Z6III_APP_DIAG_H
#define Z6III_APP_DIAG_H
struct app_diagnostics { unsigned stage, result, bytes, complete; };
extern volatile struct app_diagnostics app_diag;
#endif
