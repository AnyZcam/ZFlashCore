/* Seed the publication and worker outcome for device-originated golden frames.
 * Constructors, clock/epoch checks, CRC, header and CDC cursors are the same TU
 * as the linked application. No test hooks are compiled into the image. */
#include "../client_framed.c"
void golden_owner(unsigned id,unsigned op,unsigned job,unsigned phase,unsigned challenge) {
    s.id=s.high=id; s.op=op; s.result=SAP1_ASYNC; s.owns=job!=0; s.phase=phase; s.challenge=challenge; s.consent=challenge ? CHALLENGE_SENT : NO_CHALLENGE;
    whiteboard_writer()->job.job_serial=job; whiteboard_writer()->job.activity=phase;
    whiteboard_writer()->origin_req=id; whiteboard_writer()->origin_gen=s.gen;
}
void golden_text(const char *p) { while(*p) sap1_putc(*p++); emit_text(); }
void golden_fin(unsigned id,unsigned code,unsigned op,unsigned phase,int detail,unsigned serial) {
    fin(id,code,op,phase,detail,serial,0);
}
void golden_stream(int completed,unsigned code,unsigned phase,int detail) {
    if(!completed) { struct sap1_stream d; sap1_worker_stream(&d); announce(&d); return; }
    s.ready=1; s.result=code; s.phase=phase; whiteboard_writer()->job.error=detail; complete();
}
void golden_value(unsigned code) { s.result=code; complete(); }
void golden_challenge_next(unsigned serial) { s.challenge=serial-1; }
void golden_stale(unsigned id,unsigned op,unsigned code) { reject(id,op,code); }
