#ifndef REGTABLE_H
#define REGTABLE_H

/* Issues every table store in order, then dsb sy + isb. The caller must
 * already have the target ranges mapped as device memory and writable. */
void regtable_apply(void);
unsigned regtable_count(void);

#endif
