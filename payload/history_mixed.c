/* Schema 4 of SAPHIST2. Both media share one private logical archive.
 * Relative byte offsets below are in the private NAND extent, never on card. */
#include "history_mixed.h"
#include "icache.h"
#include <string.h>
#define DIR_START HISTORY_PAGE
#define ROOT_B ((HISTORY_END-HISTORY_FIRST-1u)*HISTORY_PAGE)
#define SCRATCH (ROOT_B-131072u)
static uint32_t inverse_start(const struct mixed_identity *m) {
    return (DIR_START + m->units*sizeof(struct mixed_entry)+HISTORY_PAGE-1)/HISTORY_PAGE*HISTORY_PAGE;
}
static int capacity(const struct mixed_identity *m) {
    uint64_t d=(uint64_t)m->units*sizeof(struct mixed_entry)+DIR_START;
    return d<SCRATCH && inverse_start(m)<=SCRATCH && m->inverse_bytes<=SCRATCH-inverse_start(m);
}
static int valid_digest(const void *data,unsigned n,const uint8_t expected[32]) {
    uint8_t h[32]; patch_digest(data,n,h); return !memcmp(h,expected,32);
}
static int identity_valid(const struct mixed_root *r) {
    const struct mixed_identity *m=&r->id;
    const struct patch_identity *dev=patch_device_identity();
    if (!dev || (m->format!=PATCH_FORMAT_V6 && m->format!=PATCH_FORMAT_V7) ||
        !m->members || m->members>PATCH_MAX_MEMBERS ||
        (m->format==PATCH_FORMAT_V6 && m->members!=1) ||
        !patch_id_string_valid(m->vendor,sizeof m->vendor) ||
        !patch_id_string_valid(m->model_name,sizeof m->model_name) ||
        memcmp(m->vendor,dev->vendor,sizeof m->vendor) ||
        memcmp(m->model_name,dev->model,sizeof m->model_name) ||
        m->firmware!=dev->firmware || m->model!=patch_model_compat_id(m->model_name) ||
        m->name[CLIENT_NAME_MAX] || !client_basename(m->name) || !capacity(m) || !m->units) return 0;
    unsigned name_len=0; while(m->name[name_len]) ++name_len;
    for (unsigned i=name_len+1;i<sizeof m->name;++i) if (m->name[i]) return 0;
    uint64_t count=0;
    uint32_t previous=0;
    for (unsigned i=0;i<m->members;++i) {
        const struct mixed_manifest *d=&r->members[i];
        const struct patch_region *region=patch_find_region(d->region,m->firmware);
        if (!region || memcmp(region->vendor,m->vendor,sizeof m->vendor) ||
            memcmp(region->model,m->model_name,sizeof m->model_name) ||
            previous>=d->region || d->units>(region->length-1)/region->unit+1) return 0;
        count+=d->units; previous=d->region;
    }
    return count==m->units;
}
int mixed_metadata_valid(const struct mixed_root *r) {
    return r && identity_valid(r);
}
static int stopped(struct mixed_store *s) { return s->stop && s->stop(); }
static int page_read(struct mixed_store *s,uint32_t off,uint8_t *p,unsigned *mapped) {
    return s->io.store.read(s->io.store.context,HISTORY_FIRST+off/HISTORY_PAGE,p,mapped);
}
static int page_write_batch(struct mixed_store *s,uint32_t off,const uint8_t *p,unsigned flush) {
    if (!s->io.store.qualified) return PATCH_UNAVAILABLE;
    int rc=s->io.store.write_batch
        ? s->io.store.write_batch(s->io.store.context,HISTORY_FIRST+off/HISTORY_PAGE,p,flush)
        : s->io.store.write(s->io.store.context,HISTORY_FIRST+off/HISTORY_PAGE,p);
    return rc ? PATCH_IO : PATCH_OK;
}
static int page_write(struct mixed_store *s,uint32_t off,const uint8_t *p) {
    return page_write_batch(s,off,p,1u);
}
static void invalidate_cache(struct mixed_store *s) {
    s->dir_page = s->inv_page = 0;
}
static int read_cached(struct mixed_store *s,uint32_t off,void *dst,unsigned n,
                       uint8_t *buf,uint32_t *tag) {
    uint8_t *p=dst;
    while (n) {
        uint32_t pg=off/HISTORY_PAGE, at=off%HISTORY_PAGE;
        unsigned take=HISTORY_PAGE-at;
        if (n<take) take=n;
        if (*tag!=pg+1u) {
            if (stopped(s)) return PATCH_CANCELLED;
            unsigned mapped=0;
            if (page_read(s,pg*HISTORY_PAGE,buf,&mapped) || !mapped) {
                *tag=0;
                return PATCH_IO;
            }
            *tag=pg+1u;
        }
        memcpy(p,buf+at,take);
        p+=take; n-=take; off+=take;
    }
    return PATCH_OK;
}
static int hash_archive(struct mixed_store *s,uint8_t out[32]) {
    uint8_t parts[2][32];
    s->dir_page=0;
    for (unsigned part=0;part<2;++part) {
        sha256_ctx h; sha256_init(&h);
        unsigned off=part ? inverse_start(&s->root.id) : DIR_START;
        unsigned n=part ? s->root.id.inverse_bytes : s->root.id.units*sizeof(struct mixed_entry);
        while (n) {
            if (stopped(s)) return PATCH_CANCELLED;
            unsigned mapped,take=n<HISTORY_PAGE ? n : HISTORY_PAGE;
            if (page_read(s,off,s->directory.buf,&mapped) || !mapped) return PATCH_IO;
            sha256_update(&h,s->directory.buf,take); n-=take; off+=take;
        }
        sha256_final(&h,parts[part]);
    }
    patch_digest(parts,sizeof parts,out); return PATCH_OK;
}
int mixed_verify_archive(struct mixed_store *s) {
    uint8_t h[32]; int e=hash_archive(s,h);
    return e ? e : memcmp(h,s->root.archive,32) ? PATCH_VERIFY : PATCH_OK;
}
static int tag_valid(const struct mixed_root *r,uint32_t index,uint32_t region,uint32_t unit) {
    if (index==HISTORY_NONE) return 1;
    for (unsigned i=0;i<r->id.members;++i) {
        const struct mixed_manifest *m=&r->members[i];
        if (index<m->units) {
            const struct patch_region *p=patch_find_region(region,r->id.firmware);
            return m->region==region && p && unit<=(p->length-1)/p->unit;
        }
        index-=m->units;
    }
    return 0;
}
static int root_valid(const struct mixed_root *r) {
    if (!identity_valid(r) || !r->generation ||
        r->phase<HIST_INTENT || r->phase>HIST_CLEANUP ||
        r->done>r->id.units || r->revert>1 ||
        (r->inflight!=HISTORY_NONE && r->inflight>=r->id.units) ||
        (r->last!=HISTORY_NONE && r->last>=r->id.units)) return 0;
    if (((r->done==0) != (r->last==HISTORY_NONE)) ||
        (r->revert!=(r->phase==HIST_REVERTING || r->phase==HIST_CLEANUP)) ||
        !tag_valid(r,r->last,r->last_tag.region,r->last_tag.unit) ||
        !tag_valid(r,r->inflight,r->pending_tag.region,r->pending_tag.unit) ||
        r->applied_generation>r->generation ||
        (r->phase==HIST_INTENT && (r->done || r->inflight!=HISTORY_NONE)) ||
        ((r->phase==HIST_INTENT || r->phase==HIST_PREPARED) && r->applied_generation) ||
        (r->phase==HIST_ACTIVE && (!r->applied_generation || r->done!=r->id.units ||
                                   r->inflight!=HISTORY_NONE)) ||
        (r->phase==HIST_CLEANUP && (r->inflight!=HISTORY_NONE || (r->done && r->done!=r->id.units))))
        return 0;
    return 1;
}
/* The other slot may still hold the previous verified publication. */
static int adjacent(const struct mixed_root *older, const struct mixed_root *newer) {
    if (newer->generation - older->generation != 1 ||
        (older->phase != HIST_INTENT && memcmp(newer->archive,older->archive,32)))
        return 0;
    if (older->phase == newer->phase)
        return newer->done >= older->done && newer->done <= newer->id.units &&
               newer->applied_generation == older->applied_generation;
    switch (older->phase) {
    case HIST_INTENT:    return newer->phase == HIST_PREPARED || newer->phase == HIST_CLEANUP;
    case HIST_PREPARED:  return newer->phase == HIST_ACTIVE || newer->phase == HIST_REVERTING;
    case HIST_ACTIVE:    return newer->phase == HIST_REVERTING;
    case HIST_REVERTING: return newer->phase == HIST_CLEANUP;
    default:             return 0;
    }
}
int mixed_open(struct mixed_store *s) {
    invalidate_cache(s);
    s->copies=s->newest=s->legacy_copies=s->occupied_roots=s->uncertain=0;
    memset(&s->legacy,0,sizeof s->legacy);
    memset(&s->root,0,sizeof s->root);
    unsigned valid=0;
    for (unsigned i=0;i<2;++i) {
        unsigned mapped;
        if (page_read(s,i ? ROOT_B : 0,s->directory.buf,&mapped)) return PATCH_IO;
        if (!mapped) continue;
        ++s->occupied_roots;
        struct legacy_root_info legacy;
        if (history_legacy_decode(s->directory.buf,&legacy)) {
            if (s->legacy_copies && (legacy.version!=s->legacy.version ||
                memcmp(legacy.identity_digest,s->legacy.identity_digest,32) ||
                (legacy.generation==s->legacy.generation && legacy.phase!=s->legacy.phase))) return PATCH_STATE;
            if (!s->legacy_copies || legacy.generation>s->legacy.generation) s->legacy=legacy;
            ++s->legacy_copies; continue;
        }
        struct mixed_root r;
        memcpy(&r,s->directory.buf,sizeof r);
        if (memcmp(r.magic,"SAPHIST2",8) || r.version!=4 || r.bytes!=sizeof r ||
            !valid_digest(&r,offsetof(struct mixed_root,digest),r.digest)) continue;
        if (!root_valid(&r)) return PATCH_STATE;
        if (valid) {
            const struct mixed_root *old=&s->root;
            if (memcmp(&old->id,&r.id,sizeof r.id) || memcmp(old->members,r.members,sizeof r.members))
                return PATCH_STATE;
            if (old->generation==r.generation) {
                if (memcmp(old,&r,sizeof r)) return PATCH_STATE;
                s->copies=2;
            } else {
                const struct mixed_root *newer=r.generation>old->generation ? &r : old;
                const struct mixed_root *older=newer==old ? &r : old;
                if (!adjacent(older,newer)) return PATCH_STATE;
                if (newer==&r) { s->root=r; s->newest=i; }
            }
        } else { s->root=r; s->newest=i; s->copies=1; }
        ++valid;
    }
    if (s->legacy_copies && valid) return PATCH_STATE;
    return s->occupied_roots && !valid && !s->legacy_copies ? PATCH_STATE : PATCH_OK;
}
static int publish(struct mixed_store *s) {
    struct mixed_root *r=&s->root;
    if (r->generation==UINT64_MAX) return PATCH_STATE;
    s->dir_page=0;
    ++r->generation;
    patch_digest(r,offsetof(struct mixed_root,digest),r->digest);
    unsigned first=s->newest^1u;
    for (unsigned i=0;i<2;++i) {
        unsigned slot=first^i;
        uint32_t at=slot ? ROOT_B : 0;
        memset(s->directory.buf,0,HISTORY_PAGE);
        memcpy(s->directory.buf,r,sizeof *r);
        s->uncertain=1;
        int e=page_write(s,at,s->directory.buf);
        if (e) return e;
        s->uncertain=0; s->copies=i+1; s->newest=slot;
        if (s->published) s->published(s);
    }
    return PATCH_OK;
}
static int append(struct mixed_store *s,struct mixed_stream *w,const void *data,unsigned n,
                  uint32_t flush_at) {
    const uint8_t *p=data;
    while (n) {
        unsigned at=w->pos%HISTORY_PAGE, take=HISTORY_PAGE-at;
        if (take>n) take=n;
        if (stopped(s)) return PATCH_CANCELLED;
        if (!at) memset(w->buf,0,HISTORY_PAGE);
        memcpy(w->buf+at,p,take);
        p+=take; w->pos+=take; n-=take;
        if (at+take==HISTORY_PAGE) {
            sha256_update(&w->hash,w->buf,HISTORY_PAGE);
            int e=page_write_batch(s,w->pos-HISTORY_PAGE,w->buf,flush_at && w->pos==flush_at ? 1u : 0u);
            if (e) return e;
        }
    }
    return PATCH_OK;
}
static int flush(struct mixed_store *s,struct mixed_stream *w,unsigned flush_jrn) {
    unsigned rem=w->pos%HISTORY_PAGE;
    if (!rem) return PATCH_OK;
    sha256_update(&w->hash,w->buf,rem);
    return page_write_batch(s,w->pos-1,w->buf,flush_jrn);
}

int mixed_plan(struct mixed_store *s,const struct patch_bundle *b,const struct patch_reader *file,
               const char *name,uint64_t sequence) {
    if (!b->count || !client_basename(name)) return PATCH_FORMAT;
    struct mixed_identity *m=&s->root.id; struct mixed_root *r=&s->root;
    memset(m,0,sizeof *m); memset(r,0,sizeof *r);
    m->members=b->count; m->format=b->version;
    memcpy(m->vendor,b->members[0].header.vendor,sizeof m->vendor);
    memcpy(m->model_name,b->members[0].header.model,sizeof m->model_name);
    m->model=patch_model_compat_id(m->model_name);
    m->firmware=b->members[0].header.firmware;
    unsigned len=0; do { m->name[len]=name[len]; } while(name[len++]);
    if (b->file_sha_valid) {
        memcpy(m->forward,b->file_sha,32);
    } else {
        int e=patch_hash(file,0,file->size,m->forward);
        if (e) return e;
    }
    sha256_ctx id; sha256_init(&id); sha256_update(&id,m->forward,32);
    sha256_update(&id,&sequence,sizeof sequence); uint8_t h[32]; sha256_final(&id,h);
    memcpy(m->transaction,h,16);
    uint64_t inverse=0;
    for (unsigned i=0;i<b->count;++i) {
        const struct patch_member *p=&b->members[i];
        const struct patch_region *region=p->region;
        struct mixed_manifest *d=&r->members[i];
        if (!region) return PATCH_TARGET;
        d->region=region->id; memcpy(d->stock,p->header.original,32); memcpy(d->result,p->header.result,32);
        d->units=p->touched_units;
        inverse+=p->literal_bytes+p->inverse_extents*sizeof(struct mixed_extent);
        m->units+=d->units;
    }
    if (inverse>UINT32_MAX) return PATCH_SPACE;
    m->inverse_bytes=(uint32_t)inverse;
    if (!capacity(m)) return PATCH_SPACE;
    memcpy(r->magic,"SAPHIST2",8); r->version=4; r->bytes=sizeof *r;
    r->last=r->inflight=HISTORY_NONE; r->phase=HIST_INTENT;
    s->copies=s->newest=0;
    invalidate_cache(s);
    return PATCH_OK;
}

static int member_rec_fetch(const struct patch_member *p,struct patch_record recs[64],
                            uint32_t *base,unsigned *len,uint32_t idx,const struct patch_record **out) {
    if (idx>=p->header.count) { *out=NULL; return PATCH_OK; }
    if (!*len || idx<*base || idx>=*base+*len) {
        uint32_t take=p->header.count-idx;
        if (take>64u) take=64u;
        if (p->file.read(p->file.context,p->header.table+(uint64_t)idx*sizeof(struct patch_record),
                         recs,take*(unsigned)sizeof(struct patch_record)))
            return PATCH_IO;
        *base=idx; *len=take;
    }
    *out=&recs[idx-*base];
    return PATCH_OK;
}

int mixed_stage(struct mixed_store *s,const struct patch_bundle *b,uint8_t *unit) {
    if (stopped(s)) return PATCH_CANCELLED;
    invalidate_cache(s);
    int e=publish(s);
    if (e || stopped(s)) return e ? e : PATCH_CANCELLED;
    uint32_t start=inverse_start(&s->root.id);
    uint32_t dir_end=DIR_START+s->root.id.units*(uint32_t)sizeof(struct mixed_entry);
    uint32_t inv_end=start+s->root.id.inverse_bytes;
    uint32_t dir_flush_at=(dir_end%HISTORY_PAGE==0 && inv_end%HISTORY_PAGE==0) ? dir_end : 0u;
    s->directory.pos=DIR_START; s->inverse.pos=start;
    sha256_init(&s->directory.hash); sha256_init(&s->inverse.hash);
    struct patch_record recs[64];
    uint8_t litbuf[1024];
    for (unsigned i=0;i<b->count;++i) {
        const struct patch_member *p=&b->members[i];
        if (!p->header.count) continue;
        const struct patch_region *r=p->region;
        unsigned scanned=0, blen=0;
        uint32_t bbase=0, idx=0;
        const struct patch_record *cur=NULL;
        if ((e=member_rec_fetch(p,recs,&bbase,&blen,idx,&cur))) return e;
        uint64_t pos=cur ? cur->offset : 0;
        while (cur) {
            struct mixed_entry d={0};
            d.region=r->id; d.unit=(uint32_t)pos/r->unit; d.first_record=idx;
            uint64_t lo=(uint64_t)d.unit*r->unit, hi=lo+r->unit;
            if (d.unit<scanned) return PATCH_ORDER;
            if (stopped(s)) return PATCH_CANCELLED;
            if (s->io.read_unit(r,d.unit,unit,&d.mapping)) return PATCH_IO;
            patch_digest(unit,r->unit,d.stock);
            d.offset=s->inverse.pos-start;
            while (cur && pos<hi) {
                /* Fast path: batch consecutive whole-unit records whose literals fit in litbuf. */
                if (pos==cur->offset && cur->offset+cur->length<=hi && cur->length<=sizeof litbuf) {
                    uint32_t start_idx=idx;
                    uint64_t lit_start=cur->data;
                    unsigned span=0, count=0;
                    while (idx+count<bbase+blen) {
                        const struct patch_record *q=&recs[(idx+count)-bbase];
                        if (q->offset+q->length>hi || q->data!=lit_start+span ||
                            q->length>sizeof litbuf-span) break;
                        span+=q->length;
                        ++count;
                    }
                    for (unsigned k=0;k<count;++k) {
                        const struct patch_record *q=&recs[(start_idx+k)-bbase];
                        unsigned at=(unsigned)(q->offset-lo);
                        struct mixed_extent x={at,q->length};
                        if ((e=append(s,&s->inverse,&x,sizeof x,0u)) ||
                            (e=append(s,&s->inverse,unit+at,q->length,0u))) return e;
                    }
                    if (p->file.read(p->file.context,lit_start,litbuf,span)) return PATCH_IO;
                    unsigned loff=0;
                    for (unsigned k=0;k<count;++k) {
                        const struct patch_record *q=&recs[(start_idx+k)-bbase];
                        memcpy(unit+(unsigned)(q->offset-lo),litbuf+loff,q->length);
                        loff+=q->length;
                    }
                    idx+=count;
                    d.end_record=idx;
                    if ((e=member_rec_fetch(p,recs,&bbase,&blen,idx,&cur))) return e;
                    pos=cur ? cur->offset : 0;
                    continue;
                }
                uint64_t rec_end=cur->offset+cur->length;
                unsigned at=(unsigned)(pos-lo), n=(unsigned)((rec_end<hi ? rec_end : hi)-pos);
                struct mixed_extent x={at,n};
                if ((e=append(s,&s->inverse,&x,sizeof x,0u)) || (e=append(s,&s->inverse,unit+at,n,0u))) return e;
                if (p->file.read(p->file.context,cur->data+pos-cur->offset,unit+at,n)) return PATCH_IO;
                d.end_record=idx+1u;
                pos+=n;
                if (pos==rec_end) {
                    ++idx;
                    if ((e=member_rec_fetch(p,recs,&bbase,&blen,idx,&cur))) return e;
                    pos=cur ? cur->offset : 0;
                }
            }
            d.bytes=s->inverse.pos-start-d.offset;
            patch_digest(unit,r->unit,d.result);
            scanned=d.unit+1;
            if ((e=append(s,&s->directory,&d,sizeof d,dir_flush_at))) return e;
        }
    }
    if (s->directory.pos!=dir_end || s->inverse.pos!=inv_end) return PATCH_FORMAT;
    unsigned inv_rem=s->inverse.pos%HISTORY_PAGE;
    if ((e=flush(s,&s->directory,inv_rem ? 0u : 1u)) || (e=flush(s,&s->inverse,1u)))
        return e;
    invalidate_cache(s);
    uint8_t parts[2][32];
    sha256_final(&s->directory.hash,parts[0]); sha256_final(&s->inverse.hash,parts[1]);
    patch_digest(parts,sizeof parts,s->root.archive);
    if ((e=mixed_verify_archive(s))) return e;
    if (stopped(s)) return PATCH_CANCELLED;
    s->root.phase=HIST_PREPARED;
    return publish(s);
}
int mixed_entry_at(struct mixed_store *s,unsigned index,struct mixed_entry *d) {
    if (index>=s->root.id.units) return PATCH_STATE;
    int e=read_cached(s,DIR_START+index*sizeof *d,d,sizeof *d,s->directory.buf,&s->dir_page);
    if (e) return e;
    unsigned i=0;
    for (;i<s->root.id.members;++i) {
        if (index<s->root.members[i].units) break;
        index-=s->root.members[i].units;
    }
    const struct patch_region *r=patch_find_region(d->region,s->root.id.firmware);
    return i<s->root.id.members && d->region==s->root.members[i].region && r &&
        d->unit<=(r->length-1)/r->unit && d->mapping<=1 && (r->id==PATCH_NISI || d->mapping) &&
        d->offset<=s->root.id.inverse_bytes && d->bytes<=s->root.id.inverse_bytes-d->offset ?
        PATCH_OK : PATCH_STATE;
}
static int scratch_write(struct mixed_store *s,const uint8_t *unit,unsigned bytes) {
    for (unsigned off=0;off<bytes;off+=HISTORY_PAGE) {
        if (stopped(s)) return PATCH_CANCELLED;
        int e=page_write_batch(s,SCRATCH+off,unit+off,off+HISTORY_PAGE>=bytes ? 1u : 0u);
        if (e) return e;
    }
    return PATCH_OK;
}
int mixed_scratch_read(struct mixed_store *s,uint8_t *unit,unsigned bytes) {
    for (unsigned off=0;off<bytes;off+=HISTORY_PAGE) {
        if (stopped(s)) return PATCH_CANCELLED;
        unsigned mapped;
        if (page_read(s,SCRATCH+off,unit+off,&mapped) || !mapped) return PATCH_IO;
    }
    return PATCH_OK;
}
static int arm(struct mixed_store *s,unsigned index,uint8_t *unit,unsigned bytes,const uint8_t stock[32]) {
    int e=scratch_write(s,unit,bytes);
    if (e || (e=mixed_scratch_read(s,unit,bytes)) ||
        !valid_digest(unit,bytes,stock)) return e ? e : PATCH_VERIFY;
    struct mixed_entry d;
    if ((e=mixed_entry_at(s,index,&d))) return e;
    s->root.pending_tag.region=d.region; s->root.pending_tag.unit=d.unit;
    memcpy(s->root.scratch,stock,32); s->root.inflight=index;
    return publish(s);
}
int mixed_arm_nohash(struct mixed_store *s,unsigned index,const uint8_t *unit,
                     unsigned bytes,const uint8_t stock[32]) {
    /* Phase 2 crash-safety arm without interleaved unit-level SHA-256 or readback. */
    int e=scratch_write(s,unit,bytes);
    if (e) return e;
    struct mixed_entry d;
    if ((e=mixed_entry_at(s,index,&d))) return e;
    s->root.pending_tag.region=d.region; s->root.pending_tag.unit=d.unit;
    memcpy(s->root.scratch,stock,32); s->root.inflight=index;
    return publish(s);
}
int mixed_commit_unit(struct mixed_store *s,unsigned index,uint32_t region,
                      uint32_t unit_num,int clear_inflight) {
    s->root.last_tag.region=region;
    s->root.last_tag.unit=unit_num;
    s->root.last=index;
    if (clear_inflight) s->root.inflight=HISTORY_NONE;
    if (s->root.done<s->root.id.units) ++s->root.done;
    return publish(s);
}
int mixed_overlay_forward(const struct patch_member *m,const struct mixed_entry *d,uint8_t *unit) {
    uint64_t lo=(uint64_t)d->unit*m->region->unit, hi=lo+m->region->unit;
    if (d->end_record>m->header.count || d->first_record>=d->end_record) return PATCH_FORMAT;
    struct patch_record recs[64];
    uint8_t litbuf[1024];
    for (uint32_t i=d->first_record;i<d->end_record;) {
        uint32_t batch=d->end_record-i;
        if (batch>64u) batch=64u;
        if (m->file.read(m->file.context,m->header.table+(uint64_t)i*sizeof(struct patch_record),
                         recs,batch*(unsigned)sizeof(struct patch_record))) return PATCH_IO;
        for (uint32_t k=0;k<batch;) {
            const struct patch_record *rec=&recs[k];
            uint64_t a=rec->offset>lo ? rec->offset : lo, end=rec->offset+rec->length;
            uint64_t z=end<hi ? end : hi;
            if (rec->region!=d->region || a>=z || z>hi) return PATCH_IO;
            unsigned len=(unsigned)(z-a);
            if (a==rec->offset && z==end && len<=sizeof litbuf) {
                uint64_t lit_start=rec->data;
                unsigned span=len, cnt=1u;
                while (k+cnt<batch) {
                    const struct patch_record *q=&recs[k+cnt];
                    if (q->region!=d->region || q->offset<lo || q->offset+q->length>hi ||
                        q->data!=lit_start+span || q->length>sizeof litbuf-span) break;
                    span+=q->length;
                    ++cnt;
                }
                if (m->file.read(m->file.context,lit_start,litbuf,span)) return PATCH_IO;
                unsigned loff=0;
                for (unsigned u=0;u<cnt;++u) {
                    const struct patch_record *q=&recs[k+u];
                    memcpy(unit+(unsigned)(q->offset-lo),litbuf+loff,q->length);
                    loff+=q->length;
                }
                k+=cnt;
            } else {
                if (m->file.read(m->file.context,rec->data+a-rec->offset,unit+(unsigned)(a-lo),len))
                    return PATCH_IO;
                ++k;
            }
        }
        i+=batch;
    }
    return PATCH_OK;
}
int mixed_overlay_inverse(struct mixed_store *s,const struct mixed_entry *d,uint8_t *unit,unsigned size) {
    uint32_t pos=inverse_start(&s->root.id)+d->offset, end=pos+d->bytes, last=0;
    while (pos<end) {
        uint32_t pg=pos/HISTORY_PAGE, at=pos%HISTORY_PAGE;
        if (s->inv_page!=pg+1u) {
            if (stopped(s)) return PATCH_CANCELLED;
            unsigned mapped=0;
            if (page_read(s,pg*HISTORY_PAGE,s->inverse.buf,&mapped) || !mapped) {
                s->inv_page=0;
                return PATCH_IO;
            }
            s->inv_page=pg+1u;
        }
        if (at+sizeof(struct mixed_extent)<=HISTORY_PAGE) {
            uint64_t win=icache_window_open();
            int err=PATCH_OK;
            while (pos<end && pos/HISTORY_PAGE==pg) {
                at=pos%HISTORY_PAGE;
                if (end-pos<sizeof(struct mixed_extent)) { err=PATCH_FORMAT; break; }
                if (at+sizeof(struct mixed_extent)>HISTORY_PAGE) break;
                struct mixed_extent x;
                memcpy(&x,s->inverse.buf+at,sizeof x);
                if (!x.length || x.offset<last || x.offset>size || x.length>size-x.offset ||
                    x.length>end-(pos+sizeof x)) { err=PATCH_FORMAT; break; }
                if (at+sizeof x+x.length>HISTORY_PAGE) break;
                memcpy(unit+x.offset,s->inverse.buf+at+sizeof x,x.length);
                pos+=(uint32_t)sizeof x+x.length;
                last=x.offset+x.length;
            }
            icache_window_close(win);
            if (err) return err;
            if (pos>=end || pos/HISTORY_PAGE!=pg) continue;
        }
        struct mixed_extent x;
        if (end-pos<sizeof x) return PATCH_FORMAT;
        int e=read_cached(s,pos,&x,sizeof x,s->inverse.buf,&s->inv_page); if (e) return e;
        pos+=sizeof x;
        if (!x.length || x.offset<last || x.offset>size || x.length>size-x.offset || x.length>end-pos)
            return PATCH_FORMAT;
        if ((e=read_cached(s,pos,unit+x.offset,x.length,s->inverse.buf,&s->inv_page))) return e;
        pos+=x.length; last=x.offset+x.length;
    }
    return PATCH_OK;
}
/* Phase 1 grouped pre-write validation for revert: single SHA-256 of the live
 * target unit vs expected stock (already=1) or patched state (already=0); only
 * a genuinely torn inflight unit (neither stock nor patched) checks SCRATCH
 * (already=2). No inverse overlay during precheck. */
int mixed_check_restore_unit(struct mixed_store *s,unsigned index,const struct mixed_entry *d,
                             const struct patch_region *r,uint8_t *unit,unsigned mapped,unsigned *already) {
    uint8_t actual[32];
    patch_digest(unit,r->unit,actual);
    *already=mapped==d->mapping && !memcmp(actual,d->stock,32);
    if (*already) return PATCH_OK;
    if (mapped && !memcmp(actual,d->result,32)) return PATCH_OK;
    if (s->root.inflight==index) {
        int e;
        if (memcmp(s->root.scratch,d->stock,32)) return PATCH_STATE;
        if ((e=mixed_scratch_read(s,unit,r->unit))) return e;
        if (!valid_digest(unit,r->unit,d->stock)) return PATCH_VERIFY;
        *already=2u;
        return PATCH_OK;
    }
    return PATCH_STATE;
}
static int original_unit(struct mixed_store *s,unsigned index,const struct mixed_entry *d,
                         const struct patch_region *r,uint8_t *unit,unsigned *already) {
    unsigned mapped;
    if (s->io.read_unit(r,d->unit,unit,&mapped)) return PATCH_IO;
    uint8_t actual[32];
    patch_digest(unit,r->unit,actual);
    *already=mapped==d->mapping && !memcmp(actual,d->stock,32);
    if (*already) return PATCH_OK;
    int e;
    if (mapped && !memcmp(actual,d->result,32)) {
        if ((e=mixed_overlay_inverse(s,d,unit,r->unit))) return e;
    } else if (s->root.inflight==index) {
        if (memcmp(s->root.scratch,d->stock,32)) return PATCH_STATE;
        if ((e=mixed_scratch_read(s,unit,r->unit))) return e;
    } else {
        return PATCH_STATE;
    }
    return valid_digest(unit,r->unit,d->stock) ? PATCH_OK : PATCH_VERIFY;
}
/* Check every touched unit's prospective restore before beginning mutation.
 * Untouched units are never scanned; archive and per-unit digests govern. */
int mixed_restore_check(struct mixed_store *s,uint8_t *unit) {
    if (s->root.phase==HIST_INTENT || s->root.phase==HIST_CLEANUP) return PATCH_OK;
    int e=mixed_verify_archive(s);
    if (e) return e;
    for (unsigned index=0;index<s->root.id.units;++index) {
        if (stopped(s)) return PATCH_CANCELLED;
        struct mixed_entry d;
        if ((e=mixed_entry_at(s,index,&d))) return e;
        const struct patch_region *r=patch_find_region(d.region,s->root.id.firmware);
        if (!r) return PATCH_TARGET;
        unsigned already;
        if ((e=original_unit(s,index,&d,r,unit,&already))) return e;
    }
    return PATCH_OK;
}
static int restore_one(struct mixed_store *s,unsigned index,uint8_t *unit) {
    struct mixed_entry d;
    int e=mixed_entry_at(s,index,&d);
    if (e) return e;
    const struct patch_region *r=patch_find_region(d.region,s->root.id.firmware);
    unsigned already,mapped;
    if ((e=original_unit(s,index,&d,r,unit,&already)) || already) return e;
    if (s->root.inflight!=index && (e=arm(s,index,unit,r->unit,d.stock))) return e;
    if (stopped(s)) return PATCH_CANCELLED;
    if (s->io.write_unit(r,d.unit,unit,d.mapping) || s->io.read_unit(r,d.unit,unit,&mapped) ||
        mapped!=d.mapping || !valid_digest(unit,r->unit,d.stock)) return PATCH_VERIFY;
    return PATCH_OK;
}
int mixed_apply_step(struct mixed_store *s,const struct patch_bundle *b,uint8_t *unit) {
    if (stopped(s)) return PATCH_CANCELLED;
    if (s->copies!=2 || s->root.phase!=HIST_PREPARED || s->root.inflight!=HISTORY_NONE) return PATCH_STATE;
    unsigned index=s->root.done;
    int e;
    if (index==s->root.id.units) {
        s->root.phase=HIST_ACTIVE; s->root.applied_generation=s->root.generation+1;
        return publish(s);
    }
    struct mixed_entry d;
    if ((e=mixed_entry_at(s,index,&d))) return e;
    const struct patch_member *m=NULL;
    for (unsigned i=0;i<b->count;++i) if (b->members[i].header.region==d.region) m=&b->members[i];
    if (!m) return PATCH_TARGET;
    unsigned mapped, bytes=m->region->unit;
    if (s->io.read_unit(m->region,d.unit,unit,&mapped) || mapped!=d.mapping ||
        !valid_digest(unit,bytes,d.stock)) return PATCH_PREIMAGE;
    if ((e=arm(s,index,unit,bytes,d.stock)) || (e=mixed_overlay_forward(m,&d,unit))) return e;
    if (stopped(s)) return PATCH_CANCELLED;
    if (!valid_digest(unit,bytes,d.result)) return PATCH_LITERAL;
    if (s->io.write_unit(m->region,d.unit,unit,1) || s->io.read_unit(m->region,d.unit,unit,&mapped) ||
        !mapped || !valid_digest(unit,bytes,d.result)) return PATCH_VERIFY;
    s->root.last_tag=s->root.pending_tag;
    s->root.inflight=HISTORY_NONE; s->root.last=index; ++s->root.done;
    return publish(s);
}
int mixed_restore_enter_reverting(struct mixed_store *s) {
    int e;
    if (!s->copies) return PATCH_STATE;
    if (s->copies==1 && (e=publish(s))) return e;
    if (s->root.phase==HIST_CLEANUP) return PATCH_OK;
    if (s->root.phase==HIST_INTENT) {
        s->root.phase=HIST_CLEANUP; s->root.revert=1;
        return publish(s);
    }
    if (s->root.phase==HIST_REVERTING) {
        if (s->root.inflight==HISTORY_NONE) return PATCH_OK;
        s->root.inflight=HISTORY_NONE;
        return publish(s);
    }
    s->root.revert=1; s->root.phase=HIST_REVERTING;
    s->root.last=s->root.inflight=HISTORY_NONE; s->root.done=0;
    return publish(s);
}
int mixed_finalize_apply(struct mixed_store *s) {
    if (s->copies!=2 || s->root.phase!=HIST_PREPARED) return PATCH_STATE;
    struct mixed_entry d;
    int e=mixed_entry_at(s,s->root.id.units-1u,&d);
    if (e) return e;
    s->root.done=s->root.id.units;
    s->root.last=s->root.id.units-1u;
    s->root.last_tag.region=d.region;
    s->root.last_tag.unit=d.unit;
    s->root.inflight=HISTORY_NONE;
    s->root.phase=HIST_ACTIVE;
    s->root.applied_generation=s->root.generation+1u;
    return publish(s);
}
int mixed_finalize_revert(struct mixed_store *s) {
    if (s->root.phase==HIST_CLEANUP) return PATCH_OK;
    if (s->root.phase!=HIST_REVERTING) return PATCH_STATE;
    struct mixed_entry d;
    int e=mixed_entry_at(s,s->root.id.units-1u,&d);
    if (e) return e;
    s->root.done=s->root.id.units;
    s->root.last=s->root.id.units-1u;
    s->root.last_tag.region=d.region;
    s->root.last_tag.unit=d.unit;
    s->root.inflight=HISTORY_NONE;
    s->root.phase=HIST_CLEANUP;
    return publish(s);
}
int mixed_restore_begin(struct mixed_store *s,uint8_t *unit) {
    int e;
    if (!s->copies) return PATCH_STATE;
    if (s->copies==1 && (e=publish(s))) return e;
    if (s->root.phase==HIST_CLEANUP) return PATCH_OK;
    if (s->root.phase==HIST_INTENT) {
        s->root.phase=HIST_CLEANUP; s->root.revert=1;
        return publish(s);
    }
    if ((e=mixed_verify_archive(s))) return e;
    if (s->root.phase==HIST_REVERTING) return PATCH_OK;
    /* Resolve the applying unit before another ordinal can reuse scratch. */
    if (s->root.inflight!=HISTORY_NONE && (e=restore_one(s,s->root.inflight,unit))) return e;
    s->root.revert=1; s->root.phase=HIST_REVERTING;
    s->root.last=s->root.inflight=HISTORY_NONE; s->root.done=0;
    return publish(s);
}
int mixed_restore_step(struct mixed_store *s,uint8_t *unit) {
    unsigned index=s->root.done; int e;
    if (s->root.phase!=HIST_REVERTING) return PATCH_STATE;
    if (index==s->root.id.units) {
        s->root.phase=HIST_CLEANUP;
    } else {
        if ((e=restore_one(s,index,unit))) return e;
        struct mixed_entry d;
        if ((e=mixed_entry_at(s,index,&d))) return e;
        s->root.last_tag.region=d.region; s->root.last_tag.unit=d.unit;
        s->root.last=index; s->root.inflight=HISTORY_NONE; ++s->root.done;
    }
    return publish(s);
}
int mixed_cleanup(struct mixed_store *s) {
    if (s->root.phase!=HIST_CLEANUP) return PATCH_STATE;
    invalidate_cache(s);
    /* The private range may contain unrelated mappings after a replacement
     * firmware. Never erase an entry outside this transaction's allocation. */
    unsigned data_end=inverse_start(&s->root.id)+s->root.id.inverse_bytes;
    unsigned largest=0;
    for (unsigned i=0;i<s->root.id.members;++i) {
        const struct patch_region *r=patch_find_region(s->root.members[i].region,s->root.id.firmware);
        if (r && s->root.members[i].units && largest<r->unit) largest=r->unit;
    }
    /* Count only the declared allocations against the verified private census.
     * A foreign mapping must be detected before the first discard. */
    uint32_t total=s->io.mapped_count();
    if (total==UINT32_MAX) return stopped(s) ? PATCH_CANCELLED : PATCH_IO;
    unsigned owned=0, did_defer=0;
    uint32_t last_nonroot=UINT32_MAX;
    const unsigned starts[]={0,SCRATCH,ROOT_B};
    const unsigned ends[]={data_end,SCRATCH+largest,ROOT_B+HISTORY_PAGE};
    for (unsigned pass=0;pass<2;++pass) {
        for (unsigned i=0;i<3;++i) {
            for (unsigned at=starts[i];at<ends[i];at+=HISTORY_PAGE) {
                if (pass && (at==0 || at==ROOT_B)) continue;
                if (stopped(s)) {
                    if (did_defer) (void)s->io.store.remount(s->io.store.context);
                    return PATCH_CANCELLED;
                }
                unsigned mapped;
                if (page_read(s,at,NULL,&mapped)) {
                    if (did_defer) (void)s->io.store.remount(s->io.store.context);
                    return PATCH_IO;
                }
                if (!pass) {
                    owned+=mapped;
                    if (mapped && at!=0 && at!=ROOT_B) last_nonroot=at;
                } else if (mapped) {
                    unsigned flush_jrn=(at==last_nonroot) ? 1u : 0u;
                    if (page_write_batch(s,at,NULL,flush_jrn)) {
                        if (did_defer) (void)s->io.store.remount(s->io.store.context);
                        return PATCH_IO;
                    }
                    did_defer=!flush_jrn;
                }
            }
        }
        if (!pass && total!=owned) return PATCH_STATE;
    }
    if (stopped(s)) return PATCH_CANCELLED;
    for (unsigned i=0;i<2;++i) {
        unsigned at=i ? 0 : ROOT_B;
        s->uncertain=1;
        if (page_write(s,at,NULL)) return PATCH_IO;
        s->uncertain=0; s->copies=1-i;
        if (s->published) s->published(s);
    }
    return PATCH_OK;
}
