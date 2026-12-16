/* C library services linked at the high end of flash. This heap grows
 * from the end of BSS, independently of the Bluetooth packet pool. */
#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint32_t initial[3];
    uint16_t increment, unused;
    uint64_t state;
} RandomState;
typedef struct {
    unsigned error;
    uint8_t reserved[52];
    RandomState *random;
} Context;
typedef struct Chunk {
    uint32_t size;
    struct Chunk *next; /* used only while free */
} Chunk;
_Static_assert(sizeof(RandomState)==24 && offsetof(RandomState,state)==16 &&
               offsetof(Context,random)==56 && sizeof(Chunk)==8,"libc ABI");
extern Context *local_context;
extern Chunk *free_chunks;
extern uintptr_t heap_origin, heap_cursor;
extern unsigned heap_error;
enum { NO_MEMORY=12, MIN_CHUNK=12 };
#define FAILED ((uintptr_t)UINT32_MAX)

/* Both lock hooks in the single-threaded runtime point at an immediate
 * return. No lock state or synchronization side effects exist in this build. */
void heap_lock(Context *ctx) { (void)ctx; }
void heap_unlock(Context *ctx) { (void)ctx; }

uintptr_t adjust_break(unsigned delta)
{
    uintptr_t previous=heap_cursor;
    uintptr_t end=previous+delta;
    if (end<0x20006fd4 || end>0x20007c00) return FAILED;
    heap_cursor=end;
    return previous;
}

uintptr_t extend_heap(Context *ctx,unsigned delta)
{
    heap_error=0;
    uintptr_t base=adjust_break(delta);
    if (base==FAILED && heap_error) ctx->error=heap_error;
    return base;
}

static inline uintptr_t align4(uintptr_t n) { return (n+3u)&~3u; }

/* First fit. Split from the high end only when a full free chunk fits.
 * A negative word in front of an aligned payload points back to its size. */
static __attribute__((noinline)) Chunk *grow(Context *ctx,unsigned n)
{
    if (!heap_origin) heap_origin=extend_heap(ctx,0);
    uintptr_t raw=extend_heap(ctx,n);
    if (raw==FAILED) return NULL;
    uintptr_t base=align4(raw);
    if (base!=raw && extend_heap(ctx,base-raw)==FAILED) return NULL;
    Chunk *p=(Chunk *)base;
    p->size=n;
    return p;
}

void *allocate_in(Context *ctx,unsigned request)
{
    unsigned needed=align4(request)+8;
    if (needed<MIN_CHUNK) needed=MIN_CHUNK;
    if (needed<request || needed>INT32_MAX) {
        ctx->error=NO_MEMORY;
        return NULL;
    }
    heap_lock(ctx);
    Chunk **link=&free_chunks;
    while (*link && (*link)->size<needed) link=&(*link)->next;
    Chunk *p=*link;
    if (!p) p=grow(ctx,needed);
    else if (p->size-needed>=MIN_CHUNK) {
        p->size-=needed;
        p=(Chunk *)((uintptr_t)p+p->size);
        p->size=needed;
    } else *link=p->next;
    if (!p) ctx->error=NO_MEMORY;
    heap_unlock(ctx);
    if (!p) return NULL;
    uintptr_t first=(uintptr_t)p+4;
    uintptr_t aligned=(first+7u)&~7u;
    if (aligned!=first) ((uint32_t *)aligned)[-1]=first-aligned;
    return (void *)aligned;
}

unsigned free_in(Context *ctx,void *data)
{
    if (!data) return (uintptr_t)ctx;
    int32_t *prefix=(int32_t *)data-1;
    Chunk *p=(Chunk *)((uintptr_t)prefix+(*prefix<0 ? *prefix : 0));
    heap_lock(ctx);
    Chunk *prev=NULL,*next=free_chunks;
    while (next && (uintptr_t)next<=(uintptr_t)p) {
        prev=next;
        next=next->next;
    }
    if (prev && (uintptr_t)prev+prev->size>(uintptr_t)p) {
        ctx->error=NO_MEMORY;
    } else {
        if (prev && (uintptr_t)prev+prev->size==(uintptr_t)p) {
            prev->size+=p->size;
            p=prev;
        } else if (prev) prev->next=p;
        else free_chunks=p;
        if (next && (uintptr_t)p+p->size==(uintptr_t)next) {
            p->size+=next->size;
            next=next->next;
        }
        p->next=next;
    }
    heap_unlock(ctx);
    /* The ABI happens to preserve the context pointer in a0. The lighting
     * configuration handler propagates it through the public adapter. */
    return (uintptr_t)ctx;
}

/* Original public adapters occupy ten bytes each. Keep the context lookup
 * out of line so the compiler can place it without moving either entry. */
static __attribute__((noinline)) void *local_alloc(unsigned n)
{
    return allocate_in(local_context,n);
}
static __attribute__((noinline)) unsigned local_free(void *p)
{
    return free_in(local_context,p);
}
void *cfg_allocate(unsigned n) { return local_alloc(n); }
unsigned cfg_release(void *p) { return local_free(p); }

static RandomState *random_storage(void)
{
    Context *ctx=local_context;
    if (!ctx->random) {
        RandomState *s=cfg_allocate(sizeof *s);
        ctx->random=s;
        /* Startup assumes sufficient memory for this persistent record. */
        s->initial[0]=0xabcd330e;
        s->initial[1]=0xe66d1234;
        s->initial[2]=0x5deec;
        s->increment=11;
        s->state=1;
    }
    return ctx->random;
}

void radio_seed(unsigned seed)
{
    random_storage()->state=seed;
}

unsigned rand31(void)
{
    RandomState *s=random_storage();
    s->state=s->state*UINT64_C(6364136223846793005)+1;
    return (unsigned)(s->state>>32)&0x7fffffffu;
}

/* The unrolled forward path uses nine aligned words per group. Keep the
 * ninth load after the first store, as observed on the original CPU. */
static __attribute__((noinline)) void copy_group(uint32_t *out,const uint32_t *in)
{
    uint32_t a=in[0], b=in[1], c=in[2], e=in[3];
    uint32_t f=in[4], g=in[5], h=in[6], j=in[7];
    out[0]=a;
    uint32_t tail=in[8];
    out[1]=b; out[2]=c; out[3]=e;
    out[4]=f; out[5]=g; out[6]=h; out[7]=j; out[8]=tail;
}
void *cfg_pixel_copy(void *dest,const void *source,unsigned n)
{
    uint8_t *d=dest;
    const uint8_t *s=source;
    if ((((uintptr_t)d^(uintptr_t)s)&3)==0 && n>=4) {
        while ((uintptr_t)d&3) { *d++=*s++; --n; }
        uint32_t *out=(uint32_t *)d;
        const uint32_t *in=(const uint32_t *)s;
        while (n>=36) {
            copy_group(out,in);
            out+=9; in+=9; n-=36;
        }
        while (n>=4) { *out++=*in++; n-=4; }
        d=(uint8_t *)out;
        s=(const uint8_t *)in;
    }
    while (n--) *d++=*s++;
    return dest;
}

void *move_region(void *dest,const void *source,unsigned n)
{
    uint8_t *d=dest;
    const uint8_t *s=source;
    if ((uintptr_t)s<(uintptr_t)d && (uintptr_t)d<(uintptr_t)s+n) {
        while (n) { --n; d[n]=s[n]; }
    } else {
        for (unsigned i=0;i<n;++i) d[i]=s[i];
    }
    return dest;
}
