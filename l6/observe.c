/* Pre-instruction hooks are not execution. Commit a candidate only when
 * the next CPU PC is observed. PC writes/stops by fixtures cancel it. */
#include <stdint.h>
#include <stddef.h>
typedef struct { uint64_t step,fall,jump,skip,uncertain; uint32_t width,target; } Cell;
typedef struct { Cell *map; uint32_t pending, error; } Trace;
static inline Cell *slot(Trace *t,uint32_t pc) {
    if(pc>=0x13000 && pc<0x5b000) return t->map+((pc-0x13000)>>1);
    if(pc>=0x20000000 && pc<0x20008000) return t->map+0x24000+((pc-0x20000000)>>1);
    return NULL;
}
void successor(Trace *t,uint32_t pc) {
    if(t->pending) {
        Cell *c=slot(t,t->pending);
        if(!c || !c->width) t->error=t->pending;
        else {
            c->step++;
            if(c->target) {
                if(pc==c->target) c->jump++;
                else if(pc==t->pending+c->width) c->fall++;
                else t->error=t->pending;
            }
        }
        t->pending=0;
    }
}
void cancel(Trace *t) {
    if(t->pending) {
        Cell *c=slot(t,t->pending);
        if(c) c->skip++;
        t->pending=0;
    }
}
void incomplete(Trace *t) {
    if(t->pending) {
        Cell *c=slot(t,t->pending);
        if(c) c->uncertain++;
        t->pending=0;
    }
}
void sample(void *cpu,uint64_t pc,uint32_t size,Trace *t) {
    (void)cpu;(void)size;
    successor(t,pc);
    t->pending=pc;
}
