/* Two allocation starting points in one linked list. The large-object
 * boundary stays fixed, even when both adjacent blocks are free. */
#include <stdint.h>
#include <stddef.h>
#include "pool_layout.h"
extern uint8_t returned_special;
extern void (*pool_error)(unsigned reason,unsigned detail);

void *pool_reserve(unsigned bytes, unsigned owner) {
    if (!bytes || !owner) return NULL;
    unsigned size=(bytes+3u)&0xfffcu;
    Block *start=size<=52 ? pool.first : pool.large;
    for (Block *b=start; b!=pool.end; b=b->next) {
        if (b->owner || b->capacity<size) continue;
        unsigned remaining=b->capacity-size;
        if (remaining>sizeof(Block)) {
            Block *tail=(Block *)(b->payload+size);
            tail->next=b->next;
            tail->capacity=remaining-sizeof(Block);
            tail->owner=0;
            b->next=tail;
            b->capacity=size;
            available_bytes-=sizeof(Block);
        }
        b->owner=owner;
        /* The firmware charges the rounded request even for a short tail. */
        available_bytes-=size;
        return b->payload;
    }
    if (pool_error) pool_error(1,(size<<16)|owner);
    return NULL;
}
static inline void join(Block *b, Block *other) {
    b->capacity+=sizeof(Block)+other->capacity;
    b->next=other->next;
    available_bytes+=sizeof(Block);
}
void pool_release(void *address) {
    uintptr_t p=(uintptr_t)address;
    if (!p) return;
    Block *prev=NULL;
    for (Block *b=pool.first; (uintptr_t)b<(uintptr_t)pool.end; prev=b,b=b->next) {
        if (p<(uintptr_t)b || p>(uintptr_t)b->next) continue;
        if (p<(uintptr_t)b->payload) return;
        if (b->owner==0x8001) ++returned_special;
        b->owner=0;
        available_bytes+=b->capacity;
        if (b!=pool.first && b!=pool.large && !prev->owner) {
            join(prev,b);
            b=prev;
        }
        if (b->next!=pool.end && b->next!=pool.large && !b->next->owner)
            join(b,b->next);
        return;
    }
}
