/* The initial two-block layout is consumed by pool.c. The first 544
 * bytes of the supplied heap are reserved for the BLE runtime. */
#include "radio_abi.h"

#include "pool_layout.h"
extern RadioConfig ble_config;
extern uint32_t *ble_page_cache;
extern unsigned ble_page_cursor;
extern void *pool_reserve(unsigned bytes,unsigned owner);
extern void pool_release(void *address);
extern void low_fill(void *buffer,unsigned value,unsigned size);

unsigned ble_pool_free_capacity(void)
{
    unsigned total=0;
    for (Block *block=pool.first;block!=pool.end;block=block->next)
        if (!block->owner) total+=block->capacity;
    return total;
}

void ble_pool_begin(void)
{
    Byte *heap=ble_config.heap;
    unsigned size=ble_config.heap_size;
    unsigned small=size/8;
    if (small>512) small=512;
    Block *first=(Block *)(heap+544);
    Block *large=(Block *)(heap+544+small);
    Block *end=(Block *)(heap+size-sizeof(Block));
    pool.first=first;
    pool.end=end;
    pool.large=large;
    first->next=large;
    first->free_capacity=small-sizeof(Block);
    large->next=end;
    large->free_capacity=(Byte *)end-(Byte *)large-sizeof(Block);
    /* Both blocks are free. The terminal header has no payload. */
    available_bytes=size-544-3*sizeof(Block);
}

/* Each formatted page starts with its own address in little-endian form.
 * The ABI counts 32-bit words. Return zero only after a new format pass.
 * A matching header, missing callbacks and allocation failure all return 1. */
unsigned ble_setup_pages(void)
{
    RadioConfig *config=&ble_config;
    if (!config->page || !config->read || !config->write) return 1;
    uint32_t header;
    config->read(config->page,1,&header);
    if (header==config->page) return 1;
    unsigned bytes=config->page_size;
    uint32_t *buffer=pool_reserve(bytes,0x4e);
    ble_page_cache=buffer;
    if (!buffer) return 1;
    low_fill(buffer,255,bytes);
    for (unsigned i=0;i<config->page_count;i++) {
        unsigned address=config->page+i*bytes;
        buffer[0]=address;
        config->write(address,bytes/4,buffer);
    }
    pool_release(buffer);
    ble_page_cache=NULL;
    ble_page_cursor=0;
    return 0;
}
