/* Controller item store. With a zero base address, records live in one
 * in-memory list. Otherwise the cache holds one page at a time. Firmware
 * callers supply formatted, word-aligned pages and byte-sized item lengths. */
#include "radio_abi.h"

typedef struct {
    Byte marker, id;
    uint16_t next;
} Item;
_Static_assert(sizeof(Item)==4,"word-aligned item header");

enum { VALID=0x5a, RETIRED=0xff, NOT_FOUND=10, FIXED_TAIL=64,
       GENERAL_BUFFER=0x4e, PRIMARY_CACHE=0x4e01, PRIMARY_TEMP=0x4e02 };

extern RadioConfig ble_config;
extern uint32_t *ble_page_cache;
extern unsigned ble_page_cursor;
extern void *pool_reserve(unsigned bytes,unsigned owner);
extern void pool_release(void *);
extern void copy_bytes(void *,const void *,unsigned);

static Item *at(uint32_t *page,unsigned offset)
{
    return (Item *)(page+offset/sizeof(*page));
}

/* Four special records have assigned positions in the primary page.
 * Their next offsets are unused and must not be overwritten. */
static Item *fixed_item(uint32_t *page,unsigned id,unsigned size)
{
    unsigned back;
    switch (id) {
    case 2: if (size!=16) return NULL; back=64; break;
    case 3: if (size!=16) return NULL; back=44; break;
    case 4: if (size!=4) return NULL; back=24; break;
    case 16: if (size>8) return NULL; back=16; break;
    default: return NULL;
    }
    return at(page,ble_config.page_size-back);
}

static unsigned page_for(unsigned id)
{
    unsigned index = id<0x70 ? (id-0x20)/6 : id-0x70;
    return ble_config.page+index*ble_config.page_size;
}

static Item *find_item(uint32_t *page,unsigned id)
{
    for (Item *item=at(page,4); item->marker==VALID; item=at(page,item->next))
        if (item->id==id) return item;
    return NULL;
}

static uint32_t *page_for_read(unsigned id)
{
    RadioConfig *cfg=&ble_config;
    if (!cfg->page) return ble_page_cache;
    if (!cfg->read || id>0x7e) return NULL;
    unsigned address = id<0x20 ? cfg->page : page_for(id);
    if (ble_page_cache && ble_page_cursor==address) return ble_page_cache;
    unsigned owner = GENERAL_BUFFER;
    if (id<0x20) owner = ble_page_cache ? PRIMARY_TEMP : PRIMARY_CACHE;
    uint32_t *page = pool_reserve(cfg->page_size,owner);
    if (!page) return NULL;
    if (owner==PRIMARY_CACHE) ble_page_cache=page;
    cfg->read(address,cfg->page_size/4,page);
    if (owner==PRIMARY_CACHE) ble_page_cursor=cfg->page;
    return page;
}

unsigned read_stack_item(unsigned id,unsigned size,void *out)
{
    uint32_t *page=page_for_read(id);
    if (!page) return NOT_FOUND;
    Item *item;
    if (ble_config.page && id<0x20) {
        item=fixed_item(page,id,size);
        /* Preserve the early return here. The original checks the request
         * after obtaining the page and skips temporary-page cleanup on this path. */
        if (!item) return NOT_FOUND;
        if (item->marker!=VALID || item->id!=id) item=NULL;
    } else {
        item=find_item(page,id);
    }
    unsigned status=NOT_FOUND;
    if (item) {
        copy_bytes(out,item+1,size);
        status=0;
    }
    if (page!=ble_page_cache) pool_release(page);
    return status;
}

void commit_stack_page(unsigned commit)
{
    RadioConfig *cfg=&ble_config;
    if (commit!=1 || !cfg->page || !cfg->write || !ble_page_cache) return;
    cfg->write(ble_page_cursor,cfg->page_size/4,ble_page_cache);
    pool_release(ble_page_cache);
    ble_page_cache=NULL;
    ble_page_cursor=0;
}

/* The firmware compares the requested size with the full header-to-header
 * distance. On growth it retires the previous entry before checking space.
 * RAM permits an exact fit. Persistent pages reserve the last 64 bytes. */
static Item *reserve_item(unsigned id,unsigned size)
{
    uint32_t *page=ble_page_cache;
    unsigned offset=4;
    Item *item=at(page,offset);
    while (item->marker==VALID) {
        if (item->id==id) {
            if ((int)size<=(int)item->next-(int)offset) return item;
            item->id=RETIRED;
        }
        offset=item->next;
        item=at(page,offset);
    }
    unsigned end=offset+size+sizeof *item;
    unsigned bytes=ble_config.page_size;
    if (ble_config.page ? end >= bytes-FIXED_TAIL : end > bytes*ble_config.page_count)
        return NULL;
    item->next=offset+sizeof *item+((size+3)&0xfc);
    return item;
}

unsigned write_stack_item(unsigned id,unsigned size,const void *value)
{
    RadioConfig *cfg=&ble_config;
    if (cfg->page && (!cfg->write || !cfg->read || id>0x7e)) return NOT_FOUND;
    if (!ble_page_cache) {
        unsigned bytes=cfg->page_size;
        if (!cfg->page) bytes=(uint16_t)(bytes*cfg->page_count);
        ble_page_cache=pool_reserve(bytes,GENERAL_BUFFER);
        if (!ble_page_cache) return NOT_FOUND;
    }
    if (cfg->page) {
        unsigned address=id<0x20 ? cfg->page : page_for(id);
        if (ble_page_cursor!=address) {
            cfg->read(address,cfg->page_size/4,ble_page_cache);
            ble_page_cursor=address;
        }
    }
    Item *item=cfg->page && id<0x20 ? fixed_item(ble_page_cache,id,size)
                                   : reserve_item(id,size);
    if (!item) return NOT_FOUND;
    item->marker=VALID;
    item->id=id;
    copy_bytes(item+1,value,size);
    return 0;
}
