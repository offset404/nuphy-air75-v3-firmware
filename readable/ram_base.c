/* Resident byte primitives. Their null and empty-span semantics are part
 * of the radio library ABI, including the unusual equality-on-null. */
#include <stdint.h>
#include <stddef.h>
#include "channel_record.h"

extern void *pool_reserve(unsigned size,unsigned owner);
extern void service_tasks(void);
extern unsigned storage_command(unsigned op,unsigned address,void *data,unsigned length);

void copy_bytes(void *dest,const void *source,unsigned n)
{
    Byte *out=dest;
    const Byte *in=source;
    if (out && in) while (n--) *out++=*in++;
}

static __attribute__((noinline)) void apply_copy_words(uint32_t *dest,const uint32_t *source,unsigned words)
{
    if (dest && source) while (words--) *dest++=*source++;
}
void copy_words(uint32_t *dest,const uint32_t *source,unsigned words)
{
    apply_copy_words(dest,source,words);
}

void low_fill(void *dest,unsigned value,unsigned n)
{
    Byte *p=dest;
    if (p) while (n--) *p++=value;
}

unsigned gap_attribute_length(const void *text)
{
    const Byte *s=text;
    unsigned len=0;
    while (s[len]) ++len;
    return len;
}

void *clone_bytes(const void *source,unsigned size)
{
    /* Lengths passed by the stack fit its 16-bit allocation interface. */
    void *result=pool_reserve((uint16_t)size,79);
    if (result) copy_bytes(result,source,size);
    return result;
}

int equal_bytes(const void *left,const void *right,unsigned n)
{
    const Byte *a=left,*b=right;
    if (a && b) for (unsigned i=0;i<n;i++) if (a[i]!=b[i]) return 0;
    return 1;
}

void reverse_sequence(void *dest,const void *source,unsigned n)
{
    Byte *out=dest;
    const Byte *in=source;
    while (n) *out++=in[--n];
}

unsigned ble_all_equal(const void *data,unsigned value,unsigned n)
{
    const Byte *p=data;
    if (!p || !n) return 0;
    do {
        if (*p++!=value) return 0;
    } while (--n);
    return 1;
}

/* Cycle-counted loops retained in SRAM. Both loops require a real NOP. */
void delay_boot(void)
{
    unsigned cycles=15000;
    do { __asm__ volatile("nop"); } while (--cycles);
}

void rtc_delay(unsigned units)
{
    unsigned cycles=units*15;
    do { __asm__ volatile("nop"); } while (--cycles);
}

void high_delay(unsigned units)
{
    for (uint16_t i=0;i!=units;++i) delay_boot();
}

extern uint32_t tick_origin;
static __attribute__((noinline)) unsigned apply_stable_counter(void)
{
    volatile const uint32_t *counter=(volatile const uint32_t *)0x40001038;
    uint32_t a,b;
    do {
        a=*counter;
        b=*counter;
    } while (a!=b);
    return b;
}
unsigned stable_counter(void)
{
    return apply_stable_counter();
}

unsigned ticks(void)
{
    /* Milliseconds, rounded to nearest. For every uint32_t delta the stock
     * double expression delta * (1000/32768) + .5 is exact in binary. */
    uint32_t delta=stable_counter()-tick_origin;
    return ((uint64_t)delta*125+2048)>>12;
}

uint16_t ticks16(void)
{
    return ticks();
}

uint16_t elapsed16(uint16_t start)
{
    return ticks16()-start;
}

unsigned elapsed_ticks(unsigned start)
{
    return ticks()-start;
}

static __attribute__((noinline)) void apply_reset_time(void)
{
    tick_origin=stable_counter();
}
void reset_time(void)
{
    apply_reset_time();
}

void process_events(void)
{
    service_tasks();
}

enum { CHANNEL_PAGE=0x500, ERASE=9, PROGRAM=10, READ=11 };
unsigned cfg_load_record(void *record)
{
    return storage_command(READ,CHANNEL_PAGE,record,sizeof(ChannelRecord));
}

void update_record(void *data)
{
    ChannelRecord previous;
    /* The factory call sequence compares on a successful read, then
     * erases and programs even if the old contents were identical. */
    if (!cfg_load_record(&previous)) (void)equal_bytes(&previous,data,sizeof previous);
    storage_command(ERASE,CHANNEL_PAGE,NULL,sizeof previous);
    storage_command(PROGRAM,CHANNEL_PAGE,data,sizeof previous);
}

int link_valid(void)
{
    return radio_record.flags!=0 && radio_record.flags!=0xff;
}

int test_link(unsigned slot)
{
    unsigned mask=radio_record.linked;
    return slot<3 && mask!=0xff && (mask & (1u<<slot));
}

static __attribute__((noinline)) int apply_selected_link_bit(void)
{
    return test_link(radio_channel);
}
int selected_link_bit(void)
{
    return apply_selected_link_bit();
}

void refresh_record(void)
{
    cfg_load_record(&radio_record);
}

int link_for_slot(unsigned slot)
{
    return slot==3 ? link_valid() : test_link(slot);
}
