/* Bond metadata and item removal. The six records for each peer are
 * consecutive. Its per-characteristic subscriptions live in a second area. */
#include "bond.h"

extern unsigned read_stack_item(unsigned,unsigned,void *);
extern unsigned write_stack_item(unsigned,unsigned,const void *);
extern void commit_stack_page(unsigned);
extern unsigned release_task_message(void *),cancel_task_timer(unsigned,unsigned);
extern unsigned ble_all_equal(const void *,unsigned,unsigned);
extern void low_fill(void *,unsigned,unsigned);

void bond_invert24(void *area)
{
    BondSubscription *entry=area;
    for (unsigned i=0;i<16;++i) {
        entry[i].handle=~entry[i].handle;
        entry[i].value=~entry[i].value;
    }
}
unsigned bond_slot_flags(unsigned slot)
{
    BondRecord record;
    if (read_stack_item((0x20+6*slot)&255,sizeof record,&record)) return 0;
    return (uint8_t)record.flags;
}
unsigned bond_count(void)
{
    unsigned n=0;
    for (unsigned i=0;i<bonds.capacity;++i)
        if (!ble_all_equal(bonds.records[i].address,255,6)) ++n;
    return n;
}
void bond_reset_selection(void)
{
    if (bonds.pending) {
        release_task_message(bonds.pending);
        bonds.pending=NULL;
    }
    bonds.selected=bonds.capacity;
}
unsigned bond_remove_slot(unsigned slot)
{
    if (bonds.selected==slot) {
        cancel_task_timer(bonds.task,1);
        cancel_task_timer(bonds.task,2);
        bond_reset_selection();
    }
    unsigned first=(0x20+6*slot)&255;
    BondRecord record;
    if (read_stack_item(first,sizeof record,&record) ||
        ble_all_equal(record.address,255,6)) return 0;
    static const uint8_t sizes[]={16,28,28,16,16,4};
    uint8_t blank[64];
    low_fill(blank,255,sizeof blank);
    unsigned errors=0;
    for (unsigned part=0;part<sizeof sizes;++part)
        errors|=write_stack_item((first+part)&255,sizes[part],blank);
    errors|=write_stack_item((0x70+slot)&255,sizeof blank,blank);
    commit_stack_page(bond_settings.commit);
    return (uint8_t)errors;
}
