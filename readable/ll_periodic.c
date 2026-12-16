/* Periodic LE advertisements. Pack the extended header in wire order, then
 * continue large payloads over AUX_CHAIN_IND fragments using the radio ISR. */
#include "link_connection.h"
#include "scheduler.h"
#include <stdbool.h>
extern volatile Countdown *radio_timer;
extern volatile uint8_t radio_scan_timeout,radio_adv_timeout;
extern uint16_t link_tick_hz;
extern uint8_t guard_ticks;
extern uint32_t radio_period;
extern unsigned random_range8(unsigned,unsigned);
extern void radio_operation(unsigned),radio_idle(void);
extern void radio_set_preamble(unsigned,unsigned,unsigned,unsigned);
extern void radio_turnaround(unsigned,unsigned,unsigned);
extern void ble_adv_irq(void);
extern void ll_periodic_channel(Advertiser *);
extern unsigned ble_channel_count(const uint8_t *);
extern unsigned schedule_absolute(WorkHandler,unsigned,unsigned,uint8_t *,unsigned);

enum { STARTING=3, STREAMING=4, NEW_MAP=16, REPEAT_MAP=17, APPLY_MAP=18,
       AUX_PENDING=16, AUX_READY=32, CTE=4, ADI=8, AUX_POINTER=16, POWER=64 };
_Static_assert(offsetof(Advertiser,periodic_channel)==0x7e &&
               offsetof(Advertiser,drive)==0x68 && offsetof(BleHost,map)==0x106,
               "periodic advertisement ABI");

static void select_channel(unsigned channel)
{
    radio_timer->timeout=160;
    radio_modem->flags=(radio_modem->flags&~3u)|1;
    radio_modem->control&=~0x180u;
    radio_modem->control=(radio_modem->control&~0x180u)|0x100u;
    radio_bank->enables|=0x330000;
    radio_timer->mode=218;
    radio_bank->path_b&=~2u;
    radio_modem->control=(radio_modem->control&~127u)|(channel&127u);
}

static void configure_radio(const Advertiser *a)
{
    radio_timer->direction&=~1u;
    radio_modem->flags=(radio_modem->flags&0x81ffffffu)|((a->drive&63u)<<25);
    volatile uint8_t *unlock=(volatile uint8_t *)0x40001040;
    volatile uint16_t *control=(volatile uint16_t *)0x40001022;
    *unlock=0x57;
    *unlock=0xa8;
    if ((int8_t)a->drive<14) *control&=~16u;
    else *control|=16;
    radio_modem->address=a->access_address;
    radio_modem->code=a->crc;
}

static void announce_map(Advertiser *a,uint8_t *p)
{
    p[0]=8;
    p[1]=0x28;
    copy_bytes(p+2,ble_host.map,5);
    if (a->periodic_state==NEW_MAP) {
        a->map_instant=a->periodic_event+8;
        a->periodic_state=REPEAT_MAP;
    } else if (a->map_instant-a->periodic_event<3) {
        a->periodic_state=APPLY_MAP;
    }
    p[7]=a->map_instant;
    p[8]=a->map_instant>>8;
}

static void chain_pointer(Advertiser *a,uint8_t *p)
{
    unsigned phy=a->periodic_phy;
    unsigned airtime=phy==2 ? 17040 : phy==1 ? 1064 : 2120;
    unsigned units=(airtime+439)/30;
    radio_scan_timeout|=AUX_PENDING;
    radio_timer->acknowledge=0x1000;
    radio_timer->reserved54[3]=units*60;
    p[0]=a->periodic_channel;
    p[1]=units;
    p[2]=(units>>8)|(phy<<5);
}

static void fragment(Advertiser *a,bool first)
{
    uint8_t *frame=a->tx;
    frame[0]=a->pdu=7;
    frame[2]=1;
    frame[3]=0;
    if (first && (a->flags&0x200)) {
        frame[3]|=CTE;
        frame[4]=a->cte_length|(a->cte_type<<6);
        frame[2]++;
        radio_set_preamble(a->cte_type,a->cte_length,a->switch_length,0);
    }
    if (a->flags&0x400) {
        frame[3]|=ADI;
        uint8_t *p=frame+3+frame[2];
        p[0]=a->periodic_id;
        p[1]=((a->periodic_id>>8)&15)|(a->periodic_sid<<4);
        frame[2]+=2;
    }
    unsigned length=first ? a->periodic_length : a->remaining;
    const uint8_t *data=first ? a->periodic_data : a->continuation;
    if (length>(first ? 253u : 254u)-frame[2]) {
        frame[3]|=AUX_POINTER;
        chain_pointer(a,frame+3+frame[2]);
        frame[2]+=3;
    } else if (first) radio_scan_timeout&=~AUX_PENDING;
    if (first && (a->properties&64)) {
        frame[3]|=POWER;
        frame[3+frame[2]]=a->power;
        frame[2]++;
    }
    if (first && (a->periodic_state==NEW_MAP || a->periodic_state==REPEAT_MAP)) {
        announce_map(a,frame+3+frame[2]);
        frame[2]+=9;
    }
    if (length) {
        unsigned take=frame[3]&AUX_POINTER ? 254u-frame[2] : length;
        copy_bytes(frame+3+frame[2],data,take);
        if (frame[3]&AUX_POINTER) {
            a->continuation=data+take;
            a->remaining=length-take;
        } else if (!first) a->remaining=0;
        length=take;
    }
    frame[1]=a->tx_length=length+(frame[2]&63)+1;
    a->transmitting=0x97;
    if (first) {
        radio_timer->packet=(uintptr_t)frame;
        set_scheduler_hook(ble_adv_irq,0);
    } else radio_link.sent=0;
    radio_turnaround(0,a->periodic_phy,a->tx_length);
}

void ll_periodic_transmit(Advertiser *a)
{
    select_channel(a->periodic_channel);
    configure_radio(a);
    radio_link.sent=0;
    a->periodic_channel=random_range8(1,35);
    fragment(a,true);
    radio_idle();
    while (radio_scan_timeout&AUX_PENDING) {
        while (!(radio_scan_timeout&AUX_READY)) {}
        radio_scan_timeout&=~(AUX_PENDING|AUX_READY);
        select_channel(a->periodic_channel);
        fragment(a,false);
    }
}

static void wait_ready(void)
{
    while (!(radio_adv_timeout&2)) {}
    radio_adv_timeout&=~3u;
}
static unsigned next_tick(unsigned tick,unsigned delta)
{
    unsigned result=tick+delta;
    if (result<tick || result>=radio_period) result-=radio_period;
    return result;
}

void ll_periodic_tick(unsigned argument)
{
    Advertiser *a=(Advertiser *)argument;
    if (!a->periodic_state) return;
    if (a->periodic_state==APPLY_MAP && a->map_instant==a->periodic_event) {
        copy_bytes(a->map,ble_host.map,5);
        a->usable_channels=ble_channel_count(a->map);
        a->periodic_state=STREAMING;
    }
    ll_periodic_channel(a);
    radio_operation(2);
    bool send=true;
    if (a->periodic_state==STARTING) {
        a->periodic_state=STREAMING;
        a->flags|=8;
        wait_ready();
        a->periodic_anchor=link_clock();
        unsigned delta=(a->periodic_interval*(unsigned)link_tick_hz+400u)/800;
        unsigned tick=next_tick(a->periodic_anchor,delta);
        a->next_periodic=tick;
        if (tick<guard_ticks) tick+=radio_period;
        schedule_absolute(ll_periodic_tick,(uintptr_t)a,tick-guard_ticks,&a->periodic_timer,delta);
    } else {
        unsigned start=link_clock();
        while (start==link_clock()) {}
        unsigned now=link_clock(),target=a->next_periodic;
        if (target<now) target+=radio_period;
        unsigned delay=target-now,hz=link_tick_hz;
        if (!delay || delay>guard_ticks) send=false;
        else {
            radio_adv_timeout|=1;
            radio_timer->acknowledge=0x8000;
            radio_timer->reserved68[1]=u64_quotient((uint64_t)delay*1000000,hz)*2;
            wait_ready();
        }
        unsigned delta=(a->periodic_interval*hz+400u)/800;
        a->next_periodic=next_tick(a->next_periodic,delta);
    }
    if (send) ll_periodic_transmit(a);
    a->periodic_event++;
}

void ble_reschedule_adv(void)
{
    ble_host.periodic=ll_periodic_tick;
}
