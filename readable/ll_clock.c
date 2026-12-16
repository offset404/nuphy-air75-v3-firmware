/* Connection event timing, sequence control and supervision. Time is stored
 * in 1.25 ms connection units, microseconds, or scheduler ticks as named. */
#include "link_connection.h"
#include "scheduler.h"
#include <stdbool.h>

extern uint8_t guard_ticks,ll_clock_delay,ll_schedule_disabled;
extern uint16_t link_tick_hz;
extern uint32_t radio_period,rx_inhibit,ll_current_deadline;
extern void (*ll_wake_hook)(unsigned);
extern unsigned random_range8(unsigned,unsigned);
extern unsigned clock_drift_divisor(unsigned,unsigned);
extern unsigned schedule_absolute(WorkHandler,unsigned,unsigned,uint8_t *,unsigned);
extern void ble_start_data_timer(Connection *,unsigned);
extern void ble_reset_lengths(Connection *),ll_payload_capacity(Connection *);
extern void ll_on_deadline(unsigned),radio_maintenance(void);
extern unsigned ll_post_event(unsigned,unsigned,unsigned);

enum { TICK_US=1250, SECOND_US=1000000, MODE_CODED=2, RX_SEQ=4, TX_SEQ=8 };

static uint16_t limit_time(unsigned local,unsigned peer,unsigned phy,unsigned features)
{
    unsigned time=local<peer ? local : peer;
    if (phy==MODE_CODED) return time<2704 ? 2704 : time;
    if (!(features&0x800) && time>2120) return 2120;
    return time;
}

unsigned ll_recalculate_time(Connection *c)
{
    unsigned tx=limit_time(c->local.tx_time,c->remote.rx_time,c->tx_phy,c->peer[0]);
    unsigned rx=limit_time(c->local.rx_time,c->remote.tx_time,c->rx_phy,c->peer[0]);
    if (c->effective.tx_time!=tx || c->effective.rx_time!=rx) c->limits_changed=1;
    c->effective.tx_time=tx;
    c->effective.rx_time=rx;
    ll_payload_capacity(c);
    return 0;
}

void ll_timeout_events(Connection *c)
{
    unsigned budget=c->response_timeout*5u;
    if (c->current_timeout<(budget>>3)) budget=(c->response_timeout-c->current_timeout)*8u;
    if (c->interval) budget/=c->interval;
    else budget=UINT32_MAX;
    c->timeout_events=budget;
}

void ll_parse_header(Connection *c)
{
    c->rx_header=c->packet[0]&3;
    c->rx_opcode=c->rx_header==3 ? c->packet[2] : 255;
    c->receiving=c->packet[0]&16;
    c->rx_length=c->packet[1];
}

void ll_reset_sequence(Connection *c) { c->tx_header&=~(RX_SEQ|TX_SEQ); }

unsigned ll_waiting_ack(Connection *c)
{
    if (((c->packet[0]<<1)^c->tx_header)&TX_SEQ) {
        c->tx_header^=TX_SEQ;
        return 0;
    }
    return 1;
}

unsigned ll_duplicate_packet(Connection *c)
{
    if (((c->packet[0]>>1)^c->tx_header)&RX_SEQ) return 1;
    c->tx_header^=RX_SEQ;
    return 0;
}

static inline void advance_counter(uint32_t counter[2])
{
    if (!++counter[0]) ++counter[1];
    if (counter[1]&0x80) {
        counter[0]=1;
        counter[1]=0;
    }
}

void ll_advance_rx(Connection *c)
{
    advance_counter(c->rx_counter);
    if (c->reject&0x40) {
        c->deadline=c->event_counter+c->timeout_events;
        c->requests&=~0x400u;
    }
}

void ll_advance_tx(Connection *c)
{
    advance_counter(c->tx_counter);
    if (c->reject&0x40) c->reject|=0x20;
}

unsigned ble_peripheral_count(void)
{
    unsigned n=0;
    for (Connection *c=ble_host.connections;c;c=c->next)
        if (c->role==PERIPHERAL) n++;
    return n;
}

static unsigned minimum_gap(const Connection *c)
{
    unsigned us=c->effective.rx_time+c->effective.tx_time+625;
    return u64_quotient((uint64_t)link_tick_hz*us,SECOND_US);
}

/* RV32 REMU by zero returns its dividend. Keep this behavior explicit when
 * an interval field is still uninitialized during link setup. */
static inline unsigned remainder(unsigned n,unsigned period) { return period ? n%period : n; }

void ble_prepare_update(Connection *c)
{
    c->offset=random_range8(0,4);
    if (ble_host.connection_count<2) return;
    unsigned gap=minimum_gap(c);
    unsigned interval=c->new_interval;
    unsigned start=c->next_event+(c->update_event-c->event_counter)*interval;
    for (unsigned i=1;i<interval-1;i+=2) {
        Connection *p=ble_host.connections;
        for (;p;p=p->next) {
            if (p==c || p->period_ticks!=interval) continue;
            if (remainder(start+i*40-p->next_event,interval)<gap) break;
        }
        if (!p) {
            c->offset=i;
            return;
        }
    }
}

void ll_initial_offset(Connection *c)
{
    if (ble_host.connection_count<2) return;
    unsigned gap=minimum_gap(c);
    for (unsigned i=1;i<c->window-1u;i++) {
        unsigned target=c->next_event+i*40;
        Connection *p=ble_host.connections;
        for (;p;p=p->next) {
            if (p==c || p->period_ticks!=c->period_ticks) continue;
            unsigned time=p->next_event;
            if ((target<time ? time-target : target-time)<gap) break;
        }
        if (!p) {
            c->offset=i;
            return;
        }
    }
}

static bool updating(void)
{
    for (Connection *p=ble_host.connections;p;p=p->next)
        if (p->update) return true;
    return false;
}

static void copy_interval(Connection *dst,const Connection *src)
{
    dst->interval_min=dst->interval_max=src->interval;
    dst->latency=src->current_latency;
    dst->timeout=src->current_timeout;
    ll_post_event(dst->handle,0x80,6);
}

void ll_align_intervals(Connection *c)
{
    if (ble_host.connection_count>=2) {
        if (updating()) return;
        for (Connection *p=ble_host.connections;p;p=p->next) {
            if (p==c || p->role!=CENTRAL || p->period_ticks==c->period_ticks) continue;
            if (c->align_update==0x80) {
                copy_interval(c,p);
                c->update=1;
                c->align_update&=0x7f;
            } else {
                copy_interval(p,c);
                p->update=2;
            }
            for (unsigned i=0;i<6;i++) p->offsets[i]=0xffff;
            return;
        }
    }
    c->align_update=0;
}

static void request_spacing(Connection *c,unsigned kind)
{
    unsigned low=c->interval>7 ? c->interval/2+3 : 6;
    c->interval_min=low;
    c->interval_max=low*4>3200 ? 3200 : low*4;
    c->latency=c->current_latency;
    c->timeout=c->current_timeout;
    c->update=kind;
    ll_post_event(c->handle,0x80,0x25);
}

void ll_avoid_overlap(Connection *c)
{
    if (ble_host.connection_count>1 && (c->negotiated[0]&2)) {
        if (updating()) return;
        unsigned guard=(c->effective.tx_bytes+34)/2+11;
        Connection *before=NULL,*after=NULL;
        unsigned left=guard,right=guard;
        for (Connection *p=ble_host.connections;p;p=p->next) {
            if (p==c) continue;
            if (p->next_event<c->next_event) {
                unsigned gap=c->next_event-p->next_event;
                if (gap>p->period_ticks) gap=remainder(gap,p->period_ticks);
                if (gap<left) { before=p; left=gap; }
            } else {
                unsigned gap=p->next_event-c->next_event;
                if (gap>c->period_ticks) gap=remainder(gap,c->period_ticks);
                if (gap<right) { after=p; right=gap; }
            }
        }
        if (before) {
            if (before->role==CENTRAL) {
                before->new_interval=before->interval;
                before->window=2;
                before->update_event=before->event_counter+(before->r60&~7u)+16;
                before->latency=before->current_latency;
                before->timeout=before->current_timeout;
                ble_prepare_update(before);
                before->requests|=1;
                before->pending_update=1;
                before->update=3;
            } else if (!remainder(c->interval,before->interval)) request_spacing(before,0x12);
            return;
        }
        if (after && !remainder(after->interval,c->interval) && (c->align_update&0x80))
            request_spacing(c,0x13);
    }
    c->align_update=0;
}

static __attribute__((noinline)) unsigned wake_tick(const Connection *c,unsigned guard)
{
    unsigned early=(c->advance_us*(unsigned)link_tick_hz+SECOND_US-1u)/SECOND_US+guard;
    unsigned tick=c->next_event;
    if (tick<early) tick+=radio_period;
    return tick-early;
}

void ll_schedule_wake(Connection *c)
{
    if (ll_schedule_disabled) return;
    ll_current_deadline=0;
    ble_host.scheduled=NULL;
    schedule_absolute(ll_on_deadline,(uintptr_t)c,wake_tick(c,guard_ticks),
                      &c->task_bit,c->period_ticks);
}

void ll_notify_wake(Connection *c)
{
    if (ll_wake_hook && ble_host.connection_count==1) {
        unsigned tick=wake_tick(c,0);
        unsigned now=link_clock();
        unsigned distance=tick-now;
        if (tick<now) distance=(now-tick)&0x80000000u ? distance+radio_period : 0;
        unsigned pad=guard_ticks/2;
        unsigned us=distance>pad ? u64_quotient((uint64_t)(distance-pad)*SECOND_US,link_tick_hz) : 0;
        ll_wake_hook(us);
    }
    c->radio_state=0xb0;
    if (!ll_schedule_disabled) post_task_bits(0,(uint16_t)(1u<<(c->task_bit&31)));
}

unsigned ble_channel_count(const uint8_t *map)
{
    unsigned n=0;
    for (unsigned i=0;i<37;i++) if (map[i/8]&(1u<<(i%8))) n++;
    return n;
}

void ll_count_channels(Connection *c)
{
    c->unmapped=0;
    c->enabled_count=ble_channel_count((const uint8_t *)c->channel_map);
}

static __attribute__((noinline)) void set_clock_margin(Connection *c)
{
    c->power_timer=ble_host.clock_accuracy;
    unsigned divisor=clock_drift_divisor(c->power_timer,c->sca);
    unsigned hz=link_tick_hz;
    unsigned scaled=hz*c->interval;
    c->drift_divisor=divisor;
    c->period_ticks=scaled/800;
    unsigned drift=divisor ? c->interval*TICK_US/divisor : UINT32_MAX;
    c->margin_us=ll_clock_delay+drift+380;
    c->remainder_us=hz ? scaled%800*TICK_US/hz : UINT16_MAX;
    unsigned us=(c->window_offset+1)*TICK_US-c->margin_us;
    uint64_t tick=u64_quotient((uint64_t)us*hz,SECOND_US)+c->anchor;
    if (tick>=radio_period) tick-=radio_period;
    c->next_event=tick;
    c->listen_us=c->margin_us*2+c->window_size*TICK_US;
}
void controller_update(unsigned argument)
{
    Connection *c=(Connection *)argument;
    set_clock_margin(c);
    ble_reset_lengths(c);
    ll_timeout_events(c);
    ble_start_data_timer(c,(uint16_t)(c->current_timeout*16-2));
    ll_count_channels(c);
    ble_host.preparing=c;
    if ((rx_inhibit&2) && pool_error) {
        pool_error(13,c->access_address);
        pool_error(14,c->r9c);
    }
    ble_host.pending_time=0;
    ble_host.pending_anchor=0;
    ll_schedule_wake(c);
}

void ll_update_margin(Connection *c)
{
    unsigned shift=c->missed;
    if (shift>2) shift=2;
    c->advance_us=c->margin_us<<shift;
    radio_maintenance();
}

extern unsigned change_deadline(unsigned,unsigned);
extern unsigned ll_short_guard;
extern int ll_choose_event(Connection *,unsigned *);
extern void ll_start_scheduled(void);

void ll_on_deadline(unsigned argument)
{
    Connection *c=(Connection *)argument;
    if (!c) return;
    unsigned tick;
    int result=ll_choose_event(c,&tick);
    if (result==0) {
        ll_start_scheduled();
    } else if (result!=-1) {
        unsigned guard=ll_short_guard ? guard_ticks/2 : guard_ticks;
        if (tick<guard) tick+=radio_period;
        change_deadline(c->task_bit,tick-guard);
    }
}

/* Bluetooth LE Channel Selection Algorithm #2. Permute reverses bits
 * within each byte, while the multiply-add operates across both bytes. */
static uint16_t permute(uint16_t n)
{
    n=((n&0x5555)<<1)|((n>>1)&0x5555);
    n=((n&0x3333)<<2)|((n>>2)&0x3333);
    return ((n&0x0f0f)<<4)|((n>>4)&0x0f0f);
}

void ll_periodic_channel(Advertiser *p)
{
    uint16_t id=p->access_address^(p->access_address>>16);
    uint16_t prn=p->periodic_event^id;
    for (unsigned round=0;round<3;round++)
        prn=17u*permute(prn)+id;
    prn^=id;
    unsigned channel=prn%37;
    if (!(p->map[channel/8]&(1u<<(channel%8)))) {
        unsigned index=(p->usable_channels*prn)>>16;
        for (unsigned i=0;i<37;i++) {
            if (!(p->map[i/8]&(1u<<(i%8)))) continue;
            if (!index--) {
                channel=i;
                break;
            }
        }
    }
    p->periodic_channel=channel;
}
