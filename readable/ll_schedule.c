/* Connection-event timing and post-event housekeeping. An interval counts
 * 1.25 ms units. A supervision timeout counts 10 ms units. A pending
 * instant is a 16-bit event serial number, independent of the radio clock. */
#include "ll_controller.h"

extern uint8_t guard_ticks,ll_schedule_disabled;
extern SchedulerHook controller_service,central_service;
extern unsigned change_delay(unsigned,unsigned),cancel_work(unsigned);
extern unsigned ll_post_event(unsigned,unsigned,unsigned);
extern unsigned ll_recalculate_time(Connection *);
extern void ll_initial_offset(Connection *),ll_timeout_events(Connection *);
extern void ll_avoid_overlap(Connection *),ll_align_intervals(Connection *);
extern void ble_start_update_timer(Connection *,unsigned),ble_start_control_timer(Connection *,unsigned);
extern void ll_payload_capacity(Connection *);
extern unsigned clock_drift_divisor(unsigned,unsigned),radio_power_code(int);
extern void hop_channel(Connection *),event_channel(Connection *),radio_operation(unsigned);

enum {
    TICKS_PER_INTERVAL=800, INTERVAL_US=1250, SECOND_US=1000000,
    UPDATE_INTERVAL=1, UPDATE_MAP=2, UPDATE_PHY=16, UPDATE_ISO=32,
    LINK_ACTIVE=2, INTERVAL_APPLIED=32,
    CONTROL_RESPONSE=0x80, HCI_STATUS=0x81, INSTANT_PASSED=0x28,
    PING_ENABLED=0x40, PING_PENDING=0x400, REQUEST_POWER=1u<<20,
    LENGTH_EXCHANGE=0x800, CLASSIFY=1u<<23
};

_Static_assert(offsetof(Connection,frequency_error)==0x32 && offsetof(Connection,minimum_enabled)==0x135 &&
               offsetof(Connection,loss_duration)==0x170 && offsetof(Connection,loss_countdown)==0x172,
               "controller timing");

static unsigned difference(unsigned end,unsigned start)
{
    return (end<start ? end+radio_period : end)-start;
}

static unsigned add_delay(unsigned base,uint64_t ticks)
{
    uint64_t end=base+ticks;
    if (end>=radio_period) end-=radio_period;
    return end;
}

static unsigned advance_ticks(const Connection *c)
{
    return (c->advance_us*(unsigned)link_tick_hz+SECOND_US-1u)/SECOND_US;
}

static unsigned rounded_ticks(unsigned intervals)
{
    return (intervals*link_tick_hz+400u)/TICKS_PER_INTERVAL;
}

static int distance_to(uint16_t instant,const Connection *c)
{
    return (int16_t)(instant-c->event_counter);
}

static void apply_interval(Connection *c)
{
    c->previous_latency=c->current_latency;
    c->current_timeout=c->timeout;
    c->window_size=c->window;
    c->window_offset=c->offset;
    c->current_latency=c->latency;
    change_delay(c->data_timer,c->timeout*16u-2);
    c->missed=0;
    if (c->role==CENTRAL) {
        c->next_event=add_ticks(c->next_event,rounded_ticks(c->window_offset)+20);
        c->interval=c->new_interval;
        if (c->update) ll_initial_offset(c);
    } else {
        if (c->channel_flags&8) {
            unsigned remaining=c->next_classification-(unsigned)c->event_counter;
            int32_t scaled=(int32_t)(remaining*c->interval);
            int delay=c->new_interval ? scaled/c->new_interval : -1;
            c->next_classification=c->event_counter+delay;
        }
        if (c->window_offset)
            c->next_event=add_ticks(c->next_event,rounded_ticks(c->window_offset));
        c->interval=c->new_interval;
    }
    unsigned scaled=c->interval*(unsigned)link_tick_hz;
    c->fractional_us=0;
    c->period_ticks=scaled/TICKS_PER_INTERVAL;
    c->remainder_us=link_tick_hz ? scaled%TICKS_PER_INTERVAL*INTERVAL_US/link_tick_hz : UINT16_MAX;
    c->fraction_event=c->event_counter;
    c->radio_flags|=INTERVAL_APPLIED;
    c->flags&=~UPDATE_INTERVAL;
}

static unsigned phy_index(unsigned mask)
{
    if (mask&2) return 1;
    return mask&4 ? 2 : 0;
}

static void apply_phy(Connection *c)
{
    c->flags&=~UPDATE_PHY;
    if (c->next_tx) c->tx_phy=phy_index(c->next_tx);
    if (c->next_rx) c->rx_phy=phy_index(c->next_rx);
    ll_recalculate_time(c);
    if (c->limits_changed) c->events|=0x100;
    c->error=0;
    c->events|=0x200;
}

unsigned ll_advance_event(Connection *c)
{
    if (!c->features) return 1;
    c->missed++;
    c->phase=0;
    if (!(c->radio_flags&LINK_ACTIVE)) {
        if (c->event_counter<6) return 0;
        c->error=ble_run_command(c,0x3e);
        return 2;
    }
    if (c->radio_flags&INTERVAL_APPLIED) {
        c->radio_flags&=~INTERVAL_APPLIED;
        c->error=0;
        c->events|=4;
        if (c->role==PERIPHERAL) {
            c->margin_us=receive_margin(c);
            c->listen_us=c->margin_us*2+c->window_size*INTERVAL_US;
        }
    }
    if (c->flags&UPDATE_INTERVAL) {
        if (distance_to(c->update_event,c)<0) goto expired;
        if (c->update_event==c->event_counter) apply_interval(c);
    }
    if (c->flags&UPDATE_MAP) {
        if (distance_to(c->instant,c)<0) goto expired;
        if (c->instant==c->event_counter) {
            c->channel_map[0]=c->channel_map[1]=0;
            copy_bytes(c->channel_map,c->map,5);
            c->enabled_count=ble_channel_count((const uint8_t *)c->channel_map);
            c->flags&=~UPDATE_MAP;
        }
    }
    if (c->flags&UPDATE_PHY) {
        if (distance_to(c->phy_instant,c)<0) goto expired;
        if (c->phy_instant==c->event_counter) apply_phy(c);
    }
    if (c->flags&UPDATE_ISO) {
        const IsoTable *table=ble_host.iso_table;
        unsigned instant=table->entries[table->current].instant;
        if (distance_to(instant,c)>=0 && c->phy_instant==instant) c->flags&=~UPDATE_ISO;
    }
    if ((c->reject&PING_ENABLED) && c->deadline==c->event_counter) {
        if (c->state==PING_REQUEST) c->state=IDLE;
        c->requests|=PING_PENDING;
    }
    return 0;
expired:
    c->error=ble_run_command(c,INSTANT_PASSED);
    return INSTANT_PASSED;
}

static void finish_update(Connection *c)
{
    if (c->reject&PING_ENABLED) {
        c->requests|=PING_PENDING;
        ll_timeout_events(c);
    }
    if (c->role==PERIPHERAL) {
        c->margin_us=receive_margin(c);
        c->listen_us=c->margin_us*2;
        c->align_update=c->error ? 0x40 : 0x80;
    } else c->align_update=0x40;
    if (!c->pending_update) c->reject|=1;
    if (!c->unchanged) ll_post_event(c->handle,CONTROL_RESPONSE,3);
    if (c->role==PERIPHERAL) c->unchanged=0;
    c->pending_update=0;
    c->update=0;
}

static bool expand_length(unsigned phy,unsigned current,unsigned requested)
{
    return current!=requested && requested>(phy==2 ? 2704u : 328u);
}

static void finish_features(Connection *c)
{
    if (c->role==CENTRAL && (c->negotiated[1]&0x80)) c->requests|=0x400000;
    if (!(c->negotiated[0]&0x20)) c->requests&=~LENGTH_EXCHANGE;
    else if (c->role==CENTRAL &&
             (expand_length(c->rx_phy,c->effective.rx_time,c->local.rx_time) ||
              expand_length(c->tx_phy,c->effective.tx_time,c->local.tx_time)))
        c->requests|=LENGTH_EXCHANGE;
    ll_post_event(c->handle,CONTROL_RESPONSE,4);
    c->reject|=1;
}

static bool take_event(Connection *c,unsigned event)
{
    if (!(c->events&event)) return false;
    c->events&=~event;
    return true;
}

/* Keep handler order: a posted command may itself set a later flag. */
static void deliver_events(Connection *c)
{
    if (take_event(c,2)) ll_post_event(c->handle,CONTROL_RESPONSE,6);
    if (take_event(c,4)) finish_update(c);
    if (take_event(c,8)) {
        ll_post_event(c->handle,CONTROL_RESPONSE,5);
        c->reject|=4;
    }
    if (take_event(c,16)) {
        unsigned event=c->refresh_key ? 0x30 : 8;
        c->refresh_key=0;
        ll_post_event(c->handle,HCI_STATUS,event);
        if (c->encrypted && (c->negotiated[0]&16))
            ble_start_update_timer(c,(uint16_t)(c->response_timeout<<4));
        c->reject|=1;
    }
    if (take_event(c,0x40)) {
        if (c->version>8 && c->role==CENTRAL) c->requests|=16;
        ll_post_event(c->handle,HCI_STATUS,12);
    }
    if (take_event(c,0x20)) finish_features(c);
    if (take_event(c,0x100)) {
        c->limits_changed=0;
        ll_post_event(c->handle,CONTROL_RESPONSE,7);
        c->reject|=1;
    }
    if (take_event(c,0x80)) ll_post_event(c->handle,HCI_STATUS,0x57);
    if (take_event(c,0x200)) {
        c->request_phy=0;
        c->power=c->levels[c->tx_phy];
        c->drive=radio_power_code(c->power);
        ll_payload_capacity(c);
        ll_post_event(c->handle,CONTROL_RESPONSE,12);
        c->reject|=1;
    }
    c->events&=~0x2000u;
    if (c->events&0x8000) {
        c->drift_divisor=clock_drift_divisor(ble_host.clock_accuracy,c->sca);
        c->margin_us=receive_margin(c);
        c->reject|=1;
        c->events&=~0x8000u;
    }
    if (c->events&1) {
        c->reject|=1;
        c->error=ble_run_command(c,c->reason);
    }
}

static void request_power(Connection *c,int step)
{
    c->requests|=REQUEST_POWER;
    c->recent_delta=step;
}

static void monitor_signal(Connection *c)
{
    int change=c->signal-c->last_signal;
    if (c->last_signal && (change>6 || change < -6)) {
        request_power(c,change>0 ? -5 : 5);
        c->last_signal=c->signal;
    }
    if (!(c->path_flags&2)) return;
    if (c->signal<c->reference) request_power(c,4);
    if (c->signal>c->high_signal) request_power(c,-4);
    if (c->remote_level!=127) {
        int loss=(int8_t)(c->remote_level-c->signal);
        unsigned zone=0;
        if (loss<c->low_loss-c->low_hysteresis && !(c->path_flags&16)) zone=16;
        else if (loss>c->high_loss+c->high_hysteresis && !(c->path_flags&64)) zone=64;
        else if (loss>=c->low_loss+c->low_hysteresis &&
                 loss<=c->high_loss-c->high_hysteresis && !(c->path_flags&32)) zone=32;
        if (zone) {
            c->path_flags=(c->path_flags&0x8f)|zone;
            c->loss_countdown=c->loss_duration+1;
        }
    }
    if (c->loss_countdown && !--c->loss_countdown)
        ll_post_event(c->handle,CONTROL_RESPONSE,0x20);
}

static void restrict_map(Connection *c)
{
    if ((c->requests&2) || c->state==0x15 || (c->flags&UPDATE_MAP)) return;
    uint32_t map[2]={0};
    for (unsigned i=0;i<37;i++) {
        unsigned status=(c->classification[i/4]>>((i%4)*2))&3;
        if (status!=3) map[i/32]|=1u<<(i%32);
    }
    map[0]&=c->channel_map[0];
    map[1]&=c->channel_map[1];
    if (ble_channel_count((const uint8_t *)map)<=c->minimum_enabled) {
        map[0]=UINT32_MAX;
        map[1]=1;
        radio_scan_channels((int8_t)(c->signal-10),(uint8_t *)map);
    }
    if (map[0]!=c->channel_map[0] || map[1]!=c->channel_map[1]) {
        copy_bytes(c->map,map,5);
        c->requests|=2;
    }
}

static void assess_channels(Connection *c)
{
    if (c->channel_flags&16) {
        c->channel_flags&=~16;
        restrict_map(c);
    }
    if ((c->channel_flags&9)==9 && c->event_counter>=c->next_classification &&
        (int16_t)(c->event_counter-c->next_classification)>=0) {
        c->channel_flags&=~8;
        unsigned periods=c->interval ? c->report_spacing*160u/c->interval : UINT32_MAX;
        c->next_classification=c->event_counter+periods+1u;
        c->requests|=CLASSIFY;
    }
}

static void adjust_timers(Connection *c)
{
    if (c->reject&4) {
        ble_start_control_timer(c,64000);
        c->reject&=~4;
    }
    if (c->reject&1) {
        if (c->control_timer!=DETACHED) {
            cancel_work(c->control_timer);
            c->control_timer=DETACHED;
        }
        c->reject&=~1;
    }
    if (c->reject&2) {
        change_delay(c->data_timer,c->current_timeout*16u-2);
        c->reject&=~2;
    }
    if (c->reject&8) {
        ble_start_control_timer(c,(uint16_t)(c->current_timeout*16u-2));
        c->reject&=~8;
    }
    if (c->reject&16) {
        c->reject&=~0x70;
        cancel_work(c->update_timer);
        c->update_timer=DETACHED;
    }
    if (c->reject&32) {
        c->reject&=~32;
        change_delay(c->update_timer,c->response_timeout*16u);
    }
}

void ll_complete_event(Connection *c)
{
    if (c->events) deliver_events(c);
    monitor_signal(c);
    if (c->features) {
        if (c->rx_head && !c->rx_queued && !ll_post_event(c->handle,CONTROL_RESPONSE,0))
            c->rx_queued=1;
        if (c->completed_packets && !c->completion_queued &&
            !ll_post_event(c->handle,HCI_STATUS,0x13))
            c->completion_queued=1;
    }
    assess_channels(c);
    adjust_timers(c);
    if (c->align_update&0xc0) {
        if (c->role==PERIPHERAL) ll_avoid_overlap(c);
        else ll_align_intervals(c);
    }
    link_statistics(c);
}

/* Enter an event that has already elapsed. CSA #1 advances every hop,
 * whereas CSA #2 derives the channel from the event number on demand. */
static bool skip_event(Connection *c,unsigned *tick)
{
    c->event_counter++;
    if (!c->selection_algorithm) hop_channel(c);
    if (ll_advance_event(c)) return false;
    c->next_event=add_ticks(c->next_event,c->period_ticks);
    c->skipped++;
    *tick=difference(c->next_event,advance_ticks(c));
    return true;
}

static bool timed_out(Connection *c,unsigned reference)
{
    unsigned elapsed=difference(link_clock(),reference);
    if (elapsed<=rounded_ticks(c->current_timeout*8u)) return false;
    c->error=ble_run_command(c,8);
    if (pool_error) pool_error(5,2);
    return true;
}

static unsigned earliest_wake(Connection *c)
{
    if (c->role!=PERIPHERAL) return c->next_event;
    unsigned tick=c->next_event,extra=0;
    if (c->missed<c->current_latency && c->state==IDLE && !c->tx &&
        !c->requests && c->radio_flags==7) {
        extra=c->current_latency-c->missed;
        unsigned us=extra*c->interval*INTERVAL_US;
        c->advance_us=drift(c,us)+ll_clock_delay;
        tick=add_delay(tick,u64_quotient((uint64_t)us*link_tick_hz,SECOND_US));
    }
    return difference(tick,advance_ticks(c)+extra);
}

/* -1 removes this link from consideration, zero means ready now,
 * otherwise return the forward distance to the selected tick. */
int ll_choose_event(Connection *c,unsigned *tick)
{
    *tick=earliest_wake(c);
    int32_t delay=difference(*tick,link_clock());
    if (delay<0) {
        if (timed_out(c,*tick)) return -1;
        do {
            if (!skip_event(c,tick)) return -1;
            delay=difference(*tick,link_clock());
        } while (delay<0);
    }
    if ((unsigned)delay>guard_ticks) return delay;
    ble_host.scheduled=c;
    return 0;
}

static void schedule_next(Connection *c)
{
    c->round=0;
    c->anchor=difference(c->next_event,advance_ticks(c));
    c->next_event=add_ticks(c->next_event,c->period_ticks);
    if (!c->remainder_us) return;
    unsigned elapsed=c->event_counter-c->fraction_event;
    c->fraction_event=c->event_counter;
    c->fractional_us+=c->remainder_us*elapsed;
    unsigned ticks=c->fractional_us*(unsigned)link_tick_hz/SECOND_US;
    if (ticks) c->next_event=add_ticks(c->next_event,ticks);
}

static void arm_exchange(Connection *c,unsigned delay)
{
    unsigned hz=link_tick_hz;
    unsigned us=c->fractional_us+u64_quotient((uint64_t)delay*SECOND_US,hz);
    unsigned ticks=c->fractional_us*hz/SECOND_US;
    if (ticks) c->fractional_us-=u64_quotient((uint64_t)ticks*SECOND_US,hz);
    radio_operation(13);
    ble_host.scheduled=c;
    bool peripheral=c->role==PERIPHERAL;
    c->radio_state=peripheral ? 0xd0 : 0xc1;
    if (!ll_schedule_disabled) set_scheduler_hook(peripheral ? controller_service : central_service,0);
    radio_link.mode=5;
    unsigned enabled=radio_timer->interrupts;
    radio_timer->interrupts=enabled&~0x2000u;
    /* The stock RV32 sequence fences after masking the compare source. */
    __asm__ volatile("fence.i" ::: "memory");
    radio_timer->acknowledge=0x2000;
    radio_timer->timeout=us*2;
    radio_timer->interrupts=enabled;
}

void ll_start_scheduled(void)
{
    Connection *c=ble_host.scheduled;
    unsigned tick=difference(c->next_event,advance_ticks(c));
    if ((int32_t)difference(tick,link_clock())<0) {
        if (timed_out(c,c->anchor)) return;
        do {
            if (!skip_event(c,&tick)) return;
        } while ((int32_t)difference(tick,link_clock())<0);
    }
    c->skipped=0;
    c->event_counter++;
    if (c->selection_algorithm) event_channel(c);
    else hop_channel(c);
    if (ll_advance_event(c)) return;
    schedule_next(c);
    unsigned start=link_clock();
    while (link_clock()==start) {}
    unsigned delay=difference(c->anchor,link_clock());
    if (!delay || delay>advance_ticks(c)+guard_ticks) {
        ble_host.scheduled=NULL;
        if (!ll_schedule_disabled) post_task_bits(0,(uint16_t)(1u<<(c->task_bit&31)));
        return;
    }
    arm_exchange(c,delay);
}
