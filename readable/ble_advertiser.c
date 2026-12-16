/* Advertising set lifecycle and link supervision. Times used by the task
 * scheduler are in 1/1600 s units. Radio guard intervals use link ticks. */
#include "ble_host.h"
#include "radio_hw.h"
#include "scheduler.h"

extern uint8_t guard_ticks,radio_scan_task,radio_scan_timeout,ble_peripheral_limit;
extern uint16_t link_tick_hz;
extern uint32_t radio_period;
extern uint64_t u64_quotient(uint64_t,uint64_t);
extern unsigned register_event_task(TaskHandler);
extern unsigned schedule_once(WorkHandler,unsigned,unsigned,uint8_t *),cancel_work(unsigned);
extern unsigned set_task_events(unsigned,unsigned),clear_task_bits(unsigned,unsigned);
extern unsigned random_range8(unsigned,unsigned),next_random_word(void),ble_peripheral_count(void);
extern int equal_bytes(const void *,const void *,unsigned);
extern void copy_bytes(void *,const void *,unsigned);
extern Advertiser *ble_create_advertiser(unsigned);
extern unsigned ble_adv_events(unsigned,unsigned);
extern void ble_adv_init(unsigned),ble_adv_transmit(Advertiser *),ble_adv_release(Advertiser *);
extern Identity *ble_lookup_address(const uint8_t *),*ble_lookup_private(const uint8_t *);
extern void ble_use_identity(Identity *);
extern unsigned ble_open_connection(Advertiser *),ble_accept_request(Advertiser *);
extern int ble_request_threshold(unsigned);
extern void ble_make_scan_response(Advertiser *);
extern void radio_maintenance(void),radio_idle(void),radio_operation(unsigned);
extern void radio_transmit_window(unsigned,unsigned),radio_turnaround(unsigned,unsigned,unsigned);
extern void hci_event_connected(unsigned,uint16_t,uint8_t,uint8_t,const uint8_t *,
                                uint16_t,uint16_t,uint16_t,uint8_t);
extern void hci_event_enhanced_connected(unsigned,uint16_t,uint8_t,uint8_t,
             const uint8_t *,const uint8_t *,const uint8_t *,uint16_t,uint16_t,uint16_t,uint8_t);
extern void hci_event_advertising_end(uint8_t,uint8_t,uint16_t,uint8_t);
extern void ble_control_expired(unsigned),ble_data_expired(unsigned);
void ble_adv_timeout(unsigned argument);
enum { ADV_TIMEOUT=0x3c, EVENT_LIMIT=0x43, ADV_EXTENDED=7, SCAN_REQ=3, CONNECT_IND=5 };

void ble_adv_resume(void)
{
    Advertiser *a=ble_host.running;
    if (a->active!=1) return;
    if (radio_scan_timeout==4) ble_adv_release(a);
    ble_adv_transmit(a);
}

__attribute__((noinline)) Advertiser *ble_find_advertiser(unsigned handle)
{
    for (Advertiser *a=ble_host.advertisers;a;a=a->next)
        if (a->handle==handle) return a;
    return NULL;
}

static void cancel_timer(uint8_t *slot)
{
    if (*slot!=255) {
        cancel_work(*slot);
        *slot=255;
    }
}

/* If a resolvable address cannot be generated, use the public or random
 * address according to the advertised address type. */
static int choose_address(Advertiser *a)
{
    unsigned type=a->own_type;
    if (type>=2) {
        if (!a->identity) {
            a->address_source=0;
            if (a->has_peer) {
                a->identity=ble_lookup_address(&a->has_peer);
                if (a->identity) {
                    ble_use_identity(a->identity);
                    if (a->identity->active) {
                        a->address_source=2;
                        copy_bytes(a->address,a->identity->private_address,6);
                    }
                }
            }
        }
        if (a->address_source==2) return 1;
        a->address_source=1;
        type=a->own_type!=2;
    }
    if (type && !ble_host.random_set) return 0;
    copy_bytes(a->address,type ? ble_host.random : ble_host.public_address,6);
    return 1;
}
unsigned ble_adv_start(unsigned handle)
{
    Advertiser *a=ble_find_advertiser(handle);
    if (!a) return 0;
    if (!choose_address(a)) return 18;
    if (ble_host.resolution && a->has_peer) {
        a->identity=(a->peer[5]&0xc0)==0x40 ? ble_lookup_private(&a->has_peer)
                                            : ble_lookup_address(&a->has_peer);
        if (a->identity && a->identity->peer_active) a->has_peer=2;
    }
    if (a->active) return 0;
    a->active=1;
    a->ready=1;
    ble_host.passes=0;
    a->guard=guard_ticks;
    if ((a->type&15)>6) {
        a->guard+=a->primary_phy==2 ? 60 : 4;
        unsigned chunks=a->length[0]/250;
        unsigned bits=(a->length[0]+2)*8;
        unsigned us=190+radio_link.tx_offset;
        us+=a->secondary_phy==2 ? (bits+74)*8+chunks*1024 : bits+27+chunks*512;
        a->guard+=u64_quotient((uint64_t)link_tick_hz*us,1000000);
    }
    a->elapsed=0;
    if (a->duration || a->type==1) {
        cancel_timer(&a->timer);
        unsigned delay=a->duration ? a->duration*16 : 2048;
        schedule_once(ble_adv_timeout,(uintptr_t)a,delay,&a->timer);
    }
    set_task_events(radio_scan_task,1);
    return 0;
}
void ble_stop_advertiser(Advertiser *a)
{
    radio_idle();
    a->active=a->transmitting=a->ready=0;
    ble_adv_release(a);
    clear_task_bits(radio_scan_task,1);
    clear_task_bits(radio_scan_task,2);
    cancel_timer(&a->timer);
}

static __attribute__((noinline)) unsigned scan_response(Advertiser *a)
{
    if (a->pdu!=0 && a->pdu!=6) return 128;
    if (a->signal<(int8_t)ble_request_threshold(0x42)) return 128;
    ble_make_scan_response(a);
    radio_transmit_window(a->primary_phy | a->primary_coding,a->tx_length);
    radio_turnaround(3,0,0);
    radio_idle();
    return 0;
}
unsigned ble_adv_request(Advertiser *a)
{
    a->rx_length=a->rx[1]&63;
    if (a->rx_length<6 || a->rx_length>37) return 128;
    a->request=a->rx[0]&15;
    if (a->request!=SCAN_REQ && a->request!=CONNECT_IND) return 128;
    if (!equal_bytes(a->address,a->rx+8,6)) return 4;
    a->sender_valid=1;
    a->sender_type=(a->rx[0]>>6)&1;
    copy_bytes(a->sender,a->rx+2,6);
    if (ble_accept_request(a)!=1) return 128;
    if (a->request==CONNECT_IND && ble_peripheral_count()<(ble_peripheral_limit&3u)) {
        if (a->pdu>=2) return 128;
        a->timestamp=link_clock();
        if (ble_open_connection(a)==1) ble_stop_advertiser(a);
    } else {
        return scan_response(a);
    }
    return 0;
}

static void select_channels(Advertiser *a)
{
    unsigned mask=a->channels;
    if (a->channel_count==3) {
        unsigned order=next_random_word()&3;
        a->channel=order==0 ? 39 : order==1 ? 38 : 37;
        a->second=order<2 ? 37 : 39;
        a->third=order==1 ? 39 : 38;
        return;
    }
    a->third=0;
    if (a->channel_count==2) {
        a->channel=(mask&1) ? 37 : 38;
        a->second=(mask&3)==3 ? 38 : 39;
    } else if (!mask) {
        a->second=(a->second<37 || a->second>=39) ? 37 : a->second+1;
        a->channel=a->second;
    } else {
        a->channel=(mask&1) ? 37 : (mask&2) ? 38 : 39;
        a->second=0;
    }
}
void ble_adv_schedule(void)
{
    Advertiser *a=ble_host.current;
    if (!a || a->active!=1) return;
    if (radio_link.mode==5 || radio_link.mode==3) {
        set_task_events(radio_scan_task,1);
        return;
    }
    ble_host.running=a;
    ++ble_host.passes;
    if (!a->interval || ble_host.passes>=1600u/a->interval) {
        radio_maintenance();
        ble_host.passes=0;
    }
    if (a->type==ADV_EXTENDED) {
        if (a->max_events) {
            if (a->elapsed>=a->max_events) {
                a->status=EVENT_LIMIT;
                hci_event_advertising_end(EVENT_LIMIT,a->handle,0,a->elapsed);
                ble_stop_advertiser(a);
                return;
            }
            ++a->elapsed;
        }
        a->auxiliary_channel=random_range8(1,35);
    }
    radio_scan_timeout=1;
    select_channels(a);
    unsigned wait=a->interval;
    if (a->type!=1) wait+=random_range8(1,14);
    post_delayed_bits(radio_scan_task,1,wait);
    if ((a->own_type&2) && a->has_peer && a->identity && a->identity->active) {
        a->address_source=2;
        copy_bytes(a->address,a->identity->private_address,6);
    } else a->address_source=1;
    if (a->periodic_state>2) {
        unsigned next=a->next_periodic,now=link_clock();
        if (next<now) next+=radio_period;
        if (next-now<a->guard) return;
    }
    ble_adv_transmit(a);
}
void ble_adv_timeout(unsigned argument)
{
    Advertiser *a=(Advertiser *)(uintptr_t)argument;
    a->timer=255;
    if (a->duration) {
        a->status=ADV_TIMEOUT;
        hci_event_advertising_end(ADV_TIMEOUT,a->handle,0,a->elapsed);
    } else if ((a->type&15)==1 || (a->properties&4)) {
        if (ble_host.options&0x200)
            hci_event_enhanced_connected(ADV_TIMEOUT,0,1,0,NULL,NULL,NULL,0,0,0,0);
        else hci_event_connected(ADV_TIMEOUT,0,1,0,NULL,0,0,0,0);
    }
    radio_operation(2);
    ble_stop_advertiser(a);
}

extern void (*ble_adv_guard_callback)(unsigned);
extern void (*ll_wake_hook)(unsigned);
void ble_set_context(void *value)
{
    ble_adv_guard_callback = (void (*)(unsigned))value;
}
void controller_start(void)
{
    if (!radio_scan_task) {
        ble_adv_init(register_event_task(ble_adv_events));
    }
    ble_host.create_advertiser=ble_create_advertiser;
    ble_host.start_advertiser=ble_adv_start;
    ble_host.advance=ble_adv_schedule;
    ble_host.resume=ble_adv_resume;
}
void ble_update_expired(unsigned argument)
{
    Connection *c=(Connection *)(uintptr_t)argument;
    if (c) {
        c->events|=128;
        c->update_timer=255;
    }
}
void ble_set_parameter(unsigned value)
{
    ll_wake_hook = (void (*)(unsigned))(uintptr_t)value;
}
uint8_t *ble_find_iso(unsigned handle)
{
    const IsoTable *table=ble_host.iso_table;
    /* Caller supplies a registered ISO handle. The stock table has no
     * visible count and linearly advances by the 88-byte record stride. */
    for (IsoSchedule *s=table->entries;s;++s)
        if (s->handle==handle) return (uint8_t *)s;
    return NULL;
}
void ble_start_update_timer(Connection *c,unsigned delay)
{
    cancel_timer(&c->update_timer);
    c->reject|=0x60;
    c->deadline=c->event_counter+c->timeout_events;
    schedule_once(ble_update_expired,(uintptr_t)c,delay,&c->update_timer);
}
void ble_start_control_timer(Connection *c,unsigned delay)
{
    cancel_timer(&c->control_timer);
    schedule_once(ble_control_expired,(uintptr_t)c,delay,&c->control_timer);
}
void ble_start_data_timer(Connection *c,unsigned delay)
{
    cancel_timer(&c->data_timer);
    schedule_once(ble_data_expired,(uintptr_t)c,delay,&c->data_timer);
}

void ble_reset_lengths(Connection *c)
{
    c->remote.tx_bytes=c->remote.rx_bytes=27;
    c->local.tx_bytes=ble_host.max_tx;
    c->local.rx_bytes=ble_host.max_rx;
    c->local.rx_time=ble_host.rx_time;
    c->remote.tx_time=c->rx_phy==2 ? 2704 : 328;
    c->remote.rx_time=c->tx_phy==2 ? 2704 : 328;
    c->local.tx_time=c->tx_phy==2 ? ble_host.coded_time : ble_host.tx_time;
    c->effective.tx_bytes=c->local.tx_bytes<27 ? c->local.tx_bytes : 27;
    c->effective.rx_bytes=c->local.rx_bytes<27 ? c->local.rx_bytes : 27;
    c->effective.tx_time=c->local.tx_time<c->remote.rx_time ? c->local.tx_time : c->remote.rx_time;
    c->effective.rx_time=c->local.rx_time<c->remote.tx_time ? c->local.rx_time : c->remote.tx_time;
    c->tx_capacity=c->effective.tx_bytes;
}
