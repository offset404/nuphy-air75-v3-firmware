/* Delivery of deferred link-layer events and connection teardown. */
#include "link_connection.h"
#include "scheduler.h"
#include <stdbool.h>
extern void low_fill(void *,unsigned,unsigned);
extern unsigned cancel_work(unsigned);
extern void ll_remove_connection(unsigned);
extern void radio_idle(void);
extern uint8_t radio_scan_task;
extern uint32_t active_page,*ble_page_cache,radio_period,ll_current_deadline;
extern unsigned ble_page_cursor;
extern Connection *ble_find_connection(unsigned);
extern unsigned ll_post_event(unsigned,unsigned,unsigned);
extern void hci_event_disconnect(uint8_t,uint16_t,uint8_t);
extern void hci_event_security(uint8_t,uint16_t,uint8_t);
extern void hci_event_version(uint8_t,uint16_t,uint8_t,uint16_t,uint16_t);
extern void hci_event_completed_packets(unsigned,uint16_t,uint16_t);
extern void hci_event_error(uint8_t);
extern void hci_event_refresh(uint8_t,uint16_t);
extern void hci_unused_46da0(unsigned);
extern unsigned (*const ll_event_table[38])(unsigned);

void ll_reset_parameters(void)
{
    low_fill((uint8_t *)&ble_host+offsetof(BleHost,connections),0,28);
}

static void drain(Packet **head)
{
    while (*head) {
        Packet *p=*head;
        if (p->data) pool_release(p->data);
        p->tag|=0xff00;
        *head=p->next;
    }
}

static void stop_timer(uint8_t timer)
{
    if (timer!=DETACHED) cancel_work(timer);
}

void ll_close_connection(Connection *c)
{
    drain(&c->tx);
    drain(&c->rx_head);
    if (c->tx_buffer) pool_release(c->tx_buffer);
    stop_timer(c->control_timer);
    stop_timer(c->update_timer);
    stop_timer(c->data_timer);
    stop_timer(c->task_bit);
    c->task_bit=DETACHED;
    ll_remove_connection(c->handle);
    if (!ble_host.connection_count) {
        ll_current_deadline=0;
        ble_host.idle_deadline=radio_period;
        if (active_page && ble_page_cache) {
            pool_release(ble_page_cache);
            ble_page_cache=NULL;
            ble_page_cursor=0;
        }
    }
}

static void flush_completions(Connection *c)
{
    if (!c->completed_packets) return;
    hci_event_completed_packets(1,c->handle,c->completed_packets);
    c->completed_packets=0;
}

static unsigned deliver_status(unsigned detail,unsigned handle)
{
    switch (detail) {
    case 0x57: hci_unused_46da0(handle); return 0;
    case 0xff: return 0;
    case 5: case 8: case 12: case 0x13: case 0x1a: case 0x30: break;
    default: return 1;
    }
    Connection *c=ble_find_connection(handle);
    if (!c) return 2;
    switch (detail) {
    case 5:
        if (c->tx) {
            for (Packet *p=c->tx;p;p=p->next) c->completed_packets++;
            flush_completions(c);
        }
        hci_event_disconnect(c->error,c->handle,c->reason);
        ll_close_connection(c);
        return 0;
    case 8:
        hci_event_security(c->error,c->handle,!!c->encrypted);
        break;
    case 12:
        hci_event_version(c->error,c->handle,c->version,c->company,c->subversion);
        break;
    case 0x13:
        flush_completions(c);
        c->completion_queued=0;
        return 0;
    case 0x1a:
        hci_event_error(c->error);
        return 0;
    case 0x30:
        hci_event_refresh(c->error,c->handle);
        break;
    }
    c->error=0;
    return 0;
}

unsigned ll_dispatch_event(void *message)
{
    typedef struct { uint8_t event,detail; uint16_t handle; } LinkEvent;
    const LinkEvent *m=message;
    if (m->event==0x81) return deliver_status(m->detail,m->handle);
    if (m->event!=0x80 || m->detail>=38) return 1;
    ll_event_table[m->detail](m->handle);
    return 0;
}

void ll_reset_initiator(Initiator *p)
{
    clear_task_bits(radio_scan_task,16);
    clear_task_bits(radio_scan_task,32);
    radio_link.mode=0;
    p->action=0;
    p->state=p->active=0;
}

void ble_cancel_initiator(unsigned reason)
{
    (void)reason; /* Ignored in this build. */
    Initiator *p=(Initiator *)ble_host.initiator;
    if (radio_link.previous_valid && radio_link.previous_mode==3)
        radio_link.previous_valid=0;
    if (radio_link.mode==8 || radio_link.mode==6) {
        radio_link.previous_mode=radio_link.mode;
        radio_link.previous_valid=1;
    }
    radio_idle();
    ll_reset_initiator(p);
    ll_post_event(0,0x80,35);
    stop_timer(p->timer);
    p->timer=DETACHED;
}

extern volatile Countdown *radio_timer;
extern void radio_operation(unsigned),radio_receive_window(unsigned,unsigned,unsigned);

void radio_restart_adv(void)
{
    if (radio_link.mode==5 || radio_link.mode==3) {
        if (!radio_link.previous_valid) {
            radio_link.previous_mode=7;
            radio_link.previous_valid=1;
        }
        return;
    }
    Initiator *p=(Initiator *)ble_host.initiator;
    radio_operation(3);
    radio_modem->address=0x8e89bed6;
    radio_modem->code=0x555555;
    if (p->next_phy!=DETACHED) {
        p->phy=p->next_phy;
        p->next_phy=DETACHED;
    }
    if (p->phy!=2) p->phy=1;
    radio_timer->direction|=1;
    p->state=0xb2;
    radio_link.mode=7;
    radio_link.exchange_done=radio_link.wait=0;
    radio_receive_window(p->phy==2 ? 2 : 0,37,0);
    radio_link.pending=radio_link.receive_done=0;
    radio_timer->command=1;
    radio_modem->control&=~0x180u;
    radio_modem->control=(radio_modem->control&~0x180u)|0x100u;
    radio_bank->enables|=0x330000;
    radio_timer->mode=217;
    radio_bank->path_b&=~2u;
    radio_modem->control=(radio_modem->control&~127u)|(p->channel&127u);
}
