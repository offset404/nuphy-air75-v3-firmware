/* Controller-side connection descriptors, receive delivery and identity list. */
#include "link_connection.h"
#include "scheduler.h"
#include <stdbool.h>

extern uint8_t radio_scan_task, descriptor_last, radio_drive;
extern uint16_t bond_packet_size;
extern const uint32_t *rx_dma;
extern void *message_alloc(unsigned);
extern unsigned message_send(unsigned,void *),cancel_work(unsigned);
extern unsigned schedule_once(WorkHandler,unsigned,unsigned,uint8_t *);
extern int equal_bytes(const void *,const void *,unsigned);
extern unsigned ble_all_equal(const void *,unsigned,unsigned);
extern void low_fill(void *,unsigned,unsigned);
extern void reverse_sequence(void *,const void *,unsigned);
extern void make_resolvable_address(const Byte key[16],Address *);
extern void initialize_addresses(void);
extern Connection *ble_find_connection(unsigned);
extern unsigned hci_event_inbound_packet(uint16_t,unsigned,unsigned,uint16_t *);
extern int radio_power_level(unsigned);
extern void ll_reset_sequence(Connection *);
extern void ble_refresh_identity(unsigned);

enum { NO_MEMORY=7, DUPLICATE=18, EVENT_RX=0x80, EVENT_STATE=0x81 };

unsigned ll_post_event(unsigned handle,unsigned event,unsigned detail)
{
    typedef struct { uint8_t event,detail; uint16_t handle; } LinkEvent;
    LinkEvent *m=message_alloc(sizeof *m);
    if (!m) return BUSY;
    m->handle=handle;
    m->event=event;
    m->detail=detail;
    return message_send(radio_scan_task,m);
}

unsigned ll_deliver_packet(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return BAD_ARGUMENT;
    c->rx_queued=0;
    Packet *p=c->rx_head;
    if (p && (c->radio_flags&1)) {
        if (!hci_event_inbound_packet(c->handle,p->type,(uint8_t)p->remaining,
                                      (uint16_t *)(p->data+2))) {
            p=c->rx_head;
            p->flags=0;
            p->tag|=0xff00;
            c->rx_head=p->next;
            if (c->rx_count) c->rx_count--;
        }
    }
    if (!c->rx_head) c->rx_count=0;
    else if (!ll_post_event(c->handle,EVENT_RX,0)) c->rx_queued=1;
    return 0;
}

unsigned ble_run_command(Connection *c,unsigned reason)
{
    if (ble_host.preparing==c) ble_host.preparing=NULL;
    if (c->rx_head) ll_post_event(c->handle,EVENT_RX,0);
    if (c->completed_packets) ll_post_event(c->handle,EVENT_STATE,0x13);
    ll_post_event(c->handle,EVENT_STATE,5);
    c->reason=reason;
    c->features=0;
    c->state=0;
    return 0;
}

static __attribute__((noinline)) void expire(Connection *c,unsigned reason,uint8_t *timer)
{
    c->error=ble_run_command(c,reason);
    c->state=0;
    *timer=DETACHED;
}

void ble_control_expired(unsigned argument)
{
    Connection *c=(Connection *)argument;
    if (!c) return;
    expire(c,0x22,&c->control_timer);
}
void ble_data_expired(unsigned argument)
{
    Connection *c=(Connection *)argument;
    if (!c) return;
    expire(c,(c->radio_flags&2) ? 8 : 0x3e,&c->data_timer);
}

void ll_allocate_rx(void)
{
    if (ble_host.rx_descriptors) return;
    unsigned count=descriptor_last+1u;
    unsigned stride=(ble_host.max_rx+33u)&0xffe0u;
    Packet *table=pool_reserve((uint16_t)(count*sizeof *table+stride),0x244);
    if (!table) return;
    ble_host.rx_descriptors=table;
    uint8_t *data=(uint8_t *)(table+count);
    unsigned direct=count-descriptor_last;
    for (unsigned i=0;i<count;i++) {
        if (i<direct) {
            table[i].data=data;
            table[i].tag=0xff52;
            data+=stride;
        } else {
            table[i].tag=0xff54;
            table[i].data=NULL;
        }
        table[i].flags=0;
    }
}

unsigned ll_allocate_connection(void)
{
    Connection *c=pool_reserve(sizeof *c,0x263);
    low_fill(c,0,sizeof *c);
    if (!c) return 0;
    if (!ble_host.connections) {
        c->handle=1;
        ble_host.connections=ble_host.last_connection=c;
        ble_host.connection_count=1;
        ll_allocate_rx();
    } else {
        unsigned handle=1;
        Connection *other=ble_host.connections;
        while (other) {
            if (other->handle!=handle) other=other->next;
            else {
                if (++handle==0x8000) {
                    c->handle=0;
                    pool_release(c);
                    return 0;
                }
                other=ble_host.connections;
            }
        }
        c->handle=handle;
        ble_host.last_connection->next=c;
        ble_host.last_connection=c;
        ble_host.connection_count++;
    }
    ble_host.last_connection->next=NULL;
    c->features=c->radio_state=0;
    return c->handle;
}

void ll_release_rx(void)
{
    if (ble_host.rx_descriptors) pool_release(ble_host.rx_descriptors);
    ble_host.rx_descriptors=NULL;
}

void ll_remove_connection(unsigned handle)
{
    Connection *prev=NULL;
    for (Connection *c=ble_host.connections;c;prev=c,c=c->next) {
        if (c->handle!=handle) continue;
        if (!prev) ble_host.connections=c->next;
        else if (c==ble_host.last_connection) ble_host.last_connection=prev;
        else prev->next=c->next;
        pool_release(c);
        /* The stock pool retains the slot until its next allocation.
         * The final removal also leaves the old tail pointer in the ABI. */
        ble_host.last_connection->next=NULL;
        if (ble_host.connection_count) ble_host.connection_count--;
        break;
    }
    if (!ble_host.connection_count) {
        ll_release_rx();
        ble_host.connections=NULL;
    }
}

int controller_poll(void)
{
    unsigned handle=ll_allocate_connection();
    if (!handle) return 0;
    Connection *c=ble_find_connection(handle);
    if (!c) return 1;
    c->features=0x11;
    c->role=PERIPHERAL;
    c->radio_state=0xb0;
    c->state=IDLE;
    unsigned size=(uint16_t)(bond_packet_size+9);
    if (size>260) size=260;
    if (size<64) size=64;
    c->tx_buffer=pool_reserve(size,0x253);
    if (!c->tx_buffer) {
        ll_remove_connection(c->handle);
        return handle;
    }
    c->tx_phy=c->rx_phy=0;
    c->packet=(const uint8_t *)rx_dma;
    c->supported[0]=c->negotiated[0]=ble_host.features;
    c->supported[1]=c->negotiated[1]=ble_host.extended_features;
    c->r14f[0]=ble_host.r4a[0];
    c->event_counter=0xffff;
    c->update_timer=c->control_timer=c->data_timer=c->task_bit=DETACHED;
    c->version_flags|=0xc0;
    c->response_timeout=3000;
    c->prefer_tx=ble_host.tx_phy;
    c->prefer_rx=ble_host.rx_phy;
    ll_reset_sequence(c);
    c->drive=radio_drive;
    int level=radio_power_level(c->drive);
    c->r16b[2]=20;
    c->r16b[0]=40;
    c->minimum=-16;
    c->maximum=6;
    c->remote_level=127;
    c->reference=-70;
    c->r163=-50;
    c->power=level;
    for (unsigned i=0;i<4;i++) c->levels[i]=level;
    ble_host.poll_flags=0;
    return handle;
}

static bool listed(const Identity *entry)
{
    for (Identity *p=ble_host.resolving;p;p=p->next)
        if (p==entry) return true;
    return false;
}

static void rotate(Identity *entry)
{
    if (entry->active)
        make_resolvable_address(entry->own_irk,(Address *)entry->private_address);
    if (entry->peer_active)
        make_resolvable_address(entry->peer_irk,(Address *)entry->peer_private);
}

void ble_use_identity(Identity *entry)
{
    if (listed(entry)) rotate(entry);
}

void ll_arm_identity(Identity *entry,unsigned delay)
{
    schedule_once(ble_refresh_identity,(uintptr_t)entry,delay,&entry->timer);
}

void ble_refresh_identity(unsigned argument)
{
    Identity *entry=(Identity *)argument;
    if (listed(entry)) {
        rotate(entry);
        ll_arm_identity(entry,ble_host.private_timeout);
    }
}

static void configure_identity(Identity *dst,const Identity *src)
{
    dst->kind=src->kind;
    copy_bytes(dst->address,src->address,6);
    if (!ble_all_equal(src->own_irk,0,16)) {
        reverse_sequence(dst->own_irk,src->own_irk,16);
        dst->active=1;
        dst->own_type=dst->kind|2;
        make_resolvable_address(dst->own_irk,(Address *)dst->private_address);
    } else dst->active=0;
    if (!ble_all_equal(src->peer_irk,0,16)) {
        reverse_sequence(dst->peer_irk,src->peer_irk,16);
        dst->peer_active=1;
        dst->peer_type=dst->kind|2;
        make_resolvable_address(dst->peer_irk,(Address *)dst->peer_private);
    } else dst->peer_active=0;
    dst->rotation_flags=0;
    ll_arm_identity(dst,ble_host.private_timeout);
}

/* The original comparison deliberately spans bytes 4..19 of the object.
 * It includes six address bytes and ten bytes of state. Keep the whole
 * range explicit, without reading beyond the declared address member. */
unsigned ble_store_identity(const Identity *input)
{
    Identity *tail=NULL;
    for (Identity *p=ble_host.resolving;p;p=p->next) {
        if (p->kind==input->kind &&
            equal_bytes((const uint8_t *)p+IDENTITY_COMPARE_START,
                        (const uint8_t *)input+IDENTITY_COMPARE_START,IDENTITY_COMPARE_BYTES)==1)
            return DUPLICATE;
        tail=p;
    }
    Identity *entry=pool_reserve(sizeof *entry,0x252);
    if (!entry) return NO_MEMORY;
    configure_identity(entry,input);
    if (tail) tail->next=entry;
    else ble_host.resolving=entry;
    entry->next=NULL;
    ble_host.identities++;
    return 0;
}

void ble_remove_identities(void)
{
    for (Identity *p=ble_host.resolving;p;) {
        cancel_work(p->timer);
        Identity *next=p->next;
        p->timer=DETACHED;
        pool_release(p);
        p=next;
    }
    ble_host.resolving=NULL;
    ble_host.identities=0;
}
void ble_clear_addresses(void)
{
    ble_host.identities=0;
    ble_host.resolving=NULL;
    initialize_addresses();
}
