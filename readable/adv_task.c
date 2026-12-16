/* BLE controller task, advertising set allocation and incoming LL requests.
 * Timings are controller ticks for privacy, us for octet limits. */
#include "ble_host.h"
#include "radio_hw.h"

extern const uint8_t ble_allowed_intervals[];
extern uint8_t radio_scan_task,radio_drive,bond_limit;
extern uint16_t bond_packet_size,ble_scan_buffer_size;
extern uint32_t rx_inhibit;
extern void *take_task_message(unsigned),*pool_reserve(unsigned,unsigned);
extern void release_task_message(void *),low_fill(void *,unsigned,unsigned);
extern unsigned ll_dispatch_event(void *),ll_post_event(unsigned,unsigned,unsigned);
extern void ll_reset_parameters(void),ll_remove_connection(unsigned);
extern void ble_clear_current(void),ble_clear_addresses(void),radio_link_init(void);
extern unsigned radio_test_payload(unsigned,unsigned,unsigned,unsigned),sleep_accuracy_class(void);
extern void ble_set_context(void *),ble_set_parameter(unsigned),radio_idle(void);
extern int radio_power_level(unsigned);
extern Connection *ble_find_connection(unsigned);
extern Identity *ble_lookup_private(const uint8_t *);
extern unsigned radio_address_matches(const uint8_t *,const uint8_t *);
extern int equal_bytes(const void *,const void *,unsigned);
extern void copy_bytes(void *,const void *,unsigned);
typedef struct { uint8_t flags,kind,address[6]; } PeerAddress;
extern unsigned radio_has_peer(PeerAddress);

void ble_fit_interval(unsigned max,uint16_t *interval)
{
    for (const uint8_t *p=ble_allowed_intervals;*p!=255 && *p<=max;++p)
        if (*p>=*interval) {
            *interval=*p;
            break;
        }
}

unsigned ble_adv_events(unsigned task,unsigned mask)
{
    /* Handle one event per invocation in the controller's priority order. */
    if (mask&0x8000) {
        uint8_t *message=take_task_message(task);
        if (message) {
            if (*message==0x80 || *message==0x81) ll_dispatch_event(message);
            release_task_message(message);
        }
        return mask^0x8000;
    }
    void (*process)(void);
    unsigned event;
    if (mask&1) { event=1; process=ble_host.advance; }
    else if (mask&2) { event=2; process=ble_host.resume; }
    else if (mask&8) { event=8; process=ble_host.scan->resume; }
    else if (mask&4) { event=4; process=ble_host.scan->advance; }
    else if (mask&32) { event=32; process=ble_host.initiator->resume; }
    else if (mask&16) { event=16; process=ble_host.initiator->advance; }
    else if (mask&0x2000) {
        radio_test_payload(ble_host.test_step,ble_host.test_length,
                           ble_host.test_pattern,ble_host.test_phy);
        return mask^0x2000;
    } else return 0;
    if (process) process();
    return mask^event;
}

void ble_adv_init(unsigned task)
{
    BleHost *h=&ble_host;
    rx_inhibit=0;
    low_fill(h,0,sizeof *h);
    ble_set_context(NULL);
    ble_set_parameter(0);
    radio_scan_task=task;
    h->test_limits[0]=13;
    h->test_limits[1]=h->test_limits[5]=0x7d7;
    h->test_limits[2]=h->test_limits[4]=h->test_limits[6]=0xa200;
    h->test_limits[3]=0xd0d;
    h->options=31;
    h->reserved=0;
    h->features=h->supported|=0x042d79ff;
    h->extended_features=h->extended_supported|=0x39e;
    h->peer_limit=h->identity_limit=bond_limit;
    h->map[0]=h->map[2]=255;
    h->map[1]=h->map[3]=0xdf;
    h->map[4]=31;
    h->all_phy=0;
    h->tx_phy=h->rx_phy=h->tx_mask=h->rx_mask=15;
    h->clock_accuracy=sleep_accuracy_class();
    h->data_limit=h->payload_limit=460;
    h->adv_limit=1;
    h->scan_capacity=ble_scan_buffer_size>>10;
    h->coding=3;
    h->max_switch=64;
    h->max_cte=20;
    h->cte_modes=7;
    h->switch_options=6;
    unsigned n=bond_packet_size>251 ? 251 : bond_packet_size;
    h->max_data=h->max_rx=n;
    h->packet_time=8*(n+((h->tx_mask&4)?138:14));
    h->rx_time=8*(n+((h->rx_mask&4)?138:14));
    h->max_tx=n<27 ? 27:n;
    h->default_time=h->coded_time=h->packet_time<328 ? 328:h->packet_time;
    h->tx_time=8*(n+14);
    h->private_timeout=1440000;
    radio_link_init();
    ll_reset_parameters();
    ble_clear_current();
    ble_clear_addresses();
}

Advertiser *ble_create_advertiser(unsigned extended)
{
    BleHost *h=&ble_host;
    if (h->adv_count>=h->adv_limit) return NULL;
    Advertiser *a=pool_reserve(sizeof *a,0x241);
    if (!a) return NULL;
    low_fill(a,0,sizeof *a);
    if (!extended) a->handle=0xf0;
    if (!h->advertisers) {
        h->current=h->advertisers=a;
        h->adv_count=1;
    } else {
        h->last_advertiser->next=a;
        ++h->adv_count;
    }
    h->last_advertiser=a;
    a->next=NULL;
    a->ready=1;
    a->transmitting=0x90;
    a->tx=radio_link.tx;
    a->rx=radio_link.rx;
    a->timer=a->periodic_timer=255;
    a->drive=radio_drive;
    a->cte_types=h->cte_modes;
    a->power=radio_power_level(a->drive);
    return a;
}

static unsigned le16(const uint8_t *p)
{
    return p[0] | (unsigned)p[1]<<8;
}
/* RX DMA is halfword-aligned, as is the start of LLData. */
typedef struct {
    uint8_t address[4],crc[3],window_size;
    uint16_t offset,interval,latency,timeout;
    uint8_t channels[5],hop_sca;
} ConnectData;
_Static_assert(sizeof(ConnectData)==22,"CONNECT_IND LLData");
enum { CSA2=1<<14, EXTENDED_COMPLETE=1<<9, NOTIFY_END=1<<27 };

unsigned ble_open_connection(Advertiser *a)
{
    if (!ble_host.allocate_link) return 1;
    radio_idle();
    Connection *c=ble_find_connection(ble_host.allocate_link());
    if (!c) return 1;
    const uint8_t *request=a->rx;
    c->anchor=a->timestamp;
    if (a->transmitting==0x9a) {
        c->selection_algorithm=1;
        c->tx_phy=c->rx_phy=a->secondary_phy;
    } else if (ble_host.features&CSA2)
        c->selection_algorithm=((request[0]&a->tx[0])>>5)&1;
    /* LLData starts after the header, InitA and AdvA. */
    const ConnectData *data=(const ConnectData *)(request+14);
    c->access_address=le16(data->address) | le16(data->address+2)<<16;
    c->crc=le16(data->crc) | (unsigned)data->crc[2]<<16;
    c->window_size=data->window_size;
    c->window_offset=data->offset;
    c->interval=data->interval;
    c->current_latency=data->latency;
    c->current_timeout=data->timeout;
    c->channel_map[0]=c->channel_map[1]=0;
    copy_bytes(c->channel_map,data->channels,5);
    c->hop=a->rx[35]&31;
    c->sca=a->rx[35]>>5;
    if (c->hop<5 || c->hop>16 || c->interval<6 || c->interval>3200 ||
        c->current_latency>499 || c->current_timeout>3200) {
        ll_remove_connection(c->handle);
        return 0;
    }
    ble_host.start_link(c);
    ll_post_event(c->handle,0x80,(ble_host.options&EXTENDED_COMPLETE)?10:1);
    if (ble_host.features&CSA2) ll_post_event(c->handle,0x80,20);
    if (ble_host.current->flags&NOTIFY_END) {
        a->status=0;
        ll_post_event(a->handle,0x80,18);
    }
    return 1;
}

unsigned ble_accept_request(Advertiser *a)
{
    int directed=a->pdu==1 || (a->properties&4);
    if (ble_host.resolution) {
        if (a->sender_type && (a->sender[5]&0xc0)==0x40) {
            Identity *id=a->identity;
            if (!id || radio_address_matches(id->peer_irk,a->sender)!=1) {
                id=NULL;
                if (!directed && !a->has_peer)
                    id=a->identity=ble_lookup_private(&a->sender_valid);
            }
            if (id) {
                a->sender_valid=2;
                a->sender_type=id->kind|2;
                copy_bytes(id->peer_private,a->sender,6);
                return 1;
            }
        }
        if ((a->has_peer&2) && !a->identity->rotation_flags) return 0;
    }
    if (directed)
        return a->sender_type==(a->peer_type&1) && equal_bytes(a->peer,a->sender,6);
    if (((a->policy&1) && a->request==3) || ((a->policy&2) && a->request==5)) {
        PeerAddress sender;
        copy_bytes(&sender,&a->sender_valid,sizeof sender);
        return radio_has_peer(sender);
    }
    return 1;
}
