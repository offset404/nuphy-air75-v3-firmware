/* Event table at 0x593a0. Each operation accepts a 16-bit object handle
 * in one machine word and returns 2 for an absent object. */
#include "link_connection.h"
extern Advertiser *ble_find_advertiser(unsigned);
extern Connection *ble_find_connection(unsigned);
extern void low_fill(void *,unsigned,unsigned);
extern void hci_event_connected(unsigned status, uint16_t link, uint8_t role, uint8_t kind, const uint8_t *peer, uint16_t interval, uint16_t latency, uint16_t timeout, uint8_t accuracy);
extern void hci_event_parameters(uint8_t status, uint16_t link, uint16_t interval, uint16_t latency, uint16_t timeout);
extern void hci_event_features(uint8_t status, uint16_t link, const uint8_t *features);
extern void hci_event_key_request(uint16_t link, const uint8_t *nonce, uint16_t id);
extern void hci_event_remote_parameters(uint16_t link, uint16_t minimum, uint16_t maximum, uint16_t latency, uint16_t timeout);
extern void hci_event_reply_parameters(unsigned link, uint16_t minimum, uint16_t maximum, uint16_t latency, uint16_t timeout);
extern void hci_event_lengths(uint16_t link, uint16_t tx, uint16_t tx_time, uint16_t rx, uint16_t rx_time);
extern void hci_event_enhanced_connected(unsigned status, uint16_t link, uint8_t role, uint8_t kind, const uint8_t *peer, const uint8_t *local_rpa, const uint8_t *peer_rpa, uint16_t interval, uint16_t latency, uint16_t timeout, uint8_t accuracy);
extern void hci_event_phy(uint8_t status, uint16_t link, uint8_t tx, uint8_t rx);
extern void hci_event_sync(const uint8_t *data);
extern void hci_event_sync_lost(uint16_t link);
extern void hci_event_scan_timeout(void);
extern void hci_event_advertising_end(uint8_t status, uint8_t slot, uint16_t link, uint8_t count);
extern void hci_event_channel_selection(uint16_t link, uint8_t method);
extern void hci_unused_46dfa(const uint8_t *report);
extern void hci_unused_46dfc(const uint8_t *report);

enum { NO_OBJECT=2, EXTENDED_COMPLETE=0x200, PRIVATE_ADDRESS=2 };

__attribute__((noinline)) unsigned ll_check_handle(unsigned handle)
{
    return ble_find_connection(handle) ? 0 : NO_OBJECT;
}
unsigned forward_4f922(unsigned handle) { return ll_check_handle(handle); }

unsigned ll_reply_parameters(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return NO_OBJECT;
    hci_event_reply_parameters(c->handle,c->interval_min,c->interval_max,c->latency,c->timeout);
    return 0;
}

unsigned ll_connection_complete(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return NO_OBJECT;
    unsigned kind,accuracy;
    const uint8_t *address;
    if (c->role==PERIPHERAL) {
        Advertiser *a=ble_host.running;
        if (!a) return NO_OBJECT;
        kind=a->sender_type;
        address=a->sender;
        accuracy=c->sca;
    } else {
        Initiator *p=ble_host.initiator;
        if (!p) return NO_OBJECT;
        kind=p->peer_kind;
        address=p->peer;
        accuracy=0;
    }
    hci_event_connected(c->error,c->handle,c->role,kind,address,c->interval,
                        c->current_latency,c->current_timeout,accuracy);
    c->error=0;
    c->radio_flags|=1;
    return 0;
}

unsigned ll_power_changed(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return NO_OBJECT;
    uint8_t report[9]={0,c->error,handle,handle>>8,c->report_reason,c->phy};
    if (c->report_reason) {
        report[6]=c->remote_level;
        report[7]=c->remote_flags;
        report[8]=c->recent_delta;
    } else {
        report[6]=c->power;
        report[7]=c->power==c->maximum ? 2 : c->power==c->minimum;
        report[8]=c->delta;
    }
    hci_unused_46dfc(report);
    return 0;
}

unsigned ll_path_changed(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return NO_OBJECT;
    uint8_t report[5]={0,handle,handle>>8,255,0};
    if (c->remote_level!=127) {
        report[3]=c->remote_level-c->signal;
        if (!(c->path_flags&16)) report[4]=c->path_flags&32 ? 1 : 2;
    }
    hci_unused_46dfa(report);
    return 0;
}

unsigned ll_channel_method(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return NO_OBJECT;
    hci_event_channel_selection(c->handle,c->selection_algorithm);
    return 0;
}

unsigned ll_advertising_end(unsigned handle)
{
    handle=(uint8_t)handle;
    Advertiser *a=ble_find_advertiser(handle);
    if (!a) return NO_OBJECT;
    hci_event_advertising_end(a->status,a->handle,1,a->elapsed);
    a->status=0;
    return 0;
}

unsigned ll_scan_timeout(unsigned handle)
{
    (void)handle;
    hci_event_scan_timeout();
    return 0;
}

typedef struct {
    ScanJob scan;
    uint8_t reserved74[68],status,flags;
    uint16_t handle;
} SyncJob;
_Static_assert(offsetof(SyncJob,handle)==0xba,"sync record");

unsigned ll_sync_lost(unsigned handle)
{
    (void)handle;
    SyncJob *job=(SyncJob *)ble_host.scan;
    if (!job) return NO_OBJECT;
    hci_event_sync_lost(job->handle);
    job->handle=0xff;
    return 0;
}
unsigned ll_sync_event(unsigned handle)
{
    (void)handle;
    SyncJob *job=(SyncJob *)ble_host.scan;
    if (!job) return NO_OBJECT;
    hci_event_sync(&job->status);
    return 0;
}

unsigned ll_phy_updated(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return NO_OBJECT;
    hci_event_phy(c->error,c->handle,c->tx_phy+1,c->rx_phy+1);
    c->error=0;
    return 0;
}

unsigned ll_extended_complete(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return NO_OBJECT;
    uint8_t own[6],remote[6],peer[6];
    unsigned kind,accuracy;
    if (c->role==PERIPHERAL) {
        Advertiser *a=ble_host.running;
        if (!a) return NO_OBJECT;
        if ((a->sender_valid&PRIVATE_ADDRESS) && a->identity->active)
            copy_bytes(own,a->identity->private_address,6);
        else low_fill(own,0,6);
        if (a->sender_type&PRIVATE_ADDRESS) {
            copy_bytes(remote,a->sender,6);
            copy_bytes(peer,a->identity->address,6);
        } else {
            low_fill(remote,0,6);
            copy_bytes(peer,a->sender,6);
        }
        kind=a->sender_type;
        accuracy=c->sca;
    } else {
        Initiator *p=ble_host.initiator;
        if (!p) return NO_OBJECT;
        if (p->local_flags&PRIVATE_ADDRESS) copy_bytes(own,p->local,6);
        else low_fill(own,0,6);
        if (p->peer_flags&PRIVATE_ADDRESS) {
            copy_bytes(remote,p->peer,6);
            copy_bytes(peer,p->identity->address,6);
            p->peer_kind=p->identity->kind|PRIVATE_ADDRESS;
        } else {
            low_fill(remote,0,6);
            copy_bytes(peer,p->peer,6);
        }
        kind=p->peer_kind;
        accuracy=0;
    }
    hci_event_enhanced_connected(c->error,c->handle,c->role,kind,peer,own,remote,c->interval,
                                 c->current_latency,c->current_timeout,accuracy);
    c->error=0;
    c->radio_flags|=1;
    return 0;
}

unsigned ll_report_lengths(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return NO_OBJECT;
    const DataLimits *d=&c->effective;
    hci_event_lengths(c->handle,d->tx_bytes,d->tx_time,d->rx_bytes,d->rx_time);
    return 0;
}
unsigned ll_remote_parameters(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return NO_OBJECT;
    hci_event_remote_parameters(c->handle,c->interval_min,c->interval_max,c->latency,c->timeout);
    c->flags|=4;
    return 0;
}
unsigned ll_key_request(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return NO_OBJECT;
    hci_event_key_request(c->handle,c->random,c->ediv[0]|(c->ediv[1]<<8));
    return 0;
}
unsigned ll_remote_features(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return NO_OBJECT;
    hci_event_features(c->error,c->handle,(const uint8_t *)c->peer);
    c->error=0;
    return 0;
}
unsigned ll_param_changed(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return NO_OBJECT;
    hci_event_parameters(c->error,c->handle,c->new_interval,c->latency,c->timeout);
    c->error=0;
    return 0;
}

static void failed_connection(unsigned status,unsigned role)
{
    hci_event_enhanced_connected(status,0,role,0,NULL,NULL,NULL,0,0,0,0);
}

unsigned ll_adv_timeout(unsigned handle)
{
    Advertiser *a=ble_find_advertiser((uint8_t)handle);
    if (!a) return NO_OBJECT;
    if (ble_host.options&EXTENDED_COMPLETE) failed_connection(0x3c,1);
    else hci_event_connected(0x3c,0,1,a->peer_type,a->peer,0,0,0,0);
    return 0;
}

unsigned ll_initiator_cancelled(unsigned handle)
{
    (void)handle;
    Initiator *p=ble_host.initiator;
    if (!p) return NO_OBJECT;
    if (ble_host.options&EXTENDED_COMPLETE) failed_connection(2,0);
    else hci_event_connected(2,0,0,p->peer_kind,p->peer,p->interval,p->latency,p->timeout,0);
    return 0;
}

/* 17 reserved slots in this build. Each stock entry consists of exactly
 * li a0,0 and ret. Retain the distinct table addresses and return value. */
#define RESERVED_EVENT(slot) unsigned ll_reserved_##slot(unsigned handle) { (void)handle; return 0; }
RESERVED_EVENT(2)
RESERVED_EVENT(8)
RESERVED_EVENT(9)
RESERVED_EVENT(11)
RESERVED_EVENT(13)
RESERVED_EVENT(15)
RESERVED_EVENT(19)
RESERVED_EVENT(21)
RESERVED_EVENT(22)
RESERVED_EVENT(23)
RESERVED_EVENT(24)
RESERVED_EVENT(27)
RESERVED_EVENT(28)
RESERVED_EVENT(29)
RESERVED_EVENT(30)
RESERVED_EVENT(31)
RESERVED_EVENT(34)
