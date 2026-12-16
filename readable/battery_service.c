/* GATT Battery Service. The profile keeps each peer's client configuration
 * separate from the active-link table. The tables have independent limits. */
#include "attribute.h"
#include <stddef.h>

typedef struct { uint16_t id; uint8_t enabled, reserved; } Subscription;
#include "peer.h"
typedef struct { uint16_t handle, size; uint8_t *value; } Notification;
typedef struct {
    uint16_t value_handle, config_handle, report;
    uint8_t kind, padding;
} BatteryReport;
_Static_assert(sizeof(Peer)==60 && offsetof(Peer,bond)==44, "link table ABI");
_Static_assert(sizeof(Notification)==8 && sizeof(Subscription)==4, "GATT ABI");
extern uint8_t battery_percent, battery_threshold, max_subscriptions, max_peers;
extern uint16_t battery_report_id, battery_service_id, battery_handle, battery_config_handle;
extern Subscription battery_clients[];
extern Peer *peers;
extern void (*battery_change)(unsigned event);
extern unsigned hid_client_config(unsigned, const Subscription *);
extern void clear_subscription(unsigned, Subscription *);
extern uint8_t *allocate_att(unsigned,unsigned,unsigned,uint16_t *,unsigned);
extern unsigned send_notification(unsigned, Notification *, unsigned);
extern void release_att(Notification *,unsigned);
extern unsigned get_progress(void);

enum { INVALID_ID=0xffff, LOCAL=0xfffe, ACTIVE=1, NOTIFY=1, ATT_NOTIFY=0x1b };

Subscription *find_subscription(unsigned id, Subscription *clients)
{
    for (unsigned i=0; i<max_subscriptions; ++i)
        if (clients[i].id==id) return clients+i;
    return NULL;
}

unsigned set_subscription(unsigned id, Subscription *clients, unsigned flags)
{
    Subscription *slot = find_subscription(id,clients);
    if (!slot) {
        slot = find_subscription(INVALID_ID,clients);
        if (!slot) return 0x11;
        slot->id = id;
    }
    slot->enabled = flags;
    return 0;
}

unsigned write_subscription(unsigned id, const Attribute *attr, const uint8_t *data,
                            unsigned length, unsigned offset, unsigned allowed)
{
    if (offset) return 11;
    if (length != 2) return 13;
    unsigned flags = data[0] | (data[1]<<8);
    if (flags & ~allowed) return 0x80;
    Subscription *clients = (Subscription *)attr->data;
    if (hid_client_config(id,clients) == flags) return 0;
    return set_subscription(id,clients,flags);
}

unsigned battery_write(unsigned id, const Attribute *attr, const uint8_t *data,
                       unsigned length, unsigned offset)
{
    if ((attr->uuid[0] | (attr->uuid[1]<<8)) != 0x2902) return 10;
    unsigned status = write_subscription(id,attr,data,length,offset,NOTIFY);
    if (!status && battery_change) battery_change((data[0] || data[1]) ? 1 : 2);
    return status;
}

Peer *find_peer(unsigned id)
{
    for (unsigned i=0; i<max_peers; ++i)
        if (peers[i].handle==id) return peers+i;
    return NULL;
}

unsigned peer_has_flags(unsigned id, unsigned mask)
{
    if (id==LOCAL) return 1;
    Peer *peer = find_peer(id);
    return peer && (peer->flags & mask);
}

static __attribute__((noipa)) unsigned validate_parameters(const Peer *peer, unsigned required,
                                                         unsigned authenticated)
{
    enum { AUTHENTICATED=2, ENCRYPTED=16 };
    if (!peer->bond) return (peer->flags & ENCRYPTED) ? 0 : 5;
    if ((peer->flags & (ENCRYPTED|AUTHENTICATED))==ENCRYPTED && authenticated) return 5;
    if (!(peer->flags & ENCRYPTED)) return 15;
    return peer->bond->size >= required ? 0 : 12;
}

unsigned check_link_parameters(unsigned id, unsigned required, unsigned authenticated)
{
    Peer *peer = find_peer(id);
    if (!peer) return id==LOCAL ? 0 : 20;
    return validate_parameters(peer,required,authenticated);
}

static __attribute__((noipa)) void for_each_peer(void (*visit)(const Peer *))
{
    for (unsigned i=0; i<max_peers; ++i)
        if (peers[i].handle != INVALID_ID) visit(peers+i);
}

void visit_peers(void (*visit)(const Peer *))
{
    if (visit) for_each_peer(visit);
}

void notify_battery_peer(const Peer *peer)
{
    if (!(peer->flags & ACTIVE)) return;
    if (!(hid_client_config(peer->handle,battery_clients) & NOTIFY)) return;
    uint8_t *value = allocate_att(peer->handle,ATT_NOTIFY,1,0,0);
    if (!value) return;
    Notification message = {battery_handle, 1, value};
    *value = battery_percent;
    if (send_notification(peer->handle,&message,0)) release_att(&message,ATT_NOTIFY);
}

unsigned set_battery_threshold(unsigned field, unsigned size, const uint8_t *value)
{
    (void)size;
    if (field != 1) return 2;
    battery_threshold = *value;
    if (battery_percent < battery_threshold) visit_peers(notify_battery_peer);
    return 0;
}

unsigned battery_property(unsigned field, void *out)
{
    switch (field) {
    case 0: *(uint8_t *)out = battery_percent; break;
    case 1: *(uint8_t *)out = battery_threshold; break;
    case 2: *(uint16_t *)out = battery_service_id; break;
    case 3: {
        BatteryReport *report = out;
        report->report = battery_report_id;
        report->kind = 1;
        report->value_handle = battery_handle;
        report->config_handle = battery_config_handle;
        break;
    }
    default: return 2;
    }
    return 0;
}

unsigned update_battery_level(unsigned level)
{
    battery_percent = level;
    if (get_progress()) visit_peers(notify_battery_peer);
    return 0;
}

void battery_link_event(unsigned id, unsigned event)
{
    if (id==LOCAL) return;
    if (event==1 || (event==2 && !peer_has_flags(id,ACTIVE)))
        clear_subscription(id,battery_clients);
}
