/* BLE HID peripheral task, report routing and bounded notification ring. */
#include "role_callbacks.h"
#include <stdint.h>
#include <stddef.h>

enum { START = 1, SEND = 4, MESSAGE = 0x8000,
       CONNECTED = 4, BUSY = 0x16, RETRIES = 10 };
#include "report_queue.h"

typedef struct {
    uint16_t value_handle, config_handle;
    uint8_t id, type, protocol, reserved;
} ReportMap;
typedef struct { uint8_t header[12]; void *value; } Attribute;
typedef struct { uint8_t header[10]; uint16_t handle; } LinkEvent;
typedef struct { uint32_t reserved; uint8_t flags; } LinkOptions;
typedef void (*ReadyCallback)(unsigned);
typedef void (*EventCallback)(unsigned,unsigned,unsigned,unsigned);
typedef struct {
    uint32_t reserved[2];
    EventCallback passcode;
    void (*role)(unsigned, const LinkEvent *);
} Client;
typedef struct {
    uint16_t handle;
    uint8_t ready, reserved;
    unsigned role;
    uint8_t report_count, task;
    uint16_t padding;
    unsigned deferred;
    ReadyCallback on_ready;
    EventCallback on_event;
    const Client *client;
    const LinkOptions *options;
    const ReportMap *map;
    uint8_t pairing_status;
    uint8_t pad[3];
    unsigned progress;
} HidState;

_Static_assert(offsetof(HidState,map)==32 && offsetof(HidState,progress)==40,"HID globals");

extern HidState hid_state;
extern uint8_t hid_protocol;

extern TxQueue hid_reports;
extern const BondCallbacks hid_bond_callbacks;
extern const RoleCallbacks hid_role_callbacks;
extern TxEntry *hid_queue_front(TxQueue *);
extern int hid_queue_count(TxQueue *);
extern void hid_queue_pop(TxQueue *);

extern void copy_bytes(void *, const void *, unsigned);
extern int hid_submit(unsigned, unsigned, unsigned, const uint8_t *);
extern void hid_refresh_scan(unsigned);
extern void set_channel_linked(unsigned);
extern void hid_reset_service(void);
extern unsigned hid_parameter(unsigned, void *);
extern unsigned hid_passcode_reply(unsigned, unsigned, unsigned);
extern unsigned hid_post_delayed(unsigned, unsigned, unsigned);
extern void hid_post(unsigned, unsigned);
extern void hid_log(const char *, ...);
extern const char hid_log_fail[], hid_log_phy[], hid_log_scan[], hid_log_hex[], hid_log_end[];
extern uint8_t *hid_message(unsigned);
extern void hid_release(void *);
extern void battery_link_event(unsigned, unsigned);
extern void hid_scan_link(unsigned, unsigned);
extern const Attribute *hid_attribute(unsigned, uint16_t *);
extern void hid_clear_config(unsigned, void *);
extern void hid_install_report_hook(unsigned);
extern void hid_install_service_hook(unsigned);
extern unsigned register_event_task(unsigned (*)(unsigned,unsigned));
extern void hid_init_gap(int);
extern unsigned hid_init_gatt(unsigned);
extern void hid_device_info(void);
extern void hid_register_battery(void);
extern void hid_register_scan(void);
extern void hid_battery_hook(void (*)(unsigned));
extern void hid_scan_hook(void (*)(unsigned));
extern void hid_register_hooks(ReadyCallback, EventCallback);
extern void hid_ignore_battery(unsigned);
extern void hid_ignore_scan(unsigned);

int hid_route_input(unsigned route, const uint8_t *data, unsigned size)
{
    if (route == 1) return hid_submit(6,1,(uint8_t)size,data);
    if (route != 2) return hid_submit(1,1,(uint8_t)size,data);
    if (data[0] == 2) return hid_submit(2,1,(uint8_t)(size-1),data+1);
    /* Tagged short input uses a report ID followed by two data bytes.
     * Only these three bytes are consumed, even for a longer source. */
    uint8_t report[3] = {0};
    copy_bytes(report,data,size > sizeof(report) ? sizeof(report) : size);
    return hid_submit(report[0],1,2,report+1);
}

void hid_forward_event(unsigned a, unsigned b, unsigned c, unsigned d)
{
    if (hid_state.on_event) hid_state.on_event(a,b,c,d);
}

void hid_service_ready(unsigned value)
{
    hid_state.ready = 1;
    if (hid_state.deferred) {
        hid_post(hid_state.task,SEND);
        hid_state.deferred = 0;
    }
    if (hid_state.on_ready) hid_state.on_ready(value);
}

static __attribute__((noinline)) void apply_hid_pairing_state(unsigned handle, unsigned state, unsigned status)
{
    (void)handle;
    if (state == 1) {
        if (!status) hid_state.ready = 1;
        hid_state.pairing_status = status;
    } else if (state == 2 && !status) {
        hid_state.ready = 1;
        hid_refresh_scan(hid_state.handle);
    } else if (state == 3) {
        set_channel_linked(1);
        hid_reset_service();
    }
}
void hid_pairing_state(unsigned handle, unsigned state, unsigned status)
{
    apply_hid_pairing_state(handle,state,status);
}

void hid_passcode_request(unsigned address, unsigned handle, unsigned input, unsigned output)
{
    if (hid_state.client && hid_state.client->passcode) {
        hid_state.client->passcode(address,handle,input,output);
    } else {
        unsigned response;
        hid_parameter(0x407,&response);
        hid_passcode_reply(handle,0,response);
    }
}

int hid_queue_step(void)
{
    TxQueue *q = &hid_reports;
    TxEntry *item = hid_queue_front(q);
    if (!item) return 0;
    if (!hid_state.ready) {
        /* Deferred data remains queued. The original returns the entry
         * address unchanged on this branch. */
        if (hid_state.deferred) return (int)(uintptr_t)item;
    } else {
        int status = hid_route_input(item->destination,item->payload,item->length);
        if (!status || item->retries >= RETRIES) hid_queue_pop(q);
        else ++item->retries;
        int remaining = hid_queue_count(q);
        if (remaining <= 0) return remaining;
        if (!status || status == BUSY)
            return (int)hid_post_delayed(hid_state.task,SEND,status ? 3 : 0);
        hid_log(hid_log_fail,status);
    }
    int remaining;
    while ((remaining=hid_queue_count(q)) > 0) hid_queue_pop(q);
    return remaining;
}

unsigned hid_task_events(unsigned id, unsigned pending)
{
    (void)id;
    if (pending & MESSAGE) {
        uint8_t *msg = hid_message(hid_state.task);
        if (msg) {
            if (msg[0] == 0xd0 && msg[2] == 0x11)
                hid_log(hid_log_phy,msg[7],msg[6]);
            if (msg[0] == 0xd0 && msg[2] == 0x19) {
                hid_log(hid_log_scan);
                for (unsigned i=5; i<11; ++i) hid_log(hid_log_hex,msg[i]);
                hid_log(hid_log_end);
            }
            hid_release(msg);
        }
        return pending ^ MESSAGE;
    }
    if (pending & START) {
        hid_start_role(hid_state.task,&hid_bond_callbacks,&hid_role_callbacks);
        return pending ^ START;
    }
    if (pending & SEND) {
        hid_queue_step();
        return pending ^ SEND;
    }
    return 0;
}

static void advertise_again(void)
{
    hid_advertising_param(3,80);
    hid_advertising_param(4,80);
    hid_advertising_param(1,60);
    uint8_t enabled = 1;
    hid_set_role(0x305,1,&enabled);
}

void hid_role_change(unsigned role, const LinkEvent *event)
{
    uint8_t bonded = 0;
    if (role == CONNECTED) {
        hid_state.handle = event->handle;
        hid_state.ready = 0;
        hid_set_role(0x305,1,&bonded);
    } else if (hid_state.role == CONNECTED) {
        battery_link_event(hid_state.handle,1);
        hid_scan_link(hid_state.handle,1);
        unsigned handle = hid_state.handle;
        if (handle != 0xfffe && hid_state.report_count) {
            const ReportMap *map = hid_state.map;
            unsigned count = hid_state.report_count;
            for (unsigned i=0; i<count; ++i) {
                if (!map[i].config_handle) continue;
                uint16_t group_end;
                const Attribute *attr = hid_attribute(map[i].config_handle,&group_end);
                if (attr) hid_clear_config(handle,attr->value);
            }
        }
        hid_state.ready = 0;
        hid_protocol = 1;
        hid_parameter(0x415,&bonded);
        if (bonded && (hid_state.options->flags & 2)) advertise_again();
        if (hid_state.pairing_status == 4) {
            advertise_again();
            hid_state.pairing_status = 0;
        }
    }
    if (hid_state.client && hid_state.client->role) hid_state.client->role(role,event);
    hid_state.role = role;
}

void hid_set_callbacks(ReadyCallback ready, EventCallback event, unsigned report, unsigned service)
{
    hid_state.on_ready = ready;
    hid_state.on_event = event;
    hid_install_report_hook(report);
    hid_install_service_hook(service);
}

static __attribute__((noinline)) void apply_hid_task_init(void)
{
    hid_state.task = register_event_task(hid_task_events);
    uint8_t enabled = 1;
    hid_set_bond(0x414,1,&enabled);
    wireless_queue_reset(&hid_reports);
    hid_init_gap(-1);
    hid_init_gatt(-1);
    hid_device_info();
    hid_register_battery();
    hid_register_scan();
    hid_battery_hook(hid_ignore_battery);
    hid_scan_hook(hid_ignore_scan);
    hid_register_hooks(hid_service_ready,hid_forward_event);
    hid_post(hid_state.task,START);
    hid_state.progress = 0;
    hid_state.ready = 0;
}
void hid_task_init(void)
{
    apply_hid_task_init();
}

typedef struct {
    uint16_t handle, length;
    uint8_t *data;
} GattNotification;


extern unsigned hid_client_config(unsigned, const void *);
extern uint8_t *hid_allocate(unsigned, unsigned, unsigned, uint16_t *, unsigned);
extern int hid_notify(unsigned, GattNotification *, unsigned);
extern void hid_release_notification(GattNotification *, unsigned);
extern void hid_disconnect(unsigned);

int hid_enqueue_input(unsigned route, const uint8_t *data, unsigned size)
{
    /* The stripped report callbacks forward this result. With neither
     * a live nor a deferred link the route argument is returned intact. */
    if (!hid_state.ready && !hid_state.deferred) return (int)route;
    TxQueue *q = &hid_reports;
    int status = wireless_enqueue(q,hid_state.progress,data,size,route);
    if (status == -1) {
        /* Full ring: discard the backlog, then retry this input once. */
        while (hid_queue_count(q) > 0) hid_queue_pop(q);
        status = wireless_enqueue(q,hid_state.progress,data,size,route);
    }
    if (!status && hid_state.ready) {
        ++hid_state.progress;
        return hid_queue_step();
    }
    return status;
}

int hid_submit(unsigned id, unsigned type, unsigned size, const uint8_t *data)
{
    enum { NOT_CONNECTED = 0x10, NO_BUFFER = 0x13, NOT_ENABLED = 0x15, NOTIFICATION = 0x1b };
    if (hid_state.role != CONNECTED) {
        if (hid_state.role != 2) {
            uint8_t bonded = 0;
            hid_parameter(0x415,&bonded);
            if (bonded) {
                hid_advertising_param(3,32);
                hid_advertising_param(4,32);
                hid_advertising_param(1,2);
                uint8_t enabled = 1;
                hid_set_role(0x305,1,&enabled);
            } else {
                advertise_again();
            }
        }
        return NOT_CONNECTED;
    }
    if (!hid_state.ready) return NOT_CONNECTED;
    for (unsigned i=0; i<hid_state.report_count; ++i) {
        const ReportMap *map = &hid_state.map[i];
        if (map->id != id || map->type != type || map->protocol != hid_protocol) continue;
        uint16_t group_end;
        const Attribute *attr = hid_attribute(map->config_handle,&group_end);
        if (!attr || !(hid_client_config(hid_state.handle,attr->value)&1)) break;
        GattNotification tx = {map->value_handle,(uint16_t)size,0};
        tx.data = hid_allocate(hid_state.handle,NOTIFICATION,tx.length,0,0);
        if (!tx.data) return NO_BUFFER;
        copy_bytes(tx.data,data,size);
        int status = hid_notify(hid_state.handle,&tx,0);
        if (status) hid_release_notification(&tx,NOTIFICATION);
        return status;
    }
    return NOT_ENABLED;
}

void hid_stop_peripheral(void)
{
    TxQueue *q = &hid_reports;
    while (hid_queue_count(q) > 0 && hid_state.ready) {
        TxEntry *item = hid_queue_front(q);
        hid_route_input(item->destination,item->payload,item->length);
        hid_queue_pop(q);
    }
    if (hid_state.role == CONNECTED) hid_disconnect(hid_state.handle);
    uint8_t enabled = 0;
    hid_get_role(0x305,&enabled);
    if (enabled == 1) {
        uint8_t disabled = 0;
        hid_set_role(0x305,1,&disabled);
    }
}
