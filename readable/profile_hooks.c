/* BLE service installation and event adapters, including default hooks.
 * The service tables and methods are initialized by the data section. */
#include "att_internal.h"
#include "input.h"

typedef void (*OutputCallback)(unsigned);
typedef struct { uint16_t handle; uint8_t enabled, reserved; } Subscription;
extern Subscription battery_clients[], scan_cccd[];
extern Attr battery_attributes[5], device_information[19], scan_attributes[6];
extern const Methods battery_methods, device_info_methods, scan_methods;
extern void hid_clear_config(unsigned,void *);
extern unsigned register_gatt_attributes(Attr *,unsigned,unsigned,const Methods *);
extern unsigned update_battery_level(unsigned), hid_parameter(unsigned,void *);
extern void high_print(const char *, ...);
extern const char rssi_message[];
extern void (*battery_change)(unsigned), (*scan_parameter_changed)(unsigned);

enum { MAX_KEY_BYTES = 16, ALL_CONNECTIONS = 0xffff };

void hid_register_battery(void)
{
    hid_clear_config(ALL_CONNECTIONS,battery_clients);
    register_gatt_attributes(battery_attributes,5,MAX_KEY_BYTES,&battery_methods);
}
void hid_device_info(void)
{
    register_gatt_attributes(device_information,19,MAX_KEY_BYTES,&device_info_methods);
}
void hid_register_scan(void)
{
    hid_clear_config(ALL_CONNECTIONS,scan_cccd);
    register_gatt_attributes(scan_attributes,6,MAX_KEY_BYTES,&scan_methods);
}
static __attribute__((noinline)) void apply_hid_battery_hook(OutputCallback handler)
{
    battery_change=handler;
}
void hid_battery_hook(OutputCallback handler)
{
    apply_hid_battery_hook(handler);
}
static __attribute__((noinline)) void apply_hid_scan_hook(OutputCallback handler)
{
    scan_parameter_changed=handler;
}
void hid_scan_hook(OutputCallback handler)
{
    apply_hid_scan_hook(handler);
}
void radio_rssi_notice(void) { high_print(rssi_message); }

__attribute__((noinline))
int radio_control_result(unsigned level)
{
    return update_battery_level(level) ? -1 : 0;
}
int battery_report(unsigned level) { return radio_control_result(level); }

typedef void (*ReadyCallback)(unsigned);
typedef void (*EventCallback)(unsigned,unsigned,unsigned,unsigned);

typedef struct {
    ReadyCallback ready;
    EventCallback event;
    OutputCallback idle;
} PeripheralHooks;
typedef struct {
    uint16_t value_handle, config_handle;
    uint8_t id, type, protocol, reserved;
} ReportMap;

extern PeripheralHooks peripheral_hooks;
extern OutputCallback report_changed;
extern const void *hid_link_options, *report_callbacks;
extern uint8_t peripheral_task, hid_ready, report_count;
extern unsigned hid_deferred;
extern ReportMap *report_table;
extern void hid_set_callbacks(ReadyCallback,EventCallback,unsigned,unsigned);
extern int hid_enqueue_input(unsigned,const uint8_t *,unsigned);
extern unsigned hid_post_delayed(unsigned,unsigned,unsigned);

static __attribute__((noinline)) void apply_reset_progress(void)
{
    hid_deferred=1;
    hid_ready=0;
}
void reset_progress(void)
{
    apply_reset_progress();
}
static __attribute__((noinline)) unsigned apply_get_progress(void)
{
    return hid_ready;
}
unsigned get_progress(void)
{
    return apply_get_progress();
}

static __attribute__((noinline)) void apply_store_pair(const void *options,const void *callbacks)
{
    report_callbacks=callbacks;
    hid_link_options=options;
}
void store_pair(const void *options,const void *callbacks)
{
    apply_store_pair(options,callbacks);
}
static __attribute__((noinline)) void apply_store_tagged(unsigned count,ReportMap *table)
{
    report_table=table;
    report_count=count;
}
void store_tagged(unsigned count,ReportMap *table)
{
    apply_store_tagged(count,table);
}
unsigned parameter_415(void)
{
    uint8_t bonded=0;
    hid_parameter(0x415,&bonded);
    return bonded;
}
static __attribute__((noinline)) void apply_schedule_on_success(unsigned status)
{
    enum { ADVERTISE=32, DELAY=80 };
    if (!status) hid_post_delayed(peripheral_task,ADVERTISE,DELAY);
}
void schedule_on_success(unsigned status)
{
    apply_schedule_on_success(status);
}

void hid_register_hooks(ReadyCallback ready,EventCallback event)
{
    peripheral_hooks.ready=ready;
    peripheral_hooks.event=event;
}
void hid_install_service_hook(unsigned callback)
{
    peripheral_hooks.idle=(OutputCallback)callback;
}
static __attribute__((noinline)) OutputCallback apply_read_radio_a(void)
{
    return report_changed;
}
OutputCallback read_radio_a(void)
{
    return apply_read_radio_a();
}
static __attribute__((noinline)) void apply_hid_install_report_hook(unsigned callback)
{
    report_changed=(OutputCallback)callback;
}
void hid_install_report_hook(unsigned callback)
{
    apply_hid_install_report_hook(callback);
}
void link_configure(unsigned ready,unsigned event,unsigned report,unsigned service)
{
    hid_set_callbacks((ReadyCallback)ready,(EventCallback)event,report,service);
}
int stripped_enqueue(unsigned channel,const void *packet,unsigned size)
{
    return hid_enqueue_input(channel,packet,size);
}

/* These entry points have no side effects in 1.0.23.6. The first six
 * consist only of a return. The other four load one literal and return.
 * Keeping distinct functions preserves customization points and addresses. */
void high_profile_hook(void) {}
void high_event_hook(void) {}
void hid_ignore_battery(unsigned event) { (void)event; }
void hid_ignore_scan(unsigned event) { (void)event; }
void prepare_pins(void) {}
void pre_scan_hook(void) {}
unsigned hid_default_status(void) { return 0; }
unsigned input_allowed(void) { return 1; }
unsigned input_seen(void) { return 1; }
unsigned notify_device_action(unsigned code,KeyRecord *record)
{
    (void)code;
    (void)record;
    return 1;
}
