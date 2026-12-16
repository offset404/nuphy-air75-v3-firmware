/* BLE peripheral role, advertising, and the deferred connection update.
 * Timeouts use scheduler ticks. Only the low nibble identifies a role. */
#include "role_callbacks.h"
#include "radio_abi.h"

enum {
    START=1, UPDATE=4, PHY=8, LED_TIMEOUT=16, IDLE=32, ADVERTISE=64, MESSAGE=0x8000,
    NO_TASK=0xff, NO_LINK=0xfffe, ACTIVE=0x80, PENDING=1, UPDATE_DELAY=2000,
    ROLE_KEY=0x301, AD_ENABLE=0x305, AD_DATA=0x306, SCAN_DATA=0x307,
    REUSE_LINK=0x30c, TX_PHY=0x313, RX_PHY=0x314, NAME_LIMIT=200
};

typedef struct { uint16_t minimum, maximum, latency, timeout; } Intervals;
typedef struct {
    Intervals preferred;
    Byte reserved[8], renew, padding[3];
    unsigned deadline;
    Byte flags, fast, omit_field, hidden, advertise, spare[3];
    Address peer;
} Peripheral;
typedef struct {
    const signed char *name;
    unsigned name_length;
    Byte renew_address;
} BleStart;
typedef struct {
    Byte event, status, opcode, reserved;
    union {
        struct { Address peer; uint16_t handle; } established;
        struct { uint16_t handle; Byte reason; } terminated;
    };
} RoleEvent;
typedef struct {
    void (*connected)(const char *);
    void (*disconnected)(unsigned);
    void (*idle)(unsigned);
} Hooks;
typedef struct { Byte prefix[27], flags, tail[20]; } ChannelRecord;
typedef void (*OutputHook)(unsigned);

_Static_assert(offsetof(Peripheral,peer)==32 && offsetof(Peripheral,deadline)==20 &&
               offsetof(RoleEvent,established.handle)==10 && sizeof(ChannelRecord)==48,
               "BLE state layout");

extern Peripheral peripheral_state;
extern Byte peripheral_task, scan_response[15];
extern uint16_t peripheral_handle;
extern Hooks peripheral_hooks;
extern const Byte peripheral_options[], peripheral_client[];
extern void configure_gap_value(unsigned,unsigned,const void *);
extern void post_delayed_bits(unsigned,unsigned,unsigned);
extern void post_task_bits(unsigned,unsigned);
extern void stop_radio_event(unsigned,unsigned);
extern void cancel_task_timer(unsigned,unsigned);
extern unsigned register_event_task(unsigned (*)(unsigned,unsigned));
extern unsigned peripheral_clock(void);
extern unsigned peer_has_flags(unsigned,unsigned);
extern unsigned request_connection_update(unsigned,unsigned,unsigned,unsigned,unsigned,unsigned);
extern unsigned request_phy_update(unsigned,unsigned,unsigned,unsigned,unsigned);
extern void *take_task_message(unsigned);
extern void release_task_message(void *);
extern void set_channel_linked(unsigned);
extern unsigned enable_switch(void), parameter_415(void), transport_mode_flag(void);
extern int link_for_slot(unsigned);
extern const Address *current_link(void);
extern void set_identity_address(unsigned,const Address *);
extern unsigned read_stack_item(unsigned,unsigned,void *);
extern void report_link_issue(unsigned);
extern OutputHook read_radio_a(void);
extern void store_pair(const void *,const void *);
extern unsigned register_hid_profile(void);
extern unsigned set_battery_threshold(unsigned,unsigned,const Byte *);
extern unsigned load_record(void *);
extern void update_record(void *);
extern void copy_bytes(void *,const void *,unsigned);
extern void fill_bytes(void *,unsigned,unsigned);
extern int equal_bytes(const void *,const void *,unsigned);
extern void *memset(void *,int,size_t);
extern unsigned string_printf(char *,const char *,...);
extern void wireless_log(const char *,...);
extern const char radio_hex_format[],ble_phy_message[],ble_initialized_message[];
extern const char ble_advertising_message[],ble_connected_ad_message[],ble_timeout_message[];
extern const char ble_remote_message[],ble_local_message[],ble_mic_message[];
extern const char ble_param_message[],ble_disconnect_message[],ble_adv_timeout_message[];
extern const char ble_error_message[],ble_update_message[];

void set_peripheral_intervals(unsigned mode)
{
    Peripheral *s = &peripheral_state;
    Byte phy = mode==1 ? 3 : 1;
    s->fast = mode==1;
    s->preferred = s->fast ? (Intervals){6,9,0,100} : (Intervals){12,12,0,600};
    hid_set_role(TX_PHY,1,&phy);
    hid_set_role(RX_PHY,1,&phy);
    Intervals params = s->preferred;
    configure_gap_value(4,sizeof params,&params);
    /* First scan-response field is a little-endian interval pair. */
    copy_bytes(scan_response+2,&s->preferred,4);
}

static __attribute__((noinline)) void shortened_scan_response(void)
{
    /* Remove the second length-prefixed field, preserving the first. */
    Byte shortened[sizeof scan_response];
    unsigned first = scan_response[0]+1u;
    if (first>=sizeof scan_response) return;
    unsigned skip = scan_response[first]+1u;
    if (first+skip>sizeof scan_response) return;
    copy_bytes(shortened,scan_response,first);
    copy_bytes(shortened+first,scan_response+first+skip,sizeof scan_response-first-skip);
    hid_set_role(SCAN_DATA,sizeof scan_response-skip,shortened);
}

void publish_scan_response(void)
{
    if (peripheral_state.hidden) return;
    if (!peripheral_state.omit_field) {
        hid_set_role(SCAN_DATA,sizeof scan_response,scan_response);
        return;
    }
    shortened_scan_response();
}

static void cancel_event(unsigned event)
{
    stop_radio_event(peripheral_task,event);
    cancel_task_timer(peripheral_task,event);
}

static void cancel_update(void)
{
    peripheral_state.flags &= ACTIVE;
    if (peripheral_task != NO_TASK) cancel_event(UPDATE);
}

static __attribute__((noinline)) void schedule_update(void)
{
    Peripheral *s = &peripheral_state;
    cancel_update();
    if (!(s->flags & ACTIVE) || peripheral_task==NO_TASK || peripheral_handle==NO_LINK)
        return;
    s->flags |= PENDING;
    s->deadline = peripheral_clock()+UPDATE_DELAY;
    post_delayed_bits(peripheral_task,UPDATE,UPDATE_DELAY);
}

void set_os_mode(unsigned mode)
{
    if (!(peripheral_state.flags & ACTIVE) || peripheral_task==NO_TASK ||
        mode>1 || peripheral_state.fast==mode) return;
    set_peripheral_intervals(mode);
    publish_scan_response();
    schedule_update();
}

void apply_connection_update(void)
{
    Peripheral *s = &peripheral_state;
    if ((s->flags & (ACTIVE|PENDING)) != (ACTIVE|PENDING) ||
        peripheral_task==NO_TASK || peripheral_handle==NO_LINK ||
        !peer_has_flags(peripheral_handle,1)) {
        cancel_update();
        return;
    }
    unsigned now = peripheral_clock();
    if ((int32_t)(now-s->deadline)<0) {
        post_delayed_bits(peripheral_task,UPDATE,s->deadline-now);
        return;
    }
    cancel_update();
    const Intervals *p = &s->preferred;
    unsigned result = request_connection_update(peripheral_handle,p->minimum,p->maximum,
                                                 p->latency,p->timeout,peripheral_task);
    if (result) wireless_log(ble_update_message,result);
}

static void advertise(Byte enable)
{
    hid_set_role(AD_ENABLE,1,&enable);
}

unsigned peripheral_events(unsigned task,unsigned pending)
{
    (void)task;
    if (pending & MESSAGE) {
        void *message = take_task_message(peripheral_task);
        if (message) release_task_message(message);
        return pending ^ MESSAGE;
    }
    if (pending & START) return pending ^ START;
    if (pending & ADVERTISE) {
        advertise(1);
        return pending ^ ADVERTISE;
    }
    if (pending & UPDATE) {
        apply_connection_update();
        return pending ^ UPDATE;
    }
    if (pending & PHY) {
        unsigned status = request_phy_update(peripheral_handle,0,8,8,0);
        wireless_log(ble_phy_message,status);
        return pending ^ PHY;
    }
    if (pending & LED_TIMEOUT) {
        OutputHook output = read_radio_a();
        if (output) output(0);
        return pending ^ LED_TIMEOUT;
    }
    if (pending & IDLE) {
        if (peripheral_hooks.idle) peripheral_hooks.idle(1);
        return pending ^ IDLE;
    }
    return 0;
}

void stop_ble_services(void)
{
    cancel_update();
    peripheral_state.flags = 0;
    peripheral_handle = NO_LINK;
    peripheral_state.advertise = 0;
    if (peripheral_task!=NO_TASK) cancel_task_timer(peripheral_task,START);
}

static __attribute__((noinline)) void publish_name(const BleStart *settings)
{
    /* AD flags, keyboard appearance, complete local name. Use the enclosing
     * configuration's 200-byte name capacity for temporary storage. */
    Byte packet[9+NAME_LIMIT];
    unsigned n = settings->name_length;
    if (n>NAME_LIMIT) return;
    packet[0]=2; packet[1]=1; packet[2]=5;
    packet[3]=3; packet[4]=0x19; packet[5]=0xc1; packet[6]=3;
    packet[7]=n+1; packet[8]=9;
    copy_bytes(packet+9,settings->name,n);
    if (peripheral_state.renew) set_channel_linked(0);
    set_peripheral_intervals(enable_switch());
    unsigned bonded = parameter_415();
    hid_advertising_param(3,bonded ? 32 : 80);
    hid_advertising_param(4,bonded ? 32 : 80);
    hid_advertising_param(1,bonded ? 2 : 60);
    peripheral_state.omit_field = 0;
    peripheral_state.hidden = 0;
    hid_set_role(AD_DATA,n+9,packet);
    publish_scan_response();
    configure_gap_value(0,n,settings->name);
}

void begin_advertising(const BleStart *settings)
{
    peripheral_task = register_event_task(peripheral_events);
    peripheral_handle = NO_LINK;
    peripheral_state.flags = ACTIVE;
    if (peripheral_task!=NO_TASK) cancel_event(UPDATE);
    peripheral_state.renew = settings->renew_address;
    publish_name(settings);

    unsigned passcode = 0;
    Byte pairing=1, mitm=0, io=3, bonding=1, threshold=6;
    hid_set_bond(0x407,4,&passcode);
    hid_set_bond(0x400,1,&pairing);
    hid_set_bond(0x401,1,&mitm);
    hid_set_bond(0x402,1,&io);
    hid_set_bond(0x405,1,&bonding);
    set_battery_threshold(1,1,&threshold);
    register_hid_profile();
    store_pair(peripheral_options,peripheral_client);
    /* The stock argument order gives a zero count, not an eight-byte clear. */
    fill_bytes(peripheral_state.reserved,8,0);
    post_task_bits(peripheral_task,START);
    peripheral_state.advertise = 1;
}

void hid_reset_service(void)
{
    int linked = link_for_slot(transport_mode_flag());
    if (!peripheral_hooks.connected || !linked) return;
    char text[100];
    memset(text,0,sizeof text);
    for (unsigned i=0; i<6; ++i)
        string_printf(text+2*i,radio_hex_format,peripheral_state.peer.octet[i]);
    peripheral_hooks.connected(text);
}

static void initialized(void)
{
    wireless_log(ble_initialized_message);
    advertise(0);
    Address local = *current_link();
    set_identity_address(1,&local);
    int linked = link_for_slot(transport_mode_flag());
    Byte reuse = !peripheral_state.renew && linked;
    if (reuse) {
        Byte blank = 0;
        peripheral_state.hidden = 1;
        hid_set_role(AD_DATA,1,&blank);
        hid_set_role(SCAN_DATA,1,&blank);
    } else {
        Byte key[16];
        read_stack_item(2,sizeof key,key);
        key[0] += local.octet[5];
        hid_set_role(ROLE_KEY,sizeof key,key);
    }
    hid_set_role(REUSE_LINK,1,&reuse);
    post_delayed_bits(peripheral_task,ADVERTISE,160);
}

static void connected(const RoleEvent *event)
{
    if (event->opcode!=5 || event->status || peripheral_task==NO_TASK ||
        !(peripheral_state.flags & ACTIVE)) return;
    peripheral_handle = event->established.handle;
    cancel_event(IDLE);
    schedule_update();
    const Address *peer = &event->established.peer;
    copy_bytes(&peripheral_state.peer,peer,sizeof *peer);
    ChannelRecord record;
    load_record(&record);
    const Address empty = {{0}};
    if (equal_bytes(&empty,peer,sizeof empty)) {
        if (record.flags==0xff) record.flags=0;
        if (!(record.flags & 1)) {
            record.flags |= 1;
            update_record(&record);
        }
    }
    hid_reset_service();
    post_delayed_bits(peripheral_task,LED_TIMEOUT,2240);
}

static void waiting(const RoleEvent *event)
{
    unsigned reason = event->terminated.reason;
    if (event->opcode==5) wireless_log(ble_adv_timeout_message);
    if (event->opcode==6) {
        if ((peripheral_state.flags & ACTIVE) &&
            event->terminated.handle != peripheral_handle) return;
        cancel_update();
        peripheral_handle = NO_LINK;
        switch (reason) {
        case 8:
            wireless_log(ble_timeout_message,reason);
            report_link_issue(0x3d);
            break;
        case 0x13:
            wireless_log(ble_remote_message);
            peripheral_state.advertise=0;
            break;
        case 0x16: wireless_log(ble_local_message); break;
        case 0x3d:
            wireless_log(ble_mic_message);
            report_link_issue(0x3d);
            break;
        case 0x28: wireless_log(ble_param_message); break;
        case 0x15: post_delayed_bits(peripheral_task,IDLE,80); break;
        default: wireless_log(ble_disconnect_message,reason); break;
        }
        if (peripheral_hooks.disconnected) peripheral_hooks.disconnected(reason);
    }
    if (peripheral_state.advertise) advertise(1);
    else if (reason==0x13) post_delayed_bits(peripheral_task,IDLE,8000);
}

void peripheral_role_changed(unsigned role,const RoleEvent *event)
{
    switch (role & 15) {
    case 1: initialized(); break;
    case 2:
        if (event->opcode==3) wireless_log(ble_advertising_message);
        break;
    case 3: waiting(event); break;
    case 4: connected(event); break;
    case 5:
        if (event->opcode==3) wireless_log(ble_connected_ad_message);
        break;
    case 6: wireless_log(ble_error_message,event->opcode); break;
    }
}
