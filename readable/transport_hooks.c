/* Runtime transport selection for USB, BLE and the USB radio receiver.
 * Report ID 6 is part of the 20-byte bitmap sent to the receiver. */
#include "report_transport.h"
#include "rf_link.h"
#include "radio_abi.h"
#include <stdarg.h>

extern TransportState active_state;
extern const TransportState *saved_transport;
extern void io_select_transport(const void *);
extern void copy_bytes(void *,const void *,unsigned);
extern void submit_bitmap(uint8_t *), submit_primary(uint8_t *);
extern uint16_t key_options;
extern uint8_t previous_bitmap_mode;

static __attribute__((noinline)) void apply_release_on_mode_change(void)
{
    enum { BITMAP = 0x80 };
    if (previous_bitmap_mode == !!(key_options & BITMAP)) return;
    if (key_options & BITMAP) {
        BitmapReport empty={.report_id=REPORT_BITMAP};
        submit_bitmap((uint8_t *)&empty);
    } else {
        SixKeyReport empty={0};
        submit_primary((uint8_t *)&empty);
    }
    /* The callback may itself have changed the setting. */
    previous_bitmap_mode=!!(key_options & BITMAP);
}
void release_on_mode_change(void)
{
    apply_release_on_mode_change();
}

static __attribute__((noinline)) void apply_install_transport(const TransportState *source)
{
    if (!source) return;
    saved_transport=source;
    copy_bytes(&active_state,source,sizeof active_state);
}
void install_transport(const TransportState *source)
{
    apply_install_transport(source);
}
TransportState *transport_if_ready(void)
{
    return active_state.ready_marker ? &active_state : NULL;
}
void transport_action(void)
{
    if (active_state.action) active_state.action();
}
void transport_start(void)
{
    if (active_state.start) active_state.start();
}
void transport_detach(void)
{
    io_select_transport(NULL);
    active_state.action=NULL;
    active_state.action_aux=NULL;
    if (active_state.after_detach) active_state.after_detach();
}
void transport_restore(void)
{
    if (saved_transport) {
        active_state.action=saved_transport->action;
        active_state.action_aux=saved_transport->action_aux;
    }
    io_select_transport(&active_state.reports);
}

enum { KEY_CHANNEL, BITMAP_CHANNEL, SHARED_CHANNEL };
typedef struct {
    unsigned channel;
    uint8_t report[sizeof(BitmapReport)];
} TaggedPacket;
_Static_assert(sizeof(TaggedPacket)==24,"wireless report record");

__attribute__((noinline))
int radio_copy_tagged(unsigned channel,const void *data,unsigned size)
{
    TaggedPacket packet={.channel=channel};
    copy_bytes(packet.report,data,size);
    return rf_queue_report(0,(const uint8_t *)&packet,sizeof packet);
}
__attribute__((noinline))
int rf_tagged_enqueue(unsigned channel,const void *data,unsigned size)
{
    return radio_copy_tagged(channel,data,size);
}
int radio_tagged_control(const ControlReport *report)
{
    return rf_tagged_enqueue(SHARED_CHANNEL,report,sizeof *report);
}
int radio_tagged_bitmap(const BitmapReport *report)
{
    return rf_tagged_enqueue(BITMAP_CHANNEL,report,sizeof *report);
}
int radio_tagged_primary(const SixKeyReport *report)
{
    return rf_tagged_enqueue(KEY_CHANNEL,report,sizeof *report);
}
static __attribute__((noinline)) int apply_radio_tagged_pointer(const PointerPayload *mouse)
{
    uint8_t packet[1+sizeof *mouse];
    packet[0]=REPORT_MOUSE;
    copy_bytes(packet+1,mouse,sizeof *mouse);
    return rf_tagged_enqueue(SHARED_CHANNEL,packet,sizeof packet);
}
int radio_tagged_pointer(const PointerPayload *mouse)
{
    return apply_radio_tagged_pointer(mouse);
}

extern unsigned radio_running;
extern uint8_t radio_channel, service_started;
extern unsigned services_time;
extern void wireless_stop(void), mark_and_start(void);
extern unsigned page_operation(unsigned,unsigned,void *,unsigned), stable_counter(void);
extern void (*receiver_shutdown)(void);
typedef void (*RadioNotice)(unsigned);
extern void radio_request_save(RadioNotice);
extern void radio_set_callbacks(RadioNotice,RadioNotice,RadioNotice,RadioNotice);
extern unsigned rf_set_power(unsigned), rf_random_channel(void);
extern unsigned rf_start_burst(void), rf_start_auto(unsigned);

typedef struct {
    Address address;
    uint8_t reserved[2];
    unsigned page;
} RadioSlot;
extern RadioSlot radio_slots[4];
_Static_assert(sizeof(RadioSlot)==12,"radio slot size");
typedef struct {
    uint32_t reserved, type, start_ble, option;
    uint32_t receiver_address;
    uint8_t receiver_mode, reserved15[3];
    uint32_t receiver_frequency_khz, reuse_driver;
    signed char name[200];
} WirelessConfig;
extern WirelessConfig wireless_config;
enum { RECEIVER = 2 };

static __attribute__((noinline)) void apply_radio_shutdown(void)
{
    radio_running=0;
    wireless_stop();
}
void radio_shutdown(void)
{
    apply_radio_shutdown();
}
/* This stock startup hook is a single return instruction. */
void startup_radio_idle(void) {}
unsigned radio_read_words(unsigned address,unsigned count,void *destination)
{
    page_operation(11,address,destination,count*4);
    return 0;
}
static __attribute__((noinline)) unsigned apply_selected_slot(void)
{
    return radio_channel;
}
unsigned selected_slot(void)
{
    return apply_selected_slot();
}
static __attribute__((noinline)) const Address *apply_current_link(void)
{
    return &radio_slots[radio_channel].address;
}
const Address *current_link(void)
{
    return apply_current_link();
}
unsigned transport_mode_flag(void) { return selected_slot(); }
unsigned radio_mode(unsigned type)
{
    wireless_config.type=type;
    return 0;
}
void radio_parameters(unsigned address,unsigned mode,unsigned khz,unsigned reuse)
{
    wireless_config.receiver_address=address;
    wireless_config.receiver_mode=mode;
    wireless_config.receiver_frequency_khz=khz;
    wireless_config.reuse_driver=reuse;
}

/* Four RV32 callback addresses ultimately populate RfState. */
__attribute__((noinline))
void radio_save(unsigned connected,unsigned disconnected,unsigned leds,unsigned long_hold)
{
    radio_set_callbacks((RadioNotice)connected,(RadioNotice)disconnected,
                        (RadioNotice)leds,(RadioNotice)long_hold);
}
void radio_save_indirect(unsigned connected,unsigned disconnected,unsigned leds,unsigned long_hold)
{
    radio_save(connected,disconnected,leds,long_hold);
}
void radio_save_one(unsigned connected) { radio_request_save((RadioNotice)connected); }
void start_transport_stack(void) { mark_and_start(); }
void run_if_registered(void)
{
    if (receiver_shutdown) receiver_shutdown();
}

static __attribute__((noinline)) unsigned apply_elapsed_ms(void)
{
    if (!service_started) return 0;
    unsigned now=stable_counter();
    unsigned elapsed=now-services_time;
    if (now<services_time) elapsed+=0xa8c00000u;
    return ((uint64_t)elapsed*1000u) >> 15;
}
unsigned elapsed_ms(void)
{
    return apply_elapsed_ms();
}
unsigned cfg_link_set(unsigned power) { return rf_set_power(power); }
static __attribute__((noinline)) void apply_invalidate_slots(void)
{
    rf_settings.applied_power=0xff;
    rf_settings.power_status=0xff;
}
void invalidate_slots(void)
{
    apply_invalidate_slots();
}
static __attribute__((noinline)) void apply_rf_read_power(uint8_t *requested,uint8_t *applied,uint8_t *status)
{
    *requested=rf_settings.power;
    *applied=rf_settings.applied_power;
    *status=rf_settings.power_status;
}
void rf_read_power(uint8_t *requested,uint8_t *applied,uint8_t *status)
{
    apply_rf_read_power(requested,applied,status);
}
unsigned cfg_link_status(uint8_t *requested,uint8_t *applied,uint8_t *status)
{
    rf_read_power(requested,applied,status);
    return 1;
}
unsigned receiver_random_channel(void)
{
    return wireless_config.type==RECEIVER ? rf_random_channel() : 0;
}
unsigned receiver_start_burst(unsigned reserved)
{
    (void)reserved;
    return wireless_config.type==RECEIVER ? rf_start_burst() : 0;
}
unsigned receiver_start_auto(unsigned duration_ms)
{
    return wireless_config.type==RECEIVER ? rf_start_auto(duration_ms) : 0;
}

/* Formatter output sinks. The count-only destination and the console
 * discard function are independent hooks in the stock build. */
typedef void (*Output)(signed char,void *,unsigned,unsigned);
extern unsigned format_text(Output,void *,unsigned,const char *,va_list);
extern void discard_formatted_char(unsigned);
void format_put(signed char ch,void *destination,unsigned position,unsigned limit)
{
    if (position<limit) ((signed char *)destination)[position]=ch;
}
void format_ignore(signed char ch,void *destination,unsigned position,unsigned limit)
{
    (void)ch; (void)destination; (void)position; (void)limit;
}
void format_console(signed char ch,void *destination,unsigned position,unsigned limit)
{
    (void)destination; (void)position; (void)limit;
    if (ch) discard_formatted_char(ch);
}
int format_trace(char *text,unsigned limit,const char *format,va_list args)
{
    return (int)format_text(format_put,text,limit,format,args);
}
