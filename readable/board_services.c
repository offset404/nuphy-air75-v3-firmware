/* Boot sequence, radio and power event bridges. */
#include "report_transport.h"
#include <stdbool.h>
typedef uint8_t Byte;
typedef struct {
    unsigned settle_start, last_sample;
    Byte full, reserved[3];
    unsigned phase;
} BatterySampler;
typedef struct {
    unsigned active;
    Byte pending, reserved, deferred;
} LedTransfer;
extern Byte transport_mode, transport_phase, gauge_source;
extern volatile Byte battery_full;
extern volatile BatterySampler battery_sampler;
extern Byte keyboard_task_id, wake_requested, ble_connected_flag;
extern uint16_t mode_idle_ticks;
extern unsigned ble_running;
extern Byte transport_started, wake_state, gauge_sensor_present, side_platform;
extern LedTransfer led_transfer;
extern const char keyboard_model[], keyboard_name_format[], msg_connected[], msg_disconnected[];
extern const char msg_ble_connected[], msg_ble_disconnected[], msg_request_sleep[];
extern int radio_hex(char *,const char *,...);
extern void hid_log(const char *,...);
extern void power_gpio_b(unsigned,unsigned), high_delay(unsigned), initialize_transport(void);
extern unsigned consume_mode_marker(void);
extern void transport_start(void), prepare_inputs(void), reset_input_transport(void);
extern void run_main_callback(void), usb_led_update(Byte);
extern int battery_report(unsigned);
extern void io_restart_port(void), io_check_idle(void), io_poll_holds(void), io_poll_link(void);
extern void io_save_profiles(void), io_poll_switch(void);
extern void power_accumulate_intervals(void), power_poll_supply(void), battery_poll(void);
extern void wireless_resume(void), radio_shutdown(void), wireless_boot(void), wireless_stop(void);
extern unsigned ticks(void), transport_mode_flag(void);
extern int link_for_slot(unsigned);
extern const ReportTransport *power_selected_transport(void);
extern void io_select_transport(const ReportTransport *);
extern TransportState *transport_if_ready(void);
extern void set_boot_mode(void), release_led_bus(void), reset_time(void);
extern unsigned register_event_task(unsigned (*)(unsigned,unsigned)), keyboard_task(unsigned,unsigned);
extern unsigned set_task_events(unsigned,unsigned), hid_post_delayed(unsigned,unsigned,unsigned);
extern unsigned input_allowed(void), input_seen(void), accept_keycode(unsigned), allow_page_commit(void);

unsigned side_powered(void) { return wake_state; }
unsigned gauge_can_limit(void) { return gauge_sensor_present; }
unsigned battery_full_flag(void) { return battery_full; }
Byte profile_code(void) { return side_platform; }

int device_name(unsigned index,char *dst)
{
    return radio_hex(dst,keyboard_name_format,keyboard_model,index+1);
}

int app_main(void)
{
    power_gpio_b(0xc00,0);
    high_delay(150);
    if (!consume_mode_marker()) return 0;
    initialize_transport();
    transport_start();
    prepare_inputs();
    reset_input_transport();
    for (;;) run_main_callback();
}

static __attribute__((noinline)) void apply_battery_resample(void)
{
    battery_sampler.phase = 2;
    battery_sampler.settle_start = ticks();
}
void battery_resample(void)
{
    apply_battery_resample();
}

static __attribute__((noinline)) void apply_battery_mark_charge(void)
{
    battery_sampler.phase = 1;
    battery_sampler.last_sample = ticks();
}
void battery_mark_charge(void)
{
    apply_battery_mark_charge();
}

enum { RECEIVER=3, WIRED=4, LINKED=3, UNLINKED=4 };

void notify_connect(void)
{
    hid_log(msg_connected);
    transport_phase = LINKED;
    mode_idle_ticks = 0;
}

void notify_disconnect(void)
{
    hid_log(msg_disconnected);
    transport_phase = UNLINKED;
}

void notify_ble_disconnect(void)
{
    hid_log(msg_ble_disconnected);
    transport_phase = UNLINKED;
    ble_connected_flag = 0;
}

void connection_hook(Byte leds)
{
    usb_led_update(leds);
}

void ble_connected(const char *address)
{
    hid_log(msg_ble_connected,address);
    transport_phase = LINKED;
    mode_idle_ticks = 0;
    ble_connected_flag = 1;
    if (gauge_source) battery_report(100);
    else battery_resample();
}

void request_keyboard_sleep(unsigned state)
{
    if (state == 1) {
        hid_log(msg_request_sleep);
        io_restart_port();
    }
}

unsigned save_channel(void)
{
    unsigned selected = transport_mode_flag();
    transport_phase = link_for_slot(selected) ? 2 : 1;
    return selected;
}

void stop_ble(void)
{
    ble_running = 0;
    wireless_stop();
}

void stop_channel(void)
{
    unsigned mode = transport_mode_flag();
    wireless_resume();
    if (mode == RECEIVER) radio_shutdown();
    else stop_ble();
}

void close_transport(void)
{
    io_select_transport(power_selected_transport());
    wireless_boot();
}

bool wireless_mode(void)
{
    return transport_mode != WIRED;
}

void poll_services(void)
{
    power_accumulate_intervals();
    io_poll_link();
    io_poll_holds();
    io_check_idle();
    io_save_profiles();
    io_poll_switch();
    power_poll_supply();
    battery_poll();
}

void restart_device(void)
{
    TransportState *table = transport_if_ready();
    if (table) table->reboot();
}

void restart_to_loader(void)
{
    set_boot_mode();
    restart_device();
}

/* These three extension points are intentionally inert in this model:
 * the original entries are ret, li a0,0 + ret, and ret, respectively. */
void prepare_profile(void) {}
unsigned profile_table(void) { return 0; }
void led_select_hook(void) {}

void finish_led_transfer(void)
{
    if (!led_transfer.active) return;
    if (led_transfer.deferred) led_transfer.pending = 1;
    else release_led_bus();
}

void prepare_input_clock(void)
{
    reset_time();
}

void radio_start_task(void)
{
    unsigned task = register_event_task(keyboard_task);
    keyboard_task_id = task;
    hid_post_delayed(task,1,0);
    hid_post_delayed(keyboard_task_id,4,0);
}

void notify_enabled(Byte enabled)
{
    wake_requested = enabled;
    if (enabled && keyboard_task_id != 0xff) set_task_events(keyboard_task_id,512);
}

Byte mode_flag(void) { return wake_requested; }
void clear_mode_flag(void) { wake_requested = 0; }

void schedule_event_64(int ms)
{
    /* Preserve the controller's 32-bit product and signed division. */
    int us = (int)(ms * 1000u);
    hid_post_delayed(keyboard_task_id,64,us/625);
}

void finish_macro(void)
{
    hid_post_delayed(keyboard_task_id,128,0);
}

unsigned finish_page(unsigned first,unsigned end)
{
    (void)first;
    (void)end;
    return allow_page_commit();
}

unsigned validate_input(uint16_t code,void *record)
{
    (void)record;
    return input_allowed() ? accept_keycode(code) : 0;
}

void after_key(unsigned code,void *record)
{
    (void)code;
    (void)record;
    if (transport_started == 2) input_seen();
}
