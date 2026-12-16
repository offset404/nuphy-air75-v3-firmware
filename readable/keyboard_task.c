/* One event is handled per dispatch. Preserve event priority, including
 * the combined cancellation of pending suspend messages on wake. */
#include "drive_level.h"

enum KeyboardEvent {
    SCAN=1, EFFECTS=4, SUSPEND=16, SLEEP=32, PLAY=64,
    STOP=128, COMMAND=256, WAKE=512
};
extern uint8_t keyboard_task_id, transport_mode, standby_minutes;
extern uint8_t pending_command, command_duration, wake_requested;
extern unsigned arm_radio_event(unsigned task, unsigned event, unsigned delay);
extern void stop_radio_event(unsigned task,unsigned event);
extern unsigned clear_task_events(unsigned,unsigned), set_task_events(unsigned,unsigned);
extern void pre_scan_hook(void), poll_inputs(void), release_on_mode_change(void);
extern void run_input_services(void), light_tick(void), side_tick(void);
extern void prepare_usb(void), play_macro_event(void), io_quiesce(void);
extern unsigned guard_a(void), guard_b(unsigned), guard_c(unsigned);

static void cancel_event(unsigned mask)
{
    stop_radio_event(keyboard_task_id,mask);
    clear_task_events(keyboard_task_id,mask);
}

unsigned keyboard_task(unsigned task, unsigned pending)
{
    if (pending & WAKE) {
        if (wake_requested) {
            wake_requested = 0;
            cancel_event(SUSPEND);
            arm_radio_event(keyboard_task_id,EFFECTS,7);
            set_task_events(keyboard_task_id,SCAN);
            cancel_event(SLEEP);
            prepare_usb();
        }
        return (uint16_t)(pending & ~(WAKE | SUSPEND | SLEEP));
    }
    if (pending & SCAN) {
        pre_scan_hook();
        poll_inputs();
        release_on_mode_change();
        run_input_services();
        arm_radio_event(task,SCAN,transport_mode==4 ? 1 : 3);
        return pending ^ SCAN;
    }
    if (pending & SUSPEND) {
        cancel_event(EFFECTS);
        cancel_event(SCAN);
        cancel_event(PLAY);
        return pending ^ SUSPEND;
    }
    if (pending & EFFECTS) {
        light_tick();
        side_tick();
        arm_radio_event(task,EFFECTS,7);
        return pending ^ EFFECTS;
    }
    if (pending & SLEEP) {
        io_quiesce();
        return pending ^ SLEEP;
    }
    if (pending & PLAY) {
        play_macro_event();
        return pending ^ PLAY;
    }
    if (pending & STOP) {
        cancel_event(PLAY);
        return pending ^ STOP;
    }
    if (pending & COMMAND) {
        unsigned command = pending_command, seconds = command_duration;
        pending_command = command_duration = 0;
        switch (command) {
        case 1: guard_a(); break;
        case 2: guard_b(0); break;
        case 3: guard_c(seconds * 1000); break;
        }
        return pending ^ COMMAND;
    }
    return 0;
}

static __attribute__((noipa)) void schedule_sleep(void)
{
    arm_radio_event(keyboard_task_id,SLEEP,standby_minutes*96000);
}

void enter_standby(void)
{
    arm_radio_event(keyboard_task_id,SUSPEND,0);
    schedule_sleep();
}

static __attribute__((noipa)) unsigned queue_command(unsigned command, unsigned duration)
{
    pending_command = command;
    command_duration = duration;
    arm_radio_event(keyboard_task_id,COMMAND,32);
    return 1;
}

unsigned cfg_request(unsigned command, unsigned duration)
{
    if (keyboard_task_id==0xff || pending_command || (uint8_t)(command-1)>2) return 0;
    if (command == 3) {
        if (!duration) duration = 8;
        if (duration > 30) return 0;
    } else duration = 0;
    return queue_command(command,duration);
}

extern uint32_t ble_running;
extern const char ble_start_message[];
extern void log_parameters(const char *, ...);
extern void wireless_stop(void), start_services(uint32_t,unsigned);
extern void wireless_defaults(void), start_task(void);
extern unsigned set_transport_mode(unsigned);
extern int wireless_open(void);
void restore_ble(void)
{
    if (ble_running) {
        ble_running = 0;
        wireless_stop();
        if (ble_running) return;
    }
    log_parameters(ble_start_message);
    start_services(UINT32_MAX,0);
    wireless_defaults();
    set_transport_mode(1);
    wireless_open();
    start_task();
    ble_running = 1;
}

extern uint8_t led_levels[2], gauge_value, high_indicator_settings[7], force_primary_b;
extern void adc_select_input(void), mark_timer_two(void), io_load_profiles(void);
extern void set_mode_byte(unsigned), load_config_marker(void);
extern void set_led_drive(unsigned), sample_mode_switch(void);
extern void read_nv(void *,unsigned,unsigned);
extern void update_changed_region(const uint8_t *,unsigned,unsigned);
extern void link_configure(unsigned,unsigned,unsigned,unsigned);
extern void ble_connected(const char *), notify_ble_disconnect(void);
extern void connection_hook(uint8_t leds);
extern void request_keyboard_sleep(unsigned);

static void input_pin(unsigned mask, unsigned pull_up)
{
    volatile uint32_t *const port = (volatile uint32_t *)0x400010a0;
    port[5] &= ~mask;
    if (pull_up) port[4] |= mask;
    else port[4] &= ~mask;
    port[0] &= ~mask;
}

void initialize_board_io(void)
{
    input_pin(1u << 5,1);
    input_pin(1u << 6,1);
    input_pin(1u << 4,0);
    input_pin(1u << 7,1);
    adc_select_input();
    mark_timer_two();
    io_load_profiles();
    set_mode_byte(0xaa);
    link_configure((uintptr_t)ble_connected,(uintptr_t)notify_ble_disconnect,
                   (uintptr_t)connection_hook,(uintptr_t)request_keyboard_sleep);
    load_config_marker();
    unsigned level = drive_level(gauge_value);
    led_levels[0] = led_levels[1] = level;
    set_led_drive(level * 257);
    read_nv(high_indicator_settings,0x61,7);
    if (high_indicator_settings[0] != 0x55) {
        high_indicator_settings[0] = 0x55;
        high_indicator_settings[6] = 1;
        update_changed_region(high_indicator_settings,0x61,7);
    }
    read_nv(high_indicator_settings,0x61,7);
    read_nv(&force_primary_b,0x6b,1);
    sample_mode_switch();
}

extern unsigned page_operation(unsigned,unsigned,void *,unsigned);
extern const uint8_t default_transport[];
extern uint8_t transport_started;
extern void install_transport(const void *), configure_then_notify(void);
static __attribute__((noipa)) uint8_t read_transport_marker(void)
{
    uint8_t marker;
    while ((uint8_t)page_operation(11,0x4f00,&marker,1)) {}
    return marker;
}

void select_transport(void)
{
    if (read_transport_marker() == 5) {
        /* Factory breakpoint. The next stock address is configure_then_notify.
         * Only call it if a debugger resumes after the breakpoint. */
        __asm__ volatile("ebreak" ::: "memory");
        configure_then_notify();
        return;
    }
    transport_started = 1;
    install_transport(default_transport);
}
