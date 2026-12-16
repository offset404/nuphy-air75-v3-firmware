/* Mode keys, platform switch and idle transitions. Names inferred from
 * callers, stored profiles and GPIO use. Time constants are firmware ticks. */
#include <stdint.h>
#include <stddef.h>
#include "drive_level.h"
#include "report_transport.h"

typedef uint8_t Byte;
typedef uint32_t Word;
typedef struct {
    Word direction, inputs, set, clear, pull_up, pull_down;
    Word reserved[3], switch_status, wake_mask;
} BoardPins;

typedef struct {
    Byte current, requested, previous, connection;
    Byte reserved[3], platform, contacts, snapshot;
} Mode;

typedef struct {
    Byte pressed;
    Word duration;
    Byte handled;
} ChannelKey;

typedef struct {
    Word control, animation;
} MainLight;
typedef struct {
    MainLight main;
    Word side, indicators;
} LightProfile;

typedef struct {
    Byte tag, timeout, reserved, dark_timeout, separate, preference;
} Preferences;

typedef struct {
    Word power_check;
    Byte monitoring, pending, dark, switch_input;
    Byte suppress_caps, suspend_count, debounce, reserved0b;
    uint16_t reset_ticks;
    Byte reserved0e[2];
    Word switch_check;
    Byte reserved14[2], ble_code, reset_held, waking, sleep;
    Byte reserved1a, test_held, reserved1c, platform_changed, reserved1e[6];
    Word link_check, profile_check, reserved2c[3];
    Word hold_check, wired_table;
    uint16_t idle;
    Byte reserved42[8], side_dirty, reserved4b;
    Preferences prefs;
    Byte reserved52, flashes;
    uint16_t link_idle, rf_delay;
    Byte wireless, reserved59;
    uint16_t test_ticks;
} KeyTimers;
_Static_assert(sizeof(ChannelKey)==12 && sizeof(LightProfile)==16,"saved layouts");
_Static_assert(offsetof(KeyTimers,link_check)==0x24 && offsetof(KeyTimers,prefs)==0x4c
               && offsetof(KeyTimers,test_ticks)==0x5a,"timer layout");

extern Mode io_mode;
extern KeyTimers key_timers;
extern volatile BoardPins io_pins;
extern volatile Word io_irq_disable;
extern ChannelKey channel_keys[4];
extern MainLight main_light;
extern LightProfile light_edit, light_snapshot, light_bank_a, light_bank_b;
extern Byte profile_reset, preview_flags[5], matrix_preferences[18], light_level[2];
extern Byte base_layers;
extern uint16_t key_options;
extern SixKeyReport *primary;
extern BitmapReport *bitmap;
extern Word debounce_record;

extern Word ticks(void), elapsed_ticks(Word);
extern void set_wake_pin(unsigned);
extern unsigned side_powered(void), usb_is_suspended(void);
extern void stop_channel(void), close_transport(void);
extern unsigned save_channel(void);
extern void enable_matrix_wakeup(void), disable_usb_port(void), enter_standby(void);
extern void configure_pins_a(Word, Word), protected_set_mode(unsigned);
extern void sleep_clock(uint16_t), mark_timer_one(void), mark_timer_two(void);
extern void adc_select_input(void), usb_initialize(void);
extern void fill_lights(unsigned, unsigned, unsigned);
extern void (*const send_light_frame)(void);

enum { RADIO = 0, WIRED = 4, RADIO_SLOT = 3, CONNECTED = 3 };
enum { PLATFORM_LOW = 0xa1, PLATFORM_HIGH = 0xa2, NKRO = 0x80 };
enum { BANK_A = 0x425, BANK_B = 0x461, DELAY_A = 0x457, DELAY_B = 0x493 };

static unsigned light_value(void) { return main_light.control >> 24; }
static unsigned side_value(void) { return (light_edit.side >> 16) & 255; }
static unsigned lit(void) { return light_value() || side_value(); }

static void suspend_pins(void)
{
    enable_matrix_wakeup();
    disable_usb_port();
    io_pins.set |= 0x200;
    io_pins.pull_down &= ~0x200u;
    io_pins.direction |= 0x200;
    configure_pins_a(0x160,2);
}

void io_monitor_sleep(void)
{
    unsigned enabled = (light_edit.indicators >> 16) & 255;
    if (io_mode.current == WIRED) {
        if (enabled || usb_is_suspended()) {
            key_timers.suppress_caps = 1;
            set_wake_pin(0);
        }
    } else if (enabled) {
        key_timers.pending = 1;
        key_timers.suppress_caps = 1;
        set_wake_pin(0);
        key_timers.monitoring = 1;
        key_timers.switch_input = (io_pins.switch_status >> 21) & 1;
        suspend_pins();
        enter_standby();
    }
}

/* Firmware inserts a settling gap at each interrupt mask write.
 * One shared sequence covers all three power transitions. */
static inline void mask_port_irq(unsigned bit)
{
    io_irq_disable = 1u << bit;
    __asm__ volatile ("nop\n\tnop" ::: "memory");
}

static void disable_port(void)
{
    sleep_clock(26);
    protected_set_mode(1);
    close_transport();
    mask_port_irq(17);
    mask_port_irq(18);
}

void io_quiesce(void)
{
    if (io_mode.current != WIRED) stop_channel();
    save_channel();
    key_timers.pending = 1;
    disable_port();
    io_pins.wake_mask |= 0xf0300;
    mark_timer_one();
}

void io_restart_port(void)
{
    key_timers.pending = 0;
    set_wake_pin(0);
    if (io_mode.current == WIRED) return;
    stop_channel();
    suspend_pins();
    save_channel();
    disable_port();
    key_timers.monitoring = 0;
    io_pins.wake_mask |= 0xf0300;
    configure_pins_a(0x60,1);
    adc_select_input();
    mark_timer_two();
    usb_initialize();
    key_timers.pending = 0;
}

void io_request_sleep(void)
{
    key_timers.sleep = 1;
    io_monitor_sleep();
}

void io_request_restart(void)
{
    key_timers.sleep = 1;
    io_restart_port();
}

static __attribute__((noinline)) void update_timeouts(void)
{
    KeyTimers *t = &key_timers;
    if (t->rf_delay >= 12000) {
        t->rf_delay = 0;
        t->sleep = 1;
    }
    if (t->idle >= t->prefs.timeout * 6000u) {
        t->idle = 0;
        t->sleep = 1;
    }
    if (t->idle < t->prefs.dark_timeout * 100u || lit() || t->side_dirty
        || (io_pins.inputs & 16)) {
        t->dark = 0;
    } else if (io_mode.current != WIRED) {
        t->idle = 0;
        t->sleep = 1;
        t->dark = 1;
    }
}

void io_check_idle(void)
{
    KeyTimers *t = &key_timers;
    if (elapsed_ticks(t->power_check) < 50) return;
    t->power_check = ticks();
    if (!side_powered() && lit() && io_mode.current != WIRED) {
        if (!t->sleep) set_wake_pin(1);
    } else if (side_powered() && !lit() && !t->side_dirty && io_mode.current != WIRED) {
        fill_lights(0,0,0);
        send_light_frame();
        set_wake_pin(0);
    }
    if (t->sleep) {
        if (io_mode.current == WIRED || io_mode.connection == CONNECTED)
            io_monitor_sleep();
        else
            io_restart_port();
    }
    if (io_mode.current == WIRED) {
        if (!usb_is_suspended()) t->suspend_count = 0;
        else if (++t->suspend_count >= 50) t->sleep = 1;
    }
    update_timeouts();
}

/* Slots 0..2 are Bluetooth. Slot 3 uses the 2.4 GHz receiver. */
extern const Byte ble_reports[], receiver_reports[];
extern const char wired_warning[], switching_ble[], switching_receiver[];
extern void io_select_transport(const void *table);
extern void channel_log(const char *, ...);
extern unsigned transport_mode_flag(void);
extern int selected_link_bit(void);
extern int link_for_slot(unsigned);
extern void stop_ble(void), restart_radio_services(void), restore_ble(void), wireless_stop(void);
extern void radio_save_indirect(Word, Word, Word, Word);
extern void notify_connect(void), notify_disconnect(void), connection_hook(Byte);
extern void request_keyboard_sleep(Word);
extern unsigned receiver_pair(unsigned slot, Word address, Word callback);
extern void io_ble_select(unsigned slot, unsigned pair);
extern void flash_three_times(void), init_hook(void), reset_side_lighting(void);
extern void clear_macro_banks(void), reset_radio_channels(void), report_ack(void);
extern void primary_test(void);

static void attach_receiver(void)
{
    restart_radio_services();
    radio_save_indirect((Word)notify_connect, (Word)notify_disconnect,
                        (Word)connection_hook, (Word)request_keyboard_sleep);
    io_select_transport(receiver_reports);
}

static void remember_channel(unsigned slot)
{
    if (slot <= RADIO_SLOT) key_timers.wireless = (slot + 1) & 3;
    io_mode.current = key_timers.wireless;
    io_mode.requested = key_timers.wireless;
    io_mode.previous = key_timers.wireless;
}

static void select_channel(unsigned slot, int pair)
{
    if (io_mode.current == WIRED) {
        channel_log(wired_warning);
        return;
    }
    if (!pair && transport_mode_flag() == slot) return;
    if (slot == RADIO_SLOT) {
        if (io_mode.current != RADIO) stop_ble();
        if (pair) {
            io_select_transport(receiver_reports);
            receiver_pair(RADIO_SLOT,0x71764129,(Word)notify_connect);
        } else {
            attach_receiver();
            channel_log(switching_receiver);
        }
    } else {
        if (!pair) channel_log(switching_ble,slot + 1);
        io_select_transport(ble_reports);
        io_ble_select(slot,pair);
    }
    io_mode.connection = !pair && link_for_slot((Byte)slot) ? 2 : 1;
    remember_channel(slot);
}

/* Long press pairs once at sample 31. Releasing before then selects a slot. */
void io_channel_key(unsigned slot)
{
    ChannelKey *key = &channel_keys[slot];
    if (key->pressed == 1) {
        ++key->duration;
        if (!key->handled && (int32_t)key->duration > 30) {
            key->handled = 1;
            select_channel(slot,1);
        }
    } else {
        if (!key->handled && (int32_t)key->duration > 0) {
            key->handled = 1;
            select_channel(slot,0);
        }
        key->duration = 0;
    }
}

static void reset_lighting(void)
{
    flash_three_times();
    init_hook();
    reset_side_lighting();
    clear_macro_banks();
    reset_radio_channels();
}

static __attribute__((noinline)) void update_reset_hold(void)
{
    KeyTimers *t = &key_timers;
    if (!t->reset_held) t->reset_ticks = 0;
    else if (++t->reset_ticks >= 30) {
        t->reset_held = 0;
        reset_lighting();
        report_ack();
    }
}

void io_poll_holds(void)
{
    KeyTimers *t = &key_timers;
    if (elapsed_ticks(t->hold_check) < 100) return;
    t->hold_check = ticks();
    update_reset_hold();
    if (!t->test_held) t->test_ticks = 0;
    else if (++t->test_ticks >= 30) {
        primary_test();
        t->test_held = 0;
    }
    for (unsigned slot = 0; slot < 4; ++slot) io_channel_key(slot);
}

static __attribute__((noinline)) void show_connection(void)
{
    KeyTimers *t = &key_timers;
    if (io_mode.current == WIRED) {
        io_select_transport((const void *)t->wired_table);
        t->flashes = 0;
    } else if (io_mode.connection == CONNECTED) {
        t->rf_delay = 0;
        t->flashes = 0;
    } else {
        t->link_idle = 0;
        t->flashes = 3;
    }
}

void io_poll_link(void)
{
    KeyTimers *t = &key_timers;
    if (elapsed_ticks(t->link_check) < 50 && t->link_check) return;
    t->link_check = ticks();
    if ((Byte)(io_mode.current - 1) < 3 && !t->ble_code && selected_link_bit())
        io_mode.connection = 2;
    show_connection();
}

extern void read_nv(void *, unsigned, unsigned);
extern void io_save(const void *, unsigned, unsigned);
extern void load_lighting_profile(void), persist_lighting(void);
extern unsigned io_platform_bank(void);
extern void publish_light_profile(const LightProfile *copy);
extern void set_led_drive(unsigned);
extern void report_keyboard_state(void), set_layer_bits(Byte);
extern void set_os_mode(unsigned);
extern void clear_modifiers(void), clear_extra_modifiers(void), io_clear_reports(void);
extern void fill_bytes(void *,unsigned,unsigned), submit_bitmap(BitmapReport *), submit_primary(const SixKeyReport *);
extern void repeat_delay(unsigned);

/* The editable profile holds the current side settings. Its first two words
 * shadow the main lighting only while reading or saving a complete record. */
static LightProfile capture_profile(void)
{
    return (LightProfile){main_light, light_edit.side, light_edit.indicators};
}

static __attribute__((noinline)) void restore_profile_banks(void)
{
    light_bank_a = capture_profile();
    io_save(&light_bank_a,BANK_A,16);
    light_bank_b = capture_profile();
    io_save(&light_bank_b,BANK_B,16);
    debounce_record = 2;
    io_save(&debounce_record,DELAY_A,4);
    io_save(&debounce_record,DELAY_B,4);
}

void io_load_profiles(void)
{
    light_edit.side = 0x02030400;
    light_edit.indicators = (light_edit.indicators & 0xff000000u) | 0x010001;
    read_nv(&light_bank_a,BANK_A,16);
    read_nv(&light_bank_b,BANK_B,16);
    read_nv(&debounce_record,DELAY_A,4);
    if (!(light_bank_a.main.control & 0xfc) || !(light_bank_b.main.control & 0xfc)) {
        restore_profile_banks();
    }
    const LightProfile *bank = (io_pins.inputs & 64) ? &light_bank_a : &light_bank_b;
    main_light = bank->main;
    light_edit.side = bank->side;
    light_edit.indicators = bank->indicators;
    Preferences *p = &key_timers.prefs;
    read_nv(p,0x25,6);
    if (p->tag != 0xa5) {
        *p = (Preferences){0xa5,6,24,4,1,1};
        io_save(p,0x25,6);
    }
    load_lighting_profile();
}

static int profile_changed(void)
{
    return light_snapshot.main.control != main_light.control
        || light_snapshot.main.animation != main_light.animation
        || light_snapshot.side != light_edit.side
        || light_snapshot.indicators != light_edit.indicators;
}

static __attribute__((noinline)) void set_drive(void)
{
    unsigned value = drive_level(light_value());
    light_level[0] = light_level[1] = value;
    set_led_drive(value * 0x101);
}

void io_save_profiles(void)
{
    if (io_mode.snapshot) {
        light_snapshot = capture_profile();
        io_mode.snapshot = 0;
        key_timers.profile_check = ticks();
    }
    if (elapsed_ticks(key_timers.profile_check) < 50) return;
    key_timers.profile_check = ticks();
    if (profile_reset) {
        profile_reset = 0;
        reset_lighting();
        io_load_profiles();
        report_ack();
        io_mode.platform = (io_pins.inputs & 64) ? PLATFORM_HIGH : PLATFORM_LOW;
    }
    if (!profile_changed()) return;
    light_edit.main = main_light;
    if (io_mode.platform == PLATFORM_LOW) io_save(&light_edit,BANK_B,16);
    else if (io_mode.platform == PLATFORM_HIGH) io_save(&light_edit,BANK_A,16);
    persist_lighting();
    light_snapshot = capture_profile();
    if (!preview_flags[1] && !preview_flags[3])
        matrix_preferences[1] = light_value() / 2;
    matrix_preferences[3] = 4 - ((main_light.animation & 255) + 1) / 64;
    io_save(matrix_preferences,io_platform_bank() ? 0x47f : 0x443,18);
    LightProfile copy = light_edit;
    publish_light_profile(&copy);
    set_drive();
}

static void release_reports(unsigned restore_nkro)
{
    clear_extra_modifiers();
    clear_modifiers();
    io_clear_reports();
    key_options |= NKRO;
    fill_bytes(bitmap,0,20);
    submit_bitmap(bitmap);
    repeat_delay(5);
    key_options &= ~NKRO;
    fill_bytes(primary,0,8);
    submit_primary(primary);
    repeat_delay(5);
    key_options = (key_options & ~NKRO) | restore_nkro;
}

static void switch_wireless(void)
{
    unsigned slot = transport_mode_flag();
    io_mode.connection = link_for_slot(slot) ? 2 : 1;
    if (slot == RADIO_SLOT) attach_receiver();
    else {
        restore_ble();
        io_select_transport(ble_reports);
    }
    remember_channel(slot);
}

static inline __attribute__((always_inline)) void switch_wired(void)
{
    if (io_mode.current != WIRED) wireless_stop();
    io_select_transport((const void *)key_timers.wired_table);
    io_mode.current = WIRED;
}

void io_poll_switch(void)
{
    KeyTimers *t = &key_timers;
    t->switch_check = ticks();
    unsigned restore_nkro = key_options & NKRO;
    unsigned requested = io_mode.requested;
    /* Each contact is sampled separately and exactly once. */
    unsigned inputs = (io_pins.inputs >> 5) & 1;
    if (io_pins.inputs & 64) inputs |= 2;
    if (io_mode.contacts != inputs) {
        io_mode.contacts = inputs;
        t->debounce = 25;
        t->waking = 0;
        t->sleep = 0;
        t->idle = 0;
        t->rf_delay = 0;
        return;
    }
    if (t->debounce) {
        --t->debounce;
        return;
    }
    int select_wired = 0;
    if (!(inputs & 1)) {
        if (requested != io_mode.current && requested <= WIRED) {
            release_reports(restore_nkro);
            if (requested == WIRED) select_wired = 1;
            else switch_wireless();
        }
    } else if (io_mode.current != WIRED) {
        t->flashes = 3;
        t->link_idle = 0;
        release_reports(restore_nkro);
        select_wired = 1;
    }
    if (select_wired) switch_wired();

    int low = !(inputs & 2);
    set_os_mode(low);
    unsigned platform = low ? PLATFORM_LOW : PLATFORM_HIGH;
    unsigned layers = low ? 0x10 : 1;
    if (io_mode.platform == platform && base_layers == layers) return;
    t->platform_changed = 1;
    set_layer_bits(layers);
    io_mode.platform = platform;
    if (low) key_options |= NKRO;
    else key_options &= ~NKRO;
    release_reports(low ? NKRO : 0);
    report_keyboard_state();
    read_nv(&debounce_record,low ? DELAY_B : DELAY_A,4);
    if (preview_flags[0] == 1)
        for (unsigned i = 0; i < 5; ++i) preview_flags[i] = 0;
    if (t->prefs.separate == 1) {
        read_nv(&light_edit,low ? BANK_B : BANK_A,16);
        main_light = light_edit.main;
    }
    load_lighting_profile();
}

static __attribute__((noinline)) void save_levels(void)
{
    Byte levels[2] = { light_value(), side_value() };
    io_save(levels,io_mode.platform == PLATFORM_HIGH ? 0x39 : 0x4d,2);
}

void io_save_brightness(unsigned include_levels)
{
    if (include_levels) {
        save_levels();
    }
    io_save(&key_timers.prefs.preference,0x2a,1);
}
