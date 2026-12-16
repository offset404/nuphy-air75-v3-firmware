/* The two groups of ten auxiliary LEDs follow the 84 keyboard outputs.
 * Several independent timers share these groups. Preserve the order of
 * host LED reads, and let the caller arbitrate which animation runs. */
#include <stdint.h>
#include <stdbool.h>

typedef uint8_t Byte;
typedef uint32_t Tick;
typedef struct { Byte r, g, b; } Color;
typedef struct {
    Byte raw_level, mode, level, speed;
    Byte automatic, palette, option, custom;
} SideSettings;
typedef struct {
    Byte percent, transient, full, initialize, restart;
    int8_t normal_position, charge_position;
} Gauge;
_Static_assert(sizeof(SideSettings)==8 && sizeof(Gauge)==7, "indicator layout");

extern SideSettings side_settings;
extern Gauge gauge;
extern uint8_t side_rgb[3];
extern Byte side_phase, side_page, gauge_active, gauge_force_primary;
extern Tick side_last_change;
extern Byte side_dirty, side_link_type, side_link_state, side_platform;
extern Byte side_r, side_g, side_b;
extern Byte side_reset_request, side_reset_active;
extern Tick side_reset_start;
extern Byte platform_request, platform_active, platform_visible, platform_end, platform_override;
extern Tick platform_start;
extern Byte option_request, option_active, option_visible, option_end, option_override;
extern Byte mark_request, mark_id, mark_active;
extern Tick option_start;
extern Byte side_sleep, side_busy, side_showing, side_blank;
extern Byte link_flash_count, link_lit, charge_pending;
extern uint16_t link_idle;
extern Tick link_start;
extern Byte gauge_trigger, gauge_visible, gauge_source, gauge_percent;
extern Byte gauge_r, gauge_g, gauge_b, gauge_count, gauge_warned;
extern Byte gauge_charging, gauge_supply, gauge_value_limited, gauge_saved_value, gauge_value;
extern Tick gauge_last_step, gauge_low_start, gauge_show_start;
extern Tick gauge_sample_start, gauge_supply_start, gauge_full_start;
extern volatile uint32_t side_pins;

extern Tick ticks(void), elapsed_ticks(Tick start);
extern unsigned side_powered(void), side_host_leds(void), gauge_can_limit(void);
extern void side_power(unsigned on), paint(unsigned id,unsigned r,unsigned g,unsigned b);
extern void fill_lights(unsigned r,unsigned g,unsigned b), side_flush(void), mid_wait(unsigned ms);
extern void side_enable(void), side_set_intensity(unsigned value);
extern void select_effect(unsigned mode), select_hsv(Byte h,Byte s,unsigned v);
extern Byte read_option(void);
extern unsigned usb_ep4(const void *, Byte);
extern void *memset(void *, int, unsigned);

enum { FIRST = 84, SECOND = 94, BAR = 10, CAPS = 2, MAC_PROFILE = 0xa2 };
static const Color off = {0,0,0}, white = {127,127,127};

void mid_step_palette(unsigned forward)
{
    if (side_settings.automatic) {
        side_settings.automatic = 0;
        side_settings.palette = 0;
        if (!side_settings.mode) {
            if (!forward) side_settings.palette = 7;
            side_settings.custom = 0;
            return;
        }
    }
    side_settings.palette += forward ? 1 : -1;
    if (side_settings.palette >= 8) {
        side_settings.automatic = 1;
        side_settings.palette = 0;
    }
    side_settings.custom = 0;
}

void mid_step_mode(unsigned forward)
{
    Byte mode = side_settings.mode;
    if (forward) mode = mode >= 4 ? 0 : mode + 1;
    else mode = mode ? mode - 1 : 4;
    side_settings.mode = mode;
    side_phase = 0;
}

static void prepare_bar(void)
{
    if (!side_dirty) side_dirty = 1;
    if (!side_powered()) side_power(1);
}

static void bar(unsigned start, Color color)
{
    prepare_bar();
    for (unsigned i = 0; i < BAR; ++i) paint(start + i, color.r, color.g, color.b);
}

static void both_bars(Color color)
{
    bar(FIRST, color);
    bar(SECOND, color);
}

static void remember(Byte r, Byte g, Byte b)
{
    side_r = r;
    side_g = g;
    side_b = b;
}

static Color current(void) { return (Color){side_r,side_g,side_b}; }
static Color blink(Tick start) { return (elapsed_ticks(start)/500 & 1) ? off : current(); }

void indicate_report_format(void)
{
    if (side_reset_request) {
        side_reset_request = 0;
        side_reset_start = ticks();
        side_reset_active = 1;
    } else if (!side_reset_active) return;
    if (gauge_force_primary) remember(255,64,0);
    else remember(224,0,255);
    both_bars(blink(side_reset_start));
    if (elapsed_ticks(side_reset_start) >= 3000) side_reset_active = 0;
}

void indicate_platform(void)
{
    if (platform_request) {
        platform_request = 0;
        platform_start = ticks();
        platform_active = platform_visible = 1;
    } else if (!platform_active) return;
    Byte level = side_platform == MAC_PROFILE ? 128 : 0;
    remember(level,level,128);
    bar(SECOND, blink(platform_start));
    if (!platform_override) platform_override = 1;
    if (elapsed_ticks(platform_start) >= 3000) {
        platform_active = platform_visible = platform_override = 0;
        platform_end = 1;
    }
}

void indicate_option(void)
{
    if (option_request || mark_request) {
        if (mark_request) {
            mark_request = 0;
            mark_active = 1;
        }
        option_request = 0;
        option_start = ticks();
        option_active = option_visible = 1;
    } else if (!option_active) return;
    if (mark_active) remember(128,128,128);
    else if (side_settings.option) remember(0,128,0);
    else remember(128,0,0);
    Color color = blink(option_start);
    if (mark_active) {
        prepare_bar();
        paint(mark_id,color.r,color.g,color.b);
    } else bar(SECOND,color);
    if (!option_override) option_override = 1;
    if (elapsed_ticks(option_start) >= 2800) {
        option_active = option_visible = mark_active = option_override = 0;
        option_end = 1;
    }
}

static bool caps_on(void) { return (side_host_leds() & CAPS) != 0; }

void clear_idle_bars(void)
{
    if (side_busy || (side_sleep && side_link_type == 4)) return;
    bool caps = caps_on();
    if (!option_visible && !platform_visible && !gauge_active && !side_blank) {
        if (!caps) {
            both_bars(off);
            return;
        }
        bar(SECOND, off);
    }
    if (!caps_on()) bar(FIRST, off);
    if (option_end) {
        if (caps_on()) {
            option_end = 0;
            bar(SECOND, off);
        } else if (option_visible) {
            option_end = 0;
            both_bars(off);
        }
    }
    if (platform_visible && platform_end) {
        platform_end = 0;
        both_bars(off);
    }
    if (gauge_active || side_blank) {
        gauge_active = side_blank = 0;
        if (!caps_on()) bar(FIRST, off);
    }
}

static __attribute__((noinline)) void select_link_color(void)
{
    if (side_link_type == 0) remember(0,128,0);
    else if (side_link_type == 4) {
        remember(128,128,0);
        charge_pending = 1;
    } else remember(0,0,128);

}

void indicate_link(void)
{
    select_link_color();
    if (link_flash_count) {
        unsigned period = side_link_state == 1 ? 250 : 500;
        if (elapsed_ticks(link_start) >= period / 2) remember(0,0,0);
        if (elapsed_ticks(link_start) >= period) {
            --link_flash_count;
            link_start = ticks();
        }
    } else if (link_idle >= 300) {
        link_start = ticks();
        link_lit = 0;
        return;
    }
    bar(FIRST, current());
    if (!link_lit) link_lit = 1;
}

static bool charging_pin(void) { return (side_pins & 16) != 0; }

static void sweep(int8_t *position, bool charging)
{
    if (elapsed_ticks(gauge_last_step) > 360) {
        gauge_last_step = ticks();
        if (--*position < 0) {
            *position = BAR - 1;
            both_bars(off);
        }
    }
    if (charging && !*position && gauge.full) gauge_full_start = ticks();
    for (int i = 0; i < *position; ++i) {
        paint(SECOND+i,0,0,0);
        paint(FIRST+i,0,0,0);
    }
    for (int i = *position; i < BAR; ++i) {
        paint(SECOND+i,127,127,127);
        paint(FIRST+i,127,127,127);
    }
}

void battery_sweep(void)
{
    if (gauge_trigger && gauge_visible) {
        gauge_visible = 0;
        gauge.normal_position = BAR - 1;
    }
    sweep(&gauge.normal_position, false);
}

void show_battery(unsigned percent)
{
    gauge_b = 0;
    if (percent <= 10) {
        gauge_count = 0;
        gauge_r = 128;
        gauge_g = 0;
        if (!gauge_warned) {
            if (!gauge_low_start) gauge_low_start = ticks();
            if (elapsed_ticks(gauge_low_start)/250 & 1) gauge_r = 0;
            if (elapsed_ticks(gauge_low_start) >= 3000) {
                gauge_warned = 1;
                gauge_low_start = 0;
            }
        }
        gauge_count = 1;
    } else {
        gauge_r = percent < 96 ? 128 : 0;
        gauge_g = percent < 96 ? 64 : 128;
        gauge_count = percent / 10;
        gauge_warned = 0;
    }

    if (charging_pin()) {
        battery_sweep();
        return;
    }
    unsigned i = 0;
    do {
        paint(SECOND+BAR-1-i, gauge_r, gauge_g, gauge_b);
    } while (++i < gauge_count);
    for (; i < BAR; ++i) paint(SECOND+BAR-1-i,0,0,0);
}

static void expire_gauge(void)
{
    bool clear_full = !charging_pin() || gauge.full;
    if (elapsed_ticks(gauge_show_start) <= 3260) return;
    gauge.transient = gauge_charging = side_showing = 0;
    if (!charge_pending) return;
    if (gauge.full) both_bars(white);
    if (elapsed_ticks(gauge_full_start) > 2000 && (clear_full || gauge.full)) {
        gauge.full = 0;
        gauge_full_start = ticks();
        charge_pending = 0;
        both_bars(off);
    }
}

static void track_supply(void)
{
    if (gauge.initialize) {
        gauge.initialize = 0;
        gauge_show_start = ticks();
        gauge_supply = gauge_source;
        gauge.percent = gauge_percent;
    }
    if (gauge_supply == gauge_source) {
        gauge_supply_start = ticks();
        expire_gauge();
        if (gauge_supply == 3) gauge_charging = 1;
        else if (gauge_supply & 1) gauge_percent = 100;
    } else if (elapsed_ticks(gauge_supply_start) > 1000) {
        if (!(gauge_supply & 1) && (gauge_source & 1)) {
            gauge.transient = gauge_charging = gauge.restart = 1;
            gauge_show_start = ticks();
        }
        gauge_supply = gauge_source;
    }
}

void poll_gauge(void)
{
    track_supply();
    if (gauge.percent == gauge_percent) {
        gauge_sample_start = ticks();
        if (gauge.percent <= 1 && gauge_can_limit() == 1) {
            if (!gauge_value_limited) {
                gauge_saved_value = gauge_value;
                gauge_value_limited = 1;
                if (gauge_value > 50) gauge_value = 50;
            }
            gauge.transient = 1;
        } else if (gauge_value_limited) {
            gauge_value_limited = 0;
            gauge_value = gauge_saved_value;
            gauge_saved_value = 0;
        }
    } else if (elapsed_ticks(gauge_sample_start) > 1000) gauge.percent = gauge_percent;

    if (!gauge_trigger && !gauge.transient) return;
    if (gauge_charging) {
        if (charging_pin() && gauge.restart) {
            gauge.restart = 0;
            gauge.charge_position = BAR - 1;
        }
        sweep(&gauge.charge_position, true);
    } else {
        gauge_active = 1;
        show_battery(gauge.percent);
    }
    if (!side_showing) side_showing = 1;
}

void flash_three_times(void)
{
    if (!side_powered()) side_power(1);
    for (unsigned i = 0; i < 3; ++i) {
        fill_lights(255,255,255);
        side_flush();
        mid_wait(200);
        fill_lights(0,0,0);
        side_flush();
        mid_wait(200);
    }
}

static __attribute__((noinline)) void restore_side_defaults(void)
{
    side_settings = (SideSettings){.level=3, .speed=2, .automatic=1, .option=1};
}

void reset_side_lighting(void)
{
    side_phase = side_page = 0;
    side_last_change = ticks();
    gauge_trigger = 0;
    side_enable();
    select_effect(6);
    side_set_intensity(127);
    select_hsv(255,255,100);
    restore_side_defaults();
}

static __attribute__((noinline)) void make_status_report(Byte report[64])
{
    memset(report, 0, 64);
    report[0] = 0xf4;
    report[1] = read_option();
    for (unsigned i=0; i<3; ++i) report[2+i] = side_rgb[i];
}

void mid_send_status(void)
{
    Byte report[64];
    make_status_report(report);
    usb_ep4(report, sizeof report);
}
