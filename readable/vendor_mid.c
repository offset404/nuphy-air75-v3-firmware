/* Vendor keys 0x7e0b..0x7e1f. A release can both wake dormant lighting
 * and adjust it, depending on whether the press already woke the lights. */
#include "input.h"
#include "report_transport.h"
#include <stdbool.h>

enum {
    WINDOWS = 0xa1, MAC = 0xa2, NKRO = 0x80,
    SCREENSHOT = 0x7e0b, TAP_OR_LAYER,
    LEVEL_UP, LEVEL_DOWN, NEXT_EFFECT, NEXT_COLOR, FASTER, SLOWER,
    RELEASE_ALL, STATUS_TOGGLE, LATCH_INDICATOR, SYSTEM_USAGE,
    HOLD_A, TOGGLE_LIGHTING, HOLD_B, REVERSE_STEPS, CLEAR_LEVEL_HINT,
    CYCLE_VALUE, CYCLE_SPEED, TOGGLE_OPTION, REVERSE_PHASE,
    LEFT_GUI = 0xe3, LEFT_SHIFT = 0xe1, KEY_S = 0x16, KEY_4 = 0x21
};

typedef struct { uint8_t value, level; } SavedLevels;
extern uint8_t mid_system, mid_value, mid_speed, mid_saved_value;
extern uint8_t mid_level, mid_speed_index, mid_lights_on, mid_save_levels;
extern SavedLevels mid_levels;
extern int8_t mid_direction;
extern uint8_t mid_value_hint, mid_level_hint, mid_brightness_hint, mid_preview;
extern uint16_t mid_limit_hint, mid_options;
extern uint32_t mid_press_time;
extern uint8_t mid_reset_held, mid_status, mid_status_timer, mid_status_pending;
extern uint8_t mid_latch, mid_indicator, mid_show_indicator, mid_previous_indicator;
extern uint8_t mid_hold_a, mid_hold_b, mid_option, mid_nv_reverse, mid_reverse;
extern SixKeyReport *mid_primary;
extern BitmapReport *mid_bitmap;

extern void mid_down(uint8_t usage), mid_up(uint8_t usage), mid_wait(unsigned ms);
extern void mid_layer_on(unsigned layer), mid_layer_off(unsigned layer);
extern uint32_t mid_ticks(void), mid_elapsed(uint32_t start);
extern void mid_consumer(uint16_t usage), mid_system_usage(uint16_t usage);
extern void mid_read(void *dst, unsigned offset, unsigned length);
extern void mid_save(const void *src, unsigned offset, unsigned length);
extern void mid_step_level(unsigned up), mid_step_speed(unsigned faster);
extern void mid_step_mode(unsigned forward), mid_step_palette(unsigned forward);
extern void mid_clear_extra(void), mid_clear_modifiers(void), mid_clear_reports(void);
extern void mid_fill(void *dst, unsigned value, unsigned size);
extern void mid_send_bitmap(const BitmapReport *report);
extern void mid_send_keys(const SixKeyReport *report);
extern void mid_send_status(void);
extern unsigned mid_platform_bank(void);

static void capture_selection(void)
{
    mid_down(LEFT_GUI);
    mid_down(LEFT_SHIFT);
    /* Win + Shift + S, or Command + Shift + 4. */
    uint8_t key = mid_system == WINDOWS ? KEY_S : KEY_4;
    mid_down(key);
    mid_wait(50);
    mid_up(key);
    mid_up(LEFT_SHIFT);
    mid_up(LEFT_GUI);
}

static void tap_or_layer(bool pressed)
{
    if (pressed) {
        mid_layer_on(mid_system == WINDOWS ? 7 : 3);
        mid_press_time = mid_ticks();
    } else {
        uint32_t duration = mid_elapsed(mid_press_time);
        mid_layer_off(mid_system == WINDOWS ? 7 : 3);
        if (duration < 200) {
            mid_consumer(0x29d);
            mid_wait(10);
            mid_consumer(0);
        }
    }
}

static unsigned levels_offset(void)
{
    return mid_system == MAC ? 0x39 : 0x4d;
}

static void turn_on_lights(void)
{
    mid_lights_on = 1;
    mid_read(&mid_levels, levels_offset(), sizeof mid_levels);
    mid_value = mid_levels.value;
    mid_saved_value = mid_levels.value;
    mid_level = mid_levels.level;
    mid_save(&mid_lights_on, 0x29, 1);
}

static void turn_off_lights(void)
{
    mid_levels.value = mid_value;
    mid_lights_on = 0;
    mid_levels.level = mid_level;
    if (mid_save_levels == 1)
        mid_save(&mid_levels, levels_offset(), sizeof mid_levels);
    mid_level = 0;
    mid_value = 0;
    mid_save(&mid_lights_on, 0x29, 1);
}

static void adjust_lighting(unsigned code, bool pressed)
{
    if (mid_preview) mid_preview = 0;
    if (!mid_lights_on) {
        turn_on_lights();
        return;
    }
    if (pressed) return;
    switch (code) {
    case LEVEL_UP:
    case LEVEL_DOWN: {
        bool up = code == LEVEL_UP;
        if (mid_level == (up ? 5 : 0)) mid_limit_hint = up ? 0x4701 : 0x5101;
        if (mid_level_hint == 1) mid_level_hint = 0;
        mid_step_level(up);
        break;
    }
    case NEXT_EFFECT: mid_step_mode(1); break;
    case NEXT_COLOR: mid_step_palette(1); break;
    case FASTER:
    case SLOWER: {
        bool faster = code == FASTER;
        if (mid_speed_index == (faster ? 0 : 4)) mid_limit_hint = faster ? 0x4401 : 0x4301;
        mid_step_speed(faster);
        break;
    }
    }
}

/* Each transport must see a release in both report formats. Only the
 * original format bit is restored after callbacks finish. */
static void release_both_formats(unsigned options)
{
    mid_clear_extra();
    mid_clear_modifiers();
    mid_clear_reports();
    mid_options |= NKRO;
    mid_fill(mid_bitmap, 0, sizeof *mid_bitmap);
    mid_send_bitmap(mid_bitmap);
    mid_wait(5);
    mid_options &= ~NKRO;
    mid_fill(mid_primary, 0, sizeof *mid_primary);
    mid_send_keys(mid_primary);
    mid_wait(5);
    mid_options = (mid_options & ~NKRO) | (options & NKRO);
}

static void cycle_value(void)
{
    if (mid_value_hint == 1) mid_value_hint = 0;
    unsigned value = mid_value;
    if (mid_direction > 0) {
        value = (value + 50) % 250;
        mid_value = value < 200 ? value : 200;
    } else {
        /* The firmware treats 50 as zero before the backward step. */
        mid_value = ((value == 50 ? 0 : value) + 150) % 250;
    }
}

static void cycle_speed(void)
{
    static const uint8_t steps[] = {0, 63, 127, 191, 255};
    unsigned step = (mid_speed + 1u) / 64u;
    if (mid_direction > 0)
        mid_speed = steps[step == 4 ? 1 : step + 1];
    else
        mid_speed = steps[step == 0 ? 3 : step - 1];
}

int vendor_mid(unsigned code, KeyRecord *record, unsigned options)
{
    uint8_t pressed = record->input.pressed;
    if (code >= LEVEL_UP && code <= SLOWER) {
        adjust_lighting(code, pressed);
        return 0;
    }
    switch (code) {
    case SCREENSHOT:
        if (pressed) capture_selection();
        break;
    case TAP_OR_LAYER:
        tap_or_layer(pressed);
        break;
    case RELEASE_ALL:
        mid_reset_held = pressed != 0;
        if (pressed) release_both_formats(options);
        break;
    case STATUS_TOGGLE:
        if (pressed) {
            mid_status = !mid_status;
            mid_send_status();
            mid_status_timer = 0;
            mid_status_pending = 1;
        }
        break;
    case LATCH_INDICATOR:
        if (pressed) mid_latch ^= 1;
        mid_indicator = pressed ? mid_latch : 0;
        mid_show_indicator = mid_indicator != 0;
        if (mid_previous_indicator) mid_previous_indicator = 0;
        break;
    case SYSTEM_USAGE: mid_system_usage(pressed ? 0x9b : 0); break;
    case HOLD_A: mid_hold_a = pressed != 0; break;
    case HOLD_B: mid_hold_b = pressed != 0; break;
    case TOGGLE_LIGHTING:
        if (pressed) {
            if (mid_brightness_hint == 1) mid_brightness_hint = 0;
            if (mid_value_hint == 1) mid_value_hint = 0;
            if (mid_lights_on) turn_off_lights();
            else {
                if (mid_preview) mid_preview = 0;
                turn_on_lights();
            }
        }
        break;
    case REVERSE_STEPS:
        if (pressed) mid_direction = -mid_direction;
        break;
    case CLEAR_LEVEL_HINT:
        if (pressed && mid_brightness_hint == 1) mid_brightness_hint = 0;
        break;
    case CYCLE_VALUE:
        if (pressed) cycle_value();
        break;
    case CYCLE_SPEED:
        if (pressed) cycle_speed();
        break;
    case TOGGLE_OPTION:
        if (pressed) mid_option = !mid_option;
        return pressed ? pressed : 1;
    case REVERSE_PHASE:
        if (pressed) {
            mid_nv_reverse = 1;
            mid_reverse = 1;
            mid_save(&mid_nv_reverse, mid_platform_bank() ? 0x483 : 0x447, 1);
        }
        break;
    default: return -1;
    }
    return 0;
}
