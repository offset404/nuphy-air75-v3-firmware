/* Air75 vendor keys through 0x7e0a. A zero result consumes the event.
 * RGB keys normally pass on to the general action handler. */
#include "input.h"
#include "report_transport.h"

enum {
    LOW_TAB = 0x2b, LOW_F4 = 0x3d, LOW_GUI = 0xe3, LOW_SHIFT = 0xe1,
    LOW_PRINT = 0x46, LOW_SPACE = 0x2c, LOW_DIGIT_3 = 0x20,
    LOW_FN_MAC = 0x5221, LOW_FN_WIN = 0x5225,
    LOW_NEXT_EFFECT = 0x7821, LOW_HUE_UP = 0x7823, LOW_HUE_DOWN = 0x7824,
    LOW_BRIGHTER = 0x7827, LOW_DIMMER = 0x7828,
    LOW_FASTER = 0x7829, LOW_SLOWER = 0x782a,
    LOW_RF24 = 0x7e02, LOW_BT1, LOW_BT2, LOW_BT3,
    LOW_MISSION, LOW_SEARCH, LOW_DICTATION, LOW_DESKTOPS, LOW_SCREENSHOT,
    LOW_NKRO = 0x80, LOW_WIRED = 4, LOW_WINDOWS = 0xa1, LOW_MAC = 0xa2
};

typedef struct {
    uint8_t held, reserved[7], elapsed, tail[3];
} LowSelector;
typedef struct {
    uint8_t hue, saturation, brightness, speed;
} LowColor;
_Static_assert(sizeof(LowSelector) == 12, "four selector records spaced 12 bytes apart");

extern LowSelector low_selectors[4];
extern uint8_t low_connection[3], low_saved_connection, low_platform, low_power_mode;
extern uint8_t low_connection_pending;
extern uint16_t low_key_options;
extern BitmapReport *low_nkro;
extern SixKeyReport *low_primary;
extern uint8_t low_block_gui, low_block_alt_f4, low_block_alt_tab;
extern LowColor low_color;
extern uint8_t low_lights_on, low_saved_light[2], low_cached_value, low_cached_speed;
extern uint8_t low_white_setting, low_white_active;
extern uint8_t low_level_latch, low_color_latch, low_effect_latch;
extern uint16_t low_light_notice;

extern void low_read_setting(void *dst, unsigned address, unsigned size);
extern void low_save_setting(const uint8_t *src, unsigned address, unsigned size);
extern unsigned low_windows_profile(void);
extern void low_clear_extra(void), low_clear_modifiers(void), low_release_all(void);
extern void low_fill(void *buffer, unsigned value, unsigned length);
extern void low_send_bitmap(BitmapReport *report);
extern void low_send_primary(const SixKeyReport *report);
extern void low_consumer(uint16_t usage);
extern void low_down(uint8_t key), low_up(uint8_t key), low_wait(unsigned duration);
extern unsigned low_alt_active(void);
extern void low_wake_usb(void);

static void low_select_connection(unsigned code, unsigned pressed, unsigned options)
{
    if (low_connection[0] == LOW_WIRED) return;

    /* The radio selector follows the three BT slots in RAM. */
    unsigned slot = code == LOW_RF24 ? 3 : code - LOW_BT1;
    LowSelector *selector = &low_selectors[slot];
    if (!pressed) {
        low_connection[0] = low_connection[1] = low_connection[2] = low_saved_connection;
        selector->held = 0;
        return;
    }
    selector->held = 1;
    selector->elapsed = 0;
    low_clear_extra();
    low_clear_modifiers();
    low_release_all();

    /* Release both report formats before handing the connection over.
     * Restore only the NKRO bit, preserving other updates made by callbacks. */
    low_key_options |= LOW_NKRO;
    low_fill(low_nkro, 0, sizeof *low_nkro);
    low_send_bitmap(low_nkro);
    low_wait(5);
    low_key_options &= ~LOW_NKRO;
    low_fill(low_primary, 0, sizeof *low_primary);
    low_send_primary(low_primary);
    low_wait(5);
    low_key_options = (low_key_options & ~LOW_NKRO) | (options & LOW_NKRO);
    low_connection_pending = 0;
}

static void low_set_white(uint8_t enabled)
{
    low_white_setting = low_white_active = enabled;
    unsigned address = low_windows_profile() ? 0x484 : 0x448;
    low_save_setting(&low_white_setting, address, 1);
}

static void low_release_hue(unsigned code)
{
    /* At the hue wrap point a separate white setting can be selected.
     * The two directions use asymmetric thresholds and saturation updates. */
    if (code == LOW_HUE_UP) {
        if (low_white_active) {
            low_set_white(0);
            low_color.hue = 251;
            low_color.saturation = 255;
        } else if (low_color.hue < 246) {
            low_color.saturation = 255;
        } else {
            low_set_white(1);
            low_color.hue = 246;
            low_color.saturation = 0;
        }
    } else if (low_white_active || low_color.hue < 11) {
        low_set_white(!low_white_active);
        low_color.hue = 9;
    }
}

static void low_clear_level_latches(void)
{
    if (low_color_latch == 1) low_color_latch = 0;
    if (low_level_latch == 1) low_level_latch = 0;
}

static int low_lighting(unsigned code, unsigned pressed)
{
    if (code == LOW_DIMMER) low_clear_level_latches();
    if (low_effect_latch) low_effect_latch = 0;

    if (!low_lights_on) {
        /* The first event wakes the backlight instead of changing a level. */
        low_lights_on = 1;
        low_read_setting(low_saved_light, low_platform == LOW_MAC ? 0x39 : 0x4d, 2);
        low_color.brightness = low_cached_value = low_saved_light[0];
        low_cached_speed = low_saved_light[1];
        low_save_setting(&low_lights_on, 0x29, 1);
        return 0;
    }
    switch (code) {
    case LOW_HUE_UP:
    case LOW_HUE_DOWN:
        if (low_color_latch == 1) low_color_latch = 0;
        if (!pressed) low_release_hue(code);
        break;
    case LOW_BRIGHTER:
        if (low_color.brightness >= 200) low_light_notice = 0x4701;
        low_clear_level_latches();
        if (low_power_mode < 2) return low_color.brightness < 50;
        break;
    case LOW_DIMMER:
        if (!low_color.brightness) low_light_notice = 0x5101;
        break;
    case LOW_FASTER:
        if (low_color.speed == 255) low_light_notice = 0x4401;
        break;
    case LOW_SLOWER:
        if (!low_color.speed) low_light_notice = 0x4301;
        break;
    }
    return 1;
}

static void low_screenshot(void)
{
    unsigned windows = low_platform == LOW_WINDOWS;
    uint8_t key = windows ? LOW_PRINT : LOW_DIGIT_3;
    low_down(LOW_GUI);
    if (!windows) low_down(LOW_SHIFT);
    low_down(key);
    low_wait(50);
    low_up(key);
    if (!windows) low_up(LOW_SHIFT);
    low_up(LOW_GUI);
}

int vendor_low(unsigned code, KeyRecord *record, unsigned options)
{
    unsigned pressed = record->input.pressed;
    switch (code) {
    case LOW_TAB:
    case LOW_F4: {
        unsigned blocked = code == LOW_TAB ? low_block_alt_tab : low_block_alt_f4;
        return !(pressed && blocked == 1 && low_alt_active());
    }
    case LOW_GUI:
        return !pressed || low_block_gui != 1;
    case LOW_FN_MAC:
    case LOW_FN_WIN:
        if (!pressed) return 1;
        low_wake_usb();
        return pressed;
    case LOW_NEXT_EFFECT:
    case LOW_HUE_UP:
    case LOW_HUE_DOWN:
    case LOW_BRIGHTER:
    case LOW_DIMMER:
    case LOW_FASTER:
    case LOW_SLOWER:
        return low_lighting(code, pressed);
    case LOW_RF24:
    case LOW_BT1:
    case LOW_BT2:
    case LOW_BT3:
        low_select_connection(code, pressed, options);
        return 0;
    case LOW_MISSION:
        low_consumer(pressed ? 0x029f : 0);
        return 0;
    case LOW_SEARCH:
        if (pressed) {
            low_down(LOW_GUI);
            low_down(LOW_SPACE);
            low_wait(50);
            low_up(LOW_GUI);
            low_up(LOW_SPACE);
        }
        return 0;
    case LOW_DICTATION:
        low_consumer(pressed ? 0x00cf : 0);
        return 0;
    case LOW_DESKTOPS:
        low_consumer(pressed ? 0x02a0 : 0);
        return 0;
    case LOW_SCREENSHOT:
        if (pressed) low_screenshot();
        return 0;
    default:
        return -1;
    }
}
