/* NuPhy shortcut bank and device controls above 0x7e20. The HID usage
 * sequences and release order are part of the observable USB behavior. */
#include "input.h"
#include <stdbool.h>

extern uint8_t high_platform, high_saved_reverse, high_reverse_phase;
extern uint8_t high_indicator_settings[7], high_force_primary, high_report_changed;
extern uint16_t high_shortcut_modifier;
extern const char high_log_on[], high_log_off[];
extern void high_press(uint8_t key), high_release(uint8_t key);
extern void high_delay(unsigned duration);
extern unsigned high_profile_bank(void), high_logging(void);
extern void high_update_region(const uint8_t *source, unsigned address, unsigned length);
extern void high_profile_hook(void), high_event_hook(void);
extern void high_enter_idle(void), high_restart_transport(void), high_test_rgb(void);
extern void high_toggle_logging(void), high_swap_rows(void);
extern void high_print(const char *message, ...);

enum {
    KEY_D=0x07, KEY_E=0x08, KEY_H=0x0b, KEY_J=0x0d, KEY_L=0x0f,
    KEY_Q=0x14, KEY_R=0x15, KEY_S=0x16, KEY_X=0x1b, KEY_Z=0x1d,
    ESCAPE=0x29, SPACE=0x2c, MINUS=0x2d, EQUAL=0x2e, BACKSLASH=0x31,
    SEMICOLON=0x33, QUOTE=0x34, F5=0x3e, F11=0x44,
    CTRL=0xe0, SHIFT=0xe1, ALT=0xe2, GUI=0xe3,
    PLATFORM_MODIFIER=0xff
};

/* 0x7e28..3a update the stored GUI/Ctrl choice on *both* edges, even
 * for the two shortcuts with a fixed Shift. Their releases follow the
 * same order as presses. The other bank mostly releases in reverse. */
static const uint8_t platform_chords[][4] = {
    {PLATFORM_MODIFIER, KEY_R},
    {PLATFORM_MODIFIER, KEY_J},
    {PLATFORM_MODIFIER, KEY_E},
    {SHIFT, F5},
    {PLATFORM_MODIFIER, KEY_L},
    {PLATFORM_MODIFIER, EQUAL},
    {PLATFORM_MODIFIER, MINUS},
    {PLATFORM_MODIFIER, ALT, SHIFT, KEY_S},
    {PLATFORM_MODIFIER, KEY_Z},
    {PLATFORM_MODIFIER, ALT, SEMICOLON},
    {PLATFORM_MODIFIER, EQUAL},
    {PLATFORM_MODIFIER, MINUS},
    {PLATFORM_MODIFIER, BACKSLASH},
    {SHIFT, QUOTE},
    {ALT, PLATFORM_MODIFIER, KEY_L},
    {PLATFORM_MODIFIER, KEY_E},
    {SHIFT, PLATFORM_MODIFIER, KEY_X},
    {PLATFORM_MODIFIER, EQUAL},
    {PLATFORM_MODIFIER, MINUS}
};

static const uint8_t fixed_chords[][4] = {
    {GUI, KEY_L},
    {CTRL, GUI, KEY_Q},
    {GUI, ALT, SPACE},
    {ALT, GUI, ESCAPE},
    {CTRL, GUI, SPACE},
    {GUI, KEY_D},
    {CTRL, SHIFT, ESCAPE},
    {F11},
    {CTRL, SPACE},
    {GUI, KEY_H}
};

static uint8_t resolve_modifier(uint8_t usage)
{
    return usage == PLATFORM_MODIFIER ? (uint8_t)high_shortcut_modifier : usage;
}

static void send_chord(const uint8_t keys[4], bool reverse)
{
    unsigned count = 0;
    while (count < 4 && keys[count]) {
        high_press(resolve_modifier(keys[count]));
        ++count;
    }
    high_delay(50);
    for (unsigned i = 0; i < count; ++i) {
        unsigned slot = reverse ? count-1-i : i;
        high_release(resolve_modifier(keys[slot]));
    }
}

int vendor_high(unsigned code, KeyRecord *record, unsigned options)
{
    (void)options;
    bool pressed = record->input.pressed != 0;
    if (code >= 0x7e28 && code <= 0x7e3a) {
        high_shortcut_modifier = high_platform == 0xa2 ? GUI : CTRL;
        if (pressed) send_chord(platform_chords[code-0x7e28], false);
        return 0;
    }
    if (code >= 0x7e40 && code <= 0x7e46) {
        if (pressed) send_chord(fixed_chords[code-0x7e40], true);
        return 0;
    }
    if (code >= 0x7e53 && code <= 0x7e55) {
        if (pressed) send_chord(fixed_chords[7+code-0x7e53], code != 0x7e55);
        return 0;
    }
    switch (code) {
    case 0x7e21:
        if (pressed) {
            high_saved_reverse = !high_saved_reverse;
            high_reverse_phase = !high_reverse_phase;
            high_update_region(&high_saved_reverse, high_profile_bank() ? 0x483 : 0x447, 1);
        }
        break;
    case 0x7e22:
        if (pressed) high_profile_hook();
        break;
    case 0x7e23:
        high_event_hook();
        break;
    case 0x7e24:
    case 0x7e25:
        if (pressed) {
            high_delay(500);
            if (code == 0x7e24) high_enter_idle();
            else high_restart_transport();
        }
        break;
    case 0x7e26:
        if (pressed) high_test_rgb();
        break;
    case 0x7e27:
        if (pressed) {
            if (high_logging()) high_print(high_log_off);
            high_toggle_logging();
            if (high_logging()) high_print(high_log_on);
        }
        break;
    case 0x7e3b:
    case 0x7e3c:
        if (pressed) {
            high_indicator_settings[code == 0x7e3b ? 1 : 6] ^= 1;
            high_update_region(high_indicator_settings, 0x61, 7);
        }
        break;
    case 0x7e3d:
        if (pressed) high_swap_rows();
        break;
    case 0x7e57:
        if (pressed) {
            high_force_primary ^= 1;
            high_report_changed = 1;
            high_update_region(&high_force_primary, 0x6b, 1);
        }
        break;
    case 0x7e58:
    case 0x7e59:
    case 0x7e5a:
    case 0x7e5b:
        break; /* Reserved actions explicitly consumed by this firmware. */
    default:
        return -1;
    }
    return 0;
}
