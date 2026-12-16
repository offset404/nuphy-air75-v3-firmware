/* Profile initialization and key filters. A nonzero result lets the event
 * continue to the next filter. Releases always continue, even for options. */
#include "input.h"
#include "key_options.h"

extern uint16_t key_options;
extern uint8_t input_flags, active_layers;
extern void save_key_options(uint16_t), save_option_14(uint8_t);
extern uint16_t read_key_options(void);
extern void clear_input_reports(void);
extern void prepare_input_clock(void), load_profile(void), initialize_encoder(void);
extern void initialize_matrix(void), init_hook(void), post_layer_hook(void);
extern int profile_probe(void);
extern uint8_t read_input_flags(void), read_base_layers(void);
extern void set_layer_bits(uint8_t);
extern uint8_t key_filter(uint8_t);
extern void initialize_lighting(void), initialize_board_io(void);

static __attribute__((noipa)) void apply_input_settings(void)
{
    input_flags = read_input_flags();
    key_options = read_key_options();
    set_layer_bits(read_base_layers());
    key_filter(active_layers);
    post_layer_hook();
    initialize_lighting();
    key_options |= REPORT_MODE;
    save_key_options(key_options);
}

void initialize_key_input(void)
{
    prepare_input_clock();
    load_profile();
    initialize_encoder();
    initialize_matrix();
    if (!profile_probe()) init_hook();
    apply_input_settings();
    initialize_board_io();
}

enum Change { OFF, ON, TOGGLE };
typedef struct { uint16_t mask; uint8_t change; } Option;
enum { BOTH_ALT=SWAP_LALT|SWAP_RALT, BOTH_CTRL=SWAP_LCTL|SWAP_RCTL };
/* Keycode order is part of the profile format. A zero mask selects a
 * separate byte at settings offset 14. */
static const Option options[] = {
    {CTRL_CAPS, ON}, {CTRL_CAPS, OFF}, {CTRL_CAPS, TOGGLE},
    {CAPS_AS_CTRL, OFF}, {CAPS_AS_CTRL, ON},
    {SWAP_LALT, ON}, {SWAP_LALT, OFF}, {SWAP_RALT, ON}, {SWAP_RALT, OFF},
    {DISABLE_GUI, OFF}, {DISABLE_GUI, ON}, {DISABLE_GUI, TOGGLE},
    {ESC_GRAVE, ON}, {ESC_GRAVE, OFF},
    {BACKSPACE_SLASH, ON}, {BACKSPACE_SLASH, OFF}, {BACKSPACE_SLASH, TOGGLE},
    {REPORT_MODE, ON}, {REPORT_MODE, OFF}, {REPORT_MODE, TOGGLE},
    {BOTH_ALT, ON}, {BOTH_ALT, OFF}, {BOTH_ALT, TOGGLE},
    {SWAP_LCTL, ON}, {SWAP_LCTL, OFF}, {SWAP_RCTL, ON}, {SWAP_RCTL, OFF},
    {BOTH_CTRL, ON}, {BOTH_CTRL, OFF}, {BOTH_CTRL, TOGGLE},
    {0, ON}, {0, OFF},
    {ESC_CAPS, ON}, {ESC_CAPS, OFF}, {ESC_CAPS, TOGGLE}
};

unsigned option_key(unsigned code, KeyRecord *event)
{
    if (!event->input.pressed) return 1;
    unsigned index = (uint16_t)(code - 0x7000);
    if (index >= sizeof options / sizeof options[0]) return event->input.pressed;

    key_options = read_key_options();
    Option op = options[index];
    if (!op.mask) {
        save_option_14(op.change);
    } else {
        if (op.mask == REPORT_MODE) clear_input_reports();
        /* Toggling a pair sets BOTH bits to the inverse of the left bit. */
        unsigned left = op.mask & -op.mask;
        if (op.change == ON || (op.change == TOGGLE && !(key_options & left)))
            key_options |= op.mask;
        else
            key_options &= ~op.mask;
    }
    save_key_options(key_options);
    clear_input_reports();
    return 0;
}

typedef void (*Adjustment)(void);
extern void select_callback(int, Adjustment, Adjustment);
extern uint8_t modifiers(void);
extern void toggle_lamp(void), select_effect(unsigned);
extern void next_effect(void), previous_effect(void), hue_up(void), hue_down(void);
extern void saturation_up(void), saturation_down(void);
extern void brightness_up(void), brightness_down(void);
extern void raise_intensity(void), lower_intensity(void);
static const Adjustment adjustments[] = {
    next_effect, previous_effect, hue_up, hue_down, saturation_up,
    saturation_down, brightness_up, brightness_down, raise_intensity, lower_intensity
};

unsigned lighting_key(unsigned code, KeyRecord *event)
{
    unsigned pressed = event->input.pressed;
    if (!pressed) return 1;
    unsigned shift = modifiers() & 0x22;
    unsigned action = (uint16_t)(code - 0x7820);
    if (!action) toggle_lamp();
    else if (action <= 10) {
        unsigned i = action - 1;
        select_callback(shift, adjustments[i], adjustments[i ^ 1]);
    } else if (action == 11) select_effect(3);
    else if (action == 12) select_effect(4);
    else if (action == 13) select_effect(6);
    else if (action > 20) return pressed;
    /* Reserved values 14..20 also consume the press. */
    return 0;
}

unsigned highest_bit8(unsigned mask)
{
    unsigned bit = 0;
    if (mask >> 4) { mask >>= 4; bit = 4; }
    if (mask >> 2) { mask >>= 2; bit += 2; }
    return bit + ((uint8_t)(mask >> 1) != 0);
}

extern uint32_t hsv_to_grb(uint32_t);
void unpack_hsv_color(uint8_t rgb[3], uint32_t packed, uint32_t extra)
{
    (void)extra; /* The profile driver supplies two words. Only the first is used. */
    uint32_t color = hsv_to_grb(packed >> 8);
    rgb[0] = color >> 8;
    rgb[1] = color;
    rgb[2] = color >> 16;
}
