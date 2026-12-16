/* Secondary LED strip controller. The original layout table orders the
 * ten LED pairs independently of the order used for battery indication. */
#include <stdint.h>
#include <stdbool.h>

typedef uint8_t Byte;
typedef uint32_t Tick;
typedef struct { Byte r, g, b; } Color;
typedef struct {
    Byte raw_level, mode, level, speed;
    Byte automatic, palette, option, custom;
} SideSettings;
extern SideSettings side_settings;
extern Byte side_r, side_g, side_b, side_page, side_phase, side_dirty;
extern Byte side_link_type, side_sleep;
extern Byte side_intro, side_fade, key_released, side_caps_mask, side_caps_suppressed;
extern Byte side_sources[6];
extern int8_t side_flashes;
extern Tick side_intro_time, side_flash_time, side_last_change;
extern Color side_custom_color;
extern const Byte side_brightness[], side_envelope[], side_wave[];
extern const Byte side_pairs[10][2], side_delay[];
extern const Color side_colors[], side_meter_colors[], side_spectrum[];
extern Tick ticks(void), elapsed_ticks(Tick);
extern void paint(unsigned id, unsigned r, unsigned g, unsigned b);
extern void indicate_option(void), indicate_platform(void), indicate_report_format(void);
extern void clear_idle_bars(void), indicate_link(void), poll_gauge(void);
extern unsigned side_powered(void), side_host_leds(void);
extern void side_power(unsigned enabled);

enum { FLOW, RAINBOW, FIXED, BREATHING, REACTIVE };
enum { CAPS_INDICATOR = 4, PAIRS = 10 };

static Byte scaled(Byte channel, Byte level)
{
    return channel * (level + 1u) >> 8;
}

void scale_side_color(void)
{
    Byte level = side_settings.level;
    Byte intensity = side_settings.raw_level ? level * 255u / 100u : side_brightness[level];
    side_r = scaled(side_r,intensity);
    side_g = scaled(side_g,intensity);
    side_b = scaled(side_b,intensity);
}

void refresh_side_power(void)
{
    Byte active = 0;
    for (unsigned i = 0; i < 6; ++i) active |= side_sources[i];
    side_dirty = active != 0;
    if (active && !side_powered() && (!side_sources[CAPS_INDICATOR] || !side_caps_suppressed))
        side_power(1);
}

static Color palette(const Color *colors)
{
    return side_settings.custom == 1 ? side_custom_color : colors[side_settings.palette];
}

static void choose(Color color, Byte envelope)
{
    side_r = scaled(color.r,envelope);
    side_g = scaled(color.g,envelope);
    side_b = scaled(color.b,envelope);
    scale_side_color();
}

static void draw_pair(unsigned pair)
{
    paint(side_pairs[pair][0],side_r,side_g,side_b);
    paint(side_pairs[pair][1],side_r,side_g,side_b);
}

static void uniform(Color color, Byte envelope)
{
    choose(color,envelope);
    for (unsigned i=0; i<PAIRS; ++i) draw_pair(i);
}

/* The firmware narrows the sum to a byte before checking wrap-around. */
static Byte advance(Byte phase, int increment, unsigned period)
{
    Byte value = phase + increment;
    if (value < period) return value;
    return increment < 0 ? value + period : value - period;
}

static void flow(void)
{
    side_phase = side_settings.automatic ? advance(side_phase,-3,224)
                                       : advance(side_phase,-2,112);
    Byte phase = side_phase;
    for (unsigned pair=PAIRS; pair--;) {
        if (side_settings.automatic) {
            choose(side_spectrum[phase],255);
            phase = advance(phase,4,224);
        } else {
            phase = advance(phase,12,112);
            choose(palette(side_colors),side_wave[phase]);
        }
        draw_pair(pair);
    }
}

static void breathe(void)
{
    side_fade = (side_fade - 1u) & 127;
    if (side_settings.automatic == 1) {
        if (!side_fade && ++side_phase > 7) side_phase = 0;
        uniform(side_colors[side_phase],side_envelope[side_fade]);
    } else uniform(palette(side_colors),side_envelope[side_fade]);
}

static bool decay_due(void)
{
    unsigned age = elapsed_ticks(side_flash_time);
    return age >= 30u * (5u-side_settings.speed) || !side_flash_time;
}

static void decay_flashes(void)
{
    if (side_settings.mode != REACTIVE) {
        side_flashes = 0;
        return;
    }
    if (!decay_due()) return;
    if (side_flashes == 1) {
        /* A held key keeps the last segment on until its release. */
        if (!key_released || !decay_due()) return;
        key_released = 0;
    }
    if (side_flashes > 0) {
        --side_flashes;
        side_flash_time = ticks();
    }
    if (!side_flashes) key_released = 0;
}

static void reactive_meter(void)
{
    choose(palette(side_meter_colors),255);
    int i = 0;
    for (; i<side_flashes; ++i) {
        paint(93-i,side_r,side_g,side_b);
        paint(103-i,side_r,side_g,side_b);
    }
    for (; i<PAIRS; ++i) {
        paint(93-i,0,0,0);
        paint(103-i,0,0,0);
    }
}

static void render_frame(void)
{
    side_page += elapsed_ticks(side_last_change);
    side_last_change = ticks();
    unsigned mode = side_settings.mode;
    if (mode == REACTIVE) {
        reactive_meter();
        return;
    }
    if (mode > BREATHING) return;
    unsigned delay = side_delay[mode*5 + side_settings.speed];
    if (side_page <= delay) return;
    side_page -= delay;
    if (side_page > 20) side_page = 0;
    switch (mode) {
    case FLOW: flow(); break;
    case RAINBOW:
        side_phase = advance(side_phase,1,224);
        uniform(side_spectrum[side_phase],255);
        break;
    case FIXED:
        if (side_phase > 7) side_phase = 0;
        for (unsigned i=0; i<PAIRS; ++i) {
            choose(side_settings.automatic ? side_spectrum[16*i] : palette(side_colors),255);
            draw_pair(i);
        }
        break;
    case BREATHING: breathe(); break;
    }
}

static void show_caps(void)
{
    if (side_caps_mask || (side_sleep && side_link_type == 4)) return;
    if (side_host_leds() & 2) {
        if (!side_dirty) side_dirty = 1;
        if (!side_powered()) side_power(1);
        for (unsigned i=84; i<94; ++i) paint(i,0,128,128);
        if (!side_sources[CAPS_INDICATOR]) side_sources[CAPS_INDICATOR] = 1;
    } else side_sources[CAPS_INDICATOR] = 0;
}

void side_tick(void)
{
    if (!side_intro) {
        side_intro = 1;
        side_intro_time = ticks();
    }
    decay_flashes();
    if (elapsed_ticks(side_intro_time) < 100) return;

    render_frame();
    indicate_option();
    indicate_platform();
    indicate_report_format();
    show_caps();
    clear_idle_bars();
    indicate_link();
    poll_gauge();
    refresh_side_power();
}
