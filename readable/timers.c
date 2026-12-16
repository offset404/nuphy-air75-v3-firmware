/* Persistent tap / double tap / hold definitions, independent of the
 * ordinary dual-role queue in tapping.c. Timers use unsigned rollover. */
#include "input.h"
#include <stddef.h>

enum { TIMER_SLOTS = 32, TIMER_KEY = 0x7f40, TAP_WINDOW = 100,
       MAC_TIMERS = 0x1bc1, WIN_TIMERS = 0x1cc1 };

typedef struct {
    uint16_t tap, twice, hold, delay;
} TimerDefinition;

typedef struct {
    uint8_t running, reserved[3];
    uint32_t pressed, pending, held;
    /* Timestamps then tap counts. Stock admits ID 32 on event input even
     * though it scans only 0..31. Its timestamp aliases count[0] and its
     * count uses the next word. Model that layout without an invalid index. */
    uint32_t history[2*TIMER_SLOTS+1];
} TimerBank;

_Static_assert(sizeof(TimerDefinition)==8, "timer definition");
_Static_assert(offsetof(TimerBank,history)==16, "timer bank ABI");

extern TimerBank timer_bank;
extern TimerDefinition timer_definition;
extern KeyRecord *timer_record;
extern uint32_t timer_polled_at;
extern uint8_t force_primary_a;
extern uint32_t ticks(void);
extern uint8_t profile_code(void);
extern void read_nv(void *destination, unsigned address, unsigned size);
extern void activate_layer(unsigned layer), deactivate_layer(unsigned layer);
extern void key_down(uint8_t key), key_up(uint8_t key);
extern unsigned vendor_key(unsigned code, KeyRecord *event);
extern void timer_log(const char *format, ...);
extern const char timer_range_text[], timer_hold_text[];

static uint16_t from_be(uint16_t value)
{
    return (value << 8) | (value >> 8);
}

static void load_timer(unsigned id)
{
    unsigned base = profile_code() == 0xa1 ? WIN_TIMERS : MAC_TIMERS;
    read_nv(&timer_definition, base + id*sizeof timer_definition, sizeof timer_definition);
}

enum TimerEdge { TIMER_TAP, TIMER_DOWN, TIMER_UP };
static __attribute__((noinline)) void deliver_timer(uint16_t stored, enum TimerEdge edge)
{
    unsigned code = from_be(stored);
    if (code - 0x5220u < 32) {
        if (edge != TIMER_UP) activate_layer(code & 31);
        if (edge != TIMER_DOWN) deactivate_layer(code & 31);
    } else if (code - 0x7e00u < 0x5c) {
        if (edge != TIMER_UP) {
            timer_record->input.pressed = 1;
            vendor_key(code, timer_record);
        }
        if (edge != TIMER_DOWN) {
            timer_record->input.pressed = 0;
            vendor_key(code, timer_record);
        }
    } else {
        if (edge != TIMER_UP) {
            if (code - 0x90u < 9) force_primary_a = 1;
            key_down((uint8_t)code);
        }
        if (edge != TIMER_DOWN) {
            key_up((uint8_t)code);
            force_primary_a = 0;
        }
    }
}

void poll_timers(void)
{
    if (!timer_bank.running || ticks() - timer_polled_at <= 5) return;
    timer_polled_at = ticks();
    if (!timer_bank.pending) {
        timer_bank.running = 0;
        return;
    }
    for (unsigned id = 0; id < TIMER_SLOTS; ++id) {
        uint32_t bit = 1u << id;
        if (!(timer_bank.pending & bit)) continue;
        load_timer(id);
        uint16_t delay = from_be(timer_definition.delay);
        timer_definition.delay = delay < TAP_WINDOW ? TAP_WINDOW : delay;
        if (ticks() - timer_bank.history[id] <= TAP_WINDOW) continue;

        uint32_t *count = &timer_bank.history[TIMER_SLOTS+id];
        if (!timer_bank.pressed) {
            /* A missing double-tap action falls back to single on release. */
            uint16_t action = *count == 2 && timer_definition.twice ?
                              timer_definition.twice : timer_definition.tap;
            deliver_timer(action, TIMER_TAP);
            *count = 0;
            timer_bank.pending &= ~bit;
        } else if (timer_bank.pressed == 1) {
            if (*count == 1) deliver_timer(timer_definition.tap, TIMER_TAP);
            else if (*count == 2) deliver_timer(timer_definition.twice, TIMER_TAP);
            else timer_log(timer_hold_text);
            if (ticks() - timer_bank.history[id] > timer_definition.delay) {
                timer_bank.held |= bit;
                deliver_timer(timer_definition.hold, TIMER_DOWN);
                timer_bank.pending &= ~bit;
            }
            *count = 0;
        }
    }
}

void release_timer(unsigned id)
{
    if (id > TIMER_SLOTS) {
        timer_log(timer_range_text, id);
        return;
    }
    uint32_t bit = 1u << (id & 31);
    uint32_t *count = &timer_bank.history[TIMER_SLOTS+id];
    timer_bank.pressed = 0;
    if (timer_bank.pending & bit) ++*count;
    else *count = 0;
    if (timer_bank.held & bit) {
        timer_bank.held &= ~bit;
        load_timer(id);
        deliver_timer(timer_definition.hold, TIMER_UP);
    }
    if (*count > 2) *count = 2;
    else timer_bank.history[id] = ticks();
}

unsigned extension_7f40(unsigned code, KeyRecord *event)
{
    timer_record = event;
    unsigned id = (uint16_t)(code - TIMER_KEY);
    if (id >= 64) return 1;
    if (!event->input.pressed) release_timer(id);
    else if (id > TIMER_SLOTS) timer_log(timer_range_text, id);
    else {
        timer_bank.pressed = 1;
        if (!timer_bank.running) timer_bank.running = 1;
        timer_bank.pending |= 1u << (id & 31);
        uint32_t *count = &timer_bank.history[TIMER_SLOTS+id];
        if (*count > 1) *count = 2;
        else timer_bank.history[id] = ticks();
    }
    return 1;
}

/* Both configuration windows use the same factory relative limit, even
 * though the timer bank itself is smaller. Offsets are signed in the test. */
