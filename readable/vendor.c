/* Vendor actions shared by physical keys and programmed actions.
 * Return 1 to pass an unconsumed event to the next key filter. */
#include <stdbool.h>
#include "input.h"
#include "report_transport.h"

enum { NKRO = 0x80, PRIORITY_FIRST = 0x7f00, PRIORITY_COUNT = 64 };
extern uint8_t transport_mode, transport_phase, link_pending, wake_on_key;
extern uint8_t release_seen, transient_indicator, selected_style, live_style;
extern uint8_t reset_inhibited;
extern uint16_t key_options, inactivity_count, mode_idle_ticks;
extern SixKeyReport *primary;

extern unsigned status_d(void), alternate_slot(void);
extern void set_wake_pin(unsigned enabled), count_flashes(unsigned pressed);
extern void update_changed_region(const uint8_t *data, unsigned offset, unsigned length);
extern void six_insert(SixKeyReport *, uint8_t), six_remove(SixKeyReport *, uint8_t);
extern void flush_primary(void);
extern void priority_down(unsigned slot), priority_up(unsigned slot);
extern unsigned notify_device_action(unsigned code, KeyRecord *record);
extern void write_reset_mode(unsigned mode), reset_from_key(void);

extern int vendor_low(unsigned code, KeyRecord *record, unsigned options);
extern int vendor_mid(unsigned code, KeyRecord *record, unsigned options);
extern int vendor_high(unsigned code, KeyRecord *record, unsigned options);

static bool clears_indicator(unsigned code)
{
    return code == 0x7821 || (code >= 0x7823 && code <= 0x7824) ||
           (code >= 0x7827 && code <= 0x782a) ||
           (code >= 0x7e0d && code <= 0x7e12) || code == 0x7e18 ||
           (code >= 0x7e1a && code <= 0x7e1d) ||
           (code >= 0x7e1f && code <= 0x7e21);
}

static void record_activity(unsigned code, const KeyRecord *record)
{
    inactivity_count = 0;
    if (transport_mode == 4) {
        if (!status_d()) {
            link_pending = 0;
            if (wake_on_key == 1) set_wake_pin(1);
        }
    } else if (transport_phase != 2) {
        mode_idle_ticks = 0;
    }
    count_flashes(record->input.pressed);
    if (!record->input.pressed) release_seen = 1;
    if (transient_indicator == 1 && clears_indicator(code)) transient_indicator = 0;
}

unsigned vendor_key(unsigned code, KeyRecord *record)
{
    record_activity(code, record);
    bool down = record->input.pressed != 0;
    if ((uint16_t)(code - PRIORITY_FIRST) < PRIORITY_COUNT) {
        if (down) priority_down(code & 255);
        else priority_up(code & 255);
        return 0;
    }
    if (code == 0x7e20) {
        if (down) {
            selected_style = 0;
            live_style = 0;
            update_changed_region(&selected_style, alternate_slot() ? 0x483 : 0x447, 1);
        }
        return 0;
    }

    int result;
    if (code <= 0x7e0a) result = vendor_low(code, record, key_options);
    else if (code < 0x7e20) result = vendor_mid(code, record, key_options);
    else result = vendor_high(code, record, key_options);
    if (result >= 0) return (unsigned)result;

    /* The bitmap cannot represent these usages. Send a six-key report
     * even when the host has requested the larger rollover bitmap. */
    if (!(key_options & NKRO) || (uint16_t)(code - 0x90) > 0x14) return 1;
    if (down) six_insert(primary, code);
    else six_remove(primary, code);
    flush_primary();
    return 0;
}

unsigned device_key(unsigned code, KeyRecord *record)
{
    unsigned pass = vendor_key(code, record);
    if (!pass) return 0;
    switch (code) {
    case 0x7e01: case 0x7e02: case 0x7e03: case 0x7e04:
    case 0x7e11: case 0x7e12:
        notify_device_action(code, record);
        break;
    case 0x7e00:
        if (record->input.pressed && reset_inhibited != 1) {
            write_reset_mode(10);
            reset_from_key();
        }
        return 0;
    }
    return pass;
}
