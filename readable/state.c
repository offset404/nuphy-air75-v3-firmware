/* Profile toggle keys and default settings. The slot number selects both
 * a word in SRAM and the bit to toggle within that word. */
#include "input.h"
#include <stdbool.h>

extern KeyRecord *toggle_event;
extern uint16_t toggle_code;
extern uint32_t toggle_words[];
extern const char invalid_slot_text[];
extern void log_profile(const char *text, ...);
extern uint8_t profile_code(void);
extern void read_nv(void *, unsigned, unsigned);
extern unsigned vendor_key(unsigned, KeyRecord *);
extern void activate_layer(unsigned), deactivate_layer(unsigned);
extern void key_down(uint8_t), key_up(uint8_t);

void toggle_slot(unsigned slot)
{
    /* The factory test accepts 32, even though that address overlaps
     * the first previous-row word. RV32 then uses bit zero. */
    if (slot > 32) {
        log_profile(invalid_slot_text, slot);
        return;
    }
    unsigned base = profile_code() == 0xa1 ? 0x1e01 : 0x1dc1;
    read_nv(&toggle_code, base + 2 * slot, sizeof toggle_code);
    toggle_code = (toggle_code >> 8) | (toggle_code << 8);

    uint32_t bit = 1u << (slot & 31);
    bool held = (toggle_words[slot] & bit) != 0;
    if (toggle_code >= 0x7e00 && toggle_code <= 0x7e5b) {
        /* Vendor actions consume the synthetic edge without toggling
         * the stored bit here. */
        toggle_event->input.pressed = !held;
        vendor_key(toggle_code, toggle_event);
        return;
    }

    toggle_words[slot] ^= bit;
    uint8_t usage = toggle_code;
    if (toggle_code >= 0x5220 && toggle_code <= 0x5227) {
        if (held) deactivate_layer(usage);
        else activate_layer(usage);
    } else {
        if (held) key_up(usage);
        else key_down(usage);
    }
}

unsigned extension_7f80(unsigned code, KeyRecord *record)
{
    toggle_event = record;
    uint16_t slot = code - 0x7f80;
    if (slot >= 64) return 1;
    if (record->input.pressed) toggle_slot(slot);
    return 0;
}

extern const uint8_t settings_zero_page[256];
extern void update_nv_byte(unsigned, uint8_t);
extern void update_nv_half(unsigned, uint16_t);
extern void update_nv_word(unsigned, uint32_t);
extern void update_changed_region(const uint8_t *, unsigned, unsigned);
extern void clear_layout(void), reset_custom_lighting(void);
extern void set_profile_signature(unsigned), reset_profile(void), profile_hook(void);

void clear_profile_data(void)
{
    unsigned address = 0x25;
    unsigned remaining = 1024;
    update_nv_word(0x0f, remaining);
    while (remaining) {
        unsigned chunk = 256 - (address & 255);
        if (chunk > remaining) chunk = remaining;
        update_changed_region(settings_zero_page, address, chunk);
        remaining -= chunk;
        address += chunk;
    }
}

void initialize_settings(void)
{
    const uint8_t empty[8] = {0};
    reset_custom_lighting();
    update_nv_half(0, 0xfee6);
    update_nv_byte(2, 0);
    update_nv_half(4, 0x1400);
    update_nv_byte(6, 0);
    update_nv_byte(7, 0);
    update_nv_word(8, 0);
    update_nv_byte(0x24, 0);
    update_nv_byte(0x17, 0);
    update_nv_byte(0x0c, 0);
    update_nv_byte(0x0d, 0);
    update_changed_region(empty, 0x18, sizeof empty);
    update_nv_word(0x20, 0);
    clear_profile_data();
    clear_layout();
    set_profile_signature(0);
    reset_profile();
    profile_hook();
}
