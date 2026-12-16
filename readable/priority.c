/* Pairs of key slots can suppress each other or transfer priority.
 * Stored codes are big-endian. The active bitset uses RV32 shift counts.
 * The firmware permits slot 32 and aliases its bit with slot zero. */
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    uint16_t code;
    uint8_t partner, priority;
} PrioritySlot;
_Static_assert(sizeof(PrioritySlot)==4, "priority slot ABI");

extern uint32_t active_slots;
extern PrioritySlot current_slot, paired_slot;
extern const char invalid_slot_text[], invalid_priority_text[];
extern void log_profile(const char *text, ...);
extern void key_down(uint8_t), key_up(uint8_t);
extern uint8_t profile_code(void), read_item_u8(unsigned);
extern void read_nv(void *,unsigned,unsigned);
extern void update_changed_region(const uint8_t *,unsigned,unsigned);

static uint32_t active_bit(unsigned index)
{
    return 1u << (index & 31u);
}

static void load_slot(PrioritySlot *slot, unsigned index)
{
    unsigned base = profile_code()==0xa1 ? 0x1b41 : 0x1ac1;
    read_nv(slot, base + index * sizeof(*slot), sizeof(*slot));
}

static uint8_t decode(PrioritySlot *slot)
{
    slot->code = (slot->code << 8) | (slot->code >> 8);
    return slot->code;
}

void priority_down(unsigned index)
{
    if (index > 32) {
        log_profile(invalid_slot_text, index);
        return;
    }
    active_slots |= active_bit(index);
    load_slot(&current_slot, index);
    uint8_t key = decode(&current_slot);
    if (!(active_slots & active_bit(current_slot.partner))) {
        key_down(key);
        return;
    }

    load_slot(&paired_slot, current_slot.partner);
    uint8_t partner = decode(&paired_slot);
    uint8_t priority = (current_slot.priority << 1) | paired_slot.priority;
    switch (priority) {
    case 0: key_up(partner); break;
    case 1: break;
    case 2: case 3:
        key_up(partner);
        key_down(current_slot.code);
        break;
    default: log_profile(invalid_priority_text, priority); break;
    }
}

void priority_up(unsigned index)
{
    if (index > 32) {
        log_profile(invalid_slot_text, index);
        return;
    }
    active_slots &= ~active_bit(index);
    load_slot(&current_slot, index);
    load_slot(&paired_slot, current_slot.partner);
    key_up(decode(&current_slot));
    if (active_slots & active_bit(current_slot.partner)) key_down(decode(&paired_slot));
}

void swap_profile_rows(void)
{
    uint8_t a[24], b[24];
    unsigned first = profile_code()==0xa1 ? 0x7a3 : 0x4a3;
    unsigned second = profile_code()==0xa1 ? 0x863 : 0x563;
    read_nv(a, first, sizeof a);
    read_nv(b, second, sizeof b);
    update_changed_region(b, first, sizeof b);
    update_changed_region(a, second, sizeof a);
}

static void read_range(unsigned base, unsigned offset, unsigned length, uint8_t *out)
{
    for (unsigned i = 0; i < length; ++i) {
        unsigned index = offset+i;
        out[i] = (int32_t)index < 0x153f ? read_item_u8(base+index) : 0;
    }
}

void read_priority_region(unsigned offset, uint16_t length, uint8_t *out)
{
    read_range(0x1ac1, offset, length, out);
}

void read_action_region(unsigned offset, uint16_t length, uint8_t *out)
{
    read_range(0x1bc1, offset, length, out);
}

void read_slot_window(unsigned offset, uint16_t length, uint8_t *out)
{
    read_range(0x1dc1, offset, length, out);
}

/* The two macro banks start with 32 little-endian offsets. Each event is a
 * four-byte word, containing delay, flags and the HID usage in the high byte. */
enum { MACROS = 0xac1, MACRO_BANK = 0x800, DISABLED = 0xff, PAGE = 256 };
enum { PRESS = 1 << 22, LAST = 1 << 23, MIN_DELAY = 5 };
extern const uint8_t empty_macro_page[PAGE];
extern uint32_t macro_cursor;
extern uint32_t read_item_u32(unsigned);
extern void schedule_event_64(int), finish_macro(void);

void clear_macro_banks(void)
{
    unsigned addr = MACROS, left = 2 * MACRO_BANK;
    while (left) {
        unsigned size = PAGE - (addr % PAGE);
        if (size > left) size = left;
        left -= size;
        update_changed_region(empty_macro_page, addr, size);
        addr += size;
    }
}

void read_macro_region(unsigned offset, unsigned length, uint8_t *out)
{
    if (length) read_range(MACROS, offset, (uint16_t)(length - 1) + 1u, out);
}

static unsigned macro_bank(void)
{
    return profile_code() == 0xa1 ? MACROS + MACRO_BANK : MACROS;
}

void start_macro(unsigned index)
{
    if (index >= 32) return;
    unsigned addr = macro_bank() + index * 2;
    unsigned hi = read_item_u8(addr + 1);
    unsigned offset = (hi << 8) | read_item_u8(addr);
    if (offset == DISABLED) return;
    macro_cursor = macro_bank() + offset;
    schedule_event_64(0);
}

void play_macro_event(void)
{
    uint32_t event = read_item_u32(macro_cursor);
    macro_cursor += sizeof event;
    uint8_t usage = event >> 24;
    if (event & PRESS) key_down(usage);
    else key_up(usage);
    if (event & LAST) finish_macro();
    else {
        unsigned delay = (uint16_t)event;
        schedule_event_64(delay < MIN_DELAY ? MIN_DELAY : delay);
    }
}
