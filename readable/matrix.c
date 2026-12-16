/* Air75 input path. One 16-bit word per row, active-low column pins.
 * The upper bit of a pin descriptor selects bank B, not a GPIO bit. */
#include "key_devices.h"
enum { COLUMNS=16, ROWS=6, BANK_B=0x80000000u };
typedef struct {
    uint32_t direction, level, output, clear, pull_up, pull_down;
    uint32_t reserved[2];
} Bank;
_Static_assert(sizeof(Bank)==32,"GPIO offsets");
extern volatile Bank gpio[2];
extern const uint32_t row_pins[ROWS], column_pins[COLUMNS];
extern void settle_pins(void);
extern void after_row(unsigned row,unsigned active);

static void release_pin(volatile Bank *b,uint32_t mask) {
    b->pull_down &= ~mask;
    b->pull_up |= mask;
    b->direction &= ~mask;
}
void matrix_pins_init(void) {
    for (unsigned row=0;row<ROWS;row++) {
        uint32_t pin=row_pins[row];
        if (pin) release_pin(&gpio[pin>>31],pin & ~BANK_B);
    }
    for (unsigned col=0;col<COLUMNS;col++) {
        uint32_t pin=column_pins[col];
        if (pin) release_pin(&gpio[pin>>31],pin & ~BANK_B);
    }
}
void read_matrix_row(uint16_t *snapshot,uint8_t row) {
    uint32_t pin=row_pins[row];
    if (!pin) return;
    volatile Bank *b=&gpio[pin>>31];
    uint32_t mask=pin & ~BANK_B;
    b->pull_down &= ~mask;
    b->direction |= mask;
    b->clear |= mask;
    settle_pins();
    uint16_t pressed=0;
    for (unsigned col=0;col<COLUMNS;col++) {
        uint32_t input=column_pins[col];
        if (input && !(gpio[input>>31].level & (input & ~BANK_B)))
            pressed|=1u<<col;
    }
    release_pin(b,mask);
    after_row(row,pressed!=0);
    snapshot[row]=pressed;
}

extern Debounce debounce_state;
extern uint8_t debounce_setting;
extern uint32_t ticks(void);

static unsigned advance_timers(unsigned rows, uint32_t elapsed) {
    Debounce *s=&debounce_state;
    unsigned expired=0;
    s->active=0;
    for (unsigned row=0;row<rows;row++) {
        for (unsigned col=0;col<COLUMNS;col++) {
            uint8_t *left=&s->remaining[row][col];
            if (!*left) continue;
            if (*left>elapsed) {
                *left-=elapsed;
                s->active=1;
            } else {
                *left=0;
                expired=1;
            }
        }
    }
    return expired;
}
/* Accept a change immediately and start a per-key holdoff. Quiet scans
 * can still release a key whose state changed during the holdoff. */
unsigned debounce(const uint16_t *pending,uint16_t *stable,unsigned rows,int changed) {
    Debounce *s=&debounce_state;
    s->changed=0;
    if (!s->active && !changed && !s->rescan) return 0;
    uint32_t now=ticks(), elapsed=now-s->last_tick;
    s->last_tick=now;
    if (s->active && elapsed)
        s->rescan=advance_timers(rows,elapsed);
    if (!changed && !s->rescan) return 0;
    s->rescan=0;
    for (unsigned row=0;row<rows;row++) {
        uint16_t delta=stable[row]^pending[row];
        for (unsigned col=0;col<COLUMNS;col++) {
            uint16_t mask=1u<<col;
            if ((delta & mask) && !s->remaining[row][col]) {
                stable[row]^=mask;
                s->remaining[row][col]=10u*debounce_setting;
                s->changed=s->active=1;
            }
        }
    }
    return s->changed;
}
