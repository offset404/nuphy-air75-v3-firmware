/* LED SPI transactions. The hardware may update the RX FIFO while polling
 * and the DMA handler clears the busy flag asynchronously. */
#include "protected_write.h"
#include <stddef.h>

typedef struct {
    volatile uint8_t mode, control, interrupts, divider;
    volatile uint8_t tx, reserved, status, rx_count;
    uint32_t unused8;
    volatile uint16_t count;
    uint16_t unused14;
    volatile uint8_t rx;
    uint8_t unused17[7];
    volatile uint16_t begin, unused26, end;
} Serial;
_Static_assert(offsetof(Serial,begin)==0x18 && offsetof(Serial,end)==0x1c, "DMA ABI");

typedef struct {
    volatile uint32_t direction, level, set, clear, pull_up, pull_down;
} Port;
static Serial *const spi = (Serial *)0x40004000;
static Port *const a = (Port *)0x400010a0;
static Port *const b = (Port *)0x400010c0;
static volatile uint8_t *const system_io = (volatile uint8_t *)0x40001000;

extern volatile uint32_t selected_pins;
extern volatile uint8_t led_bus_ready, led_bus_busy;
extern uint16_t ticks16(void), elapsed16(uint16_t start);
extern void led_select_hook(void);
enum { BANK_B=0x80000000u, TIMEOUT=100, MAX_TRANSFER=4095 };

void init_led_bus(void)
{
    if (led_bus_ready) return;
    *(volatile uint16_t *)0x40001018 |= 0x100;
    for (unsigned pin = 13; pin < 15; ++pin) {
        b->pull_down &= ~(1u << pin);
        b->direction |= 1u << pin;
    }
    b->pull_down &= ~0x8000u;
    b->pull_up |= 0x8000;
    b->direction &= ~0x8000u;
    spi->mode = 2;
    spi->mode = 0x60;
    spi->control |= 0x10;
    spi->control &= ~1;
    *(volatile uint32_t *)0xe000e100 = 1u << 19;
    led_bus_ready = 1;
}

/* This code also runs in RAM when an earlier transaction times out. */
void release_led_bus(void)
{
    if (selected_pins) {
        if (selected_pins & BANK_B) b->set |= selected_pins & ~BANK_B;
        else a->set |= selected_pins;
    }
    spi->status = 0x9f;
    spi->control &= ~1;
    spi->mode |= 0x10;
    while (spi->rx_count) (void)spi->rx;
    do {
        begin_protected_write();
        system_io[0x0d] |= 1;
        system_io[0x40] = 0;
    } while (!(system_io[0x0d] & 1));
    selected_pins = 0;
}

int begin_led_transfer(uint32_t select, int reverse, int mode, unsigned divider)
{
    if (selected_pins) {
        uint16_t start = ticks16();
        while (selected_pins) {
            if (elapsed16(start) >= TIMEOUT) {
                release_led_bus();
                break;
            }
        }
    }
    if (!select) return 0;
    do {
        begin_protected_write();
        system_io[0x0d] &= ~1;
        system_io[0x40] = 0;
    } while (system_io[0x0d] & 1);

    if (!mode) spi->mode &= ~8;
    else if (mode == 3) spi->mode |= 8;
    else return 0;
    if (reverse) spi->control |= 0x20;
    else spi->control &= ~0x20;
    if ((uint16_t)(divider-2) > 253) return 0;
    spi->divider = divider;
    led_select_hook();
    selected_pins = select;
    if (selected_pins & BANK_B) b->clear |= selected_pins & ~BANK_B;
    else a->clear |= selected_pins;
    if (selected_pins & BANK_B) {
        b->pull_down &= ~(selected_pins & ~BANK_B);
        b->direction |= selected_pins & ~BANK_B;
    } else {
        a->pull_down &= ~selected_pins;
        a->direction |= selected_pins;
    }
    return 1;
}

int send_led_bytes(const void *buffer, unsigned size)
{
    if (size > MAX_TRANSFER) return -1;
    uint8_t single = size == 1 ? *(const uint8_t *)buffer : 0;
    uint16_t start = ticks16();
    while (led_bus_busy)
        if (elapsed16(start) >= TIMEOUT) return -2;

    led_bus_busy = 1;
    spi->mode &= ~0x10;
    int status = 0;
    if (size == 1) {
        spi->tx = single;
        /* Single-byte writes include the initial wait in their budget. */
        while (!(spi->status & 0x40))
            if (elapsed16(start) >= TIMEOUT) { status = -2; break; }
    } else {
        spi->begin = (uintptr_t)buffer;
        spi->end = (uintptr_t)buffer + size;
        spi->count = size;
        spi->status = 9;
        spi->interrupts |= 1;
        spi->control |= 1;
        start = ticks16();
        while (led_bus_busy)
            if (elapsed16(start) >= TIMEOUT) { status = -2; break; }
    }
    led_bus_busy = 0;
    return status;
}
