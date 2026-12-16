/* Access widths and ordering matter. These peripherals are not ordinary RAM.
 * Descriptive names are inferred from usage, including the 12-bit converter. */
#include "protected_write.h"
#define IO8(offset)  (*(volatile uint8_t  *)(0x40001000u + (offset)))
#define IO16(offset) (*(volatile uint16_t *)(0x40001000u + (offset)))
#define IO32(offset) (*(volatile uint32_t *)(0x40001000u + (offset)))

static inline void convert(void)
{
    IO8(0x5a) = 1;
    while (IO8(0x5a) & 1) { /* busy until cleared by the converter */ }
}

int measure_adc_offset(void)
{
    uint8_t old_channel = IO8(0x58);
    uint8_t old_mode = IO8(0x59);
    IO8(0x58) = 1;
    IO8(0x59) |= 8;
    IO8(0x59) &= ~4;
    convert();  /* discard the first conversion after switching channels */
    unsigned sum = 0;
    for (unsigned i = 0; i < 16; ++i) {
        convert();
        sum += ~IO16(0x5c) & 0xfff;
    }
    IO8(0x59) = old_mode;
    IO8(0x58) = old_channel;
    return 2048 - (int)((sum + 8) / 16);
}

/* Each port has a 16-bit interrupt mask and a 32-bit pin latch.
 * Modes 0..3 select edge/level and polarity. Higher modes only acknowledge
 * pending interrupts and enable them, leaving the other registers alone. */
static inline __attribute__((always_inline))
void configure_pins(unsigned bank, uint32_t pins, uint16_t mask, unsigned mode)
{
    if (mode < 4) {
        if (mode & 2) IO16(0x94 + bank*2) |= mask;
        else IO16(0x94 + bank*2) &= ~mask;
        if (mode & 1) IO32(0xa8 + bank*32) |= pins;
        else IO32(0xac + bank*32) |= pins;
    }
    IO16(0x9c + bank*2) = mask;
    IO16(0x90 + bank*2) |= mask;
}

void configure_irq_a(uint32_t pins, unsigned mode)
{
    configure_pins(0, pins, pins, mode);
}

void configure_irq_b(uint32_t pins, unsigned mode)
{
    /* PB22 and PB23 share interrupt positions 8 and 9. */
    configure_pins(1, pins, pins | ((pins >> 14) & 0x300), mode);
}

static __attribute__((noipa)) void disable_wake_sources(unsigned mask)
{
    begin_protected_write();
    IO8(0x0e) &= ~mask;
    IO8(0x40) = 0;
}

void configure_wake_sources(unsigned enable, unsigned mask, unsigned mode)
{
    if (!enable) {
        disable_wake_sources(mask);
        return;
    }
    begin_protected_write();
    IO8(0x0e) |= mask | 0x40;
    IO8(0x40) = 0;
    begin_protected_write();
    IO8(0x0f) &= ~3;
    IO8(0x40) = 0;
    begin_protected_write();
    IO8(0x0f) |= (mode != 1);
    IO8(0x40) = 0;
}
