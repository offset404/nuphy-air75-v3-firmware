#pragma once
#include <stdint.h>

static inline __attribute__((always_inline)) void begin_protected_write_at(volatile uint8_t *regs)
{
    regs[0x40] = 0x57;
    regs[0x40] = 0xa8;
    /* Reproduce the stock delay between the unlock sequence and access. */
    __asm__ volatile("nop\n\tnop" ::: "memory");
}

static inline __attribute__((always_inline)) void begin_protected_write(void)
{
    begin_protected_write_at((volatile uint8_t *)0x40001000);
}
