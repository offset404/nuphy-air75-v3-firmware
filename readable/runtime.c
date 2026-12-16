#include <stdint.h>
#include <stddef.h>

/* The original uses a computed jump into 15 overlapping byte-store tails.
 * An aligned word loop also handles short unaligned leading/trailing runs.
 * This project builds without strict aliasing, including for this routine. */
void *memset(void *destination, int value, size_t length)
{
    uint8_t *out = destination;
    uint32_t pattern = 0x01010101u * (uint8_t)value;

    while (length && ((uintptr_t)out & 3u)) {
        *out++ = (uint8_t)value;
        --length;
    }
    while (length >= 16) {
        uint32_t *words = (uint32_t *)out;
        words[0] = words[1] = words[2] = words[3] = pattern;
        out += 16;
        length -= 16;
    }
    while (length--) *out++ = (uint8_t)value;
    return destination;
}
