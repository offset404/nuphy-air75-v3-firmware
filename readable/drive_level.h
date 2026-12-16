#pragma once
#include <stdint.h>

/* Brightness keys clamp at 200. The five stock drive bands cover 0..249.
 * A malformed saved byte of 250..255 makes stock read uninitialized stack
 * padding. Select the final defined band in that case in both call paths. */
static inline unsigned drive_level(uint8_t brightness)
{
    static const uint8_t values[] = {70,70,95,130,185};
    unsigned band = brightness / 50;
    return values[band < 5 ? band : 4];
}
