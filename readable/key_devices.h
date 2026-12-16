#pragma once
/* Shared state layout for the matrix scanner, pointer repeat logic and
 * RGB renderer. Types describe the stock RV32 memory map. */
#include "report_transport.h"
#include <stddef.h>

typedef struct {
    uint8_t changed, active;
    uint8_t (*remaining)[16];
    uint32_t last_tick;
    uint8_t rescan;
} Debounce;

typedef struct {
    PointerPayload held;
    uint8_t acceleration, cursor_repeat, scroll_repeat;
} PointerState;

typedef struct { uint8_t hue,saturation,value,speed; } Effect;
typedef struct {
    uint8_t mode;
    Effect color;
    uint8_t mask,tail[2];
} LightSettings;

_Static_assert(offsetof(Debounce,remaining)==4 && offsetof(Debounce,rescan)==12,"debounce record");
_Static_assert(sizeof(PointerState)==8,"pointer state");
_Static_assert(sizeof(LightSettings)==8,"lighting settings");
