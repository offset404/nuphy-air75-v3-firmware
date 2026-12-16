#pragma once
#include <stdint.h>

typedef struct {
    uint8_t column,row;
    uint16_t tick;
    uint32_t type;
    uint8_t pressed,padding[3];
} Input;
typedef struct { Input input; uint32_t tap; } KeyRecord;
unsigned filter_record(KeyRecord *record);
typedef struct {
    uint8_t written, consumed, head, tail, queue[4], reset;
} Encoder;
