#pragma once
#include <stdint.h>
typedef struct {
    uint32_t uuid_size;
    const uint8_t *uuid;
    uint16_t permissions, handle;
    const uint8_t *data;
} Attribute;
