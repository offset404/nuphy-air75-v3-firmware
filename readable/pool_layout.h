#pragma once
#include <stdint.h>
#include <stddef.h>

typedef struct Block {
    struct Block *next;
    union {
        struct { uint16_t capacity, owner; };
        uint32_t free_capacity; /* little-endian header with owner zero */
    };
    uint8_t payload[];
} Block;
_Static_assert(sizeof(Block)==8,"pool header");
extern struct { Block *end,*large,*first; } pool;
extern uint16_t available_bytes;
