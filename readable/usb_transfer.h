#pragma once
#include <stdint.h>
#include <stddef.h>

enum { INTERFACES = 4 };
typedef struct {
    uint8_t prefix[2], configuration, pad, idle[INTERFACES], ready, unused[3];
    uint8_t protocol[INTERFACES], request, reserved;
    uint16_t remaining;       /* reused for the pending address */
    uint8_t power, suspended, pad2[2];
    uint32_t timeout[INTERFACES];
    const uint8_t *cursor;
    volatile uint8_t busy[INTERFACES];
} TransferState;

_Static_assert(offsetof(TransferState, remaining)==0x12, "control length");
_Static_assert(offsetof(TransferState, cursor)==0x28, "descriptor cursor");
_Static_assert(offsetof(TransferState, busy)==0x2c, "transmit flags");
extern TransferState state;
extern uint8_t *endpoint_buffers[4];
extern uint8_t control_buffer[];
_Static_assert(offsetof(TransferState, timeout)==0x18, "USB endpoint retry timestamps");
