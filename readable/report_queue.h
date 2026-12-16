#pragma once
#include <stdint.h>
#include <stddef.h>

/* The producer clears the two status bytes together. The HID consumer
 * increments the high byte on retry. Slot 99 wraps to zero and one slot
 * always remains empty to distinguish a full ring. */
enum { QUEUE_SLOTS = 100, PAYLOAD_MAX = 28 };
typedef struct {
    uint32_t tag;
    uint16_t length;
    uint8_t payload[PAYLOAD_MAX];
    union {
        uint16_t status;
        struct { uint8_t flags, retries; };
    };
    uint32_t progress, destination;
} TxEntry;
typedef struct {
    unsigned head, tail;
    TxEntry items[QUEUE_SLOTS];
} TxQueue;
_Static_assert(sizeof(TxEntry)==44 && offsetof(TxEntry,payload)==6 &&
               offsetof(TxEntry,retries)==35 && sizeof(TxQueue)==4408,"HID queue ABI");

void wireless_queue_reset(TxQueue *queue);
int wireless_enqueue(TxQueue *,uint32_t,const uint8_t *,unsigned,uint32_t);
