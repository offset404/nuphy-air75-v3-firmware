/* Shared BLE / 2.4 GHz report queue and radio sample accounting.
 * The ring reserves one slot. A completed entry persists until reused. */
#include "rf_link.h"

TxEntry *hid_queue_front(TxQueue *queue)
{
    return queue->head==queue->tail ? NULL : &queue->items[queue->head];
}

int hid_queue_count(TxQueue *queue)
{
    /* Indices wrap modulo 100. Preserve the signed remainder operation. */
    return (int32_t)(queue->tail - queue->head + QUEUE_SLOTS) % QUEUE_SLOTS;
}

void hid_queue_pop(TxQueue *queue)
{
    if (queue->head != queue->tail)
        queue->head = (int32_t)(queue->head+1u) % QUEUE_SLOTS;
}

void rf_note_retry(void) { ++rf_samples.errors; }
void rf_note_send(void) { ++rf_samples.packets; }

void rf_count_sample(unsigned reading)
{
    rf_samples.signal = (int16_t)(rf_samples.signal+reading);
    ++rf_samples.readings;
}

/* The address seed is the first four bytes in network order. */
uint32_t read_be_word(const uint8_t *p)
{
    return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3];
}

void rf_defaults(RfConfig *config)
{
    config->address = 0x71764129;
    config->flags = 0x555555;
    config->mode = 0;
    config->channel = 8;
    /* Paired receive/transmit lengths are initialized together in stock. */
    config->rx_length = config->tx_length = 0x44;
}
