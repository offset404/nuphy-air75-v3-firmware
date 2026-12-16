#pragma once
#include "rf_link.h"

/* Keyboard to receiver frames. The address is the keyboard's six-byte
 * identifier. A link-control request carries up to 28 bytes after this header. */
typedef struct {
    uint32_t sequence;
    uint8_t mac[6], type, size, active;
    uint8_t data[PAYLOAD_MAX];
} RfFrame;
_Static_assert(offsetof(RfFrame,data)==13, "on-air data offset");

enum RfEvent {
    RF_SEND       = 0x0001, RF_REPLAY     = 0x0002, RF_RESUME_RX  = 0x0004,
    RF_SEARCH     = 0x0008, RF_CONNECTED  = 0x0010, RF_POLL       = 0x0020,
    RF_DISCONNECT = 0x0040, RF_RECONNECT  = 0x0080, RF_PAIR       = 0x0100,
    RF_ADVERTISE  = 0x0200, RF_HOP        = 0x0800, RF_COMMIT     = 0x2000,
    RF_ROLLBACK   = 0x4000, RF_CHOOSE     = 0x8000
};
enum RfPhase { ONLINE, SEARCHING, PAIRING, HOPPING };
enum RfReport { KEY_REPORT = 0, PROBE = 3, KEEPALIVE, OFFER, REQUEST_HOP = 7, CONFIRM_HOP };

extern RfFrame rf_frame;
extern unsigned ticks(void);
extern void copy_bytes(void *dest, const void *src, unsigned n);
extern unsigned radio_exchange_stop(void);
extern unsigned clear_task_bits(unsigned, unsigned);
extern unsigned post_delayed_bits(unsigned, unsigned, unsigned);
extern void high_print(const char *message, ...);

static inline unsigned task_id(void) { return (uint8_t)rf_settings.task; }
static inline void schedule(enum RfEvent event, unsigned delay)
{
    post_delayed_bits(task_id(),event,delay);
}
static inline void stop_timer(enum RfEvent event)
{
    clear_task_bits(task_id(),event);
}

void rf_start_receive(void);
void rf_send_entry(TxEntry *entry, unsigned first);
unsigned rf_process_link(unsigned events);
unsigned rf_process_task(unsigned id, unsigned events);
