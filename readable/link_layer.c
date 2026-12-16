/* RAM-resident connection-event helpers, with one flash descriptor search.
 * Field names are inferred from use. Keep unexamined fields opaque. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ble_host.h"

typedef struct Deadline Deadline;
struct Deadline {
    Deadline *next;
    uint8_t reserved[0x90-4];
    uint32_t time;
};

_Static_assert(sizeof(Packet)==16 && offsetof(Packet, remaining)==12, "packet ABI");
_Static_assert(offsetof(Connection,tx)==0x118 && offsetof(Connection,tx_stage)==27, "tx ABI");
_Static_assert(offsetof(Connection,rx_tail)==0x124 && offsetof(Connection,rx_count)==66, "rx ABI");
_Static_assert(offsetof(Connection,channel_map)==0x138 && offsetof(Connection,effective.tx_time)==458, "link ABI");

extern void copy_bytes(uint8_t *, const uint8_t *, unsigned);
extern uint64_t u64_quotient(uint64_t, uint64_t);
extern uint8_t max_tx_rounds, max_rx_rounds, descriptor_last, guard_ticks;
extern uint16_t link_tick_hz, received_count;
extern uint32_t rx_inhibit;
extern Packet *descriptors;
extern const uint32_t *rx_dma;
extern const Deadline *deadlines;
extern uint32_t (*link_clock)(void);

enum { CONTINUATION = 1, START = 2, MORE_DATA = 16, FIRST_FRAGMENT = 128 };
enum { DIRECT_PACKET = 1, PARTIAL_COPY = 2, FINAL_COPY = 3 };

unsigned prepare_fragment(Connection *link)
{
    Packet *packet = link->tx;
    if (!packet) return 1;

    bool first = (packet->flags & FIRST_FRAGMENT) != 0;
    bool split = packet->remaining > link->tx_capacity;
    unsigned id = first && packet->type != CONTINUATION ? START : CONTINUATION;
    link->tx_header = (link->tx_header & ~3u) | id;
    link->tx_length = split ? link->tx_capacity : packet->remaining;
    packet->flags = split ? packet->flags & ~FIRST_FRAGMENT : 0;

    if (first && !split) {
        /* A complete first fragment is already framed by the sender. */
        link->tx_stage = DIRECT_PACKET;
    } else {
        if (first) packet->data += 2;
        copy_bytes(link->tx_buffer + 2, packet->data, link->tx_length);
        packet->data += link->tx_length;
        packet->remaining -= link->tx_length;
        link->tx_stage = split ? PARTIAL_COPY : FINAL_COPY;
    }
    if ((split || packet->next) && link->round < max_tx_rounds)
        link->tx_header |= MORE_DATA;
    return 0;
}

Packet *find_rx_slot(unsigned tag)
{
    Packet *slot = descriptors;
    for (unsigned n = descriptor_last + 1u; n; --n, ++slot) {
        if (slot->tag == tag || slot->tag == UINT16_MAX) return slot;
    }
    return NULL;
}

unsigned enqueue_received(Connection *link)
{
    Packet *slot = (rx_inhibit & 1) ? NULL : find_rx_slot(0xff52);
    if (!slot) {
        link->receiving = 0;
        link->tx_header ^= 4;
        return 1;
    }
    slot->tag &= 0xff;
    if (link->rx_head) {
        link->rx_tail->next = slot;
        ++link->rx_count;
    } else {
        link->rx_head = slot;
        link->rx_count = 1;
    }
    link->rx_tail = slot;
    slot->next = NULL;
    slot->remaining = link->rx_length;
    slot->type = link->rx_header;
    slot->flags = 1;

    /* DMA provides aligned storage in 32-byte bursts, including two header bytes. */
    unsigned words = ((link->rx_length + 2u + 31u) / 32u) * 8u;
    uint32_t *out = (uint32_t *)slot->data;
    for (unsigned i = 0; i < words; ++i) out[i] = rx_dma[i];
    ++received_count;
    return 0;
}

static __attribute__((noinline)) uint32_t time_to_deadline(void)
{
    uint32_t first = UINT32_MAX;
    for (const Deadline *d = deadlines; d; d = d->next)
        if (d->time < first) first = d->time;
    uint32_t now = link_clock();
    return now <= first ? first - now : 0;
}

bool can_extend_event(const Connection *link)
{
    if (link->phase > 1 || link->suspended) return false;
    bool transmit = (link->tx_header & MORE_DATA) != 0;
    if (!transmit && (!link->receiving || link->round >= max_rx_rounds)) return false;

    unsigned duration = link->receiving ? link->effective.rx_time : 0;
    if (transmit) duration += link->effective.tx_time;
    if (!duration) return false;
    uint64_t ticks = u64_quotient((uint64_t)(duration + 300) * link_tick_hz, 1000000);
    uint32_t needed = guard_ticks + (uint32_t)ticks;

    return needed <= time_to_deadline();
}

enum { DATA_CHANNELS = 37 };

/* The vendor shift helper uses the upper word for all indices >=32. */
static bool enabled(const Connection *link, unsigned channel)
{
    return (link->channel_map[channel >= 32] >> (channel & 31)) & 1u;
}

static void select_enabled(Connection *link, unsigned candidate, unsigned index)
{
    if (!enabled(link, candidate)) {
        for (unsigned i = 0; i < DATA_CHANNELS; ++i) {
            if (enabled(link, i) && index-- == 0) {
                candidate = i;
                break;
            }
        }
    }
    link->channel = candidate;
}

void hop_channel(Connection *link)
{
    uint8_t channel = link->unmapped + link->hop;
    if (channel >= DATA_CHANNELS) channel -= DATA_CHANNELS;
    link->unmapped = channel;
    unsigned count = link->enabled_count;
    select_enabled(link, channel, count ? channel % count : channel);
}

/* BLE channel selection algorithm 2 permutes bits within each byte,
 * preserving the order of the two bytes. */
static uint16_t permute(uint16_t x)
{
    x = ((x & 0x5555u) << 1) | ((x >> 1) & 0x5555u);
    x = ((x & 0x3333u) << 2) | ((x >> 2) & 0x3333u);
    return ((x & 0x0f0fu) << 4) | ((x >> 4) & 0x0f0fu);
}

void event_channel(Connection *link)
{
    uint16_t id = (link->access_address >> 16) ^ link->access_address;
    uint16_t prn = link->event_counter ^ id;
    for (unsigned i = 0; i < 3; ++i) prn = 17 * permute(prn) + id;
    prn ^= id;
    select_enabled(link, prn % DATA_CHANNELS, (link->enabled_count * (unsigned)prn) >> 16);
}
