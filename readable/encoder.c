/* Air75 has a single quadrature encoder. Its two contacts are bits 20/21.
 * New events are delivered every two signed increments. The four-byte ring
 * leaves one slot empty to distinguish full and empty. */
#include <stdbool.h>
#include <stdint.h>
#include "input.h"

typedef struct {
    volatile uint32_t direction, input, unused[2], pull_up, pull_down;
} EncoderPort;
extern EncoderPort encoder_port;
extern uint8_t encoder_count, contact_history;
extern int8_t quarter_steps;
extern const int8_t transition_delta[16];
extern Encoder encoder;
extern void encoder_ready_default(void), wait_for_contacts(void);

void configure_contact(unsigned index, unsigned second)
{
    (void)index;
    const uint32_t mask = second ? 1u << 21 : 1u << 20;
    encoder_port.pull_down &= ~mask;
    encoder_port.pull_up |= mask;
    encoder_port.direction &= ~mask;
}

bool read_contact(unsigned index, unsigned second)
{
    (void)index;
    return (encoder_port.input >> (second ? 21 : 20)) & 1;
}

static uint8_t read_pair(void)
{
    unsigned a = read_contact(0, 0);
    unsigned b = read_contact(0, 1);
    return (b << 1) | a;
}

void initialize_contacts(void)
{
    encoder_count = 1;
    configure_contact(0, 0);
    configure_contact(0, 1);
    wait_for_contacts();
    if (encoder_count) contact_history = read_pair();
    encoder_ready_default();
}

static __attribute__((noipa)) void reset_turn_queue(void)
{
    encoder.written = encoder.consumed = 0;
    encoder.head = encoder.tail = 0;
    for (unsigned i = 0; i < 4; ++i) encoder.queue[i] = 0;
}

void initialize_encoder(void)
{
    reset_turn_queue();
    initialize_contacts();
}

static __attribute__((noipa)) bool enqueue_direction(unsigned index, unsigned reverse)
{
    unsigned next = (encoder.head + 1) & 3;
    if (next == encoder.tail) return false;
    encoder.queue[encoder.head] = (index & 127) | (reverse << 7);
    encoder.head = next;
    ++encoder.written;
    return true;
}

bool queue_turn(unsigned index, unsigned reverse)
{
    return enqueue_direction(index, reverse);
}

void sample_encoder(void)
{
    if (!encoder_count) return;
    uint8_t now = read_pair();
    if (now == (contact_history & 3)) return;
    contact_history = (contact_history << 2) | now;
    quarter_steps += transition_delta[contact_history & 15];
    if (quarter_steps > 1) queue_turn(0, 0);
    if (quarter_steps < -1) queue_turn(0, 1);
    quarter_steps %= 2;
}
