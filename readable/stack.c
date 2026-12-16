/* Analog trim and radio start-up. Register names are inferred from access
 * patterns, not from a chip data sheet. Each volatile field assignment is a
 * separate bus transaction, including updates to different bits of a word. */
#include <stdint.h>
#include <stddef.h>

#include "radio_hw.h"
typedef struct {
    uint8_t coarse[3], fine[3];
} Samples;

_Static_assert(offsetof(Radio,coarse)==0x90 && offsetof(Radio,curve)==0xa0,
               "radio layout");
extern volatile Countdown *radio_timer;
extern Samples tuning_samples;
extern uint32_t tuning_reuse;
extern void radio_sample_wait(void);

/* Delay slots adjacent to peripheral writes are visible in the original.
 * Preserve NOP counts and loop bounds. Actual timing still needs hardware. */
static inline __attribute__((always_inline)) void idle_slot(void)
{
    __asm__ volatile ("nop" ::: "memory");
}

static inline __attribute__((always_inline)) void settle_pair(void)
{
    idle_slot();
    idle_slot();
}

static inline __attribute__((always_inline)) void settle_four(void)
{
    settle_pair();
    settle_pair();
}

static inline void settle_loop(unsigned count)
{
    do {
        idle_slot();
    } while (--count);
}

static __attribute__((noinline)) void pulse_train(volatile Radio *bank)
{
    bank->pulse = 0x1101;
    settle_loop(20);
    bank->pulse = 0;
    settle_loop(20);
    bank->pulse = 0x1101;
}

void radio_reset_pulse(void)
{
    pulse_train(radio_bank);
}

static inline void field(volatile uint32_t *word, uint32_t mask, uint32_t bits)
{
    *word = (*word & ~mask) | bits;
}

void radio_set_defaults(void)
{
    radio_reset_pulse();
    volatile Radio *r = radio_bank;
    r->path_a = 0x480;
    field(&r->bias, 7u << 28, 2u << 28);
    field(&r->bias, 7u << 24, 4u << 24);
    field(&r->bias, 15, 9);
    r->bias &= ~(7u << 16);
    r->bias |= 1u << 31;
    field(&r->gain, 7, 3);
    field(&r->gain, 7u << 4, 3u << 4);
    field(&r->gain, 7u << 8, 3u << 8);
    r->gain &= ~(1u << 24);
    r->gain |= 1u << 25;
    field(&r->trim, 15u << 12, 4u << 12);
    field(&r->range, 15, 12);
    r->range |= 0x80;
    r->range &= ~0x1000u;
    field(&r->filter, 15u << 12, 8u << 12);
    field(&r->filter, 7u << 24, 2u << 24);
    field(&r->filter, 7u << 29, 2u << 29);
    r->path_b |= 7u << 20;
    r->path_b &= ~(7u << 24);
    field(&r->path_b, 3u << 12, 2u << 12);
    field(&r->path_b, 3u << 16, 2u << 16);
    r->path_c &= ~0x0fu;
    r->path_c &= ~0xf0u;
    r->path_c &= ~0x700u;
    r->path_c |= 7u << 20;
    field(&r->path_c, 7u << 28, 5u << 28);
    field(&r->tuning, 31u << 19, 17u << 19);
    r->tuning |= 1u << 31;
}

static __attribute__((noinline)) void trim_latch(volatile Radio *r)
{
    r->trim &= ~0x10000u;
    r->enables |= 1u << 21;
    r->pulse |= 16;
    r->pulse &= ~16u;
    settle_four();
    r->pulse |= 16;
    r->control |= 0x1000;
    radio_timer->timeout = 80;
    while (radio_timer->timeout && !(r->trim_result & 0x100)) {}
    settle_four();
    /* Even a timeout latches the low five result bits. */
    unsigned trim = r->trim_result & 31;
    r->trim |= 0x10000;
    field(&r->trim, 31, trim);
    r->enables &= ~(1u << 21);
}

static __attribute__((noinline)) void aux_start(volatile Radio *r)
{
    r->auxiliary &= ~0x10000u;
    r->enables |= 0x10000;
    r->pulse &= ~0x100u;
    r->control &= ~0x10000u;
    r->pulse |= 0x100;
    r->control |= 0x10000;
}

void radio_trim_latch(void)
{
    trim_latch(radio_bank);
}

void radio_aux_start(void)
{
    aux_start(radio_bank);
}

enum { LOW, MIDDLE, HIGH };

static void sample(unsigned point, unsigned channel)
{
    radio_bank->control &= ~1u;
    field(&radio_bank->tuning, 0x1ff00, channel << 8);
    radio_bank->control |= 1;
    radio_sample_wait();
    tuning_samples.coarse[point] = radio_bank->coarse & 63;
    tuning_samples.fine[point] = (radio_bank->fine >> 10) & 127;
}

static void set_curve_point(volatile Radio *r, unsigned index, int value)
{
    unsigned shift = 4 * (index % 8);
    field(&r->curve[index / 8], 15u << shift, ((unsigned)value & 15) << shift);
}

static int fine_step(int delta, int distance, int span)
{
    /* RV32 signed division yields -1 when the coarse anchors coincide. */
    return span ? delta * distance / span : -1;
}

void radio_build_curve(void)
{
    volatile Radio *r = radio_bank;
    r->control &= ~0x100u;
    r->path_a &= ~0x1000u;
    r->path_b &= ~16u;
    r->enables |= 0x20000;
    r->control |= 16;
    if (tuning_reuse == 0x12345678) {
        tuning_reuse = 0;
    } else {
        sample(LOW, 0xbf);
        sample(HIGH, 0xe7);
        sample(MIDDLE, 0xd3);
        r = radio_bank;
    }

    const uint8_t *coarse = tuning_samples.coarse;
    const uint8_t *fine = tuning_samples.fine;
    int left = coarse[LOW] - coarse[MIDDLE];
    int right = coarse[MIDDLE] - coarse[HIGH];

    /* 82 coarse codes. The last two extrapolate beyond the upper anchor. */
    for (int i = 0; i < 40; ++i)
        set_curve_point(r, i, left * (39 - i) / 39);
    for (int i = 1; i <= 42; ++i)
        set_curve_point(r, 39 + i, right * i / 40);

    /* 21 fine codes straddle zero. The last nibble at +0xd0 is preserved. */
    for (int i = 10; i > 0; --i)
        set_curve_point(r, 92 - i, fine_step(fine[MIDDLE] - fine[HIGH], i, right) | 8);
    set_curve_point(r, 92, 0);
    for (int i = 1; i <= 10; ++i)
        set_curve_point(r, 92 + i, fine_step(fine[LOW] - fine[MIDDLE], i, left));

    r->control &= ~16u;
    r->control &= ~1u;
    r->path_a |= 0x1000;
    r->path_b |= 16;
    field(&r->tuning, 63, coarse[MIDDLE] & 63);
    field(&r->tuning, 127u << 24, (fine[MIDDLE] & 127u) << 24);
}

/* Controller context. Two adjacent sets of state are shared by the task and
 * the completion interrupt. Only the fields used below have inferred names. */
extern uint32_t radio_blocked, radio_watchdog, radio_period;
extern void (*pool_error)(unsigned reason, unsigned detail);
extern void *pool_reserve(unsigned bytes, unsigned owner);
extern void pool_release(void *);
extern void copy_bytes(uint8_t *, const uint8_t *, unsigned);
extern void fill_bytes(void *, unsigned, unsigned);

extern unsigned set_task_events(unsigned task, unsigned events);
extern unsigned arm_radio_event(unsigned task, unsigned event, unsigned delay);
extern void stop_radio_event(unsigned task, unsigned event);
extern unsigned register_event_task(unsigned (*handler)(unsigned, unsigned));
extern void set_hook_slot(void (*callback)(void), unsigned slot);
extern void radio_maintenance(void);
extern void radio_link_init(void);
extern void radio_select(unsigned channel_or_frequency, unsigned flags);
extern void radio_receive_window(unsigned phy, unsigned limit, unsigned option);
extern void radio_transmit_window(unsigned phy, unsigned length);
extern void radio_idle(void);
extern unsigned radio_clear(void);
extern void radio_operation(unsigned operation);
extern void radio_finish_packet(void);
extern unsigned radio_decode(uint8_t *packet, unsigned mode, uint8_t *level, int16_t *offset);
extern void radio_turnaround(unsigned receive, unsigned phy, unsigned length);
extern unsigned radio_probe(unsigned, unsigned, unsigned id, unsigned header);

enum { PROBING = 2, TRACKING = 4, SYNCHRONIZED = 0x80 };
enum { TWO_WAY = 1, REPLY = 8, DIRECT_TUNING = 0x40, KEEP_ID = 0x80 };
enum { ARM_PROBE = 1, ARM_EXPIRY = 2, PROBE = 4, EXPIRE = 8, WATCHDOG = 16 };

static unsigned phy(void)
{
    return (radio_link.options >> 4) & 3;
}

static void enable_modem(void)
{
    radio_modem->control &= ~0x180u;
    field(&radio_modem->control, 0x180, 0x100);
    radio_bank->enables |= 0x330000;
}

/* The packet buffer belongs to the session. A retry may reuse its contents. */
unsigned radio_exchange_start(const uint8_t *data, unsigned length,
                              unsigned expected_id, unsigned header)
{
    RadioLink *link = &radio_link;
    if (radio_blocked || !link->address)
        return 1;
    if (radio_timer->command & 3) {
        radio_timer->mode &= ~7u;
        radio_timer->command |= 8;
        if (radio_timer->command & 8) settle_four();
    }
    if (!(exchange.flags & TRACKING) && (link->options & DIRECT_TUNING))
        radio_select(link->frequency, (link->options & 0x30) | 1);
    else
        radio_select(link->channel, 0);
    radio_receive_window(phy(), link->limit, 0);
    radio_modem->address = link->address;
    radio_modem->code = link->code;
    field(&radio_timer->direction, 1, link->options & TWO_WAY);
    exchange.header = header;
    exchange.expected_id = expected_id;
    if (radio_timer->direction & 1) {
        if (!exchange.frame)
            exchange.frame = pool_reserve(link->capacity + 2, 0x49);
        Frame *frame = exchange.frame;
        if (!frame) return 1;
        frame->header = exchange.header;
        frame->length = data ? length : 0;
        if (data && length) copy_bytes(frame->payload, data, length);
        radio_timer->packet = (uintptr_t)frame;
    }
    radio_operation(13);
    exchange.active |= 4;
    link->exchange_done = 0x40;
    link->wait = 0;
    link->mode = 8;
    if (radio_watchdog) arm_radio_event(exchange.task, WATCHDOG, 1600);
    enable_modem();
    radio_timer->mode = 0xd9;
    link->pending = 0;
    link->receive_done = 0;
    radio_timer->command = 1;
    return 0;
}

/* Single-wrap subtraction on the controller's configurable counter. */
static uint32_t elapsed(uint32_t now, uint32_t then)
{
    if (now < then) now += radio_period;
    return now - then;
}

static void track_timing(const uint8_t *packet)
{
    uint32_t now = elapsed(radio_link.timestamp, 4);
    radio_link.timestamp = now;
    uint32_t span = elapsed(now, exchange.anchor);
    uint32_t offset = packet[packet[1] + 1] * 8u;
    uint32_t error = span > offset ? span - offset : offset - span;
    if (!(exchange.flags & SYNCHRONIZED) || error <= 32) {
        exchange.anchor = elapsed(now, offset);
        exchange.flags |= SYNCHRONIZED;
    }
    set_task_events(exchange.task, ARM_EXPIRY);
}

static void retry_exchange(Frame *saved)
{
    radio_exchange_start(saved ? saved->payload : NULL, saved ? saved->length : 0,
                         exchange.expected_id, exchange.header);
}

static void reply_to_beacon(void)
{
    radio_timer->timeout = 200;
    *(uint32_t *)radio_link.tx = 0xff;
    radio_link.sent = 0;
    radio_link.reply = 0;
    radio_link.wait = 0;
    radio_link.pending = 0;
    enable_modem();
    radio_timer->mode = 0xda;
    radio_turnaround(0, phy(), 1);
    radio_link.options &= ~REPLY;
    retry_exchange(NULL);
}

/* The receive-only path accumulates address mismatch with decode errors.
 * A two-way exchange retains the first decode error instead. */
static unsigned decode_frame(uint8_t *packet, int two_way)
{
    uint8_t level = 0;
    uint8_t status = radio_decode(packet, 0, &level, NULL);
    uint8_t id = radio_link.rx[0];
    if ((!two_way || !status) && id != 0xff && exchange.expected_id != 0xff
        && id != exchange.expected_id)
        status |= 2;
    if (!status && !(radio_link.options & KEEP_ID)) packet[0] = level;
    return status;
}

static void receive_complete(uint8_t *packet)
{
    radio_link.receive_done = 0;
    radio_clear();
    if (exchange.flags & TRACKING) {
        if (packet[packet[1]] == 0x80) radio_link.options |= REPLY;
        track_timing(packet);
        if (radio_link.options & REPLY) {
            reply_to_beacon();
            return;
        }
        packet[1] -= 2;
    }
    unsigned status = decode_frame(radio_link.rx, 0);
    radio_link.notify(3, status, radio_link.rx);
}

static void exchange_complete(uint8_t *packet)
{
    if (radio_bank->path_b & 2) {
        uint32_t frequency = radio_link.frequency;
        field(&radio_bank->divider, 31u << 20, ((frequency / 64000) & 31) << 20);
        field(&radio_bank->divider, 0x3ffff, (frequency % 64000) * 1024 / 250);
    }
    radio_link.exchange_done = 0;
    unsigned status = decode_frame(packet, 1);
    if (status) {
        radio_idle();
        radio_link.notify(3, status, radio_link.rx);
        retry_exchange(exchange.frame);
        return;
    }
    if ((exchange.flags & TRACKING) && packet[packet[1]] == 0x80) {
        *(uint32_t *)radio_link.tx = 0xff;
        radio_link.options |= REPLY;
    }
    radio_modem->control |= 0x800000;
    radio_modem->flags &= ~3u;
    radio_transmit_window(phy(), exchange.frame->length);
    radio_finish_packet();
    radio_idle();
    if (exchange.flags & TRACKING) {
        track_timing(packet);
        if (radio_link.options & REPLY) {
            retry_exchange(exchange.frame);
            radio_link.options &= ~REPLY;
            return;
        }
        packet[1] -= 2;
    }
    radio_clear();
    radio_link.notify(3, 0, radio_link.rx);
    if (radio_link.receive_done & 1) {
        radio_link.receive_done = 0;
        radio_link.notify(4, 0, NULL);
    } else {
        radio_link.wait = 0;
        radio_link.notify(0x14, 0, NULL);
    }
}

void radio_completion_irq(void)
{
    int two_way = radio_link.options & TWO_WAY;
    unsigned done = two_way ? radio_link.exchange_done : radio_link.receive_done;
    if (!(done & 1)) {
        radio_operation(13);
        radio_modem->control |= 0x800000;
        radio_clear();
        if (pool_error) pool_error(0x81, two_way ? 2 : 1);
    } else if (two_way) {
        exchange_complete(radio_link.rx);
    } else {
        receive_complete(radio_link.rx);
    }
}

unsigned radio_exchange_stop(void)
{
    exchange.active = 0;
    if (exchange.frame) pool_release(exchange.frame);
    exchange.frame = NULL;
    if (radio_link.previous_valid && radio_link.previous_mode == 8)
        radio_link.previous_valid = 0;
    if (radio_link.mode == 6 || radio_link.mode == 7) {
        radio_link.previous_mode = radio_link.mode;
        radio_link.previous_valid = 1;
    }
    radio_idle();
    stop_radio_event(exchange.task, WATCHDOG);
    set_hook_slot(NULL, 0);
    return 0;
}

void radio_exchange_finish(void)
{
    radio_exchange_stop();
    radio_link.channel = exchange.saved_channel;
    radio_link.address = exchange.saved_address;
    stop_radio_event(exchange.task, EXPIRE);
    stop_radio_event(exchange.task, PROBE);
    if (exchange.flags & PROBING)
        radio_link.notify(0x22, 0, NULL);
    else if (exchange.flags & TRACKING)
        radio_link.notify(0x24, 0, NULL);
    set_hook_slot(NULL, 2);
    exchange.flags = 0;
}

void radio_probe_until_reply(void)
{
    unsigned saved = radio_link.options;
    if (!(exchange.flags & PROBING)) return;
    radio_link.options |= TWO_WAY | REPLY;
    for (unsigned attempt = 1; ; ++attempt) {
        do {
            radio_probe(0, 0, exchange.probe_id, exchange.probe_header);
        } while (!(radio_link.sent & 1));
        radio_link.sent = 0;
        radio_receive_window(phy(), 0xff, 0);
        settle_loop(30);
        radio_turnaround(1, phy(), 0xff);
        if (radio_link.reply & 1) {
            radio_link.reply = 0;
            radio_clear();
            exchange.flags |= SYNCHRONIZED;
            set_task_events(exchange.task, ARM_PROBE);
            break;
        }
        radio_clear();
        if (attempt == 8) {
            radio_exchange_finish();
            break;
        }
        uint32_t interrupts = radio_timer->interrupts;
        radio_timer->interrupts = interrupts & ~0x2000u;
        settle_pair();
        radio_timer->acknowledge = 0x2000;
        radio_link.wait = 0x80;
        radio_timer->timeout = 0xf92;
        radio_timer->interrupts = interrupts;
        while (radio_timer->timeout) idle_slot();
    }
    radio_link.options = saved;
}

/* Exactly one event per invocation. Remaining bits go back to the scheduler. */
unsigned radio_task_events(unsigned task, unsigned events)
{
    (void)task;
    unsigned period = radio_link.interval * 160u;
    if (events & ARM_PROBE) {
        if (exchange.flags & PROBING)
            arm_radio_event(exchange.task, PROBE,
                            exchange.flags & SYNCHRONIZED ? period : 80);
        return events ^ ARM_PROBE;
    }
    if (events & ARM_EXPIRY) {
        if (exchange.flags & TRACKING)
            arm_radio_event(exchange.task, EXPIRE,
                            exchange.flags & SYNCHRONIZED ? period + 40 : 160);
        return events ^ ARM_EXPIRY;
    }
    if (events & PROBE) {
        radio_probe_until_reply();
        return events ^ PROBE;
    }
    if (events & EXPIRE) {
        if (exchange.flags & TRACKING) radio_exchange_finish();
        return events ^ EXPIRE;
    }
    if (events & WATCHDOG) {
        radio_maintenance();
        if (radio_link.mode == 8) arm_radio_event(exchange.task, WATCHDOG, 1600);
        return events ^ WATCHDOG;
    }
    return 0;
}

static __attribute__((noinline)) void init_exchange(void)
{
    fill_bytes((uint8_t *)&exchange, 0, sizeof exchange);
    exchange.identifiers = UINT32_MAX;
}

unsigned radio_task_init(void)
{
    radio_link_init();
    init_exchange();
    exchange.task = register_event_task(radio_task_events);
    set_hook_slot(radio_completion_irq, 5);
    return 0;
}

/* HCI LE Set Extended Advertising Parameters. Preserve the controller ABI,
 * including its two trailing PHY options and signed power argument. */
extern unsigned configure_extended_adv(unsigned, unsigned, unsigned, unsigned,
                                       unsigned, unsigned, unsigned, const uint8_t *,
                                       unsigned, int, unsigned, unsigned, unsigned,
                                       unsigned, unsigned, unsigned, unsigned, int8_t *);
extern void forward_46d8c(uint16_t opcode, unsigned length, const uint8_t *response);

unsigned radio_set_extended_adv(unsigned handle, unsigned properties,
                                unsigned min_interval, unsigned max_interval,
                                unsigned channel_map, unsigned own_type,
                                unsigned peer_type, const uint8_t *peer,
                                uint8_t policy, int8_t power, uint8_t primary_phy,
                                uint8_t secondary_skip, uint8_t secondary_phy,
                                uint8_t sid, uint8_t scan_notify,
                                uint8_t primary_option, uint8_t secondary_option)
{
    struct { uint8_t status; int8_t chosen_power; } response;
    /* Firmware does not initialize chosen_power before calling the controller.
     * On early errors only status has a defined meaning. */
    response.status = configure_extended_adv(handle, properties, min_interval,
        max_interval, channel_map, own_type, peer_type, peer, policy, power,
        primary_phy, secondary_skip, secondary_phy, sid, scan_notify,
        primary_option, secondary_option, &response.chosen_power);
    forward_46d8c(0x2036, sizeof response, (const uint8_t *)&response);
    return response.status;
}

/* Direct Test Mode. The logical register is nine or fifteen bits but the
 * original keeps the upper history in the 16-bit backing word as well. */
extern uint16_t radio_prbs9_state, radio_prbs15_state;
extern void start_test_channel(unsigned channel, unsigned transmit,
                               unsigned length, unsigned phy_index);

static unsigned prbs_octet(uint16_t *state, unsigned width, unsigned tap)
{
    uint16_t sequence = *state ? *state : (1u << width) - 1;
    unsigned result = 0;
    for (unsigned i = 0; i < 8; ++i) {
        unsigned top = sequence >> (width - 1);
        unsigned feedback = top ^ (sequence >> (tap - 1));
        result |= (top & 1) << i;
        sequence = (sequence << 1) | (feedback & 1);
    }
    *state = sequence;
    return result;
}

unsigned radio_prbs9(void)
{
    return prbs_octet(&radio_prbs9_state, 9, 5);
}

unsigned radio_prbs15(void)
{
    return prbs_octet(&radio_prbs15_state, 15, 14);
}

/* 2 MHz frequency steps in increasing order. Advertising channels interrupt
 * the regular data-channel sequence at step 0, 12 and 39. */
unsigned radio_test_payload(unsigned step, unsigned length, unsigned pattern,
                            unsigned phy_number)
{
    static const uint8_t repeats[8] = { 0, 0xf0, 0xaa, 0, 0xff, 0, 0x0f, 0x55 };
    if (step > 39 || pattern > 7) return 0x12;
    unsigned channel;
    if (step == 0) channel = 37;
    else if (step == 12) channel = 38;
    else if (step == 39) channel = 39;
    else channel = step - (step < 12 ? 1 : 2);

    uint8_t *tx = radio_link.tx;
    if (pattern == 0 || pattern == 3) {
        for (unsigned i = 0; i < length; ++i)
            tx[2+i] = pattern ? radio_prbs15() : radio_prbs9();
    } else {
        fill_bytes(tx + 2, repeats[pattern], length);
    }
    tx[0] = pattern;
    tx[1] = length;
    start_test_channel(channel, 1, length, (uint8_t)(phy_number - 1));
    return 0;
}
