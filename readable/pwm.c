/* Two 216-channel LED controllers. The LED route table maps each physical
 * output to three registers, with non-contiguous RGB channel numbering. */
#include "pwm.h"

enum { LEFT=0x80400000u, RIGHT=0x80800000u, PWM_PAGE=0xa2, CURRENT_PAGE=0xa4 };
extern void led_pwm(unsigned id,unsigned r,unsigned g,unsigned b);
extern void init_led_bus(void), finish_led_transfer(void), repeat_delay(unsigned);
extern int begin_led_transfer(uint32_t select, int phase, int polarity, unsigned divider);
extern int send_led_bytes(const void *buffer, unsigned size);
extern uint16_t led_command;

void read_led_frame(byte *out, unsigned offset, unsigned length)
{
    unsigned first = offset / 3, count = length / 3;
    if (!out) return;
    if ((int32_t)(first + count) > OUTPUTS) count = (byte)(OUTPUTS - first);
    else if (!count) return;

    /* The protocol supplies a starting pixel inside the map. Preserve the
     * stock do/while even for a clipped count of zero. Use integer addresses
     * for accesses beyond the declared table at its exact end. */
    uintptr_t route = (uintptr_t)channel_routes + first * sizeof(Route);
    unsigned i = 0;
    do {
        const Route *led = (const Route *)route;
        const byte *channels = (const byte *)((uintptr_t)pwm + (led->bank & 3) * sizeof(PwmBank));
        *out++ = channels[led->red];
        *out++ = channels[led->green];
        *out++ = channels[led->blue];
        route += sizeof(Route);
    } while (++i < count);
}

void fill_led_frame(unsigned red, unsigned green, unsigned blue)
{
    for (unsigned i = 0; i < OUTPUTS; ++i) led_pwm(i, red, green, blue);
}

void fill_key_lights(unsigned red, unsigned green, unsigned blue)
{
    for (unsigned i = 0; i < KEYS; ++i) led_pwm(i, red, green, blue);
}

/* The first word goes out little endian (page byte, then register). Even a
 * failed select or header send must run the bus completion service. */
static __attribute__((noipa)) void write_block(uint32_t select, uint16_t header,
                                              const byte *data, unsigned size)
{
    if (begin_led_transfer(select, 0, 0, 6)) {
        led_command = header;
        if (!send_led_bytes(&led_command, sizeof led_command))
            send_led_bytes(data, size);
    }
    finish_led_transfer();
}

void flush_led_frame(void)
{
    for (unsigned i = 0; i < 2; ++i) {
        if (!pwm[i].dirty) continue;
        write_block(i ? RIGHT : LEFT, PWM_PAGE, pwm[i].channels, CHANNELS);
        pwm[i].dirty = 0;
    }
}

static void write_register(uint32_t select, uint16_t address, byte value)
{
    write_block(select, address, &value, 1);
}

static void write_current(uint32_t select, unsigned channel, byte value)
{
    write_register(select, CURRENT_PAGE | (channel << 8), value);
}

void initialize_led_chip(uint32_t select)
{
    write_register(select, 0x2fa0, 0xae);
    repeat_delay(5);
    write_register(select, 0x00a0, 0xb1);
    write_register(select, 0x46a0, 4);
    write_register(select, 0x69ae, 0xc2);
    write_register(select, 0x60a0, 1);
    write_register(select, 0x01a0, 0x5f);
    for (unsigned i = 0; i < CHANNELS; ++i) write_current(select, i, 0x5f);
    flush_led_frame();
    write_register(select, 0x46a0, 2);
    write_register(select, 0x02a0, 0x49);
    write_register(select, 0x2ba0, 6);
}

static __attribute__((noipa)) void enable_led_power(void)
{
    volatile uint32_t *const port_b = (volatile uint32_t *)0x400010c0;
    port_b[5] &= ~0x1000u;
    port_b[0] |= 0x1000;
    port_b[2] |= 0x1000;
}

void initialize_led_drivers(void)
{
    init_led_bus();
    enable_led_power();
    repeat_delay(5);
    initialize_led_chip(LEFT);
    initialize_led_chip(RIGHT);
}

void set_led_drive(unsigned levels)
{
    byte current = levels >> 8;
    write_register(LEFT,  0x01a0, levels);
    write_register(RIGHT, 0x01a0, levels);
    for (unsigned i = 0; i < OUTPUTS; ++i) {
        /* Only the last 20 LEDs follow the inverted low-current curve. */
        if (i == KEYS && current < 96) current = 255 - 2 * current / 3;
        const Route *led = &channel_routes[i];
        uint32_t select = (led->bank & 3) ? RIGHT : LEFT;
        write_current(select, led->red, current);
        write_current(select, led->green, current);
        write_current(select, led->blue, current);
    }
}
