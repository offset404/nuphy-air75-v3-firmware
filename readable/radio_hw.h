#pragma once
#include <stdint.h>
#include <stddef.h>
/* Shared controller register and state layouts. Names inferred from access. */
typedef struct {
    uint32_t reserved00, control, enables, pulse;
    uint32_t reserved10[6];
    uint32_t path_a, path_b, path_c, reserved34;
    uint32_t tuning, filter, reserved40, divider;
    uint32_t bias, gain, trim, range, auxiliary;
    uint32_t reserved5c[13];
    uint32_t coarse, fine, reserved98, trim_result;
    uint32_t curve[13];
} Radio;
typedef struct {
    uint32_t command, direction, acknowledge, interrupts;
    uint32_t reserved10[16], mode, reserved54[4], timeout;
    uint32_t reserved68[2], packet, rx_packet;
} Countdown;
extern volatile Radio *radio_bank;
typedef struct {
    uint8_t header, length, payload[];
} Frame;

typedef struct {
    volatile uint8_t exchange_done, receive_done, sent, reply, wait, pending;
    uint8_t decode_options, mode, previous_mode, previous_valid, tx_offset, rx_source;
    uint32_t rx_timeout;
    uint32_t timestamp;
    uint8_t *tx, *rx;
    uint8_t options, channel, reserved1e[2];
    uint32_t frequency, address, code;
    void (*notify)(unsigned event, unsigned status, uint8_t *packet);
    uint8_t reserved30[5], interval, probe_period, probe_delay, limit, capacity;
} RadioLink;

typedef struct {
    union {
        struct { uint8_t probe_id, probe_header, header, expected_id; };
        uint32_t identifiers;
    };
    Frame *frame;
    uint32_t anchor;
    uint8_t flags, reserved0d, active, saved_channel, task, reserved11[3];
    uint32_t saved_address;
    uint8_t reserved18[12];
} Exchange;

_Static_assert(offsetof(Countdown,timeout)==0x64 && offsetof(Countdown,packet)==0x70,
               "timer layout");
_Static_assert(offsetof(RadioLink,options)==28 && offsetof(RadioLink,capacity)==57,
               "link layout");
_Static_assert(offsetof(Exchange,task)==16 && sizeof(Exchange)==36,"session layout");

extern RadioLink radio_link;
extern Exchange exchange;

typedef struct {
    uint32_t control, code, address, reserved0c, detector, gain, filter, reserved1c;
    uint32_t sync, shape, window, flags, measurement, delay, rx_status, reserved3c[10], preamble;
} Modem;

extern volatile Modem *radio_modem;
_Static_assert(offsetof(Countdown,rx_packet)==0x74,"receive register");
_Static_assert(offsetof(Modem,preamble)==0x64,"modem preamble");
