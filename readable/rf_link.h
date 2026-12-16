#pragma once
#include <stdint.h>
#include <stddef.h>
#include "report_queue.h"

/* Shared RV32 state of the 2.4 GHz task and its asynchronous callbacks.
 * Names are inferred from the event handlers and diagnostic fields. */
typedef struct {
    uint8_t auto_hop;
    uint32_t drop_ms, state;
    uint8_t requested, previous, applied_power, power, power_status;
    uint32_t task;
} RfSettings;
typedef struct {
    void (*connected)(unsigned);
    void (*disconnected)(unsigned);
    uint32_t last_hop;
    uint8_t held;
    void (*leds)(unsigned);
    uint32_t sequence, started;
    uint8_t received;
    uint32_t held_since, idle_count;
    uint8_t auto_test, ignore_rx;
    uint32_t ignored, last_log;
    uint8_t remaining, tx_result;
    uint32_t last_send, immediate_sent;
    uint8_t change_mode;
    uint32_t last_tx_log, last_tx_count;
    volatile uint8_t pending;
    uint8_t wait_for_tx, next_mode, watching;
    union { uint32_t pairing; struct { uint8_t buffer, deferred; }; };
    void (*long_hold)(unsigned);
} RfState;
typedef struct {
    uint8_t channel, reserved[3];
    uint32_t address;
    uint8_t data[20];
} RfOffer;
typedef struct {
    RfOffer offer;
    uint8_t mac[6];
    uint32_t distance;
} RfPeer;
typedef struct {
    uint32_t count;
    RfPeer peers[3];
} RfDiscovery;
typedef struct {
    uint8_t mode, channel, options[2];
    uint32_t frequency;
    uint32_t address, flags;
    void (*callback)(unsigned,unsigned,const uint8_t *);
    uint8_t options2[5], interval, probe_period, probe_delay, rx_length, tx_length, tail[2];
} RfConfig;
typedef struct {
    union {
        uint32_t counters[10];
        struct {
            uint32_t disconnects, starts, successes, connections;
            uint32_t tx, retries, exhausted, acknowledged, rx, errors;
        };
    };
    uint8_t connected, lost, reconnecting, ready, valid, rssi;
} RfMetrics;
typedef struct {
    uint8_t active;
    uint32_t session, attempts, hops, received, valid, errors, matched, last_log;
} RfSession;
typedef struct {
    uint32_t sent, finished, failed, timeouts, errors, late, resumes;
} RfTransmission;
_Static_assert(offsetof(RfSettings,task)==20 && offsetof(RfState,pending)==76 &&
               offsetof(RfState,long_hold)==84 && sizeof(RfDiscovery)==124 &&
               offsetof(RfConfig,rx_length)==28 && sizeof(RfMetrics)==48 &&
               sizeof(RfSession)==36 && sizeof(RfTransmission)==28,"RF data layout");

extern RfSettings rf_settings;       /* 20002e7c */
extern RfState rf_state;             /* 200031bc */
extern TxQueue hid_reports;          /* 200058dc */
extern RfDiscovery rf_discovery;     /* 20006a14 */
extern RfConfig rf_config;           /* 20006ac8 */
extern RfMetrics rf_previous;        /* 20006ae8 */
extern RfMetrics rf_metrics;         /* 20006b18 */
extern RfSession rf_session;         /* 20006b48 */
extern RfTransmission rf_tx;         /* 20006b6c */
extern RfOffer rf_accepted;          /* 20006bcc */
extern const uint8_t rf_channels[15];/* 00058a68 */

void rf_reset_samples(unsigned full);
unsigned rf_probe_channel(unsigned current);
unsigned rf_next_channel(unsigned current);
unsigned rf_should_hop(unsigned channel);
void rf_log_transmit(unsigned force);
void rf_log_link(unsigned force);
void rf_handle_event(unsigned event, unsigned error, const uint8_t *data);
unsigned rf_queue_report(unsigned type, const uint8_t *data, unsigned size);

typedef struct {
    uint32_t errors, packets;
    uint32_t elapsed, acks;
    int16_t signal;
    uint32_t readings;
    int32_t rates[5];
    uint8_t index;
} RfSamples;
_Static_assert(sizeof(RfSamples)==48 && offsetof(RfSamples,rates)==24,
               "RF sampling counters");
extern RfSamples rf_samples;
extern uint8_t rf_working_channels[15];
extern uint32_t rf_cursor, rf_last_rate, rf_max_ack;

