#pragma once
#include "link_connection.h"
#include "scheduler.h"
#include <stdbool.h>

extern uint8_t ll_clock_delay;
extern uint16_t link_tick_hz;
extern uint32_t radio_period,rx_inhibit;
extern volatile Countdown *radio_timer;
extern unsigned ble_run_command(Connection *,unsigned);
extern unsigned ble_channel_count(const uint8_t *);
extern int radio_scan_channels(int,uint8_t mask[5]);
extern void ll_complete_event(Connection *);

/* RV32 unsigned division yields all ones for an unconfigured divisor. */
static inline unsigned drift(const Connection *c,unsigned us)
{
    return c->drift_divisor ? us/c->drift_divisor : UINT32_MAX;
}

static inline uint16_t receive_margin(const Connection *c)
{
    return drift(c,c->interval*1250u)+ll_clock_delay+80u;
}

static inline void link_statistics(const Connection *c)
{
    if (c->event_counter && c->event_counter%100==0) {
        if ((rx_inhibit&2) && pool_error) {
            pool_error(9,((unsigned)ble_host.tx_retries<<16)|ble_host.rx_retries);
            pool_error(10,ble_host.pending_time);
            pool_error(11,c->frequency_error);
            pool_error(12,c->signal);
        }
        ble_host.pending_time=0;
        ble_host.pending_anchor=0;
    }
}
