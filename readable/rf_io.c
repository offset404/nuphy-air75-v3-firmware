/* Time-critical 2.4 GHz send and receive paths executed from RAM. */
#include "rf_control.h"

extern unsigned radio_exchange_start(const uint8_t *, unsigned, unsigned, unsigned);
extern unsigned radio_probe(unsigned, unsigned, unsigned, unsigned);
extern void rf_note_send(void), rtc_delay(unsigned);
extern unsigned rf_apply_power(unsigned level), post_task_bits(unsigned, unsigned);
extern const char rf_msg_receive[];

void rf_start_receive(void)
{
    radio_exchange_stop();
    rtc_delay(120);
    unsigned status = radio_exchange_start(NULL,0,255,255);
    if (status) high_print(rf_msg_receive,status);
}

/* The caller owns retries and the retry timestamp. Only an initial send
 * stamps the queue slot here. Payloads are bounded by wireless_enqueue. */
void rf_send_entry(TxEntry *entry, unsigned first)
{
    if (!entry) return;
    rf_frame.type = entry->destination;
    rf_frame.sequence = entry->tag;
    rf_frame.size = entry->length;
    copy_bytes(rf_frame.data,entry->payload,entry->length);
    if (first) entry->progress = ticks();
    rf_note_send();  /* sample window denominator */
    ++rf_metrics.tx;
    if (!first) ++rf_metrics.retries;

    /* The transmitter length includes one more byte than the buffer header. */
    uint8_t length = rf_frame.size + 14;
    radio_exchange_stop();
    rtc_delay(120);
    uint8_t power = rf_settings.power;
    if (power != rf_settings.applied_power) {
        rf_settings.power_status = rf_apply_power(power);
        if (!rf_settings.power_status) rf_settings.applied_power = power;
    }
    rf_state.last_send = ticks();
    if (!rf_state.wait_for_tx) {
        ++rf_state.immediate_sent;
        radio_probe((unsigned)&rf_frame,length,255,255);
        rf_start_receive();
        return;
    }
    rf_state.pending = 1;
    rf_state.tx_result = 0;
    ++rf_tx.sent;
    schedule(RF_RESUME_RX,8);
    if (radio_probe((unsigned)&rf_frame,length,255,255)) {
        ++rf_tx.errors;
        rf_state.tx_result = 2;
        stop_timer(RF_RESUME_RX);
        post_task_bits(task_id(),RF_RESUME_RX);
    }
}
