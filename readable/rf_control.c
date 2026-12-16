/* Keyboard-side 2.4 GHz task: search, keepalive, pairing, hop, and TX queue.
 * Clock differences wrap in 32 bits. A scheduler tick is 625 microseconds.
 * Link state and trace names follow the firmware's own diagnostic strings. */
#include "rf_control.h"
#include <stdbool.h>

enum { NO_CHANNEL = 255, PAIR_CHANNEL = 8, PAIR_ADDRESS = 0x71764129,
       POLL_PERIOD = 960, RETRY_MS = 5, RETRY_LIMIT = 50, DROP_TEST_MS = 8000 };
enum SearchReason { STARTUP = 1, RECONNECT, SELECTED, RESTORE };

typedef struct {
    uint8_t selected, other_slots[19];
    uint32_t address;
    uint8_t channel, linked, known, factory, tail[20];
} RfRecord;
_Static_assert(sizeof(RfRecord)==48 && offsetof(RfRecord,channel)==24,
               "shared wireless record");
extern RfOffer rf_hop_request, rf_pair_request, rf_hop_backup;
extern const char *const rf_states[5];
extern const char rf_msg_start[], rf_msg_restore[], rf_msg_stopped[], rf_msg_full[],
    rf_msg_done[], rf_msg_error[], rf_msg_ok[], rf_msg_disc[], rf_msg_hold[],
    rf_msg_abort[], rf_msg_reconnect[], rf_msg_suppressed[], rf_msg_cancelled[],
    rf_msg_prepare[], rf_msg_rollback[], rf_msg_pair[], rf_msg_commit[],
    rf_msg_device[], rf_msg_choice[], rf_msg_factory[], rf_msg_wait[],
    rf_msg_immediate[], rf_msg_loss[], rf_msg_empty[], rf_msg_mode[],
    rf_msg_exhausted[], rf_msg_dropped[], rf_msg_reconnecting[], rf_msg_state[],
    rf_msg_counters[], rf_msg_packets[], rf_msg_unknown[], rf_msg_unpaired[],
    rf_msg_receiver[], rf_msg_legacy[], rf_msg_hopping[], radio_hex_format[];

extern unsigned register_event_task(unsigned (*)(unsigned,unsigned));
extern unsigned radio_task_init(void), rf_set_config(RfConfig *);
extern void rf_defaults(RfConfig *), remember_radio_slot(unsigned);
extern unsigned cancel_task_timer(unsigned,unsigned), rf_time_left(unsigned,unsigned);
extern void cfg_save_irq(unsigned *), cfg_restore_irq(unsigned);
extern unsigned string_printf(char *,const char *,...);
extern TxEntry *hid_queue_front(TxQueue *queue);
extern void hid_queue_pop(TxQueue *queue);
extern int hid_queue_count(TxQueue *queue);
extern unsigned load_record(void *);
extern void update_record(void *), refresh_record(void);
extern void storage_command(unsigned,unsigned,void *,unsigned);
extern void wireless_store_slot(unsigned channel, unsigned address);
extern unsigned samples_flash(void), read_be_word(const uint8_t *);
extern int equal_bytes(const void *,const void *,unsigned);
extern void low_fill(void *,unsigned,unsigned);
extern void rf_note_retry(void);
/* This eight-byte published entry cannot fit an absolute load and
 * return. Keep its ABI while placing the ordinary load in private space. */
static __attribute__((noinline)) unsigned current_rate(void)
{
    return rf_last_rate;
}

unsigned rf_error_rate(void) { return current_rate(); }
extern uint64_t u64_quotient(uint64_t, uint64_t);

static void cancel(enum RfEvent event)
{
    stop_timer(event);
    cancel_task_timer(task_id(),event);
}

static void schedule_send(unsigned delay)
{
    if (!rf_time_left(task_id(),RF_SEND)) schedule(RF_SEND,delay);
}

static void drain_queue(void)
{
    while (hid_queue_count(&hid_reports)>0) hid_queue_pop(&hid_reports);
}

static void clear_tx(void)
{
    cancel(RF_RESUME_RX);
    rf_state.pending = 0;
    rf_state.tx_result = 0;
}

static void reset_tx_statistics(void)
{
    low_fill(&rf_tx,0,sizeof rf_tx);
    rf_state.immediate_sent = 0;
    rf_state.last_tx_log = ticks();
    rf_state.last_tx_count = 0;
}

static void configure(uint8_t channel, uint32_t address)
{
    rf_settings.applied_power = NO_CHANNEL;
    rf_settings.power_status = 255;
    rf_config.channel = channel;
    rf_config.address = address;
    unsigned status = rf_set_config(&rf_config);
    if (status) high_print(rf_msg_error,status);
}

static void signal_peer(enum RfReport type)
{
    const uint8_t zero = 0;
    rf_queue_report(type,&zero,1);
}

static void begin_search(enum SearchReason reason)
{
    rf_state.started = ticks();
    rf_session.active = 1;
    ++rf_session.session;
    rf_session.attempts = rf_session.hops = 0;
    rf_session.received = rf_session.valid = 0;
    rf_session.errors = rf_session.matched = 0;
    rf_session.last_log = rf_state.started;
    high_print(rf_msg_start,rf_session.session,reason,rf_config.channel,
               rf_config.address,rf_settings.state,rf_settings.auto_hop);
    schedule(RF_SEARCH,1);
}

/* The first 700 ms use the saved channel. Search then accelerates, even
 * when the user has disabled automatic changes of frequency. */
static void probe(void)
{
    ++rf_session.attempts;
    signal_peer(PROBE);
    bool fast = ticks() - rf_state.started >= 700;
    if (fast && rf_settings.auto_hop) {
        uint8_t channel = rf_next_channel(rf_config.channel);
        configure(channel,rf_config.address);
        ++rf_session.hops;
    }
    if (rf_session.active) rf_log_link(0);
    schedule(RF_SEARCH,fast ? 80 : 240);
}

static void mark_reconnect(void)
{
    if (rf_metrics.lost && !rf_metrics.reconnecting) {
        rf_metrics.reconnecting = 1;
        ++rf_metrics.starts;
    }
}

static void connected(void)
{
    stop_timer(RF_SEARCH);
    stop_timer(RF_POLL);
    stop_timer(RF_RECONNECT);
    if (rf_session.active) rf_log_link(1);
    unsigned elapsed = ticks()-rf_state.started;
    high_print(rf_msg_ok,elapsed,rf_session.attempts,rf_config.channel,
               rf_session.hops,rf_session.received,rf_session.valid,rf_session.matched);
    rf_session.active = 0;
    if (!rf_metrics.connected) {
        ++rf_metrics.connections;
        if (rf_metrics.lost) {
            mark_reconnect();
            ++rf_metrics.successes;
        }
        rf_metrics.connected = 1;
        rf_metrics.reconnecting = rf_metrics.lost = 0;
    }
    rf_settings.state = ONLINE;
    rf_state.received = 1;
    rf_reset_samples(1);
    if (rf_state.deferred) {
        rf_state.pairing = 0;
        schedule_send(0);
    }
    schedule(RF_POLL,POLL_PERIOD);
}

static void poll_link(void)
{
    rf_log_transmit(0);
    if (rf_state.received) {
        int count = hid_queue_count(&hid_reports);
        rf_state.received = 0;
        rf_state.idle_count = 0;
        if (!count) signal_peer(KEEPALIVE);
        rf_should_hop(rf_config.channel);
    } else {
        /* The original compares the incremented counter as a signed word. */
        if ((int32_t)++rf_state.idle_count >= 4) {
            rf_state.idle_count = 0;
            schedule(RF_DISCONNECT,0);
            return;
        }
        signal_peer(KEEPALIVE);
    }
    schedule(RF_POLL,POLL_PERIOD);
}

static void report_disconnect(void)
{
    if (rf_state.disconnected) rf_state.disconnected(0);
    if (rf_metrics.connected) {
        rf_metrics.connected = 0;
        rf_metrics.lost = 1;
        ++rf_metrics.disconnects;
    }
    rf_settings.state = SEARCHING;
}

/* Cancel both the timers and posted events. In addition, the bits already
 * present in this scheduler invocation must be removed from its return mask. */
static unsigned disconnect(unsigned events)
{
    stop_timer(RF_POLL);
    unsigned channel = rf_config.channel;
    int depth = hid_queue_count(&hid_reports);
    high_print(rf_msg_disc,channel,depth,rf_settings.state);
    if (rf_settings.state == HOPPING) {
        if (rf_state.auto_test) {
            if (rf_state.disconnected) rf_state.disconnected(0);
            high_print(rf_msg_hold);
        } else {
            int cleared = hid_queue_count(&hid_reports);
            cancel(RF_HOP);
            cancel(RF_COMMIT);
            cancel(RF_ROLLBACK);
            rf_settings.requested = NO_CHANNEL;
            cancel(RF_SEND);
            cancel(RF_SEARCH);
            cancel(RF_REPLAY);
            cancel(RF_RECONNECT);
            rf_state.remaining = 0;
            clear_tx();
            radio_exchange_stop();
            drain_queue();
            events &= ~(RF_HOP|RF_COMMIT|RF_ROLLBACK|RF_SEND|RF_SEARCH|
                        RF_REPLAY|RF_RECONNECT|RF_RESUME_RX);
            report_disconnect();
            rf_state.received = 0;
            high_print(rf_msg_abort,rf_config.channel,rf_hop_backup.channel,cleared,SEARCHING);
        }
    } else if (rf_settings.state == ONLINE) {
        report_disconnect();
    }
    high_print(rf_msg_reconnect);
    schedule(RF_RECONNECT,16);
    return events ^ RF_DISCONNECT;
}

/* Built-in diagnostic mode sends a finite train of keepalives, then arms
 * the original delayed restore. A full ring terminates the train early. */
static void replay(void)
{
    if (!rf_state.remaining) {
        if (!rf_state.auto_test) return;
        unsigned ignored = rf_state.ignored;
        int cleared = hid_queue_count(&hid_reports);
        rf_state.ignore_rx = rf_state.auto_test = rf_state.remaining = 0;
        cancel(RF_SEND);
        stop_timer(RF_SEARCH);
        clear_tx();
        radio_exchange_stop();
        drain_queue();
        rf_settings.state = SEARCHING;
        rf_state.received = 1;
        begin_search(RESTORE);
        high_print(rf_msg_restore,ignored,cleared,rf_settings.state);
        rf_log_transmit(1);
        return;
    }
    if (rf_settings.state != ONLINE && rf_settings.state != HOPPING) {
        high_print(rf_msg_stopped,rf_settings.state,rf_state.remaining);
        rf_state.remaining = 0;
    } else if (hid_queue_count(&hid_reports) >= QUEUE_SLOTS-1) {
        high_print(rf_msg_full,rf_state.remaining);
        rf_state.remaining = 0;
    } else {
        signal_peer(KEEPALIVE);
        if (--rf_state.remaining) {
            schedule(RF_REPLAY,3);
            return;
        }
        high_print(rf_msg_done,hid_queue_count(&hid_reports));
    }
    if (rf_state.auto_test) schedule(RF_REPLAY,rf_settings.drop_ms*1000u/625u);
}

static void prepare_hop(void)
{
    bool automatic = rf_settings.requested == NO_CHANNEL;
    if (automatic) {
        if (!rf_settings.auto_hop) {
            unsigned channel = rf_config.channel;
            high_print(rf_msg_suppressed,channel,hid_queue_count(&hid_reports));
            return;
        }
        if (rf_settings.state == HOPPING) return;
    } else if (rf_settings.state != ONLINE) {
        high_print(rf_msg_cancelled,rf_settings.state);
        rf_settings.requested = NO_CHANNEL;
        return;
    }
    RfOffer target = { .address = rf_config.address };
    if (automatic) target.channel = rf_probe_channel(rf_config.channel);
    else {
        target.channel = rf_settings.requested;
        rf_settings.requested = NO_CHANNEL;
    }
    rf_hop_backup.address = target.address;
    rf_hop_backup.channel = rf_config.channel;
    rf_settings.state = HOPPING;
    rf_reset_samples(1);
    int count = hid_queue_count(&hid_reports);
    high_print(rf_msg_prepare,target.channel,target.address,count,rf_state.sequence);
    rf_queue_report(REQUEST_HOP,(const uint8_t *)&target,sizeof target);
    copy_bytes(&rf_hop_request,&target,sizeof target);
}

static void resume_polling(void)
{
    rf_settings.state = ONLINE;
    stop_timer(RF_POLL);
    schedule(RF_POLL,POLL_PERIOD);
}

static void rollback(void)
{
    high_print(rf_msg_rollback,rf_hop_backup.channel,rf_hop_backup.address);
    configure(rf_hop_backup.channel,rf_hop_backup.address);
    resume_polling();
    TxEntry *entry = hid_queue_front(&hid_reports);
    if (entry && (entry->destination==REQUEST_HOP || entry->destination==CONFIRM_HOP))
        hid_queue_pop(&hid_reports);
}

static void commit_hop(void)
{
    rf_reset_samples(1);
    high_print(rf_msg_commit,rf_config.channel,rf_accepted.channel);
    configure(rf_accepted.channel,rf_accepted.address);
    wireless_store_slot(rf_accepted.channel,rf_accepted.address);
    signal_peer(CONFIRM_HOP);
    resume_polling();
}

static void begin_pairing(void)
{
    stop_timer(RF_POLL);
    stop_timer(RF_SEARCH);
    stop_timer(RF_DISCONNECT);
    rf_settings.state = PAIRING;
    rf_pair_request.channel = rf_channels[samples_flash() % sizeof rf_channels];
    rf_pair_request.address = read_be_word(rf_frame.mac);
    high_print(rf_msg_pair,rf_pair_request.channel,rf_pair_request.address);
    drain_queue();

    RfRecord record;
    load_record(&record);
    record.address = 255;
    record.known = 0;
    record.channel = NO_CHANNEL;
    update_record(&record);
    refresh_record();
    configure(PAIR_CHANNEL,PAIR_ADDRESS);
    schedule(RF_ADVERTISE,3);
}

static void advertise(void)
{
    RfOffer offer = { .channel = rf_pair_request.channel,
                      .address = rf_pair_request.address, .data = "Air75 V3" };
    rf_queue_report(OFFER,(const uint8_t *)&offer,sizeof offer);
    schedule(RF_ADVERTISE,160);
}

static void print_mac(char *out, const RfPeer *peer)
{
    for (unsigned i=0; i<sizeof peer->mac; ++i)
        string_printf(out+2*i,radio_hex_format,peer->mac[i]);
}

static void select_peer(const RfPeer *peer)
{
    char mac[13];
    print_mac(mac,peer);
    high_print(rf_msg_choice,mac,peer->distance);
    stop_timer(RF_ADVERTISE);
    stop_timer(RF_SEARCH);
    const uint8_t empty[6] = {0};
    bool factory = equal_bytes(peer->mac,empty,sizeof empty) != 0;
    high_print(rf_msg_factory,factory);
    RfRecord record = {0};
    load_record(&record);
    unsigned base = read_be_word(rf_frame.mac);
    record.channel = peer->offer.channel;
    record.address = base + peer->offer.address;
    configure(record.channel,record.address);
    if (factory) {
        if (record.factory == 255) record.factory = 0;
        record.factory |= 1;
    } else {
        record.known = 1;
    }
    update_record(&record);
    refresh_record();
    begin_search(SELECTED);
}

/* All arrivals come from the bounded 3-element discovery list. The score
 * printed as RSSI is compared as a signed value, keeping the first tie. */
static void finish_pairing(void)
{
    const RfPeer *chosen = NULL;
    int32_t best = 65535;
    for (unsigned i=0; i<rf_discovery.count; ++i) {
        const RfPeer *peer = &rf_discovery.peers[i];
        char mac[13];
        print_mac(mac,peer);
        high_print(rf_msg_device,i+1,mac,peer->distance);
        if ((int32_t)peer->distance < best) {
            best = (int32_t)peer->distance;
            chosen = peer;
        }
    }
    if (chosen) select_peer(chosen);
    low_fill(&rf_discovery,0,sizeof rf_discovery);
}

/* Consume one event in priority order, preserving other pending bits.
 * The host scheduler separately handles send and receive completion. */
unsigned rf_process_link(unsigned events)
{
    if (events & RF_REPLAY)     { replay(); return events ^ RF_REPLAY; }
    if (events & RF_SEARCH)     { probe(); return events ^ RF_SEARCH; }
    if (events & RF_CONNECTED)  { connected(); return events ^ RF_CONNECTED; }
    if (events & RF_POLL)       { poll_link(); return events ^ RF_POLL; }
    if (events & RF_DISCONNECT) return disconnect(events);
    if (events & RF_RECONNECT) {
        mark_reconnect();
        begin_search(RECONNECT);
        return events ^ RF_RECONNECT;
    }
    if (events & RF_ADVERTISE)  { advertise(); return events ^ RF_ADVERTISE; }
    if (events & RF_HOP)        { prepare_hop(); return (uint16_t)(events ^ RF_HOP); }
    if (events & RF_ROLLBACK)   { rollback(); return events ^ RF_ROLLBACK; }
    if (events & RF_PAIR)       { begin_pairing(); return events ^ RF_PAIR; }
    if (events & RF_COMMIT)     { commit_hop(); return events ^ RF_COMMIT; }
    if (events & RF_CHOOSE)     { finish_pairing(); return events ^ RF_CHOOSE; }
    return 0;
}

/* Report state changes immediately, otherwise at most once per 5 seconds.
 * Snapshot the entire 48-byte metrics record with interrupts masked. */
static void log_window(void)
{
    if (!rf_metrics.ready) return;
    unsigned now = ticks();
    if (rf_settings.previous == rf_settings.state &&
        rf_previous.disconnects == rf_metrics.disconnects &&
        rf_previous.starts == rf_metrics.starts &&
        rf_previous.successes == rf_metrics.successes &&
        now - rf_state.last_log < 5000) return;

    unsigned tx = rf_previous.tx, retry = rf_previous.retries;
    unsigned irq;
    cfg_save_irq(&irq);
    rf_previous = rf_metrics;
    cfg_restore_irq(irq);
    unsigned state = rf_settings.state;
    rf_settings.previous = state;
    rf_state.last_log = now;
    tx = rf_previous.tx - tx;
    retry = rf_previous.retries - retry;
    unsigned ratio = tx ? (unsigned)u64_quotient((uint64_t)retry*10000u,tx) : 0;
    const char *label = rf_previous.reconnecting ? rf_msg_reconnecting :
                        state < 5 ? rf_states[state] : rf_msg_unknown;
    high_print(rf_msg_state,label,rf_config.channel);
    high_print(rf_msg_counters,rf_previous.disconnects,rf_previous.starts,rf_previous.successes);
    high_print(rf_msg_packets,rf_previous.tx,rf_previous.retries);
    if (tx) high_print(rf_msg_loss,ratio/100,ratio%100,rf_previous.exhausted);
    else high_print(rf_msg_empty,rf_previous.exhausted);
}

static bool apply_tx_mode(void)
{
    if (!rf_state.change_mode) return true;
    if (rf_state.pending) return false;
    unsigned now = ticks();
    unsigned elapsed = now - rf_state.last_send;
    if (rf_state.last_send && elapsed < RETRY_MS) {
        schedule(RF_SEND,(RETRY_MS-elapsed)*1000/625);
        return false;
    }
    if (rf_state.wait_for_tx != rf_state.next_mode) {
        rf_log_transmit(1);
        rf_state.wait_for_tx = rf_state.next_mode;
        reset_tx_statistics();
    }
    rf_state.change_mode = 0;
    high_print(rf_msg_mode,rf_state.wait_for_tx,
               rf_state.wait_for_tx ? rf_msg_wait : rf_msg_immediate);
    return true;
}

static void give_up(TxEntry *entry)
{
    unsigned rate = rf_error_rate();
    high_print(rf_msg_exhausted,entry->tag,rf_config.channel,entry->destination,rate);
    if (entry->destination == REQUEST_HOP) resume_polling();
    if (entry->destination == KEY_REPORT)
        high_print(rf_msg_dropped,entry->payload[4],entry->payload[5]);
    ++rf_metrics.exhausted;
    hid_queue_pop(&hid_reports);
}

static void service_tx(void)
{
    if (rf_state.pending) {
        schedule(RF_SEND,1);
        return;
    }
    if (!apply_tx_mode()) return;
    TxEntry *entry = hid_queue_front(&hid_reports);
    if (!entry) return;

    unsigned delay = 3;
    if (entry->flags) {
        ++rf_metrics.acknowledged;
        hid_queue_pop(&hid_reports);
    } else if (!entry->progress) {
        rf_send_entry(entry,1);
    } else {
        if (rf_settings.state == SEARCHING || rf_settings.state == PAIRING) {
            hid_queue_pop(&hid_reports);
            return;
        }
        unsigned now = ticks();
        if (entry->retries >= RETRY_LIMIT) {
            give_up(entry);
        } else if (now - entry->progress >= RETRY_MS) {
            rf_send_entry(entry,0);
            rf_note_retry();  /* sample window numerator */
            entry->progress = now;
            if (++entry->retries >= 10) delay = 4;
        }
        /* Pop advances the ring index without clearing the slot. Even on
         * exhaustion its retry count can still trigger a channel change. */
        unsigned retries = entry->retries;
        now = ticks();
        if (rf_settings.auto_hop && retries*RETRY_MS >= 70 && now-rf_state.last_hop > 6000) {
            rf_state.last_hop = now;
            schedule(RF_HOP,0);
        }
    }
    if (hid_queue_count(&hid_reports)>0) schedule_send(delay);
}

unsigned rf_process_task(unsigned id, unsigned events)
{
    (void)id;
    log_window();
    if (events & RF_RESUME_RX) {
        if (rf_state.pending) {
            if (!rf_state.tx_result) ++rf_tx.timeouts;
            rf_state.pending = 0;
            rf_state.tx_result = 0;
            ++rf_tx.resumes;
            rf_start_receive();
        }
        return events ^ RF_RESUME_RX;
    }
    if (events & RF_SEND) {
        service_tx();
        return events ^ RF_SEND;
    }
    return rf_process_link(events);
}

static void reset_link_status(void)
{
    rf_metrics.reconnecting = 0;
    rf_metrics.lost = 0;
    rf_metrics.connected = 0;
    rf_metrics.ready = 0;
}

unsigned receiver_start_default(unsigned address, unsigned reuse)
{
    /* This default callback uses the persisted slot rather than its hints. */
    (void)address;
    (void)reuse;
    reset_link_status();
    rf_metrics.ready = 1;
    rf_settings.applied_power = rf_settings.previous = rf_settings.power_status = 255;
    radio_task_init();
    rf_settings.task = register_event_task(rf_process_task);
    rf_defaults(&rf_config);
    rf_config.callback = rf_handle_event;

    RfRecord record = {0};
    load_record(&record);
    bool pair = true;
    if (record.channel != NO_CHANNEL) {
        rf_config.channel = record.channel;
        rf_config.address = record.address;
        remember_radio_slot(3);
        pair = !record.known ||
               (record.channel == PAIR_CHANNEL && record.address == PAIR_ADDRESS);
        if (pair) high_print(rf_msg_unpaired,record.channel);
    }
    unsigned result = rf_set_config(&rf_config);
    high_print(rf_msg_receiver,rf_config.channel,rf_config.address);
    wireless_queue_reset(&hid_reports);
    rf_settings.requested = NO_CHANNEL;
    rf_settings.auto_hop = 1;
    rf_state.remaining = rf_state.auto_test = rf_state.ignore_rx = 0;
    rf_state.ignored = 0;
    rf_settings.drop_ms = DROP_TEST_MS;
    rf_state.wait_for_tx = rf_state.next_mode = rf_state.change_mode = 0;
    rf_session.active = 0;
    rf_state.last_send = 0;
    clear_tx();
    reset_tx_statistics();
    high_print(rf_msg_legacy);
    high_print(rf_msg_hopping);
    rf_state.sequence = rf_state.started = 0;
    rf_reset_samples(1);
    rf_state.received = 1;
    storage_command(6,0x7f018,rf_frame.mac,0);
    rf_frame.active = 1;
    if (rf_state.buffer) rf_state.deferred = 1;
    if (pair) schedule(RF_PAIR,8);
    else begin_search(STARTUP);
    return result;
}

void receiver_shutdown_default(void)
{
    reset_link_status();
    (void)hid_queue_count(&hid_reports);
    rf_state.change_mode = 0;
    rf_state.next_mode = rf_state.wait_for_tx;
    clear_tx();
    drain_queue();
    stop_timer(RF_POLL);
    stop_timer(RF_RECONNECT);
    stop_timer(RF_REPLAY);
    if (rf_state.auto_test) stop_timer(RF_DISCONNECT);
    cancel_task_timer(task_id(),RF_SEND);
    cancel(RF_RESUME_RX);
    cancel_task_timer(task_id(),RF_REPLAY);
    rf_state.remaining = rf_state.auto_test = rf_state.ignore_rx = 0;
    rf_settings.drop_ms = DROP_TEST_MS;
    rf_session.active = 0;
    radio_exchange_stop();
    rf_settings.applied_power = rf_settings.power_status = 255;
    rf_settings.state = SEARCHING;
}
