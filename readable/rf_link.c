/* Air75 wireless packet and channel services. Shared callbacks and buffers
 * use RV32 layout. Radio and clock effects are external to this module. */
#include "rf_link.h"
#include "key_options.h"

enum { CONNECTED=0, RECOVERING=1, PAIRING=2, HOPPING=3, NO_TASK=6 };
enum { SEND=1, BURST=2, TX_EVENT=4, LINK_READY=16, LOST=64,
       SELECT_CHANNEL=0x800, APPLY_HOP=0x2000, PICK_PEER=0x8000 };
enum { DATA=0, LEDS=1, LINK=3, HOST_STATE=4, OFFER=5, HOP_ACK=7, SAVE=8 };
enum { GROUP_SIZE=5, CHANNEL_COUNT=15, BURST_COUNT=20 };

extern void high_print(const char *,...);
extern const char rf_msg_rates[], rf_msg_summary[], rf_msg_hop[], rf_msg_tx_wait[],
    rf_msg_tx_now[], rf_msg_lost[], rf_msg_confirm[], rf_msg_link[],
    rf_msg_link_wait[], rf_msg_link_now[], rf_msg_invalid[], rf_msg_request[],
    rf_msg_busy[], rf_msg_same[], rf_msg_random[], rf_msg_burst[], rf_msg_burst_busy[],
    rf_msg_burst_state[], rf_msg_burst_full[], rf_msg_auto[], rf_msg_auto_busy[],
    rf_msg_auto_state[], rf_msg_interval[], rf_msg_auto_full[], rf_msg_queue_reset[];

extern unsigned ticks(void), rf_raw_tick(void);
extern unsigned clear_task_bits(unsigned, unsigned);
extern unsigned post_task_bits(unsigned, unsigned), post_delayed_bits(unsigned, unsigned, unsigned);
extern unsigned rf_time_left(unsigned, unsigned);
extern int equal_bytes(const void *,const void *,unsigned);
extern void low_fill(void *,unsigned,unsigned), copy_bytes(void *,const void *,unsigned);
extern void cfg_save_irq(unsigned *), cfg_restore_irq(unsigned);
extern TxEntry *hid_queue_front(TxQueue *);
extern int hid_queue_count(TxQueue *);
extern void hid_queue_pop(TxQueue *);
extern void wireless_store_slot(unsigned,uint32_t);
extern void rf_count_sample(unsigned);

static inline unsigned task(void) { return (uint8_t)rf_settings.task; }

/* The scan-parameter service discards notification settings on a removed
 * or inactive link. 0xfffe is the local ATT handle. */
extern uint8_t rf_scan_clients[];
extern void hid_clear_config(unsigned,void *);
extern unsigned peer_has_flags(unsigned,unsigned);
void hid_scan_link(unsigned handle, unsigned event)
{
    if (handle != 0xfffe && (event == 1 || (event == 2 && !peer_has_flags(handle,1))))
        hid_clear_config(handle,rf_scan_clients);
}

/* Config command 0xe4 sends Return down and up, with the same report format
 * used by the selected transport. BLE skips byte 0 of the NKRO bitmap. */
extern void wireless_snapshot(void *);
extern int rf_tagged_enqueue(unsigned,const void *,unsigned);
extern int stripped_enqueue(unsigned,const void *,unsigned);
extern uint16_t key_options;
void cfg_forward(uint8_t *request)
{
    (void)request;
    uint32_t config[58];
    wireless_snapshot(config);
    uint8_t transport = config[1];
    int (*send)(unsigned,const void *,unsigned) =
        transport == 2 ? rf_tagged_enqueue : stripped_enqueue;
    uint8_t press[20]={0}, release[20]={0};
    if (key_options & REPORT_MODE) {
        unsigned skip = transport == 1;
        press[7] = 1;
        send(1,press+skip,sizeof press-skip);
        send(1,release+skip,sizeof release-skip);
    } else {
        press[2] = 0x28;
        send(0,press,8);
        send(0,release,8);
    }
}

void rf_reset_samples(unsigned full)
{
    if (full) {
        low_fill(&rf_samples,0,sizeof rf_samples);
        return;
    }
    low_fill(&rf_samples.elapsed,0,8);
    low_fill(&rf_samples.errors,0,8);
    low_fill(&rf_samples.signal,0,8);
}

void rf_note_ack(unsigned sent)
{
    rf_samples.elapsed += ticks()-sent;
    ++rf_samples.acks;
}

/* The working channel list can differ from the fixed diagnostic list.
 * Probe one of two separated groups, never the current upper group. */
unsigned rf_probe_channel(unsigned current)
{
    uint8_t groups[3][GROUP_SIZE];
    for (unsigned i=0; i<3; ++i)
        copy_bytes(groups[i],rf_working_channels+i*GROUP_SIZE,GROUP_SIZE);
    unsigned upper = current >= groups[2][0] && current <= groups[2][GROUP_SIZE-1];
    unsigned next = groups[upper ? 1 : 2][rf_cursor];
    rf_cursor = rf_cursor == GROUP_SIZE-1 ? 0 : rf_cursor+1;
    return next;
}

unsigned rf_next_channel(unsigned current)
{
    unsigned next = 0;
    /* Last match wins, including duplicates and wrap at the final slot. */
    for (unsigned i=0; i<CHANNEL_COUNT; ++i)
        if (rf_working_channels[i] == current)
            next = (i+1) % CHANNEL_COUNT;
    return rf_working_channels[next];
}

static unsigned sample_mean(unsigned sum, unsigned count)
{
    /* RV32 DIVU returns all ones when no ACK or RSSI sample arrived. */
    return count ? sum/count : UINT32_MAX;
}

unsigned rf_should_hop(unsigned channel)
{
    RfSamples *s = &rf_samples;
    if (s->packets < 6) return 0;
    unsigned ack = sample_mean(s->elapsed,s->acks);
    int signal = (int8_t)sample_mean((unsigned)s->signal,s->readings);
    unsigned rate = s->errors*100u / s->packets;
    if (ack > rf_max_ack) rf_max_ack = ack;
    rf_last_rate = rate;
    rf_reset_samples(0);
    int32_t *r = s->rates;
    r[s->index] = (int32_t)rate;
    if (s->index != GROUP_SIZE-1) {
        ++s->index;
        return 0;
    }
    unsigned bad=0;
    for (unsigned i=0; i<GROUP_SIZE; ++i) bad += r[i]>32;
    high_print(rf_msg_rates,r[0],r[1],r[2],r[3],r[4]);
    s->index=0;
    high_print(rf_msg_summary,channel,bad*100/GROUP_SIZE,signal,ack);
    unsigned hop = r[3]>32 && bad>=3 && r[4]>32;
    if (hop) {
        ticks();
        high_print(rf_msg_hop,channel);
    }
    /* Observed length is five bytes, even though counters are 32-bit. */
    low_fill(r,0,GROUP_SIZE);
    return hop;
}

void rf_log_transmit(unsigned force)
{
    unsigned now = ticks();
    unsigned sent = rf_state.wait_for_tx ? rf_tx.sent : rf_state.immediate_sent;
    if (sent == rf_state.last_tx_count || (!force && now-rf_state.last_tx_log<10000))
        return;
    rf_state.last_tx_log = now;
    rf_state.last_tx_count = sent;
    if (rf_state.wait_for_tx)
        high_print(rf_msg_tx_wait,sent,rf_tx.finished,rf_tx.resumes,rf_tx.failed,
                   rf_tx.timeouts,rf_tx.errors,rf_tx.late);
    else
        high_print(rf_msg_tx_now,sent);
}

void rf_log_link(unsigned force)
{
    unsigned now = ticks();
    if (!force && now-rf_session.last_log < 1000) return;
    rf_session.last_log = now;
    unsigned elapsed=now-rf_state.started, attempts=rf_session.attempts;
    unsigned channel=rf_config.channel, hops=rf_session.hops;
    int queued=hid_queue_count(&hid_reports);
    high_print(rf_msg_link,elapsed,attempts,channel,hops,queued,rf_session.received,
               rf_session.valid,rf_session.errors,rf_session.matched);
    if (rf_state.wait_for_tx)
        high_print(rf_msg_link_wait,rf_tx.sent,rf_tx.finished,rf_tx.resumes,
                   rf_tx.failed,rf_tx.timeouts,rf_tx.errors);
    else
        high_print(rf_msg_link_now,rf_state.immediate_sent);
}

/* Host status uses a fixed 56-byte little-endian record. The wrapper
 * overwrites the first reserved word with a millisecond timestamp. */
unsigned read_wireless_status(uint8_t *out, unsigned capacity)
{
    if (!out || capacity<56) return 0;
    unsigned saved;
    cfg_save_irq(&saved);
    out[0]=6;
    out[1]=out[2]=1;
    out[3]=rf_metrics.ready ? rf_settings.state : 0xff;
    out[4]=rf_metrics.reconnecting;
    out[5]=rf_config.channel;
    out[6]=rf_metrics.rssi;
    out[7]=2u | (rf_metrics.valid != 0) | (rf_metrics.ready ? 4u : 0u);
    for (unsigned i=0; i<10; ++i) {
        unsigned count=rf_metrics.counters[i];
        for (unsigned j=0; j<4; ++j)
            out[8+4*i+j]=count>>(8*j);
    }
    for (unsigned i=48; i<56; ++i) out[i]=0;
    cfg_restore_irq(saved);
    return 1;
}

static __attribute__((noinline)) unsigned valid_power(unsigned value)
{
    static const uint8_t allowed[]={1,2,4,7,9,11,13,15,19,23,29,41,61};
    for (unsigned i=0; i<sizeof allowed; ++i) {
        if (value == allowed[i]) return 1;
    }
    return 0;
}

unsigned rf_set_power(unsigned value)
{
    if (!valid_power(value)) return 0;
    rf_settings.power=value;
    rf_settings.applied_power=rf_settings.power_status=0xff;
    return 1;
}

/* Both hop diagnostics use the immutable list. A known current channel
 * is excluded from random selection. An unrecognized channel is not. */
static unsigned channel_index(unsigned channel)
{
    for (unsigned i=0; i<CHANNEL_COUNT; ++i)
        if (rf_channels[i]==channel) return i;
    return CHANNEL_COUNT;
}

unsigned rf_request_channel(unsigned channel)
{
    if (rf_settings.task==NO_TASK || channel_index(channel)==CHANNEL_COUNT) {
        high_print(rf_msg_invalid,channel);
        return 0;
    }
    if (rf_settings.state!=CONNECTED) {
        high_print(rf_msg_busy,rf_settings.state);
        return 0;
    }
    if (channel==rf_config.channel) {
        high_print(rf_msg_same,channel);
        return 1;
    }
    rf_settings.requested=channel;
    high_print(rf_msg_request,(unsigned)rf_config.channel,channel);
    post_task_bits(task(),SELECT_CHANNEL);
    return 1;
}

unsigned rf_random_channel(void)
{
    if (rf_settings.task==NO_TASK || rf_settings.state!=CONNECTED) {
        high_print(rf_msg_random,rf_settings.state);
        return 0;
    }
    unsigned index=channel_index(rf_config.channel);
    uint32_t raw=rf_raw_tick();
    uint32_t now=ticks();
    uint32_t sample=raw ^ now ^ (rf_state.sequence*0x9e3779b1u);
    if (index!=CHANNEL_COUNT)
        sample=index+1+sample%(CHANNEL_COUNT-1);
    return rf_request_channel(rf_channels[sample%CHANNEL_COUNT]);
}

/* Diagnostic burst options share admission checks. A burst occupies at
 * most 20 slots of the 99 usable entries. */
static __attribute__((noinline)) int can_start_burst(unsigned automatic)
{
    if (rf_settings.task==NO_TASK || rf_settings.state!=CONNECTED) {
        high_print(automatic ? rf_msg_auto_state : rf_msg_burst_state,rf_settings.state);
        return 0;
    }
    if (rf_state.auto_test || rf_state.remaining) {
        high_print(automatic ? rf_msg_auto_busy : rf_msg_burst_busy);
        return 0;
    }
    return 1;
}

unsigned rf_start_burst(void)
{
    if (!can_start_burst(0)) return 0;
    int count=hid_queue_count(&hid_reports);
    if (count>=QUEUE_SLOTS-BURST_COUNT) {
        high_print(rf_msg_burst_full,count);
        return 0;
    }
    rf_state.remaining=BURST_COUNT;
    high_print(rf_msg_burst,BURST_COUNT,count);
    post_task_bits(task(),BURST);
    return 1;
}

unsigned rf_start_auto(unsigned duration_ms)
{
    if (!can_start_burst(1)) return 0;
    if (!duration_ms) duration_ms=8000;
    if (duration_ms<1000 || duration_ms>30000) {
        high_print(rf_msg_interval,duration_ms);
        return 0;
    }
    int count=hid_queue_count(&hid_reports);
    if (count>=QUEUE_SLOTS-BURST_COUNT) {
        high_print(rf_msg_auto_full,count);
        return 0;
    }
    rf_state.auto_test=1;
    rf_state.ignore_rx=1;
    rf_state.ignored=0;
    rf_settings.drop_ms=duration_ms;
    rf_state.remaining=BURST_COUNT;
    rf_settings.state=HOPPING;
    high_print(rf_msg_auto,duration_ms,count);
    post_task_bits(task(),BURST);
    post_delayed_bits(task(),LOST,480);
    return 1;
}

unsigned rf_queue_report(unsigned type, const uint8_t *data, unsigned size)
{
    unsigned state=rf_settings.state;
    unsigned schedule=state==CONNECTED || state==HOPPING ||
                      type==LINK || (type>=OFFER && type<=HOP_ACK);
    if (!schedule && rf_state.buffer!=1) return 0;

    int result=wireless_enqueue(&hid_reports,rf_state.sequence,data,size,type);
    if (result==-1) {
        while (hid_queue_count(&hid_reports)>0) hid_queue_pop(&hid_reports);
        high_print(rf_msg_queue_reset);
        result=wireless_enqueue(&hid_reports,rf_state.sequence,data,size,type);
    }
    if (result) return 0;
    ++rf_state.sequence;
    if (schedule && !rf_time_left(task(),SEND))
        post_delayed_bits(task(),SEND,0);
    return 1;
}

/* The receiver supplies RSSI and a prefix byte before the 13-byte header.
 * rx_length covers the header and body only. Unused body bytes are zero. */
typedef struct {
    uint32_t sequence;
    uint8_t mac[6], type, length, direction;
    uint8_t payload[54];
} RfReply;
_Static_assert(sizeof(RfReply)==68 && offsetof(RfReply,payload)==13,"RF reply ABI");

static unsigned matches(unsigned destination, unsigned reply)
{
    switch ((uint8_t)destination) {
    case DATA: return reply==LEDS;
    case LINK: case HOST_STATE: case OFFER: case HOP_ACK: case SAVE:
        return reply==(uint8_t)destination;
    default: return 0;
    }
}

static void accept_peer(const RfReply *reply, int signal)
{
    unsigned duplicate=0;
    for (unsigned i=0; i<rf_discovery.count; ++i)
        if (equal_bytes(rf_discovery.peers[i].mac,reply->mac,6)) duplicate=1;
    if (duplicate || rf_discovery.count>=3 || reply->length!=sizeof(RfOffer)) return;
    RfPeer *peer=&rf_discovery.peers[rf_discovery.count];
    unsigned distance=signal<0 ? -signal : signal;
    peer->distance=distance;
    copy_bytes(peer->mac,reply->mac,6);
    copy_bytes(&peer->offer,reply->payload,sizeof peer->offer);
    clear_task_bits(task(),PICK_PEER);
    post_delayed_bits(task(),PICK_PEER,distance<=40 ? 0 : 800);
    ++rf_discovery.count;
}

static void accept_host_state(const RfReply *reply)
{
    if (reply->length!=2) return;
    if (rf_state.leds) rf_state.leds(reply->payload[0]);
    uint8_t held=reply->payload[1];
    if (held!=rf_state.held) {
        if (held) rf_state.held_since=ticks();
        rf_state.watching=held!=0;
        rf_state.held=held;
    } else if (rf_state.watching && ticks()-rf_state.held_since>5000 && held) {
        if (rf_state.long_hold) rf_state.long_hold(1);
        rf_state.watching=0;
    }
}

static void dispatch_reply(const RfReply *reply)
{
    switch (reply->type) {
    case LEDS:
        if (rf_state.leds) rf_state.leds(reply->payload[0]);
        break;
    case LINK:
        if (rf_settings.state==RECOVERING || rf_settings.state==PAIRING) {
            if (rf_state.connected) rf_state.connected(rf_settings.state);
            post_task_bits(task(),LINK_READY);
        }
        break;
    case HOST_STATE:
        accept_host_state(reply);
        break;
    case OFFER:
        accept_peer(reply,(int8_t)rf_metrics.rssi);
        break;
    case HOP_ACK:
        copy_bytes(&rf_accepted,reply->payload,sizeof rf_accepted);
        high_print(rf_msg_confirm,(unsigned)rf_accepted.channel);
        clear_task_bits(task(),APPLY_HOP);
        post_delayed_bits(task(),APPLY_HOP,1600);
        break;
    case SAVE:
        wireless_store_slot(rf_config.channel,rf_config.address);
        break;
    }
}

static void receive_report(unsigned error, const uint8_t *data)
{
    ++rf_metrics.rx;
    if (error) ++rf_metrics.errors;
    if (rf_state.ignore_rx) {
        ++rf_state.ignored;
        return;
    }
    if (rf_session.active) {
        if (error) ++rf_session.errors;
        else ++rf_session.received;
    }
    TxEntry *front=hid_queue_front(&hid_reports);
    if (!front) return;

    RfReply reply={0};
    unsigned available=rf_config.rx_length;
    const unsigned header=offsetof(RfReply,payload);
    if (!data || available<header) goto reject;
    uint8_t sample=data[0];
    rf_count_sample(sample);
    if (error) goto reject;
    copy_bytes(&reply,data+2,header);
    if (reply.length>sizeof reply.payload || header+reply.length>available ||
        reply.type>SAVE || reply.direction!=2) goto reject;
    if (reply.length) copy_bytes(reply.payload,data+2+header,reply.length);

    /* Out-of-order reports still update link status and trigger callbacks.
     * Only the matching reply acknowledges the oldest queued packet. */
    if (rf_session.active) ++rf_session.valid;
    if (reply.sequence==front->tag) {
        if (rf_session.active) ++rf_session.matched;
        front->flags=matches(front->destination,reply.type);
    } else {
        front->flags=0;
        high_print(rf_msg_lost,front->tag,reply.sequence);
    }
    rf_metrics.rssi=sample;
    rf_metrics.valid=1;
    rf_state.received=1;
    dispatch_reply(&reply);
    if (front->flags) rf_note_ack(front->progress);
    return;
reject:
    front->flags=0;
}

void rf_handle_event(unsigned event, unsigned error, const uint8_t *data)
{
    enum { FINISHED=1, RECEIVE=3, FAILED=17 };
    if (event==RECEIVE) {
        receive_report(error,data);
        return;
    }
    if (event!=FINISHED && event!=FAILED) return;
    unsigned pending=rf_state.pending;
    if (!pending && !rf_state.wait_for_tx) return;
    if (event==FINISHED) ++rf_tx.finished;
    else ++rf_tx.failed;
    if (!pending) {
        ++rf_tx.late;
        return;
    }
    rf_state.tx_result=event==FINISHED ? 1 : 2;
    clear_task_bits(task(),TX_EVENT);
    post_task_bits(task(),TX_EVENT);
}
