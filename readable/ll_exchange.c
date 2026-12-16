/* Peripheral-side BLE exchange, beginning with a receive window. Each
 * successful reception chooses a control or ACL packet before switching
 * the radio to transmit. The interrupt handler signals progress in RAM. */
#include "ll_controller.h"

typedef unsigned ControlBuilder(Connection *);
extern ControlBuilder ll_send_features,ll_send_parameters_response,ll_send_ping_response;
extern ControlBuilder ll_send_length_response,ll_send_phy_response,ll_send_cte;
extern ControlBuilder ll_send_clock_response,ll_send_stream_response,ll_send_power_response;
extern ControlBuilder ll_send_version,ll_send_peripheral_features,ll_send_parameters_request;
extern ControlBuilder ll_send_ping_request,ll_send_length_request,ll_send_phy_request;
extern ControlBuilder ll_send_min_channels,ll_send_clock_request,ll_send_power_request;
extern ControlBuilder ll_send_classification,ll_send_encryption_response,ll_send_pause_response;
extern ControlBuilder ll_send_terminate,ll_send_start_request,ll_send_start_response;
extern ControlBuilder ll_send_reject,ll_send_extended_reject,ll_send_unknown;
extern ControlBuilder prepare_fragment,enqueue_received,ll_waiting_ack,ll_duplicate_packet;
extern ControlBuilder *const ll_control_table[41];
extern void ll_parse_header(Connection *),ll_advance_rx(Connection *),ll_advance_tx(Connection *);
extern void ll_update_margin(Connection *),ll_notify_wake(Connection *);
extern bool can_extend_event(const Connection *);
extern unsigned radio_rx_context(unsigned,const Connection *),radio_tx_context(unsigned,const Connection *);
extern void radio_receive_window(unsigned,unsigned,unsigned),radio_transmit_window(unsigned,unsigned);
extern void radio_wait_timeout(void),radio_finish_packet(void),radio_idle(void);
extern unsigned radio_decode(uint8_t *,unsigned,uint8_t *,int16_t *);
extern unsigned hci_event_inbound_packet(uint16_t,unsigned,unsigned,uint16_t *);

enum {
    BEGIN_WINDOW=0xd0, RECEIVING=0xd1, TRANSMITTING=0xd2,
    WINDOW_START=0x80, PACKET_READY=1, WINDOW_IRQ=0x2000,
    MORE_DATA=16, CONTROL=3, DIRECT_PACKET=1, WAIT_ACK=64,
    RX_PROTECTED=1, TX_PROTECTED=2, REFRESHING=8,
    RX_BAD_FRAME=1, RX_BAD_TAG=2, LINK_ACTIVE=2, TX_ACK=4
};

_Static_assert(offsetof(Connection,missed_channels)==0x130 && offsetof(BleHost,signal_bias)==0x46,
               "channel quality");

/* Eight entries in the stock opcode table point to distinct copies of
 * li a0,1; ret. Their nonzero status selects the unknown-response path. */
#define UNAVAILABLE(opcode) unsigned ll_unavailable_##opcode(Connection *link) \
    { (void)link; return 1; }
UNAVAILABLE(27)
UNAVAILABLE(28)
UNAVAILABLE(31)
UNAVAILABLE(32)
UNAVAILABLE(33)
UNAVAILABLE(34)
UNAVAILABLE(38)
UNAVAILABLE(39)

unsigned ll_empty_fragment(Connection *c)
{
    c->tx_length=0;
    c->tx_header=(c->tx_header&~3)|1;
    return !c->tx_buffer;
}

static void data_or_empty(Connection *c)
{
    if (prepare_fragment(c)) ll_empty_fragment(c);
}

static void reject(Connection *c,unsigned opcode)
{
    if (c->peer[0]&4) {
        c->opcode=opcode;
        ll_send_extended_reject(c);
    } else ll_send_reject(c);
}

static bool take(uint32_t *queue,unsigned mask)
{
    if (!(*queue&mask)) return false;
    *queue&=~mask;
    return true;
}

/* Each branch consumes at most one pending bit, in the original priority
 * order. Unsupported residual bits clear the queue without building a PDU. */
static void respond(Connection *c)
{
    uint32_t *q=&c->pending;
    if (take(q,0x10)) ll_send_features(c);
    else if (take(q,0x20)) ll_send_parameters_response(c);
    else if (take(q,0x40)) ll_send_ping_response(c);
    else if (take(q,0x80)) ll_send_length_response(c);
    else if (take(q,0x200)) ll_send_phy_response(c);
    else if (take(q,0x400)) ll_send_cte(c);
    else if (take(q,0x800)) ll_send_clock_response(c);
    else if (take(q,0x1000)) ll_send_stream_response(c);
    else if (take(q,0x2000)) ll_send_power_response(c);
    else *q=0;
}

static void originate(Connection *c)
{
    uint32_t *q=&c->requests;
    if (!*q) data_or_empty(c);
    else if (take(q,0x40)) ll_send_version(c);
    else if (take(q,0x100)) ll_send_peripheral_features(c);
    else if ((*q&0x200) && (c->flags&0x13)) ll_empty_fragment(c);
    else if (take(q,0x200)) ll_send_parameters_request(c);
    else if (take(q,0x400)) ll_send_ping_request(c);
    else if (take(q,0x800)) ll_send_length_request(c);
    else if ((*q&0x1000) && (c->flags&0x13)) ll_empty_fragment(c);
    else if (take(q,0x1000)) ll_send_phy_request(c);
    else if (take(q,0x4000)) ll_send_min_channels(c);
    else if (take(q,0x20000)) ll_send_clock_request(c);
    else if (take(q,0x100000)) ll_send_power_request(c);
    else if (take(q,0x800000)) ll_send_classification(c);
    else *q=0;
}

static void decide_phy(Connection *c)
{
    if ((c->next_tx && c->next_tx!=(1u<<(c->tx_phy&31))) ||
        (c->next_rx && c->next_rx!=(1u<<(c->rx_phy&31)))) c->flags|=16;
    if (c->request_phy && !(c->flags&16)) c->events|=0x200;
    else if (c->last_signal && (c->peer[1]&2)) c->requests|=0x100000;
    ll_empty_fragment(c);
    c->state=IDLE;
}

static void continue_procedure(Connection *c)
{
    switch (c->state) {
    case 0x1b:
        ll_send_terminate(c);
        c->reason=0x16;
        break;
    case 0x1d:
    case 0x27:
        ll_empty_fragment(c);
        c->events|=1;
        c->state=0;
        break;
    case 0x21:
        if (c->negotiated[0]&1) ll_send_encryption_response(c);
        else {
            c->error=0x1a;
            reject(c,3);
            c->state=IDLE;
        }
        break;
    case 0x25:
        reject(c,3);
        c->flags&=~REFRESHING;
        c->state=IDLE;
        break;
    case 0x2a:
        ll_send_start_request(c);
        if (c->refresh_key) copy_bytes(c->material+4,c->replacement,16);
        c->tx_counter[0]=c->tx_counter[1]=0;
        c->encrypted|=RX_PROTECTED;
        break;
    case 0x2e:
        c->rx_counter[0]=c->rx_counter[1]=0;
        c->encrypted|=TX_PROTECTED;
        ll_send_start_response(c);
        c->error=0;
        c->flags&=~REFRESHING;
        c->events|=16;
        c->state=IDLE;
        break;
    case 0x31:
        ll_send_features(c);
        break;
    case 0x36:
        if (prepare_fragment(c)) {
            c->refresh_key=1;
            ll_send_pause_response(c);
            c->encrypted&=~RX_PROTECTED;
        }
        break;
    case 0x38:
        ll_empty_fragment(c);
        c->state=0;
        break;
    case PARAM_REQUEST:
        if (take(&c->pending,0x800)) {
            ll_send_clock_response(c);
            c->state=PARAM_REQUEST;
        } else ll_empty_fragment(c);
        break;
    case 0x41:
        if (c->error==1) ll_send_parameters_response(c);
        else if (c->error) reject(c,15);
        else {
            ll_empty_fragment(c);
            c->events|=2;
        }
        c->state=IDLE;
        break;
    case 0x45:
    case 0x46:
        ll_empty_fragment(c);
        c->state=IDLE;
        c->unchanged=0;
        c->events|=4;
        break;
    case 0x4b:
        ll_send_ping_response(c);
        c->state=IDLE;
        break;
    case 0x51: ll_send_length_response(c); break;
    case PHY_REQUEST:
    case 0x58: data_or_empty(c); break;
    case 0x56: ll_send_phy_response(c); break;
    case 0x5a: decide_phy(c); break;
    case 0x66:
        ll_send_cte(c);
        c->state=IDLE;
        break;
    case 0x6a:
    case 0x6b:
        ll_empty_fragment(c);
        c->events|=0x800;
        c->state=IDLE;
        break;
    case 0x76: ll_send_clock_response(c); break;
    case 0x86:
        ll_send_power_response(c);
        c->state=IDLE;
        break;
    default: ll_empty_fragment(c); break;
    }
}

static void select_packet(Connection *c)
{
    c->awaiting_ack=WAIT_ACK;
    c->tx_header=(c->tx_header&~MORE_DATA)|CONTROL;
    c->tx_stage=0;
    if (c->flags&COMPLETE) {
        c->flags&=~COMPLETE;
        ll_empty_fragment(c);
    } else if (take(&c->pending,2)) reject(c,c->opcode);
    else if (take(&c->pending,1)) {
        /* ll_send_unknown has already populated the staging buffer. */
    } else if (c->state!=IDLE) continue_procedure(c);
    else if (c->pending) respond(c);
    else originate(c);
}

static void enable_transmit(void)
{
    radio_modem->control|=0x800000;
    radio_modem->flags&=~3u;
}

void ll_control_step(Connection *c)
{
    c->round++;
    if (c->awaiting_ack) ble_host.tx_retries++;
    else select_packet(c);
    uint8_t *frame=c->tx_stage==DIRECT_PACKET ? c->tx->data : c->tx_buffer;
    frame[0]=c->tx_header;
    frame[1]=c->tx_length;
    radio_timer->packet=(uintptr_t)frame;
    enable_transmit();
}

void ll_classify_channels(Connection *c)
{
    if (!(c->channel_flags&1)) return;
    unsigned mask=1u<<(c->channel%8);
    uint8_t *missed=&c->missed_channels[c->channel/8];
    if (!(*missed&mask)) {
        *missed|=mask;
        return;
    }
    uint32_t available[2]={UINT32_MAX,0x1f};
    radio_scan_channels((int8_t)(c->signal-10),(uint8_t *)available);
    if (!(c->channel_map[0]&~available[0]) && !(c->channel_map[1]&~available[1])) return;
    if (ble_channel_count((uint8_t *)available)<=2) return;
    for (unsigned i=0;i<10;i++) c->classification[i]=0;
    for (unsigned channel=0;channel<37;channel++) {
        unsigned status=(available[channel/32]&(1u<<(channel%32))) ? 1 : 3;
        c->classification[channel/4]|=status<<(2*(channel%4));
    }
    c->channel_flags|=8;
}

static void packet_mode(unsigned mode)
{
    radio_modem->control&=~0x180u;
    radio_modem->control=(radio_modem->control&~0x180u)|0x100u;
    radio_bank->enables|=0x330000;
    radio_timer->mode=mode;
}

static void prepare_window(const Connection *c)
{
    radio_receive_window(c->rx_phy,(uint16_t)(c->effective.rx_bytes+4),c->effective.rx_time);
}

/* The stock implementation has three copies of the same two-cycle delay,
 * one per physical layer. Keep a single delay after masking WINDOW_IRQ. */
static void begin_receive(Connection *c)
{
    if (radio_timer->command&3) {
        radio_timer->mode&=~7u;
        radio_timer->command|=8;
        if (radio_timer->command&8)
            __asm__ volatile("nop; nop; nop; nop" ::: "memory");
    }
    radio_wait_timeout();
    if (c->encrypted&RX_PROTECTED) radio_tx_context(1,c);
    radio_modem->flags=(radio_modem->flags&0x81ffffffu)|((c->drive&63u)<<25);
    volatile uint8_t *unlock=(volatile uint8_t *)0x40001040;
    volatile uint16_t *power=(volatile uint16_t *)0x40001022;
    *unlock=0x57;
    *unlock=0xa8;
    if (c->drive<14) *power&=~16u;
    else *power|=16;
    radio_modem->address=c->access_address;
    radio_modem->code=c->crc;
    radio_timer->direction|=1;
    radio_link.mode=5;
    c->radio_state=RECEIVING;
    radio_link.exchange_done=0xc0;
    prepare_window(c);
    unsigned overhead=c->rx_phy==1 ? 53 : c->rx_phy==2 ? 393 : 73;
    unsigned timeout=2*(c->listen_us+overhead+2*c->advance_us);
    unsigned enabled=radio_timer->interrupts;
    radio_timer->interrupts=enabled&~WINDOW_IRQ;
    __asm__ volatile("nop; nop" ::: "memory");
    radio_timer->acknowledge=WINDOW_IRQ;
    radio_link.wait=0x80;
    radio_timer->timeout=timeout;
    radio_timer->interrupts=enabled;
    radio_link.pending=0;
    radio_link.receive_done=0;
    radio_timer->command=1;
    packet_mode(c->encrypted&RX_PROTECTED ? 0xf9 : 0xd9);
    radio_bank->path_b&=~2u;
    radio_modem->control=(radio_modem->control&~127u)|(c->channel&127u);
}

static void extend_receive(Connection *c)
{
    prepare_window(c);
    if (c->encrypted&RX_PROTECTED) radio_tx_context(1,c);
    packet_mode(c->encrypted&RX_PROTECTED ? 0xf9 : 0xd9);
    c->radio_state=RECEIVING;
    unsigned enabled=radio_timer->interrupts;
    radio_timer->interrupts=enabled&~WINDOW_IRQ;
    __asm__ volatile("fence.i" ::: "memory");
    radio_timer->acknowledge=WINDOW_IRQ;
    radio_link.wait=0x80;
    unsigned format=(radio_modem->control>>12)&3;
    radio_timer->timeout=format==0 ? 406 : format==2 ? 1086 : 446;
    radio_timer->interrupts=enabled;
}

static void align_anchor(Connection *c)
{
    if (c->radio_flags&0x20) c->margin_us=receive_margin(c);
    unsigned offset=((radio_modem->control>>12)&3)==2 ? 393 : 73;
    unsigned delta=u64_quotient((uint64_t)link_tick_hz*(c->margin_us+offset),1000000);
    c->next_event=add_ticks(radio_link.timestamp,c->period_ticks-delta);
    c->missed=0;
    c->advance_us>>=1;
}

static void acknowledge(Connection *c)
{
    c->awaiting_ack=0;
    c->radio_flags|=TX_ACK;
    Packet *p=c->tx;
    if (p && c->tx_stage && !(p->flags&1)) {
        p->tag|=0xff00;
        pool_release(p->data);
        c->completed_packets++;
        c->tx=c->tx->next;
    }
    if (c->tx_length && (c->encrypted&TX_PROTECTED)) ll_advance_rx(c);
    switch (c->state) {
    case 0x22:
        c->error=0;
        c->events|=8;
        c->flags|=REFRESHING;
        c->state=0x24;
        break;
    case 0x60:
        c->state=IDLE;
        c->reject|=1;
        break;
    case 0x67:
        radio_modem->preamble&=~4u;
        radio_link.tx_offset=0;
        *(volatile uint16_t *)0x40001018&=0x7fff;
        c->tx_header&=~32;
        c->state=IDLE;
        break;
    case 0x1c:
        c->events|=1;
        break;
    }
}

static void accept_payload(Connection *c)
{
    if ((radio_link.decode_options&RX_BAD_TAG) && (c->encrypted&RX_PROTECTED)) {
        c->suspended++;
        return;
    }
    if (ll_duplicate_packet(c)) return;
    c->suspended=0;
    ll_parse_header(c);
    if ((c->flags&REFRESHING) && c->rx_length && (c->rx_opcode&0xfb)!=2) {
        c->reason=0x3d;
        c->state=0x27;
    } else if (c->rx_header==CONTROL) {
        if (c->rx_opcode>40 || ll_control_table[c->rx_opcode](c)) {
            if (c->rx_opcode!=7) {
                c->unknown_opcode=c->rx_opcode;
                c->pending|=1;
                ll_send_unknown(c);
            }
        }
    } else if (!c->rx_length || enqueue_received(c)) return;
    if (c->rx_length && (c->encrypted&RX_PROTECTED)) ll_advance_tx(c);
}

static void receive_packet(Connection *c)
{
    if (radio_link.exchange_done&WINDOW_START) align_anchor(c);
    radio_link.decode_options=radio_decode((uint8_t *)c->packet,c->encrypted&RX_PROTECTED,
                                           (uint8_t *)&c->signal,&c->frequency_error);
    c->signal-=ble_host.signal_bias;
    if (radio_link.decode_options&RX_BAD_FRAME) {
        c->phase++;
        ble_host.pending_time++;
    } else {
        c->reject|=2;
        if (radio_link.exchange_done&WINDOW_START)
            c->missed_channels[c->channel/8]&=~(1u<<(c->channel%8));
        if ((c->radio_flags&LINK_ACTIVE) && !ll_waiting_ack(c)) acknowledge(c);
        accept_payload(c);
    }
    if (!(c->radio_flags&LINK_ACTIVE)) {
        c->radio_flags|=LINK_ACTIVE;
        c->align_update=0x80;
        c->margin_us=receive_margin(c);
        c->listen_us=c->margin_us*2;
        ble_host.preparing=NULL;
    }
    radio_link.exchange_done=0;
}

static void send_received(Connection *c)
{
    Packet *p=c->rx_head;
    if (!p || !(c->radio_flags&1)) return;
    if (!hci_event_inbound_packet(c->handle,p->type,(uint8_t)p->remaining,(uint16_t *)(p->data+2))) {
        p=c->rx_head;
        p->tag|=0xff00;
        c->rx_head=p->next;
        if (c->rx_count) c->rx_count--;
    }
}

static bool transmit(Connection *c)
{
    ll_control_step(c);
    unsigned format=c->tx_phy==2 ? (uint8_t)c->coding|2 : c->tx_phy;
    radio_transmit_window(format,c->tx_length+4);
    bool protected=c->tx_length && (c->encrypted&TX_PROTECTED);
    if (protected && radio_rx_context(0,c)) return false;
    packet_mode(protected ? 0xfa : 0xda);
    enable_transmit();
    c->radio_state=TRANSMITTING;
    send_received(c);
    return true;
}

static void receive_timeout(Connection *c)
{
    radio_link.wait=0;
    radio_idle();
    if (radio_link.exchange_done&WINDOW_START) {
        ll_update_margin(c);
        ble_host.rx_retries++;
        ll_classify_channels(c);
        link_statistics(c);
    } else ll_complete_event(c);
}

static bool exchange_more(Connection *c)
{
    radio_link.receive_done=0;
    if (!(c->events&0x2000) && can_extend_event(c)) return true;
    radio_idle();
    if (c->suspended) {
        if (c->suspended&0xf0) c->error=ble_run_command(c,0x3d);
        if (pool_error) pool_error(0x85,5);
    }
    ll_complete_event(c);
    return false;
}

void controller_process(void)
{
    Connection *c=ble_host.scheduled;
    for (;;) {
        if (c->radio_state==BEGIN_WINDOW) {
            begin_receive(c);
        } else if (c->radio_state==RECEIVING) {
            if (!(radio_link.exchange_done&PACKET_READY)) {
                if (radio_timer->timeout) continue;
                receive_timeout(c);
                break;
            }
            receive_packet(c);
            if (!transmit(c)) {
                radio_idle();
                break;
            }
        } else if (c->radio_state==TRANSMITTING) {
            if (!(radio_link.receive_done&PACKET_READY)) {
                if (radio_timer->timeout) continue;
                radio_link.wait=0;
                radio_idle();
                ll_complete_event(c);
                break;
            }
            if (!exchange_more(c)) break;
            extend_receive(c);
        } else {
            radio_idle();
            break;
        }
        radio_finish_packet();
    }
    ll_notify_wake(c);
}
