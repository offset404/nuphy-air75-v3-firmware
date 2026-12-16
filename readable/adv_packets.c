/* Primary and auxiliary BLE advertising. Byte 2 of an extended PDU counts
 * the extended header, excluding itself. Its upper bits carry AdvMode.
 * The controller schedules offsets in 30 us units with two ticks per us.
 * Timing arithmetic and state numbers follow the observed firmware. */
#include "ble_host.h"
#include "radio_hw.h"

enum AdvState {
    IDLE=0x91, LEGACY_SENT, RESPONSE_SENT, PRIMARY_SENT, WAIT_AUX, AUX_SENT,
    PERIODIC_SENT, CHAIN_SENT, AUX_RESPONSE_SENT, CONNECTION_SENT,
    LEGACY_RECEIVE, AUX_SCAN_RECEIVE, AUX_CONNECT_RECEIVE, START_PERIODIC
};
enum { ADDRESS=1, TARGET=2, DATA_ID=8, NEXT_PDU=16, SYNC_INFO=32, POWER=64 };
enum { AUX_PENDING=16, AUX_READY=32, FIRST_ADV=1, TIMED_ADV=2, REPEATED_ADV=3,
       AUX_DUE=4, CONNECTABLE=5, SCANNABLE=6 };
enum { ADV_EXT_IND=7, AUX_CONNECT_RSP=8, SCAN_REQ=3, CONNECT_IND=5 };
enum { AUX_COUNTDOWN=3, SYNC_COUNTDOWN=1 };

typedef struct { uint8_t event,type,address[6]; int8_t level; } ScanNotice;
typedef struct { void (*reserved)(void); void (*scan)(const ScanNotice *); } ScanHooks;
extern const ScanHooks *ble_scan_hooks;
extern void (*ble_adv_guard_callback)(unsigned);
extern volatile Countdown *radio_timer;
extern volatile uint8_t radio_scan_timeout,radio_adv_timeout;
extern uint8_t radio_scan_task,ble_peripheral_limit;
extern uint32_t radio_period,radio_blocked;
extern uint16_t link_tick_hz;
extern uint32_t (*link_clock)(void);
extern uint64_t u64_quotient(uint64_t,uint64_t);
extern void set_hook_slot(void (*)(void),unsigned);
extern void radio_operation(unsigned),radio_idle(void),radio_turnaround(unsigned,unsigned,unsigned);
extern void radio_receive_window(unsigned,unsigned,unsigned),radio_transmit_window(unsigned,unsigned);
extern unsigned radio_decode(uint8_t *,unsigned,uint8_t *,int16_t *);
extern unsigned ble_accept_request(Advertiser *),ble_open_connection(Advertiser *),
                ble_adv_request(Advertiser *),ble_peripheral_count(void);
extern void ble_stop_advertiser(Advertiser *);
extern void copy_bytes(void *,const void *,unsigned);
extern int equal_bytes(const void *,const void *,unsigned),ble_request_threshold(unsigned);
extern unsigned rf_time_left(unsigned,unsigned),set_task_events(unsigned,unsigned);
extern void hci_event_scanner(uint8_t,uint8_t,const uint8_t *);
void ble_adv_irq(void);

static unsigned secondary(const Advertiser *a)
{
    return a->secondary_phy | a->secondary_coding;
}
static void set_channel(unsigned channel)
{
    radio_modem->control&=~0x180u;
    radio_modem->control=(radio_modem->control&~0x180u)|0x100;
    radio_bank->enables|=0x330000;
    radio_timer->mode=0xda;
    radio_bank->path_b&=~2u;
    radio_modem->control=(radio_modem->control&~127u)|(channel&127);
}
static void advertising_mode(void)
{
    radio_modem->flags=(radio_modem->flags&~3u)|1;
}
static void set_drive(const Advertiser *a)
{
    radio_modem->flags=(radio_modem->flags&0x81ffffffu)|((a->drive&63u)<<25);
    volatile uint8_t *unlock=(volatile uint8_t *)0x40001040;
    volatile uint16_t *control=(volatile uint16_t *)0x40001022;
    *unlock=0x57;
    *unlock=0xa8;
    if ((int8_t)a->drive<14) *control&=~16u;
    else *control|=16;
}
static void advertising_access(void)
{
    radio_modem->address=0x8e89bed6;
    radio_modem->code=0x555555;
}
static void transmit(Advertiser *a,unsigned format,int auxiliary)
{
    radio_timer->packet=(uintptr_t)a->tx;
    set_hook_slot(ble_adv_irq,0);
    if (auxiliary) {
        radio_link.reply=0;
        radio_link.wait=0;
    }
    radio_turnaround(0,format,a->tx_length);
}
static void random_address_bit(Advertiser *a)
{
    if ((a->own_type&1) || a->address_source==2) a->tx[0]|=0x40;
}
static void target_address(Advertiser *a,uint8_t *out)
{
    if ((a->own_type&2) && a->identity->peer_active) {
        copy_bytes(out,a->identity->peer_private,6);
        a->tx[0]|=0x80;
    } else {
        if (a->peer_type) a->tx[0]|=0x80;
        copy_bytes(out,a->peer,6);
    }
}
static void begin_extended(Advertiser *a,unsigned type)
{
    a->pdu=type;
    a->tx[0]=type;
    a->tx[2]=1;
    a->tx[3]=0;
}
static uint8_t *append(Advertiser *a,unsigned field,unsigned size)
{
    uint8_t *out=a->tx+3+a->tx[2];
    a->tx[3]|=field;
    a->tx[2]+=size;
    return out;
}
static void add_identity(Advertiser *a)
{
    uint8_t *p=append(a,DATA_ID,2);
    p[0]=a->data_id;
    p[1]=((a->data_id>>8)&15) | (a->sid<<4);
}
static void add_aux_pointer(Advertiser *a,unsigned offset,unsigned primary)
{
    uint8_t *p=append(a,NEXT_PDU,3);
    p[0]=a->auxiliary_channel | (primary ? 64 : 0);
    p[1]=offset;
    p[2]=((offset>>8)&31) | (a->secondary_phy<<5);
}
static void add_power(Advertiser *a)
{
    if (a->properties&POWER) *append(a,POWER,1)=(uint8_t)a->power;
}
static void finish_packet(Advertiser *a,unsigned mode,unsigned data_bytes,unsigned state)
{
    a->tx_length=data_bytes+(a->tx[2]&63)+1;
    a->tx[2]|=mode<<6;
    random_address_bit(a);
    a->tx[1]=a->tx_length;
    a->transmitting=state;
}
static int advertise_sync(const Advertiser *a)
{
    unsigned enabled=a->flags&12;
    return enabled==4 || (enabled==12 && a->sid==a->periodic_sid);
}

/* Reserve room for a pointer when the payload must continue in a second
 * packet. Return the offset so SyncInfo can include the chained airtime. */
static unsigned split_payload(Advertiser *a,unsigned index,unsigned reserve,unsigned *bytes)
{
    unsigned room=254-a->tx[2]-!!(a->properties&POWER)-reserve;
    if (room>=a->length[index]) {
        *bytes=a->length[index];
        return 0;
    }
    room-=3;
    unsigned max_airtime=a->secondary_phy==2 ? (a->secondary_coding ? 4542 : 17040) :
                         a->secondary_phy==1 ? 1064 : 2120;
    unsigned offset=(max_airtime+439)/30;
    radio_scan_timeout|=AUX_PENDING;
    radio_timer->acknowledge=0x1000;
    radio_timer->reserved54[AUX_COUNTDOWN]=offset*60;
    add_aux_pointer(a,offset,0);
    a->continuation=a->payload[index]+room;
    a->remaining=a->length[index]-room;
    *bytes=room;
    return offset;
}

static unsigned packet_delay(const Advertiser *a,unsigned n)
{
    if (a->secondary_phy==2)
        return a->secondary_coding ? (n+263)*2 : (n+122)*8;
    return a->secondary_phy==1 ? (n+120)/2 : n+112;
}
static void add_sync_info(Advertiser *a,unsigned chain_offset)
{
    unsigned delay;
    if (a->flags&8) {
        unsigned next=a->next_periodic,now=link_clock();
        if (next<now) next+=radio_period;
        delay=(unsigned)u64_quotient((uint64_t)(next-now)*1000000,link_tick_hz);
        if ((int32_t)delay<300) return;
    } else if (chain_offset) {
        delay=chain_offset*30+packet_delay(a,a->remaining)+660;
    } else {
        delay=packet_delay(a,a->length[0]+a->tx[2]+128)+1320;
        radio_adv_timeout|=1;
        radio_timer->acknowledge=0x8000;
        radio_timer->reserved68[SYNC_COUNTDOWN]=((delay+29)/30)*60;
        a->periodic_phy=a->secondary_phy;
        a->periodic_sid=a->sid;
    }
    unsigned packed=delay<0x3bfc5 ? ((delay+15)/30)&0x1fff :
                                    0x2000 | (((delay+150)/300)&0x1fff);
    uint8_t *p=append(a,SYNC_INFO,18);
    p[0]=packed;
    p[1]=packed>>8;
    p[2]=a->periodic_interval;
    p[3]=a->periodic_interval>>8;
    copy_bytes(p+4,a->map,4);
    p[8]=(a->map[4]&31)|(ble_host.clock_accuracy<<5);
    for (unsigned i=0;i<4;++i) p[9+i]=a->access_address>>(8*i);
    for (unsigned i=0;i<3;++i) p[13+i]=a->crc>>(8*i);
    p[16]=a->periodic_event;
    p[17]=a->periodic_event>>8;
}

void ble_aux_transmit(Advertiser *a)
{
    radio_timer->timeout=160;
    advertising_mode();
    set_channel(a->auxiliary_channel);
    radio_timer->direction|=1;
    begin_extended(a,ADV_EXT_IND);
    unsigned kind=a->kind,bytes=0;
    if (kind>=1 && kind<=6) {
        int nonconnectable=kind==3 || kind==6;
        int connectable=kind==1 || kind==4;
        copy_bytes(append(a,ADDRESS,6),a->address,6);
        if (kind==1 || kind==5 || kind==6) target_address(a,append(a,TARGET,6));
        add_identity(a);
        unsigned offset=0;
        if ((nonconnectable || connectable) && a->length[0]) {
            unsigned reserve=nonconnectable && (a->flags&4) ? 18 : 0;
            offset=split_payload(a,0,reserve,&bytes);
        }
        if (nonconnectable && advertise_sync(a)) add_sync_info(a,offset);
        add_power(a);
        if (bytes) copy_bytes(a->tx+3+a->tx[2],a->payload[0],bytes);
        if (!nonconnectable)
            radio_scan_timeout=(radio_scan_timeout&0xf0) | (connectable ? CONNECTABLE : SCANNABLE);
    }
    finish_packet(a,a->mode,bytes,AUX_SENT);
    transmit(a,secondary(a),1);
}

static unsigned primary_delay(Advertiser *a)
{
    if (radio_scan_timeout!=FIRST_ADV) {
        unsigned offset=radio_timer->reserved54[AUX_COUNTDOWN]/60;
        unsigned compensation=(radio_timer->reserved54[AUX_COUNTDOWN]>>1)&31;
        radio_timer->timeout+=compensation;
        radio_scan_timeout=REPEATED_ADV;
        return offset;
    }
    unsigned n=a->tx[2];
    if (a->primary_phy==2) {
        unsigned bits=(n+6)*8;
        a->airtime=a->primary_coding ? (bits+215)*2 : (bits+74)*8;
    } else a->airtime=(n+14)*8;
    unsigned span=(uint16_t)((a->airtime+160)*a->channel_count-80);
    unsigned offset=(span+359)/30;
    radio_scan_timeout=TIMED_ADV;
    radio_timer->acknowledge=0x1000;
    radio_timer->reserved54[AUX_COUNTDOWN]=offset*60;
    return offset;
}
void ble_adv_transmit(Advertiser *a)
{
    if (radio_blocked) return;
    radio_operation(2);
    radio_timer->timeout=160;
    advertising_mode();
    set_channel(a->channel);
    if ((a->type&15)==ADV_EXT_IND) {
        begin_extended(a,ADV_EXT_IND);
        if (!a->length[0] && (a->kind==6 || (a->kind==3 && !advertise_sync(a)))) {
            copy_bytes(append(a,ADDRESS,6),a->address,6);
            if (a->kind==6) target_address(a,append(a,TARGET,6));
            add_power(a);
            radio_scan_timeout=0;
        } else {
            add_identity(a);
            add_aux_pointer(a,primary_delay(a),1);
        }
        finish_packet(a,a->mode,0,PRIMARY_SENT);
    } else {
        a->pdu=a->type&15;
        a->tx[0]=a->pdu;
        if (a->pdu==1) {
            a->tx_length=12;
            target_address(a,a->tx+8);
        } else {
            a->tx_length=(a->length[0]+6)&63;
            copy_bytes(a->tx+8,a->payload[0],a->length[0]);
        }
        copy_bytes(a->tx+2,a->address,6);
        if ((ble_host.features&0x4000) && !(a->type&14)) a->tx[0]|=0x20;
        a->transmitting=LEGACY_SENT;
        random_address_bit(a);
        a->tx[1]=a->tx_length;
    }
    radio_timer->direction|=1;
    set_drive(a);
    advertising_access();
    unsigned format=a->primary_phy|a->primary_coding;
    radio_link.mode=2;
    radio_link.reply=0;
    transmit(a,format,0);
}
void ble_aux_chain(Advertiser *a)
{
    radio_timer->timeout=160;
    radio_operation(2);
    advertising_mode();
    radio_timer->direction|=1;
    set_drive(a);
    set_channel(a->auxiliary_channel);
    advertising_access();
    begin_extended(a,ADV_EXT_IND);
    add_identity(a);
    if (a->remaining<=254u-a->tx[2]) {
        copy_bytes(a->tx+3+a->tx[2],a->continuation,a->remaining);
        finish_packet(a,0,a->remaining,CHAIN_SENT);
    }
    radio_timer->packet=(uintptr_t)a->tx;
    set_hook_slot(ble_adv_irq,0);
    radio_link.reply=0;
    radio_turnaround(0,secondary(a),a->tx_length);
}

static void submit_response(Advertiser *a,unsigned state,unsigned bytes)
{
    finish_packet(a,0,bytes,state);
    radio_transmit_window(secondary(a),a->tx_length);
    radio_turnaround(3,0,0);
    radio_idle();
}
static int read_sender(Advertiser *a)
{
    if (!equal_bytes(a->address,a->rx+8,6)) return 0;
    a->sender_type=(a->rx[0]>>6)&1;
    copy_bytes(a->sender,a->rx+2,6);
    return 1;
}
unsigned ble_aux_scan_request(Advertiser *a)
{
    a->rx_length=a->rx[1]&63;
    if (a->rx_length!=12) return 128;
    a->request=a->rx[0]&15;
    if (a->request!=SCAN_REQ) return 128;
    if (!read_sender(a)) return 4;
    if (!ble_accept_request(a)) return 8;
    if (a->signal<(int8_t)ble_request_threshold(0x42)) return 128;

    begin_extended(a,ADV_EXT_IND);
    copy_bytes(append(a,ADDRESS,6),a->address,6);
    add_identity(a);
    unsigned size;
    split_payload(a,1,0,&size);
    add_power(a);
    copy_bytes(a->tx+3+a->tx[2],a->payload[1],size);
    submit_response(a,AUX_RESPONSE_SENT,size);
    return 0;
}
unsigned ble_aux_connect_request(Advertiser *a)
{
    a->rx_length=a->rx[1]&63;
    if (a->rx_length!=34) return 128;
    a->request=a->rx[0]&15;
    if (a->request==CONNECT_IND && !read_sender(a)) return 4;
    if (!ble_accept_request(a)) return 8;
    a->timestamp=link_clock();
    begin_extended(a,AUX_CONNECT_RSP);
    copy_bytes(append(a,ADDRESS,6),a->address,6);
    if (a->sender_type) a->tx[0]|=128;
    copy_bytes(append(a,TARGET,6),a->sender,6);
    submit_response(a,CONNECTION_SENT,0);
    return 0;
}
void ble_make_scan_response(Advertiser *a)
{
    a->tx_length=a->length[1]+6;
    a->pdu=a->tx[0]=4;
    a->tx[1]=a->tx_length;
    random_address_bit(a);
    copy_bytes(a->tx+2,a->address,6);
    copy_bytes(a->tx+8,a->payload[1],a->length[1]);
    a->transmitting=RESPONSE_SENT;
}

void ble_adv_release(Advertiser *a)
{
    radio_scan_timeout=0;
    a->transmitting=IDLE;
    if (ble_adv_guard_callback)
        ble_adv_guard_callback(rf_time_left(radio_scan_task,1)*625);
}
static unsigned next_channel(const Advertiser *a)
{
    if (a->third && a->third==a->channel) return 0;
    if (a->second==a->channel) return a->third;
    return a->second;
}
void ble_adv_next(Advertiser *a)
{
    unsigned channel=next_channel(a);
    if (!channel) {
        ble_adv_release(a);
        return;
    }
    a->channel=channel;
    set_task_events(radio_scan_task,2);
}
static void notify_scanner(Advertiser *a)
{
    if (ble_scan_hooks && ble_scan_hooks->scan) {
        ScanNotice note;
        note.event=2;
        note.type=a->sender_type;
        note.level=a->signal;
        copy_bytes(note.address,a->sender,6);
        ble_scan_hooks->scan(&note);
    }
}
static int has_auxiliary(void)
{
    return radio_scan_timeout==TIMED_ADV || radio_scan_timeout==REPEATED_ADV;
}
static int receive_request(Advertiser *a,unsigned state)
{
    int legacy=state==LEGACY_RECEIVE;
    radio_receive_window(legacy ? 0 : secondary(a),37,0);
    radio_turnaround(1,0,legacy ? 37 : 0);
    if (!(radio_link.reply&1)) {
        radio_link.wait=0;
        return 0;
    }
    radio_link.reply=0;
    if (radio_decode(a->rx,0,(uint8_t *)&a->signal,NULL)==0) {
        if (legacy) ble_adv_request(a);
        else if (state==AUX_SCAN_RECEIVE) ble_aux_scan_request(a);
        else ble_aux_connect_request(a);
    }
    unsigned sent=legacy ? RESPONSE_SENT :
                  state==AUX_SCAN_RECEIVE ? AUX_RESPONSE_SENT : CONNECTION_SENT;
    return a->transmitting==sent;
}
static int primary_complete(Advertiser *a)
{
    radio_idle();
    if (has_auxiliary() && (radio_timer->reserved54[AUX_COUNTDOWN]>>1)<a->airtime+300u) {
        a->transmitting=WAIT_AUX;
        return (radio_timer->reserved54[AUX_COUNTDOWN]>>1)!=0;
    }
    unsigned channel=next_channel(a);
    if (channel) {
        a->channel=channel;
        ble_adv_transmit(a);
    }
    if (radio_link.mode) return 1;
    if (!has_auxiliary()) return 0;
    a->transmitting=WAIT_AUX;
    return 1;
}
static void await_chain(void)
{
    while (!(radio_scan_timeout&AUX_READY)) { }
}
static void end_periodic(int timed_out)
{
    radio_idle();
    radio_modem->preamble&=~4u;
    radio_link.tx_offset=0;
    *(volatile uint16_t *)0x40001018&=0x7fff;
    if (timed_out) radio_link.wait=0;
}

/* Dispatch is synchronous. The timer IRQ changes radio_scan_timeout and
 * radio_adv_timeout while a transfer is in progress. */
void ble_adv_irq(void)
{
    Advertiser *a=ble_host.running;
    for (;;) {
        unsigned state=a->transmitting;
        switch (state) {
        case LEGACY_RECEIVE:
        case AUX_SCAN_RECEIVE:
        case AUX_CONNECT_RECEIVE:
            if (receive_request(a,state)) continue;
            radio_idle();
            if (state==LEGACY_RECEIVE) ble_adv_next(a);
            else ble_adv_release(a);
            return;
        case WAIT_AUX:
            while (radio_scan_timeout!=AUX_DUE) { }
            ble_aux_transmit(a);
            continue;
        case START_PERIODIC:
            a->periodic_state=3;
            ble_host.periodic((uintptr_t)a);
            if (a->transmitting==PERIODIC_SENT) continue;
            return;
        case PERIODIC_SENT:
            if (radio_link.reply&1) end_periodic(0);
            else if (radio_timer->timeout) continue;
            else end_periodic(1);
            ble_adv_release(a);
            return;
        default: break;
        }
        if (state<LEGACY_SENT || state>CONNECTION_SENT) break;
        if (!(radio_link.sent&1)) {
            if (state==CHAIN_SENT || (state!=CONNECTION_SENT && radio_timer->timeout))
                continue;
            radio_link.wait=0;
            if (state==LEGACY_SENT) {
                radio_idle();
                ble_adv_next(a);
                return;
            }
            break;
        }
        radio_link.sent=0;
        switch (state) {
        case LEGACY_SENT:
            if (a->pdu<=1 || a->pdu==6) {
                a->transmitting=LEGACY_RECEIVE;
                continue;
            }
            radio_idle();
            ble_adv_next(a);
            return;
        case RESPONSE_SENT:
            radio_idle();
            notify_scanner(a);
            if (a->notify) {
                hci_event_scanner(a->handle,a->sender_type,a->sender);
                if (a->notify&2) {
                    ble_adv_next(a);
                    return;
                }
            }
            ble_adv_release(a);
            return;
        case PRIMARY_SENT:
            if (primary_complete(a)) continue;
            ble_adv_release(a);
            return;
        case AUX_SENT:
        case CHAIN_SENT:
            if (radio_scan_timeout&AUX_PENDING) {
                radio_idle();
                await_chain();
                radio_scan_timeout&=~(AUX_PENDING|AUX_READY);
                ble_aux_chain(a);
            } else if (radio_adv_timeout&1) {
                radio_idle();
                a->transmitting=START_PERIODIC;
            } else if ((radio_scan_timeout&15)==CONNECTABLE) {
                if (state==AUX_SENT && ble_peripheral_count()>=(ble_peripheral_limit&3u))
                    goto done;
                a->transmitting=AUX_CONNECT_RECEIVE;
            } else if ((radio_scan_timeout&15)==SCANNABLE) {
                a->transmitting=AUX_SCAN_RECEIVE;
            } else {
                radio_idle();
                if (state!=CHAIN_SENT) ble_adv_release(a);
                return;
            }
            continue;
        case AUX_RESPONSE_SENT:
            if (radio_scan_timeout&AUX_PENDING) {
                await_chain();
                ble_aux_chain(a);
                radio_scan_timeout&=~(AUX_PENDING|AUX_READY);
                radio_idle();
            }
            ble_adv_release(a);
            notify_scanner(a);
            if (a->notify&1) hci_event_scanner(a->handle,a->sender_type,a->sender);
            return;
        case CONNECTION_SENT:
            radio_idle();
            ble_open_connection(a);
            ble_stop_advertiser(a);
            return;
        default: break;
        }
        break;
    }
done:
    radio_idle();
    ble_adv_release(a);
}
