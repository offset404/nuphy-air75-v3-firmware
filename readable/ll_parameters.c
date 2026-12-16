/* Link-layer control procedures. Packet byte 2 is the opcode. Integer
 * payloads are unaligned, so read/write little-endian values explicitly. */
#include "link_connection.h"
typedef uint8_t Byte;
static inline unsigned get16(const Byte *p) { return p[0] | p[1]<<8; }
static inline void put16(Byte *p,unsigned v) { p[0]=v; p[1]=v>>8; }
static inline unsigned minimum(unsigned x,unsigned y) { return x<y?x:y; }
static inline void finish(Connection *c)
{
    c->state=IDLE;
    c->flags|=COMPLETE;
}
static inline void reject(Connection *c,unsigned opcode,unsigned status)
{
    c->opcode=opcode;
    c->error=status;
    c->pending|=2;
}

static __attribute__((noinline)) unsigned encode_channels(Connection *c)
{
    c->tx_length=11;
    c->tx_buffer[2]=0x29;
    copy_bytes(c->tx_buffer+3,c->classification,10);
    return 0;
}

unsigned ll_send_classification(Connection *c) { return encode_channels(c); }
unsigned ll_read_classification(Connection *c)
{
    if (c->rx_length!=11) return 1;
    c->channel_flags|=16;
    copy_bytes(c->classification,c->packet+3,10);
    return 0;
}

/* Requests use a strict timeout bound, responses allow equality.
 * The response updates the state even when its parameters are ignored. */
static __attribute__((noinline)) unsigned read_parameters(Connection *c,int request)
{
    const Byte *p=c->packet+3;
    unsigned low=get16(p), high=get16(p+2), latency=get16(p+4), timeout=get16(p+6);
    unsigned total=(latency+1)*low;
    if (low<6 || high>3200 || low>high || latency>=500 || timeout>3200 ||
        total+(unsigned)request>timeout*8 || p[8]>high) return 0x1e;
    c->interval_min=low;
    c->interval_max=high;
    c->latency=latency;
    c->timeout=timeout;
    c->spacing=p[8];
    c->reference_event=get16(p+9);
    copy_bytes(c->offsets,p+11,12);
    if (request) c->update=4;
    return low==c->interval && high==low && latency==c->current_latency && timeout==c->current_timeout;
}
unsigned ll_read_parameters(Connection *c) { return read_parameters(c,1); }

unsigned ll_parameters_response(Connection *c)
{
    if (c->role!=CENTRAL || c->rx_length!=24 || c->state!=PARAM_REQUEST) return 1;
    read_parameters(c,0);
    c->state=0x47;
    return 0;
}

unsigned ll_parameters_request(Connection *c)
{
    if (c->rx_length!=24 || !(c->negotiated[0]&2)) return 1;
    if (c->role==PERIPHERAL) {
        c->error=ll_read_parameters(c);
        if (c->state==PARAM_REQUEST) c->reject|=1;
        else if (c->state!=IDLE) {
            c->events|=2;
            c->flags|=COMPLETE;
            return 0;
        }
    } else {
        if (c->flags&3 || c->state==PARAM_REQUEST) {
            reject(c,0x0f,c->flags&3 ? 0x2a:0x23);
            return 0;
        }
        if (c->state!=IDLE && c->state!=0x20) return 1;
        c->error=ll_read_parameters(c);
        if (c->state==0x20) {
            if (!c->error) c->requests|=1u<<31;
            return 0;
        }
    }
    c->state=0x41;
    return 0;
}

unsigned ll_update_indication(Connection *c)
{
    if (c->role!=PERIPHERAL || c->rx_length!=12) return 1;
    const Byte *p=c->packet+3;
    c->window=p[0];
    c->offset=get16(p+1);
    c->new_interval=get16(p+3);
    c->latency=get16(p+5);
    c->timeout=get16(p+7);
    c->update_event=get16(p+9);
    c->unchanged=c->interval==c->new_interval && c->current_latency==c->latency &&
                 c->current_timeout==c->timeout;
    if (c->state==PARAM_REQUEST) c->reject|=1;
    if (c->state==PARAM_REQUEST || c->state==0x44) c->state=IDLE;
    c->update=5;
    c->flags|=COMPLETE|1;
    return 0;
}

unsigned ll_peripheral_features(Connection *c)
{
    if (c->role!=CENTRAL || c->rx_length!=9 || !(c->supported[0]&8)) return 1;
    ll_read_features(c);
    if (c->state==IDLE) c->state=0x31;
    else c->pending|=16;
    return 0;
}

enum { CODED=2, BASIC_TIME=2120, CODED_MIN=2704, CODED_SUPPORT=1u<<11 };
static inline unsigned limit_time(Connection *c,unsigned phy,unsigned time)
{
    return phy!=CODED && !(c->peer[0]&CODED_SUPPORT) ? minimum(time,BASIC_TIME) : time;
}
static __attribute__((noinline)) void prepare_length(Connection *c,Byte opcode)
{
    c->tx_length=9;
    Byte *p=c->tx_buffer+2;
    p[0]=opcode;
    put16(p+1,c->local.rx_bytes);
    put16(p+3,opcode==0x15 && c->rx_phy!=CODED ? minimum(c->local.rx_time,BASIC_TIME) :
            limit_time(c,c->rx_phy,c->local.rx_time));
    put16(p+5,c->local.tx_bytes);
    put16(p+7,opcode==0x15 && c->tx_phy!=CODED ? minimum(c->local.tx_time,BASIC_TIME) :
            limit_time(c,c->tx_phy,c->local.tx_time));
}
unsigned ll_send_length_request(Connection *c)
{
    if (!c->tx_buffer) return 1;
    prepare_length(c,0x14);
    c->reject|=4;
    c->state=LENGTH_REQUEST;
    return 0;
}
unsigned ll_send_length_response(Connection *c)
{
    if (!c->tx_buffer) return 1;
    prepare_length(c,0x15);
    c->error=0;
    if (c->limits_changed) c->events|=256;
    c->requests&=~0x800u;
    c->state=IDLE;
    return 0;
}

void ll_payload_capacity(Connection *c)
{
    int time=c->effective.tx_time;
    int bytes;
    if (c->tx_phy==CODED) bytes=((time-376)/(c->coding?2:8)-43)/8;
    else if (c->tx_phy==1) bytes=(time-68)/4;
    else bytes=(time-80)/8;
    c->tx_capacity=minimum((uint16_t)bytes,c->effective.tx_bytes);
}

unsigned ll_effective_limits(Connection *c)
{
    unsigned rx=(Byte)minimum(c->local.rx_bytes,c->remote.tx_bytes);
    unsigned tx=(Byte)minimum(c->local.tx_bytes,c->remote.rx_bytes);
    unsigned rt=minimum(c->local.rx_time,c->remote.tx_time);
    unsigned tt=minimum(c->local.tx_time,c->remote.rx_time);
    rt=limit_time(c,c->rx_phy,rt);
    if (c->rx_phy==CODED && rt<CODED_MIN) rt=CODED_MIN;
    if (c->tx_phy==CODED) {
        int available=c->interval*1250-(int)minimum(rx*64+976,rt)-300;
        if (available<(int)tt) tt=(uint16_t)available;
        if (tt<CODED_MIN) tt=CODED_MIN;
    } else tt=limit_time(c,c->tx_phy,tt);
    DataLimits *current=&c->effective;
    c->limits_changed=(current->rx_bytes!=rx || current->rx_time!=rt ||
                       current->tx_bytes!=tx || current->tx_time!=tt);
    if (c->limits_changed) *current=(DataLimits){rx,rt,tx,tt};
    ll_payload_capacity(c);
    return c->limits_changed ? 0 : 2;
}
unsigned ll_limits(Connection *c)
{
    const Byte *p=c->packet+3;
    unsigned rx=get16(p),rt=get16(p+2),tx=get16(p+4),tt=get16(p+6);
    if (rx<27 || rx>251 || tx<27 || tx>251 || rt<328 || rt>17040 || tt<328 || tt>17040)
        return 1;
    c->remote=(DataLimits){rx,rt,tx,tt};
    return ll_effective_limits(c);
}

unsigned ll_terminate(Connection *c)
{
    if (c->rx_length!=2) return 7;
    c->reason=c->packet[3];
    c->state=0x1d;
    return 0;
}
static inline uint32_t big_endian(const Byte *p)
{
    return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | p[2]<<8 | p[3];
}
unsigned ll_encryption_response(Connection *c)
{
    if (c->role!=CENTRAL || c->rx_length!=13 || c->state!=0x20) return 1;
    const Byte *p=c->packet+3;
    c->material[1]=big_endian(p);
    c->material[0]=big_endian(p+4);
    c->iv[1]=get16(p+8) | (uint32_t)get16(p+10)<<16;
    c->flags|=8;
    c->state=0x23;
    return 0;
}
unsigned ll_start_encryption(Connection *c)
{
    if (c->role!=CENTRAL || c->rx_length!=1 || c->state!=0x23) return 1;
    c->state=0x2c;
    return 0;
}
unsigned ll_encryption_started(Connection *c)
{
    if (c->rx_length!=1 || (c->state!=0x2b && c->state!=0x2d)) return 1;
    c->state=0x2e;
    c->error=0;
    return 0;
}
static __attribute__((noinline)) unsigned pause_link(Connection *c)
{
    if (c->role!=PERIPHERAL || c->rx_length!=1 || c->state!=IDLE) return 1;
    c->state=0x36;
    return 0;
}
unsigned ll_pause_request(Connection *c) { return pause_link(c); }
unsigned ll_pause_response(Connection *c)
{
    if (c->rx_length!=1 || (c->state!=0x37 && c->state!=0x35)) return 1;
    c->encrypted=0;
    if (c->reject&0x40) c->reject=(c->reject&~0x40)|0x10;
    c->state=0x38;
    return 0;
}
unsigned ll_version_indication(Connection *c)
{
    if (c->rx_length!=6) return 1;
    c->version=c->packet[3];
    c->company=get16(c->packet+4);
    c->subversion=get16(c->packet+6);
    if (c->state==0x3a) {
        if (c->version_flags&1) {
            c->error=0;
            c->version_flags=0;
            c->events|=0x40;
        }
        c->reject|=1;
        c->state=IDLE;
    } else if (c->version_flags&128) c->requests|=0x40;
    c->flags|=COMPLETE;
    c->version_flags&=~0x40;
    return 0;
}

unsigned ll_unknown_response(Connection *c)
{
    if (c->rx_length!=2) return 0;
    c->error=0x1a;
    unsigned event=0,expected;
    switch (c->packet[3]) {
    case 0x0e: expected=0x30; event=0x20; break;
    case 0x0f:
        c->negotiated[0]&=~2u;
        if (c->state==PARAM_REQUEST) c->state=0x46;
        return 0;
    case 0x12: expected=PING_REQUEST; break;
    case 0x14: expected=LENGTH_REQUEST; event=0x100; break;
    case 0x16: expected=PHY_REQUEST; event=0x200; break;
    case 0x1a: expected=0x65; event=0x800; break;
    case 0x1d: expected=SCA_REQUEST; event=0x8000; break;
    case 0x23: expected=POWER_REQUEST; break;
    default: return 0;
    }
    if (c->state==expected) {
        if (event) c->events|=event;
        else c->reject|=1;
        finish(c);
    }
    return 0;
}
static __attribute__((noinline)) unsigned handle_rejection(Connection *c)
{
    if (c->rx_length!=2) return 1;
    c->error=c->packet[3];
    switch (c->state) {
    case PARAM_REQUEST: case 0x44: c->state=0x45; break;
    case PHY_REQUEST: c->events|=0x200; finish(c); break;
    case 0x65: c->state=0x6a; break;
    case POWER_REQUEST: c->reject|=1; finish(c); break;
    case 0x20: case 0x23:
        if (c->role!=CENTRAL) return 1;
        c->state=0x26; break;
    case 0x7a:
        if (c->role!=CENTRAL) return 1;
        c->state=0x81; break;
    default: return 1;
    }
    return 0;
}
unsigned ll_rejection(Connection *c) { return handle_rejection(c); }
unsigned ll_ping_request(Connection *c)
{
    if (c->rx_length!=1 || !(c->negotiated[0]&16)) return 1;
    if (c->state==IDLE) c->state=0x4b;
    else {
        if (c->state==PING_REQUEST) { c->state=IDLE; c->reject|=1; }
        c->pending|=0x40;
    }
    return 0;
}
unsigned ll_ping_response(Connection *c)
{
    if (c->rx_length!=1 || c->state!=PING_REQUEST) return 1;
    c->state=IDLE;
    c->reject|=1;
    return 0;
}

extern Byte local_phy[2],cte_support[3],power_phys,default_power_timer;
static inline Byte preferred_phy(Byte mask)
{
    if (mask&2) return 2;
    return mask&4 ? 4:1;
}
/* A zero result tells the peer to keep the current PHY. When one
 * direction is unchanged the other prefers its partner's current PHY. */
static __attribute__((noinline)) void choose_phys(Connection *c,Byte tx,Byte rx)
{
    unsigned old_tx=1u<<(c->tx_phy&31), old_rx=1u<<(c->rx_phy&31);
    tx&=c->packet[4];
    rx&=c->packet[3];
    if (tx==old_tx) tx=0;
    if (rx==old_rx) rx=0;
    if (tx && rx) {
        if (tx&rx&7) tx=rx=preferred_phy(tx&rx);
        else { tx=preferred_phy(tx); rx=preferred_phy(rx); }
    } else if (rx) rx=(rx&old_tx) ? old_tx : preferred_phy(rx);
    else if (tx) tx=(tx&old_rx) ? old_rx : preferred_phy(tx);
    c->next_tx=tx==old_tx ? 0 : tx;
    c->next_rx=rx==old_rx ? 0 : rx;
}
unsigned ll_phy_request(Connection *c)
{
    if (c->rx_length!=3) return 1;
    if ((c->flags&3) || (c->state>=0x40 && c->state<=0x48)) reject(c,0x16,0x2a);
    else if (c->role!=CENTRAL) {
        if (c->state==IDLE) { c->next_rx=c->packet[4]; c->state=0x56; }
        else c->pending|=0x200;
    } else if (c->state==PHY_REQUEST) reject(c,0x16,0x23);
    else {
        choose_phys(c,local_phy[0],local_phy[1]);
        if (c->state==IDLE) c->state=0x56;
        else c->pending|=0x100;
    }
    return 0;
}
unsigned ll_phy_response(Connection *c)
{
    if (c->rx_length!=3 || c->state!=PHY_REQUEST || c->role!=CENTRAL) return 1;
    if (!(c->prefer_tx&c->prefer_rx) &&
        (c->prefer_tx!=c->packet[4] || c->prefer_rx!=c->packet[3]))
        c->next_tx=c->next_rx=0;
    else choose_phys(c,c->prefer_tx,c->prefer_rx);
    c->state=0x57;
    return 0;
}
static inline int phy_valid(unsigned mask) { return mask<=4 && !(mask&(mask-1)); }
unsigned ll_phy_update(Connection *c)
{
    if (c->role!=PERIPHERAL || c->rx_length!=5 || (c->state!=PHY_REQUEST && c->state!=0x58))
        return 1;
    c->reject|=1;
    if (phy_valid(c->packet[4]) && phy_valid(c->packet[3])) {
        c->next_tx=c->packet[4];
        c->next_rx=c->packet[3];
        c->phy_instant=get16(c->packet+5);
        c->state=0x5a;
    } else c->state=IDLE;
    return 0;
}
unsigned ll_clock_request(Connection *c)
{
    if (c->rx_length!=2) return 1;
    c->sca=c->packet[3];
    if (c->state==IDLE) c->state=0x76;
    else c->pending|=0x800;
    return 0;
}
unsigned ll_clock_response(Connection *c)
{
    if (c->rx_length!=2) return 1;
    if (c->state==SCA_REQUEST) {
        c->sca=c->packet[3];
        c->events|=0x8000;
        finish(c);
    }
    return 0;
}
unsigned ll_periodic_sync(Connection *c)
{
    if (c->role!=CENTRAL || c->rx_length!=3 || c->state!=IDLE) return 1;
    c->state=0x61;
    return 0;
}
unsigned ll_cte_request(Connection *c)
{
    if (c->rx_length!=2) return 1;
    unsigned type=c->packet[3]>>6, length=c->packet[3]&31;
    unsigned supported=cte_support[2] & (1u<<type);
    if (length>cte_support[1] || !(c->cte_flags&8) || !supported) {
        reject(c,0x1a,(supported&3) ? 0x20:0x1e);
        return 1;
    }
    c->cte_type=type;
    c->cte_len=length;
    if (c->state==IDLE) c->state=0x66;
    else c->pending|=0x400;
    return 0;
}
extern void radio_set_preamble(unsigned,unsigned,unsigned,unsigned);
static __attribute__((noinline)) unsigned prepare_cte(Connection *c)
{
    c->tx_length=1;
    c->tx_buffer[2]=(c->cte_type<<6) | c->cte_len;
    c->tx_buffer[3]=0x1b;
    c->tx_header|=0x20;
    radio_set_preamble(c->cte_type,c->cte_len,c->pattern,1);
    c->state=0x67;
    return 0;
}

unsigned ll_send_cte(Connection *c) { return prepare_cte(c); }

static inline void power_report(Connection *c)
{
    c->last_signal=c->signal;
    if (c->reporting&4) {
        c->report_reason=2;
        c->reporting&=~4;
    } else if ((c->reporting&2) && c->recent_delta) c->report_reason=1;
    else return;
    c->events|=0x10000;
}
unsigned ll_power_response(Connection *c)
{
    if (c->rx_length!=5 || c->state!=POWER_REQUEST) return 1;
    c->remote_flags=c->packet[3];
    c->recent_delta=c->packet[4];
    c->remote_level=c->packet[5];
    c->acceptable=c->packet[6];
    power_report(c);
    if (c->path_flags&1) {
        if (c->remote_level!=127) c->path_flags|=2;
        c->events|=0x20000;
    }
    c->power_timer=default_power_timer;
    finish(c);
    c->reject|=1;
    return 0;
}
unsigned ll_power_change(Connection *c)
{
    if (c->rx_length!=5) return 1;
    unsigned mask=c->packet[3];
    if (mask<16 && (mask&power_phys)) {
        c->remote_level=c->packet[6];
        c->recent_delta=c->packet[5];
        unsigned phy=1;
        while (!(mask&1)) { ++phy; mask>>=1; }
        c->phy=phy;
        c->remote_flags=c->packet[4];
        power_report(c);
    }
    return 0;
}
unsigned ll_reporting(Connection *c)
{
    if (c->rx_length!=4 || c->role!=PERIPHERAL) return 1;
    unsigned enable=c->packet[3], low=c->packet[4], high=c->packet[5];
    if (enable>1 || low<5 || low>high || high>150) reject(c,0x28,0x1e);
    else if (c->negotiated[1]&128) {
        if (!enable) c->channel_flags&=~9;
        else {
            c->channel_flags|=1;
            c->report_spacing=low;
            unsigned steps=c->interval ? low*160/c->interval : UINT32_MAX;
            c->next_classification=c->event_counter+1+steps;
        }
    }
    return 0;
}
