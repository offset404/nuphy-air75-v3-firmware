/* Build link-layer control packets. Some original builders expect a valid
 * buffer, others report a missing one. Preserve when tx_length is written. */
#include "link_connection.h"

extern Connection *active_connections;
extern uint8_t coded_preference;
extern uint16_t local_version[3];
extern uint8_t default_power_timer;
unsigned peer_intervals_valid(unsigned low,unsigned high,unsigned latency,unsigned timeout)
{
    return low>=6 && low<=high && high<=3200 && latency<500 &&
           timeout>=10 && timeout<=3200 && (1+latency)*high<timeout*8;
}

Connection *ble_find_connection(unsigned handle)
{
    Connection *c=active_connections;
    while (c && c->handle!=handle) c=c->next;
    return c;
}
int ll_queued_packets(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (!c) return -1;
    int n=0;
    for (Packet *p=c->tx;p;p=p->next) n++;
    return n;
}
void prepare_peer_intervals(unsigned handle)
{
    Connection *c=ble_find_connection(handle);
    if (c) c->pending_packets=ll_queued_packets(handle);
}
unsigned ll_extended_rejection(Connection *c)
{
    if (c->rx_length!=3) return 1;
    c->error=c->packet[4];
    switch (c->packet[3]) {
    case 3:
        if (c->role!=CENTRAL) return 1;
        if (c->state==0x20 || c->state==0x23) c->state=0x26;
        break;
    case 0x0f:
        if (c->state==PARAM_REQUEST || c->state==0x44) c->state=0x45;
        break;
    case 0x0e:
        if (c->state!=0x30) return 1;
        c->state=IDLE;
        break;
    case 0x14:
        if (c->state!=LENGTH_REQUEST) return 1;
        c->state=IDLE;
        break;
    case 0x16:
        if (c->state!=PHY_REQUEST) return 1;
        c->events|=0x200;
        c->state=IDLE;
        c->flags|=COMPLETE;
        break;
    case 0x1a:
        if (c->state!=0x65) return 1;
        c->state=0x6a;
        break;
    case 0x1f:
        if (c->state!=0x7a) return 1;
        c->state=0x81;
        break;
    case 0x23:
        if (c->state!=POWER_REQUEST) return 1;
        c->state=IDLE;
        c->reject|=1;
        c->flags|=COMPLETE;
        break;
    default:return 1;
    }
    return 0;
}
static __attribute__((noinline)) unsigned build_terminate(Connection *c)
{
    c->tx_length=2;
    if (!c->tx_buffer) return 7;
    c->tx_buffer[2]=2;
    c->tx_buffer[3]=c->reason;
    c->reject|=8;
    c->state=0x1c;
    return 0;
}
unsigned ll_send_terminate(Connection *c) { return build_terminate(c); }
static inline __attribute__((always_inline)) unsigned send_simple(Connection *c,uint8_t op,uint8_t state)
{
    c->tx_length=1;
    if (!c->tx_buffer) return 1;
    c->tx_buffer[2]=op;
    if (state) c->state=state;
    return 0;
}
unsigned ll_send_start_request(Connection *c)  { return send_simple(c,5,0x2b); }
unsigned ll_send_start_response(Connection *c) { return send_simple(c,6,0x2d); }
unsigned ll_send_pause_response(Connection *c) { return send_simple(c,11,0x37); }
unsigned ll_send_ping_response(Connection *c)  { return send_simple(c,0x13,0); }
unsigned ll_send_ping_request(Connection *c)
{
    if (send_simple(c,0x12,PING_REQUEST)) return 1;
    c->reject|=4;
    return 0;
}
unsigned ll_send_unknown(Connection *c)
{
    c->tx_length=2;
    if (!c->tx_buffer) return 1;
    c->tx_buffer[2]=7;
    c->tx_buffer[3]=c->unknown_opcode;
    return 0;
}
unsigned ll_send_reject(Connection *c)
{
    c->tx_length=2;
    if (!c->tx_buffer) return 1;
    c->tx_buffer[2]=13;
    c->tx_buffer[3]=c->error;
    return 0;
}
static __attribute__((noinline)) unsigned build_extended_reject(Connection *c)
{
    c->tx_length=3;
    if (!c->tx_buffer) return 1;
    c->tx_buffer[2]=0x11;
    c->tx_buffer[3]=c->opcode;
    c->tx_buffer[4]=c->error;
    return 0;
}
unsigned ll_send_extended_reject(Connection *c) { return build_extended_reject(c); }
static inline void put16(uint8_t *p,unsigned v) { p[0]=v; p[1]=v>>8; }
static inline void put24(uint8_t *p,unsigned v) { put16(p,v); p[2]=v>>16; }
unsigned ll_send_version(Connection *c)
{
    c->tx_length=6;
    uint8_t *p=c->tx_buffer;
    p[2]=12;
    p[3]=local_version[0];
    put16(p+4,local_version[1]);
    put16(p+6,local_version[2]);
    if (c->version_flags&0x40) c->state=0x3a;
    else if (c->version_flags&1) {
        c->version_flags=0;
        c->error=0;
        c->events|=0x40;
    }
    c->version_flags&=0x7f;
    return 0;
}

static __attribute__((noinline)) void phy_offer(Connection *c,int request)
{
    c->tx_length=3;
    c->tx_buffer[2]=request?0x16:0x17;
    c->tx_buffer[3]=c->prefer_tx;
    c->tx_buffer[4]=c->prefer_rx;
    unsigned tx=request?c->prefer_tx:c->prefer_tx&c->next_rx;
    unsigned basic=request?c->prefer_rx:tx;
    int time=c->effective.tx_time;
    uint16_t room;
    if (tx&4) room=time<848?0:((time-376)/(c->coding?2:8)-43)/8;
    else room=basic&1 ? (time-80)/8 : (time-68)/4;
    c->tx_capacity=room<c->effective.tx_bytes ? room:c->effective.tx_bytes;
    c->reject|=4;
    c->state=request ? PHY_REQUEST:0x58;
}
unsigned ll_send_phy_request(Connection *c)  { phy_offer(c,1); return 0; }
unsigned ll_send_phy_response(Connection *c) { phy_offer(c,0); return 0; }
static __attribute__((noinline)) unsigned build_min_channels(Connection *c)
{
    c->tx_length=3;
    c->tx_buffer[2]=0x19;
    c->tx_buffer[3]=(1u<<(c->tx_phy&31))|(1u<<(c->rx_phy&31));
    c->tx_buffer[4]=c->min_channels;
    c->reject|=4;
    c->state=0x60;
    return 0;
}
unsigned ll_send_min_channels(Connection *c) { return build_min_channels(c); }
unsigned ll_send_clock_request(Connection *c)
{
    c->tx_length=2;
    c->tx_buffer[2]=0x1d;
    c->tx_buffer[3]=default_power_timer;
    c->state=SCA_REQUEST;
    return 0;
}
static __attribute__((noinline)) unsigned build_clock_response(Connection *c)
{
    c->tx_length=2;
    c->tx_buffer[2]=0x1e;
    c->tx_buffer[3]=c->power_timer;
    c->events|=0x8000;
    c->state=IDLE;
    return 0;
}
unsigned ll_send_clock_response(Connection *c) { return build_clock_response(c); }
unsigned ll_send_stream_response(Connection *c)
{
    const IsoTable *table=ble_host.iso_table;
    IsoSchedule *stream=&table->entries[table->current];
    unsigned total=c->effective.rx_time+c->effective.tx_time+300;
    uint8_t *p=c->tx_buffer;
    c->tx_length=9;
    p[2]=0x20;
    put24(p+3,total<stream->airtime ? stream->airtime:total);
    put24(p+6,stream->offset);
    p[9]=stream->mode;
    p[10]=stream->stream;
    c->state=0x7c;
    return 0;
}
unsigned ll_send_power_request(Connection *c)
{
    uint8_t *p=c->tx_buffer;
    c->tx_length=4;
    p[2]=0x23;
    if (c->reporting&4) {
        p[3]=1u<<((c->phy-1)&31);
        p[4]=0;
    } else {
        p[3]=(c->rx_phy==2 && coded_preference)?8:1u<<(c->rx_phy&31);
        p[4]=c->recent_delta;
    }
    p[5]=c->power;
    c->reject|=4;
    c->state=POWER_REQUEST;
    return 0;
}
unsigned ll_send_power_response(Connection *c)
{
    uint8_t *p=c->tx_buffer;
    c->tx_length=5;
    p[2]=0x24;
    p[3]=(c->power==c->maximum?2:0)|(c->power==c->minimum?1:0);
    p[4]=c->delta;
    p[5]=c->power;
    p[6]=c->loss;
    if ((c->reporting&1) && c->delta) c->events|=0x10000;
    return 0;
}
static __attribute__((noinline)) unsigned build_encryption_response(Connection *c)
{
    c->tx_length=13;
    if (!c->tx_buffer) return 1;
    c->tx_buffer[2]=4;
    copy_bytes(c->tx_buffer+3,c->generated,8);
    copy_bytes(c->tx_buffer+11,&c->local_iv,4);
    c->state=0x22;
    return 0;
}
unsigned ll_send_encryption_response(Connection *c) { return build_encryption_response(c); }
unsigned ll_send_features(Connection *c)
{
    if (!c->tx_buffer) return 1;
    c->tx_length=9;
    c->tx_buffer[2]=9;
    copy_bytes(c->tx_buffer+3,c->supported,8);
    c->error=0;
    c->events|=32;
    c->state=IDLE;
    return 0;
}
unsigned ll_send_peripheral_features(Connection *c)
{
    c->tx_length=9;
    if (!c->tx_buffer) return 1;
    c->tx_buffer[2]=14;
    copy_bytes(c->tx_buffer+3,c->supported,8);
    c->reject|=4;
    c->state=0x30;
    return 0;
}
static __attribute__((noinline)) unsigned send_parameters(Connection *c,int request)
{
    c->tx_length=24;
    uint8_t *p=c->tx_buffer;
    if (!p) return 1;
    p[2]=request?0x0f:0x10;
    put16(p+3,c->interval_min);
    put16(p+5,c->interval_max);
    put16(p+7,c->latency);
    put16(p+9,c->timeout);
    p[11]=c->spacing;
    put16(p+12,c->reference_event);
    copy_bytes(p+14,c->offsets,12);
    if (request) c->reject|=4;
    c->state=request?PARAM_REQUEST:0x44;
    return 0;
}
unsigned ll_send_parameters_request(Connection *c) { return send_parameters(c,1); }
unsigned ll_send_parameters_response(Connection *c) { return send_parameters(c,0); }
