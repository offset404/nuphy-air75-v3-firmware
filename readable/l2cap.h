#pragma once
#include "scheduler.h"
#include "peer.h"

typedef uint16_t Half;
typedef struct { Byte *data; Half payload_length,received,reserved; Byte owned,pad; } Assembly;
typedef struct { Half event,link; Byte type,pad; Half size; Byte *data; } Packet;
typedef struct {
    Half cid;
    Byte task,reserved;
    Byte *pending;
    Half length,link;
} FixedChannel;
typedef struct {
    Half psm,mtu,credits,threshold;
    Byte limit,task,reserved[2];
    unsigned (*accept)(unsigned link,unsigned id,const Half *params);
} Service;
typedef struct {
    Half credits,remote,mtu,mps,grant;
    Half reserved;
    Byte *tx;
    Half tx_size,sent;
    Byte *rx;
    Half rx_size,received;
    Byte service,status,pad[2];
} Stream;
typedef struct {
    Byte state,pad;
    Half cid;
    Byte request,reserved;
    Half link;
    Byte task,timer,flags[2];
    Stream *stream;
} Channel;
typedef struct {
    Half psm,mtu,local_mps,credits,remote,remote_mtu,remote_mps,grant,threshold;
} Parameters;
_Static_assert(sizeof(Channel)==16 && offsetof(Channel,timer)==9 &&
               sizeof(Stream)==32 && offsetof(Stream,service)==28 &&
               sizeof(Service)==16 && sizeof(Parameters)==18 &&
               sizeof(FixedChannel)==12,"L2CAP records");

extern Byte acl_task,returned_special,tx_credits,channel_count,dynamic_count,service_count;
extern Half local_mps;
extern Assembly *acl_assemblies;
extern FixedChannel fixed_channels[4];
extern Channel *channels;
extern Service *services;
extern void low_fill(void *,unsigned,unsigned);
extern unsigned peer_has_flags(unsigned,unsigned);
extern Byte *shift_l2cap(Byte *,int);
extern void request_channel_close(unsigned);
extern void channel_closed(Channel *,unsigned,unsigned);
extern void fail_channel(Channel *,unsigned);
extern void receive_l2cap(Packet *);
extern unsigned pump_channels(unsigned);
void att_processed(unsigned,unsigned);

/* A complete L2CAP PDU after removing its length/channel header. */
typedef struct { Half cid,length; Byte *data; } ChannelPacket;
typedef struct { Byte code,id; Half length; } Signal;
typedef union {
    Byte bytes[24];
    Half words[12];
    struct { Half result,cid; Parameters info; } opened;
    struct { Half cid,remote,reason; } closed;
    struct { Half cid,credits,remote,grant,size,sent; } sent;
} SignalBody;
_Static_assert(sizeof(SignalBody)==24 && sizeof(ChannelPacket)==8,"L2CAP payloads");
enum { ATTRIBUTES=4,SIGNAL=5,SECURITY=6,LAST_FIXED=7,LOCAL_LINK=0xfffe,
       OPEN=1,OPENING=2,CLOSING=3,UPDATING=4,DEFERRED=6,
       REJECT=1,CLOSE_REQ=6,CLOSE_RSP=7,UPDATE_REQ=18,UPDATE_RSP=19,
       OPEN_REQ=20,OPEN_RSP=21,CREDITS=22,
       NOTIFY_CHANNEL=96,TX_BLOCKED=98,RX_LOW=99,TX_DONE=100,
       MEMORY_SHORT=19,NO_LINK=20,QUEUED=22,TOO_LONG=27 };
typedef unsigned (*EncodeSignal)(Byte *,const Half *);
extern Byte next_signal,next_channel;
extern void *message_alloc(unsigned);
extern unsigned message_send(unsigned,void *);
extern unsigned submit_acl_packet(unsigned,unsigned,unsigned,Byte *);
extern unsigned peer_mtu(unsigned);

Channel *channel_by_cid(unsigned);
Channel *channel_by_request(unsigned);
Channel *channel_by_remote(unsigned,unsigned);
Service *service_by_psm(unsigned);
void describe_stream(const Stream *,Parameters *);
unsigned service_channel_count(const Service *);
unsigned reserve_channel(unsigned,unsigned,Service *,Channel **);
void terminate_channel(Channel *,unsigned);
void recycle_channel(Channel *);
void disarm_channel(Channel *);
void arm_channel(Channel *,unsigned);
void drop_pending(unsigned,unsigned,unsigned);
void reject_signal(unsigned);
Byte *reserve_l2cap(unsigned,unsigned);
unsigned att_submit(unsigned,ChannelPacket *);

unsigned post_channel(unsigned,const ChannelPacket *);
unsigned send_signal(unsigned,unsigned,unsigned,const Half *,EncodeSignal);
unsigned encode_close_reply(Byte *,const Half *);
unsigned respond_open(unsigned,unsigned,unsigned,Channel *);
void request_peer_intervals(unsigned,unsigned,const Half *);
void notify_open(Channel *,unsigned,unsigned);
void stream_credit_event(Channel *,unsigned);
void finish_stream(Channel *,unsigned);
unsigned consume_segment(unsigned,ChannelPacket *);
static inline void write_half(Byte *p,Half v) { p[0]=v; p[1]=v>>8; }
static inline Half read_half_le(const Byte *p) { return p[0]|((Half)p[1]<<8); }

void notify_channel(unsigned,unsigned,unsigned,unsigned,unsigned,const SignalBody *);
unsigned deliver_channel_data(unsigned,unsigned,const ChannelPacket *);
unsigned send_channel_data(unsigned,const ChannelPacket *);
