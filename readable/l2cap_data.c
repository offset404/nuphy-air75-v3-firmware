/* Credit-based SDU assembly and L2CAP scheduling. A zero return from
 * consume_segment transfers the input allocation directly to the task.
 * Otherwise the caller must release the original input packet. */
#include "l2cap.h"

unsigned deliver_channel_data(unsigned task,unsigned link,const ChannelPacket *packet)
{
    typedef struct { Half event,link; ChannelPacket payload; } Delivery;
    Delivery *p=message_alloc(sizeof *p);
    if (!p) return 1;
    p->event=0xa0;
    p->link=link;
    if (packet) copy_bytes(&p->payload,packet,sizeof p->payload);
    else low_fill(&p->payload,0,sizeof p->payload);
    message_send(task,p);
    return 0;
}

void notify_channel(unsigned task,unsigned link,unsigned status,unsigned code,
                    unsigned id,const SignalBody *body)
{
    typedef struct { Byte kind,status; Half link; Byte id,code,pad[2]; SignalBody body; } Event;
    Event *e=message_alloc(sizeof *e);
    if (!e) return;
    e->kind=0xa2;
    e->status=status;
    e->link=link;
    e->id=id;
    e->code=code;
    if (body) copy_bytes(&e->body,body,sizeof e->body);
    else low_fill(&e->body,0,sizeof e->body);
    message_send(task,e);
}

static unsigned fragments_needed(const Stream *s)
{
    /* Both fields were narrowed to a byte before the division. */
    Byte limit=s->mps<local_mps ? s->mps : local_mps;
    Byte remaining=s->tx_size-s->sent+(s->sent ? 0 : 2);
    return limit ? (remaining+limit-1)/limit : 0xffff;
}

static __attribute__((noinline)) void apply_stream_credit_event(Channel *c,unsigned event)
{
    SignalBody b={0};
    b.words[0]=c->cid;
    const Stream *s=c->stream;
    if (s) {
        b.words[1]=s->remote;
        b.words[2]=event==TX_BLOCKED ? fragments_needed(s) : services[s->service].threshold;
    }
    notify_channel(c->task,c->link,0,event,0,&b);
}
void stream_credit_event(Channel *c,unsigned event)
{
    apply_stream_credit_event(c,event);
}
void notify_open(Channel *c,unsigned status,unsigned result)
{
    SignalBody b={0};
    b.opened.result=result;
    if (!status && !result) {
        b.opened.cid=c->cid;
        describe_stream(c->stream,&b.opened.info);
    }
    notify_channel(c->task,c->link,status,NOTIFY_CHANNEL,0,status ? NULL : &b);
}
static __attribute__((noinline)) void apply_channel_closed(Channel *c,unsigned status,unsigned reason)
{
    SignalBody b={0};
    b.closed.cid=c->cid;
    b.closed.remote=c->stream ? c->stream->remote : 0;
    b.closed.reason=reason;
    notify_channel(c->task,c->link,status,NOTIFY_CHANNEL,0,status ? NULL : &b);
}
void channel_closed(Channel *c,unsigned status,unsigned reason)
{
    apply_channel_closed(c,status,reason);
}
static __attribute__((noinline)) void apply_fail_channel(Channel *c,unsigned error)
{
    switch (c->state) {
    case UPDATING:
        notify_channel(c->task,c->link,error,UPDATE_RSP,0,NULL);
        drop_pending(SIGNAL,c->link,UPDATE_REQ);
        break;
    case OPENING: case DEFERRED:
        notify_open(c,error,0);
        drop_pending(SIGNAL,c->link,OPEN_REQ);
        break;
    case CLOSING:
        channel_closed(c,error,0);
        break;
    }
}
void fail_channel(Channel *c,unsigned error)
{
    apply_fail_channel(c,error);
}
unsigned post_channel(unsigned link,const ChannelPacket *p)
{
    FixedChannel *slot=&fixed_channels[p->cid-ATTRIBUTES];
    if (slot->pending) return QUEUED;
    slot->link=link;
    slot->pending=p->data;
    slot->length=p->length;
    return 0;
}
void finish_stream(Channel *c,unsigned status)
{
    Stream *s=c->stream;
    SignalBody b={0};
    b.sent.cid=c->cid;
    if (s) {
        if (s->tx) pool_release(s->tx);
        s->tx=NULL;
        b.sent.credits=s->credits;
        b.sent.remote=s->remote;
        b.sent.grant=s->grant;
        /* At +16 the two halfwords describe the outgoing payload. */
        b.sent.size=s->tx_size;
        b.sent.sent=s->sent;
    }
    notify_channel(c->task,c->link,status,TX_DONE,0,&b);
    if (s) {
        s->status=status;
        s->tx_size=s->sent=0;
    }
}

unsigned consume_segment(unsigned link,ChannelPacket *p)
{
    Channel *c=channel_by_cid(p->cid);
    if (!c || !c->stream || c->link!=link) return 1;
    Stream *s=c->stream;
    const Service *service=services+s->service;
    if (!s->grant) {
        terminate_channel(c,6);
        return 1;
    }
    if (--s->grant==service->threshold) stream_credit_event(c,RX_LOW);
    if (!s->rx) {
        if (p->length<2) {
            terminate_channel(c,4);
            return 1;
        }
        Half length=read_half_le(p->data);
        unsigned complete=length+2==p->length;
        if (!complete) {
            s->rx=pool_reserve(length,0x4c01);
            s->rx_size=length;
        }
        p->data=shift_l2cap(p->data,-2);
        p->length-=2;
        if (complete && !deliver_channel_data(c->task,link,p)) return 0;
    }
    unsigned total=s->received+p->length;
    if (!s->rx) terminate_channel(c,9);
    else if (total>s->rx_size) terminate_channel(c,4);
    else if (total>service->mtu) terminate_channel(c,5);
    else {
        copy_bytes(s->rx+s->received,p->data,p->length);
        s->received=total;
        if (s->received==s->rx_size) {
            ChannelPacket assembled={c->cid,s->received,s->rx};
            if (deliver_channel_data(c->task,link,&assembled)) pool_release(s->rx);
            s->rx=NULL;
            s->rx_size=s->received=0;
        }
    }
    return 1;
}

unsigned send_channel_data(unsigned link,const ChannelPacket *p)
{
    if (!p->length || p->length>local_mps) return TOO_LONG;
    Byte *header=shift_l2cap(p->data,4);
    write_half(header,p->length);
    write_half(header+2,p->cid);
    if (link==LOCAL_LINK) {
        Packet *loop=message_alloc(sizeof *loop);
        if (!loop) return MEMORY_SHORT;
        *(Byte *)&loop->event=0x90; /* controller leaves the status byte alone */
        loop->link=LOCAL_LINK;
        loop->type=2;
        loop->size=p->length+4;
        loop->data=header;
        message_send(acl_task,loop);
        return 0;
    }
    unsigned status=submit_acl_packet(link,0,p->length+4,header);
    switch (status) {
    case 2: return NO_LINK;
    case 7: return 4;
    case 18: return BAD_ARGUMENT;
    case 0: case 31:
        if (tx_credits) tx_credits--;
        return 0;
    default: return status;
    }
}
unsigned pump_fixed(unsigned cid)
{
    FixedChannel *slot=&fixed_channels[cid-ATTRIBUTES];
    if (!slot->pending) return 0;
    if (tx_credits) {
        ChannelPacket packet={cid,slot->length,slot->pending};
        if (send_channel_data(slot->link,&packet)) pool_release(slot->pending);
        slot->pending=NULL;
    }
    return 1;
}
unsigned send_segment(Channel *c)
{
    Stream *s=c->stream;
    unsigned limit=local_mps<s->mps ? local_mps : s->mps;
    unsigned prefix=s->sent ? 0 : 2;
    unsigned size=s->tx_size-s->sent+prefix;
    if (size>limit) size=limit;
    if (size<prefix) return TOO_LONG;
    Byte *data=reserve_l2cap(size,2);
    if (!data) return MEMORY_SHORT;
    ChannelPacket p={s->remote,size,data};
    if (prefix) write_half(data,s->tx_size);
    unsigned count=size-prefix;
    copy_bytes(data+prefix,s->tx+s->sent,count);
    unsigned status=send_channel_data(c->link,&p);
    if (status) {
        pool_release(data+prefix);
        return status;
    }
    s->credits--;
    s->sent+=count;
    if (s->sent>=s->tx_size) finish_stream(c,0);
    else if (!s->credits) s->status=0xff;
    return 0;
}
static __attribute__((noinline)) unsigned apply_pump_dynamic(void)
{
    unsigned start=next_channel;
    for (unsigned n=0;n<dynamic_count;n++) {
        unsigned i=start+n;
        if (i>=dynamic_count) i-=dynamic_count;
        Channel *c=channels+i;
        Stream *s=c->stream;
        if (c->state!=OPEN || !s || !s->tx) continue;
        if (!s->credits) {
            if (s->status==255) {
                stream_credit_event(c,TX_BLOCKED);
                s->status=0;
            }
            continue;
        }
        if (!tx_credits) return 1;
        unsigned status=send_segment(c);
        if (status) {
            finish_stream(c,status);
            return 0;
        }
        next_channel=i+1<dynamic_count ? i+1 : 0;
        return 1;
    }
    return 0;
}
unsigned pump_dynamic(void)
{
    return apply_pump_dynamic();
}
unsigned pump_channels(unsigned unused)
{
    (void)unused;
    if (pump_fixed(SIGNAL) || pump_fixed(SECURITY) || pump_fixed(ATTRIBUTES) || pump_fixed(7)) return 1;
    return dynamic_count ? pump_dynamic() : 0;
}
static __attribute__((noinline)) unsigned apply_att_submit(unsigned link,ChannelPacket *p)
{
    if (p->cid<ATTRIBUTES || p->cid>LAST_FIXED || !p->data) return BAD_ARGUMENT;
    if (!peer_has_flags(link,1)) return NO_LINK;
    unsigned mtu=peer_mtu(link);
    if (link!=LOCAL_LINK && !mtu && p->length &&
        (p->cid!=SECURITY || p->length>=local_mps)) return TOO_LONG;
    return tx_credits ? send_channel_data(link,p) : post_channel(link,p);
}
unsigned att_submit(unsigned link,ChannelPacket *p)
{
    return apply_att_submit(link,p);
}
