/* Host L2CAP channel table. Dynamic service channels occupy the first
 * slots. The remaining slots track outstanding signalling procedures. */
#include "l2cap.h"
enum { FIRST=4, LAST=7, FIRST_DYNAMIC=64, NO_TIMER=255, BAD_SIGNAL=7,
       DISCONNECTED=0x14, TIMED_OUT=0x17, RETRY=1 };
extern unsigned peer_capacity(void),subscribe_peer_events(void (*)(unsigned,unsigned));
extern void init_peer_table(void);
extern unsigned schedule_once(WorkHandler,unsigned,unsigned,Byte *),cancel_work(unsigned);
extern unsigned host_credit_update(unsigned,const Half *,const Half *);
extern Byte acl_flow,next_signal,service_limit,channel_limit,next_channel,descriptor_last;

unsigned reserve_channel(unsigned link,unsigned task,Service *service,Channel **out)
{
    if (!out) return 1;
    if (!peer_has_flags(link,1)) return DISCONNECTED;
    unsigned start=service ? 0 : dynamic_count;
    unsigned end=service ? dynamic_count : channel_count;
    for (unsigned i=start;i<end;i++) {
        Channel *ch=channels+i;
        if (ch->cid) continue;
        if (service) {
            ch->stream=pool_reserve(sizeof(Stream),0x4c02);
            if (!ch->stream) break;
            low_fill(ch->stream,0,sizeof *ch->stream);
            ch->cid=i+FIRST_DYNAMIC;
            task=service->task;
            /* RV32 shifts the byte offset twice by four. The resulting
             * group number, not the element index, is stored at +28. */
            ch->stream->service=(unsigned)(service-services)/16;
        } else ch->stream=NULL;
        ch->state=0;
        ch->link=link;
        ch->task=task;
        *out=ch;
        return 0;
    }
    return 0x15;
}
static __attribute__((noinline)) Channel *apply_channel_by_cid(unsigned cid)
{
    for (unsigned i=0;i<channel_count;i++)
        if (channels[i].cid && channels[i].cid==cid) return channels+i;
    return NULL;
}
Channel *channel_by_cid(unsigned cid)
{
    return apply_channel_by_cid(cid);
}
static __attribute__((noinline)) Channel *apply_channel_by_request(unsigned request)
{
    for (unsigned i=0;i<channel_count;i++)
        if (channels[i].cid && channels[i].request==request) return channels+i;
    return NULL;
}
Channel *channel_by_request(unsigned request)
{
    return apply_channel_by_request(request);
}
static __attribute__((noinline)) Service *apply_service_by_psm(unsigned psm)
{
    for (unsigned i=0;i<service_count;i++)
        if (services[i].psm && services[i].psm==psm) return services+i;
    return NULL;
}
Service *service_by_psm(unsigned psm)
{
    return apply_service_by_psm(psm);
}
static __attribute__((noinline)) Channel *apply_channel_by_remote(unsigned link,unsigned remote)
{
    for (unsigned i=0;i<dynamic_count;i++) {
        Channel *c=channels+i;
        if (c->cid && c->link==link && c->stream && c->stream->remote==remote) return c;
    }
    return NULL;
}
Channel *channel_by_remote(unsigned link,unsigned remote)
{
    return apply_channel_by_remote(link,remote);
}
void recycle_channel(Channel *ch)
{
    Stream *s=ch->stream;
    if (s) {
        if (s->tx) pool_release(s->tx);
        if (s->rx) pool_release(s->rx);
        pool_release(s);
    }
    low_fill(ch,0,sizeof *ch);
    ch->timer=NO_TIMER;
}
void terminate_channel(Channel *ch,unsigned reason)
{
    request_channel_close(ch->cid);
    channel_closed(ch,0,reason);
    recycle_channel(ch);
}
void channel_expired(unsigned arg)
{
    Channel *ch=(Channel *)(uintptr_t)arg;
    if (ch && ch->cid) {
        fail_channel(ch,TIMED_OUT);
        recycle_channel(ch);
    }
}
void drop_pending(unsigned cid,unsigned link,unsigned opcode)
{
    FixedChannel *fixed=&fixed_channels[cid-FIRST];
    if (fixed->link==link && fixed->pending && (opcode==255 || *fixed->pending==opcode)) {
        pool_release(fixed->pending);
        fixed->pending=NULL;
    }
}
void describe_stream(const Stream *s,Parameters *p)
{
    low_fill(p,0,sizeof *p);
    if (!s) return;
    const Service *service=services+s->service;
    p->psm=service->psm;
    p->mtu=service->mtu;
    p->local_mps=local_mps;
    p->credits=s->credits;
    p->remote=s->remote;
    p->remote_mtu=s->mtu;
    p->remote_mps=s->mps;
    p->grant=s->grant;
    p->threshold=service->threshold;
}
static __attribute__((noinline)) unsigned apply_service_channel_count(const Service *service)
{
    unsigned used=0;
    for (unsigned i=0;i<channel_count;i++) {
        const Channel *c=channels+i;
        if (c->state && c->stream && services+c->stream->service==service) used++;
    }
    return used;
}
unsigned service_channel_count(const Service *service)
{
    return apply_service_channel_count(service);
}
void arm_channel(Channel *c,unsigned seconds)
{
    schedule_once(channel_expired,(uintptr_t)c,seconds*UNITS_PER_SECOND,&c->timer);
}
void disarm_channel(Channel *c)
{
    cancel_work(c->timer);
    c->timer=NO_TIMER;
}
void close_channels(unsigned link,unsigned reason)
{
    unsigned i=0;
    for (;i<dynamic_count;i++) {
        Channel *c=channels+i;
        if (!c->state || c->link!=link) continue;
        if (reason==BAD_SIGNAL) request_channel_close(c->cid);
        channel_closed(c,0,reason);
        recycle_channel(c);
    }
    if (reason) return;
    for (;i<channel_count;i++) {
        Channel *c=channels+i;
        if (!c->state || c->timer==NO_TIMER || c->link!=link) continue;
        disarm_channel(c);
        fail_channel(c,DISCONNECTED);
        recycle_channel(c);
    }
    for (unsigned cid=FIRST;cid<=LAST;cid++) drop_pending(cid,link,255);
}
void acl_link_change(unsigned link,unsigned change)
{
    if (link==0xfffe) return;
    if (change==1 || (change==2 && !peer_has_flags(link,1))) close_channels(link,0);
}
void reject_signal(unsigned link)
{
    close_channels(link,BAD_SIGNAL);
}
static __attribute__((noinline)) unsigned apply_l2cap_mps(void)
{
    return local_mps;
}
unsigned l2cap_mps(void)
{
    return apply_l2cap_mps();
}
static __attribute__((noinline)) void apply_att_processed(unsigned link,unsigned count)
{
    Half handle=link,packets=count;
    if (acl_flow==1) host_credit_update(1,&handle,&packets);
}
void att_processed(unsigned link,unsigned count)
{
    apply_att_processed(link,count);
}
unsigned register_gap_handler(unsigned task,unsigned cid)
{
    if (cid<FIRST || cid>LAST) return BAD_ARGUMENT;
    FixedChannel *c=&fixed_channels[cid-FIRST];
    c->task=task;
    c->cid=cid;
    return 0;
}
static __attribute__((noinline)) void apply_configure_le_buffers(unsigned length,unsigned count)
{
    local_mps=(length>516 ? 516 : length)-4;
    tx_credits=count;
    returned_special=count;
}
void configure_le_buffers(unsigned length,unsigned count)
{
    apply_configure_le_buffers(length,count);
}
Byte *reserve_l2cap(unsigned size,unsigned owner)
{
    (void)owner;
    Byte *data=pool_reserve((Half)(size+6),0x4c03);
    return data ? shift_l2cap(data,-6) : NULL;
}
static __attribute__((noinline)) void apply_init_l2cap(unsigned task)
{
    channel_count=tx_credits=service_count=dynamic_count=acl_flow=0;
    next_signal=1;
    next_channel=0;
    local_mps=0;
    channels=NULL;
    init_peer_table();
    acl_task=task;
    low_fill(fixed_channels,0,sizeof fixed_channels);
    if (service_limit) {
        services=pool_reserve(service_limit*sizeof *services,0x4c04);
        if (services) {
            dynamic_count=channel_limit;
            service_count=service_limit;
            low_fill(services,0,service_limit*sizeof *services);
        }
    }
    channel_count=max_peers+dynamic_count;
    channels=pool_reserve(channel_count*sizeof *channels,0x4c05);
    if (!channels) channel_count=dynamic_count=0;
    else {
        low_fill(channels,0,channel_count*sizeof *channels);
        for (unsigned i=0;i<channel_count;i++) channels[i].timer=NO_TIMER;
    }
    unsigned bytes=peer_capacity()*sizeof *acl_assemblies;
    acl_assemblies=pool_reserve(bytes,0x4c06);
    if (acl_assemblies) low_fill(acl_assemblies,0,bytes);
    subscribe_peer_events(acl_link_change);
}
void init_l2cap(unsigned task)
{
    apply_init_l2cap(task);
}

unsigned l2cap_task(unsigned task,unsigned events)
{
    (void)task;
    if (events&MESSAGE) {
        Byte *p=take_task_message(acl_task);
        if (p) {
            if (p[0]==0x90) {
                if (p[1]==0x13) {
                    for (unsigned i=0;i<p[2];i++) {
                        Byte available=tx_credits+p[6+2*i];
                        tx_credits=available<descriptor_last ? available : descriptor_last;
                    }
                    if (tx_credits) post_task_bits(acl_task,RETRY);
                } else receive_l2cap((Packet *)p);
            }
            release_task_message(p);
        }
        return events^MESSAGE;
    }
    if (events&RETRY) {
        if (pump_channels(0) && tx_credits) post_task_bits(acl_task,RETRY);
        return events^RETRY;
    }
    return 0;
}
