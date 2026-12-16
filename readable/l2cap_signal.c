/* Signalling channel (CID 5). Lengths and fields on the wire are little
 * endian. The peer and service handlers consume decoded 16-bit fields. */
#include "l2cap.h"
enum { FIRST_CID=64, LAST_CID=127, MIN_MTU=23, NO_SERVICE=2,
       NO_SPACE=4, REPLY_LATER=65535, MAX_SIGNAL=23 };

static inline unsigned decode(Half *out,const Byte *data,unsigned size,unsigned count)
{
    if (size!=count*2) return 1;
    for (unsigned i=0;i<count;i++) out[i]=read_half_le(data+2*i);
    return 0;
}
unsigned decode_open_request(Half *out,const Byte *data,unsigned size)
{
    return decode(out,data,size,5);
}
unsigned decode_credits(Half *out,const Byte *data,unsigned size)
{
    return decode(out,data,size,2);
}
unsigned decode_reject(Half *out,const Byte *data,unsigned size)
{
    if (size<2) return 1;
    out[0]=read_half_le(data);
    unsigned extra=out[0]==2 ? 2 : out[0]==1;
    if (size<2+extra*2) return 1;
    for (unsigned i=1;i<=extra;i++) out[i]=read_half_le(data+2*i);
    return 0;
}
unsigned decode_close_request(Half *out,const Byte *data,unsigned size)
{
    return decode(out,data,size,2);
}
unsigned decode_close_reply(Half *out,const Byte *data,unsigned size)
{
    return decode(out,data,size,2);
}
unsigned decode_update_request(Half *out,const Byte *data,unsigned size)
{
    return decode(out,data,size,4);
}
unsigned decode_update_reply(Half *out,const Byte *data,unsigned size)
{
    return decode(out,data,size,1);
}
void accept_channel_request(unsigned link,unsigned id,const Half *p)
{
    Half psm=p[0],remote=p[1],mtu=p[2],mps=p[3];
    if (remote>LAST_CID || mtu<MIN_MTU || mps<MIN_MTU || mps>mtu) {
        Half reason[]={remote>LAST_CID ? 2 : 0,0,remote};
        request_peer_intervals(link,id,reason);
        return;
    }
    Channel *c=NULL;
    Service *service=service_by_psm(psm);
    unsigned result=NO_SERVICE;
    if (service) {
        result=NO_SPACE;
        if (service_channel_count(service)<service->limit && !reserve_channel(link,255,service,&c)) {
            Stream *s=c->stream;
            s->credits=p[4];
            s->remote=remote;
            s->mtu=mtu;
            s->mps=mps;
            s->grant=service->credits;
            result=service->accept ? service->accept(link,(Byte)id,p) : 0;
            if (result==REPLY_LATER) {
                c->state=DEFERRED;
                c->request=id;
                arm_channel(c,30);
                return;
            }
        }
    }
    respond_open(link,id,result,c);
}
unsigned decode_open_reply(Half *out,const Byte *data,unsigned size)
{
    return decode(out,data,size,5);
}
void decode_signal(Signal *s,const Byte *data)
{
    s->code=data[0];
    s->id=data[1];
    s->length=read_half_le(data+2);
}
unsigned unpack_channel(ChannelPacket *out,const Packet *packet)
{
    out->data=NULL;
    if (packet->type!=2 || packet->size<4) return 1;
    Half length=read_half_le(packet->data);
    if (length+4!=packet->size) return 1;
    unsigned cid=read_half_le(packet->data+2);
    if ((cid<ATTRIBUTES || cid>LAST_FIXED) && !channel_by_cid(cid)) return 1;
    out->cid=cid;
    out->length=length;
    out->data=shift_l2cap(packet->data,-4);
    return 0;
}
unsigned process_signal_request(unsigned link,const Signal *s,const Byte *data)
{
    SignalBody body={0};
    Half *p=body.words;
    Half reject[]={0,0,0};
    Channel *c;
    switch (s->code) {
    case CLOSE_REQ:
        if (decode_close_request(p,data,(Byte)s->length)) return 1;
        c=channel_by_cid(p[0]);
        if (c) {
            send_signal(link,CLOSE_RSP,s->id,p,encode_close_reply);
            channel_closed(c,0,2);
            recycle_channel(c);
            return 0;
        }
        reject[0]=2;
        reject[1]=p[0];
        reject[2]=p[1];
        break;
    case UPDATE_REQ:
        if (decode_update_request(p,data,s->length)) return 1;
        if (fixed_channels[SIGNAL-ATTRIBUTES].cid)
            notify_channel(fixed_channels[SIGNAL-ATTRIBUTES].task,link,0,s->code,s->id,&body);
        return 0;
    case OPEN_REQ:
        if (decode_open_request(p,data,s->length)) return 1;
        accept_channel_request(link,s->id,p);
        return 0;
    case CREDITS:
        if (decode_credits(p,data,s->length)) return 1;
        c=channel_by_remote(link,p[0]);
        if (c) {
            Stream *stream=c->stream;
            stream->credits+=p[1];
            if (stream->credits && stream->tx && tx_credits) post_task_bits(acl_task,1);
            return 0;
        }
        reject[0]=2;
        reject[2]=p[0];
        break;
    }
    request_peer_intervals(link,s->id,reject);
    return 0;
}

static unsigned apply_open_reply(Channel *c,const Half *p)
{
    unsigned status=0;
    if (!p[4]) {
        Stream *s=c->stream;
        if (!s) return 0;
        s->remote=p[0];
        if (s->remote>=FIRST_CID && s->remote<=LAST_CID && p[1]>=MIN_MTU && p[2]>=MIN_MTU) {
            s->mtu=p[1];
            s->mps=p[2];
            s->credits=p[3];
            c->state=OPEN;
        } else {
            request_channel_close(c->cid);
            status=BAD_ARGUMENT;
        }
    }
    notify_open(c,status,p[4]);
    return !p[4] && !status;
}

static __attribute__((noinline)) unsigned apply_process_signal_reply(unsigned link,const Signal *s,const Byte *data)
{
    Channel *c=channel_by_request(s->id);
    if (!c) return 0;
    c->request=0;
    c->cid=0;
    SignalBody body={0};
    unsigned accepted=0,rc;
    Byte size=s->length;
    switch (s->code) {
    case REJECT: rc=decode_reject(body.words,data,size); break;
    case CLOSE_RSP:
        if (c->state!=CLOSING) return 0;
        rc=decode_close_reply(body.words,data,size);
        if (!rc) channel_closed(c,0,1);
        break;
    case UPDATE_RSP:
        if (c->state!=UPDATING) return 0;
        rc=decode_update_reply(body.words,data,size);
        break;
    case OPEN_RSP:
        if (c->state!=OPENING) return 0;
        rc=decode_open_reply(body.words,data,size);
        if (!rc) accepted=apply_open_reply(c,body.words);
        break;
    default: return 0;
    }
    disarm_channel(c);
    notify_channel(c->task,link,rc,s->code,0,&body);
    if (!accepted) recycle_channel(c);
    return rc;
}
unsigned process_signal_reply(unsigned link,const Signal *s,const Byte *data)
{
    return apply_process_signal_reply(link,s,data);
}

static void dispatch_signal(unsigned link,const ChannelPacket *p)
{
    if (p->length<4) return;
    Signal s;
    decode_signal(&s,p->data);
    if (s.length>MAX_SIGNAL) {
        const Half too_long[]={1,MAX_SIGNAL};
        request_peer_intervals(link,s.id,too_long);
    }
    if (s.length+4!=p->length) {
        reject_signal(link);
        if (s.length+4>p->length) return;
    }
    const Byte *body=p->data+4;
    unsigned status=s.code&1 ? process_signal_reply(link,&s,body) : process_signal_request(link,&s,body);
    if (status) reject_signal(link);
}

static __attribute__((noinline)) void apply_receive_l2cap(Packet *packet)
{
    ChannelPacket p;
    unsigned link=packet->link;
    unsigned invalid=unpack_channel(&p,packet);
    if (p.data) {
        if (p.cid==SIGNAL) dispatch_signal(link,&p);
        else if (p.cid>=ATTRIBUTES && p.cid<=LAST_FIXED) {
            FixedChannel *slot=&fixed_channels[p.cid-ATTRIBUTES];
            if (slot->cid && !deliver_channel_data(slot->task,link,&p)) {
                if (p.cid!=ATTRIBUTES) att_processed(link,1);
                return;
            }
        } else if (!consume_segment(link,&p)) return;
    }
    if ((p.data || invalid) && packet->data) pool_release(packet->data);
    att_processed(link,1);
}
void receive_l2cap(Packet *packet)
{
    apply_receive_l2cap(packet);
}

unsigned send_signal(unsigned link,unsigned code,unsigned id,const Half *args,EncodeSignal encode)
{
    Byte *data=reserve_l2cap(MAX_SIGNAL,2);
    if (!data) return MEMORY_SHORT;
    Half size=encode ? encode(data+4,args) : 0;
    data[0]=code;
    data[1]=id;
    write_half(data+2,size);
    ChannelPacket p={SIGNAL,size+4,data};
    unsigned status=tx_credits ? send_channel_data(link,&p) : post_channel(link,&p);
    if (status) pool_release(data);
    return status;
}

static __attribute__((noinline)) unsigned apply_start_signal(unsigned link,unsigned code,Half *args,EncodeSignal encode,
                      unsigned state,unsigned task,Service *service)
{
    Channel *c;
    if (code==CLOSE_REQ) {
        c=channel_by_cid(args[1]);
        if (!c || !c->stream) return BAD_ARGUMENT;
        link=c->link;
        args[0]=c->stream->remote;
    } else {
        unsigned status=reserve_channel(link,task,service,&c);
        if (status) return status;
    }
    c->state=state;
    c->cid=SIGNAL;
    c->request=next_signal++;
    if (!next_signal) next_signal=1;
    if (code==OPEN_REQ) {
        args[1]=c->cid;
        c->stream->grant=args[4];
    }
    unsigned status=send_signal(link,code,c->request,args,encode);
    if (status) recycle_channel(c);
    else arm_channel(c,30);
    return status;
}
unsigned start_signal(unsigned link,unsigned code,Half *args,EncodeSignal encode,
                      unsigned state,unsigned task,Service *service)
{
    return apply_start_signal(link,code,args,encode,state,task,service);
}
static inline unsigned encode_words(Byte *out,const Half *args,unsigned n)
{
    for (unsigned i=0;i<n;i++) write_half(out+i*2,args[i]);
    return n*2;
}
unsigned encode_close_request(Byte *data,const Half *args)
{
    return encode_words(data,args,2);
}
unsigned encode_update_request(Byte *data,const Half *args)
{
    return encode_words(data,args,4);
}
unsigned encode_update_reply(Byte *data,const Half *args)
{
    return encode_words(data,args,1);
}
unsigned encode_open_reply(Byte *data,const Half *args)
{
    return encode_words(data,args,5);
}
unsigned encode_reject(Byte *data,const Half *args)
{
    return encode_words(data,args,args[0]==2 ? 3 : args[0]==1 ? 2 : 1);
}
unsigned encode_close_reply(Byte *data,const Half *args)
{
    return encode_words(data,args,2);
}

unsigned respond_open(unsigned link,unsigned id,unsigned result,Channel *c)
{
    Half fields[]={0,0,0,0,result};
    if (!result && c) {
        fields[0]=c->cid;
        fields[2]=local_mps;
        if (c->stream) {
            fields[1]=services[c->stream->service].mtu;
            fields[3]=c->stream->grant;
        }
    }
    unsigned status=send_signal(link,OPEN_RSP,id,fields,encode_open_reply);
    /* No channel exists on a refused allocation. */
    if (c) {
        if (!status || !result) {
            c->state=OPEN;
            c->request=0;
            notify_open(c,0,0);
        } else recycle_channel(c);
    }
    return status;
}
/* Historical ABI name. This endpoint emits Command Reject, including
 * the rejection returned by the interval negotiation task. */
void request_peer_intervals(unsigned link,unsigned id,const Half *reason)
{
    send_signal(link,REJECT,id,reason,encode_reject);
}
static __attribute__((noinline)) void apply_request_channel_close(unsigned cid)
{
    Half pair[]={0,cid};
    start_signal(0xffff,CLOSE_REQ,pair,encode_close_request,CLOSING,255,NULL);
}
void request_channel_close(unsigned cid)
{
    apply_request_channel_close(cid);
}
void role_apply_connection(unsigned link,const Half *parameters,unsigned task)
{
    start_signal(link,UPDATE_REQ,(Half *)parameters,encode_update_request,UPDATING,task,NULL);
}
void send_signal_response(unsigned link,unsigned id,const Half *response)
{
    send_signal(link,UPDATE_RSP,id,response,encode_update_reply);
}
