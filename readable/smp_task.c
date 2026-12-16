/* Fixed-channel SMP transmission, packet decoding and host task dispatch. */
#include "smp.h"

typedef struct { uint16_t cid,length; Byte *data; } ChannelPacket;
typedef struct { Byte kind,status; uint16_t handle; ChannelPacket packet; } Incoming;
typedef struct { Byte kind,event,subevent,pad; uint16_t handle; Byte nonce[8]; uint16_t diversifier; } LeEvent;
typedef struct { Byte kind,event; uint16_t pad,opcode,reserved; const Byte *params; } CommandComplete;
typedef struct { Byte second,task,data[16]; } RandomAssembly;
typedef union {
    Byte kind;
    Incoming incoming;
    LeEvent le;
    CommandComplete complete;
} SmpMessage;

_Static_assert(offsetof(Incoming,packet.data)==8 && offsetof(LeEvent,diversifier)==14 &&
               offsetof(CommandComplete,params)==8 && sizeof(SecurityOps)==12,"SMP host message ABI");
extern Byte security_task,gap_controller_task,gap_roles;
extern SecurityOps smp_central,smp_peripheral;
extern RandomAssembly *smp_random;
extern Byte *reserve_l2cap(unsigned,unsigned);
extern unsigned att_submit(unsigned,ChannelPacket *),register_gap_handler(unsigned,unsigned);
extern void peer_arm_timeout(unsigned),end_security_session(unsigned,unsigned);
extern unsigned peer_capacity(void),peer_for_timer(unsigned);
extern unsigned subscribe_peer_events(void (*)(unsigned,unsigned));
extern void peer_session_changed(unsigned,unsigned),advance_security_session(void);
extern unsigned initiator_packet(Peer *,unsigned,const Byte *),responder_packet(Peer *,unsigned,const Byte *);
extern void initiator_step(Security *),responder_step(Security *);
extern unsigned submit_peer_key(unsigned,const Byte *,unsigned,const Byte *,unsigned);
extern unsigned responder_key(unsigned,const Byte *,unsigned);
extern unsigned encryption_changed(unsigned,unsigned),request_le_random(void);
extern unsigned message_send(unsigned,void *);
extern void *message_alloc(unsigned);

unsigned send_security_packet(unsigned handle,unsigned size,const Byte *input,SmpEncoder encode)
{
    ChannelPacket packet={SMP_CHANNEL,size,reserve_l2cap(size,3)};
    unsigned status=SMP_NO_MEMORY;
    if(packet.data){
        status=encode(input,packet.data);
        if(!status) status=att_submit(handle,&packet);
        if(status) pool_release(packet.data);
    }
    /* The stock task also refreshes the timeout after failed submissions. */
    peer_arm_timeout(handle);
    return status;
}

unsigned fail_pairing(unsigned handle,const Byte *reason)
{
    unsigned status=send_security_packet(handle,2,reason,encode_pair_failure);
    end_security_session(handle,*reason);
    return status;
}

static __attribute__((noinline)) void apply_respond_pairing(Peer *peer,const void *response)
{
    if(!responder_ops || !responder_ops->packet) return;
    PairFeatures features={0};
    copy_bytes(&features,response,8);
    Byte reason=responder_ops->packet(peer,PAIR_REQUEST,(const Byte *)&features);
    if(reason) fail_pairing(peer->handle,&reason);
}
void respond_pairing(Peer *peer,const void *response)
{
    apply_respond_pairing(peer,response);
}

unsigned start_key_encryption(unsigned handle,const Byte *key,unsigned diversifier,const Byte *random,unsigned size)
{
    if(!initiator_ops || !initiator_ops->encrypt) return BAD_ARGUMENT;
    return initiator_ops->encrypt(handle,key,diversifier,random,size);
}

unsigned decode_pair_features(const Byte *packet,PairFeatures *out)
{
    if(!packet || !out) return BAD_ARGUMENT;
    out->io=packet[1];
    out->oob=packet[2];
    out->requirements=packet[3];
    out->key_size=packet[4];
    /* Only the low nibble in each key mask belongs to this decoder. */
    out->distribution=(out->distribution&0xf0f0) | ((packet[5]&15)<<8) | (packet[6]&15);
    Byte min=bond_gap_parameter(19),max=bond_gap_parameter(20);
    if(out->key_size<min || out->key_size>max) return SMP_BAD_KEY_SIZE;
    if(out->io>4 || out->oob>1) return SMP_BAD_FIELDS;
    return 0;
}

static inline unsigned field(const Byte *packet,Byte *out,unsigned size)
{
    if(!packet || !out) return BAD_ARGUMENT;
    copy_bytes(out,packet+1,size);
    return 0;
}

unsigned decode_encryption_info(const Byte *packet,Byte *ltk) { return field(packet,ltk,16); }
unsigned decode_identity_info(const Byte *packet,Byte *irk) { return field(packet,irk,16); }
unsigned decode_pair_confirm(const Byte *packet,Byte *confirm) { return field(packet,confirm,16); }
unsigned decode_pair_random(const Byte *packet,Byte *random) { return field(packet,random,16); }
unsigned decode_signing_info(const Byte *packet,Byte *csrk) { return field(packet,csrk,16); }
unsigned decode_public_key(const Byte *packet,Byte *xy) { return field(packet,xy,64); }
unsigned decode_dhkey_check(const Byte *packet,Byte *check) { return field(packet,check,16); }

unsigned decode_identity_address(const Byte *packet,Byte *identity)
{
    if(!packet || !identity) return BAD_ARGUMENT;
    identity[0]=packet[1];
    copy_bytes(identity+1,packet+2,6);
    return 0;
}

unsigned decode_central_id(const Byte *packet,Byte *id)
{
    if(!packet || !id) return BAD_ARGUMENT;
    id[0]=packet[1];
    id[1]=packet[2];
    copy_bytes(id+2,packet+3,8);
    return 0;
}

unsigned decode_pair_failure(const Byte *packet,Byte *reason)
{
    if(!packet || !reason) return BAD_ARGUMENT;
    if(packet[1]>=16) return SMP_BAD_FIELDS;
    *reason=packet[1];
    return 0;
}

static __attribute__((noinline)) unsigned decode_packet(const Byte *packet,PairFeatures *features)
{
    Byte *out=(Byte *)features;
    switch(packet[0]){
    case PAIR_REQUEST: case PAIR_RESPONSE: return decode_pair_features(packet,features);
    case PAIR_CONFIRM: return decode_pair_confirm(packet,out);
    case PAIR_RANDOM: return decode_pair_random(packet,out);
    case PAIR_FAILED: return decode_pair_failure(packet,out);
    case ENCRYPTION_INFO: return decode_encryption_info(packet,out);
    case CENTRAL_ID: return decode_central_id(packet,out);
    case IDENTITY_INFO: return decode_identity_info(packet,out);
    case IDENTITY_ADDRESS: return decode_identity_address(packet,out);
    case SIGNING_INFO: return decode_signing_info(packet,out);
    case SECURITY_REQUEST: *out=packet[1]; return 0;
    case PUBLIC_KEY: return decode_public_key(packet,out);
    case DHKEY_CHECK: return decode_dhkey_check(packet,out);
    case KEYPRESS: return 0;  /* No argument is copied by this image. */
    default: return BAD_ARGUMENT;
    }
}

void receive_smp(Incoming *message)
{
    const Byte *packet=message->packet.data;
    unsigned opcode=packet[0],handle=message->handle;
    Byte reason=0;
    /* Length and storage are supplied by the channel owner. Unused bytes
     * in the local union are zeroed here rather than copying stack residue. */
    PairFeatures features={0};
    if(opcode<PAIR_REQUEST || opcode>KEYPRESS) reason=7;
    else {
        unsigned status=decode_packet(packet,&features);
        if(status==SMP_BAD_KEY_SIZE) reason=6;
        else if(!status){
            Peer *peer=find_peer(handle);
            if(!peer) reason=8;
            else {
                SecurityOps *ops=peer->role==8 ? initiator_ops:responder_ops;
                reason=ops && ops->packet ? ops->packet(peer,opcode,(const Byte *)&features):7;
            }
        }
        /* Other decode failures are ignored but refresh the timer. */
    }
    if(reason) fail_pairing(handle,&reason);
    else peer_arm_timeout(handle);
}

/* Two controller LE Rand completions supply a single 128-bit task message. */
static __attribute__((noinline)) void accept_random(const Byte *params)
{
    Byte status=params[0];
    if(!status){
        if(!smp_random->second){
            copy_bytes(smp_random->data,params+1,8);
            if(!request_le_random()){
                smp_random->second=1;
                return;
            }
            status=1;
        } else copy_bytes(smp_random->data+8,params+1,8);
        if(!smp_random) return;
    }
    Byte *event=message_alloc(18);
    if(event){
        event[0]=0xc1;
        event[1]=status;
        copy_bytes(event+2,smp_random->data,16);
        message_send(smp_random->task,event);
    }
    pool_release(smp_random);
    smp_random=NULL;
}

unsigned process_smp_message(SmpMessage *message)
{
    if(message->kind==0xa0){
        receive_smp(&message->incoming);
        if(message->incoming.packet.data) pool_release(message->incoming.packet.data);
        return 1;
    }
    if(message->kind!=0x92) return 0;
    const LeEvent *event=&message->le;
    if(event->event==14){
        if(message->complete.opcode!=0x2018 || !smp_random) return 0;
        accept_random(message->complete.params);
        return 1;
    }
    if(event->event!=0x3e) return 0;
    switch(event->subevent){
    case 5:
        if(connection_mode(event->handle)==4 && responder_ops && responder_ops->lookup)
            return responder_ops->lookup(event->handle,event->nonce,event->diversifier);
        return 1;
    case 8: case 0x30:
        return encryption_changed(event->handle,event->nonce[0]);
    default: return 0;
    }
}

unsigned smp_events(unsigned task,unsigned events)
{
    (void)task;
    if(events&MESSAGE){
        SmpMessage *m=take_task_message(security_task);
        if(m){
            if(!process_smp_message(m) && gap_controller_task!=DETACHED)
                message_send(gap_controller_task,m);
            else release_task_message(m);
        }
        return events^MESSAGE;
    }
    if(events&1){
        advance_security_session();
        return events^1;
    }
    if(!events) return 0;
    for(unsigned i=1;i<peer_capacity();i++){
        uint16_t mask=1u<<(i&31);
        if(events&mask){
            unsigned handle=peer_for_timer(mask);
            if(handle!=0xffff) end_security_session(handle,0x17);
            return events^mask;
        }
    }
    return 0;
}

void init_smp(void)
{
    smp_random=NULL;
    initiator_ops=responder_ops=NULL;
    smp_central=(SecurityOps){initiator_packet,initiator_step,{.encrypt=submit_peer_key}};
    smp_peripheral=(SecurityOps){responder_packet,responder_step,{.lookup=responder_key}};
}

static __attribute__((noinline)) unsigned apply_register_central_security(void)
{
    initiator_ops=gap_roles&8 ? &smp_central:NULL;
    return 0;
}
unsigned register_central_security(void)
{
    return apply_register_central_security();
}

static __attribute__((noinline)) unsigned apply_register_peripheral_security(void)
{
    responder_ops=gap_roles&4 ? &smp_peripheral:NULL;
    return 0;
}
unsigned register_peripheral_security(void)
{
    return apply_register_peripheral_security();
}

void start_smp(unsigned task)
{
    init_smp();
    security_task=task;
    register_gap_handler(task,SMP_CHANNEL);
    subscribe_peer_events(peer_session_changed);
}
