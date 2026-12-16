/* GAP pairing setup and host transformations for address privacy and ATT
 * signatures. Byte order is converted at the boundary to the SMP primitives. */
#include "smp.h"

extern unsigned smp_c1(const Byte *,const Byte *,const Byte *,const Byte *,unsigned,const Byte *,
                       unsigned,const Byte *,Byte *);
extern unsigned smp_ah(const Byte *,const Byte *,Byte *);
extern unsigned smp_cmac(const Byte *,const Byte *,unsigned,Byte *,unsigned);
extern void gap_random_bytes(Byte *,unsigned),reverse_sequence(void *,const void *,unsigned);
extern int equal_bytes(const void *,const void *,unsigned);
extern unsigned current_gap_address_type(void),gap_signing_counter(void);
extern const Address *current_gap_address(unsigned);
extern const Byte *gap_signing_key(void);
extern void advance_sign_counter(void),post_sign_counter(unsigned,unsigned);

enum { WAIT_PASSKEY=0x11, WAIT_CONFIRM=0x12, WAIT_PUBLIC_KEY=0x51 };

static __attribute__((noinline)) void apply_get_pair_features(const Security *session,PairFeatures *out)
{
    if(!session || !session->config){
        if(out) low_fill(out,0,16);
        return;
    }
    const Pairing *p=session->config;
    out->io=p->io;
    out->oob=p->oob;
    out->requirements=p->requirements;
    out->key_size=p->key_size;
    /* The stack carries both reserved bytes through its 32-bit copy. */
    copy_bytes(&out->distribution,&p->distribution,4);
}
void get_pair_features(const Security *session,PairFeatures *out)
{
    apply_get_pair_features(session,out);
}

static __attribute__((noinline)) unsigned apply_derive_dhkey(Security *session)
{
    if(!smp_ecc || !smp_ecc->derive) return 1;
    SecContext *sc=session->context;
    return (Byte)smp_ecc->derive(sc->remote,sc->remote+32,sc->private_key,sc->shared);
}
unsigned derive_dhkey(Security *session)
{
    return apply_derive_dhkey(session);
}

void legacy_confirm(Security *session,const Byte *tk,const Byte *random,Byte *confirm)
{
    if(!session) return;
    Peer *peer=find_peer(session->handle);
    if(!peer) return;
    PairFeatures local;
    get_pair_features(session,&local);
    Byte request[7],response[7];
    unsigned own_type=current_gap_address_type();
    unsigned other_type=peer->address_type;
    const Byte *own=current_gap_address(0)->octet;
    const Byte *other=peer->address.octet;
    unsigned first=session->initiator;
    const Byte *remote=(const Byte *)session->requested;
    encode_pair_request(first ? (const Byte *)&local:remote,request);
    encode_pair_response(first ? remote:(const Byte *)&local,response);
    smp_c1(tk,random,response,request,first ? own_type:other_type,first ? own:other,
           first ? other_type:own_type,first ? other:own,confirm);
}

unsigned pairing_key_size(const Security *session)
{
    if(!session || !session->requested || !session->config) return 16;
    unsigned offered=session->requested->key_size;
    /* Stock selects the local limit only when the peer offers 16 or more. */
    return offered<16 ? offered:session->config->key_size;
}

unsigned submit_pairing_key(const Byte *key,unsigned handle)
{
    Peer *peer=find_peer(handle);
    if(!peer) return BAD_ARGUMENT;
    Security *session=peer->security;
    if(!session) return 0x12;
    if(session->method!=2 && session->method!=4 && session->method!=6) return 0xfe;
    if(session->handle!=handle) return BAD_ARGUMENT;
    copy_bytes(session->tk,key,16);
    copy_bytes(session->key,key,16);
    if(session->state==WAIT_PASSKEY || session->state==WAIT_CONFIRM){
        gap_random_bytes(session->random,16);
        legacy_confirm(session,session->tk,session->random,session->confirm);
        if(session->initiator || session->state==WAIT_CONFIRM) return send_pair_confirm(session);
        session->state=WAIT_CONFIRM;
    } else if(session->state==WAIT_PUBLIC_KEY && session->initiator)
        return send_public_key(session);
    return 0;
}

unsigned pair_link(unsigned initiator,unsigned task,unsigned handle,Pairing *cfg)
{
    Peer *peer=find_peer(handle);
    if(!peer) return BAD_ARGUMENT;
    if(peer->security) return 0x11;
    Byte min=bond_gap_parameter(19),max=bond_gap_parameter(20);
    if(!cfg || cfg->key_size<min || cfg->key_size>max) return BAD_ARGUMENT;
    Security *s=pool_reserve(sizeof(*s),SMP_OWNER);
    peer->security=s;
    if(!s) return SMP_NO_MEMORY;
    low_fill(s,0,sizeof(*s));
    s->initiator=initiator;
    s->task=task;
    s->handle=handle;
    s->config=cfg;
    if(!initiator) return 0;
    unsigned status=send_pair_request(s);
    if(status) release_security_state(peer);
    return status;
}

static __attribute__((noinline)) unsigned apply_make_private_address(Byte *identity,Address *address)
{
    if(!identity || !address) return BAD_ARGUMENT;
    Byte random[3];
    gap_random_bytes(random,3);
    random[2]=(random[2]&0x3f)|0x40;
    unsigned status=smp_ah(identity,random,address->octet);
    if(!status) copy_bytes(address->octet+3,random,3);
    return status;
}
unsigned make_private_address(Byte *identity,Address *address)
{
    return apply_make_private_address(identity,address);
}

unsigned match_private_address(const Byte *identity,const Address *address)
{
    if(!identity || !address) return BAD_ARGUMENT;
    Byte random[3],hash[3];
    copy_bytes(random,address->octet+3,3);
    random[2]=(random[2]&0x3f)|0x40;
    unsigned status=smp_ah(identity,random,hash);
    if(status) return status;
    return equal_bytes(hash,address->octet,3)!=1;
}

static inline void write_counter(Byte *p,unsigned counter)
{
    for(unsigned i=0;i<4;i++) p[i]=counter>>(8*i);
}

static inline unsigned read_counter(const Byte *p)
{
    return p[0] | (unsigned)p[1]<<8 | (unsigned)p[2]<<16 | (unsigned)p[3]<<24;
}

/* Wire format is counter (LE) followed by the eight transmitted CMAC bytes.
 * The controller routine consumes the byte-reversed concatenation. */
unsigned att_sign(const Byte *data,unsigned length,Byte *signature)
{
    if(!data || !signature) return BAD_ARGUMENT;
    uint16_t size=length+4;
    Byte *input=pool_reserve(size,SMP_OWNER);
    if(!input) return SMP_NO_MEMORY;
    unsigned counter=gap_signing_counter();
    Byte key[16],tag[8];
    reverse_sequence(input+4,data,length);
    input[0]=counter>>24;
    input[1]=counter>>16;
    input[2]=counter>>8;
    input[3]=counter;
    reverse_sequence(key,gap_signing_key(),16);
    unsigned status=smp_cmac(key,input,size,tag,8);
    if(!status){
        write_counter(signature,counter);
        reverse_sequence(signature+4,tag,8);
        advance_sign_counter();
    }
    pool_release(input);
    return status;
}

unsigned att_check_signature(unsigned handle,unsigned authenticated,const Byte *data,unsigned length,const Byte *signature)
{
    if(!data || !signature) return BAD_ARGUMENT;
    Peer *peer=find_peer(handle);
    if(!peer) return 20;
    Byte *key=pool_reserve(16,SMP_OWNER);
    if(!key) return SMP_NO_MEMORY;
    unsigned counter=read_counter(signature);
    unsigned result=BAD_ARGUMENT;
    if(peer->signing.counter==UINT32_MAX || counter>peer->signing.counter){
        result=1;
        if(!authenticated || (peer->flags&2)){
            Byte tag[8]={0},wire[8];
            uint16_t size=length+4;
            Byte *input=pool_reserve(size,SMP_OWNER);
            result=SMP_NO_MEMORY;
            if(input){
                reverse_sequence(input+4,data,length);
                reverse_sequence(input,signature,4);
                reverse_sequence(key,peer->signing.key,16);
                result=smp_cmac(key,input,size,tag,8);
                if(!result){
                    reverse_sequence(wire,tag,8);
                    if(equal_bytes(wire,signature+4,8)==1) post_sign_counter(handle,counter);
                    else result=1;
                }
                pool_release(input);
            }
        }
    }
    pool_release(key);
    return result;
}
