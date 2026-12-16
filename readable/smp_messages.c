/* SMP message encoders. The host stores the initiator distribution nibble
 * in the high byte of distribution, the responder nibble in the low byte. */
#include "smp_internal.h"

unsigned encode_pair_features(unsigned method,const Byte *input,Byte *out)
{
    if (!input || !out) return 2;
    out[0]=method;
    out[1]=input[0];
    out[2]=input[1];
    out[3]=input[2];
    out[4]=input[3];
    out[5]=input[5]&15;
    out[6]=input[4]&15;
    return 0;
}
unsigned encode_pair_request(const Byte *v,Byte *out)
{
    return encode_pair_features(PAIR_REQUEST,v,out);
}
unsigned encode_pair_response(const Byte *v,Byte *out)
{
    return encode_pair_features(PAIR_RESPONSE,v,out);
}

static inline unsigned encode_octets(unsigned method,const Byte *value,Byte *out,unsigned n)
{
    if (!value || !out) return 2;
    out[0]=method;
    copy_bytes(out+1,value,n);
    return 0;
}
unsigned encode_pair_confirm(const Byte *v,Byte *out)
{
    return encode_octets(PAIR_CONFIRM,v,out,16);
}
unsigned encode_pair_random(const Byte *v,Byte *out)
{
    return encode_octets(PAIR_RANDOM,v,out,16);
}
unsigned encode_encryption_info(const Byte *v,Byte *out)
{
    return encode_octets(ENCRYPTION_INFO,v,out,16);
}
unsigned encode_master_identity(const Byte *v,Byte *out)
{
    if (!v || !out) return 2;
    out[0]=CENTRAL_ID;
    out[1]=v[0];
    out[2]=v[1];
    copy_bytes(out+3,v+2,8);
    return 0;
}
unsigned encode_identity_key(const Byte *v,Byte *out)
{
    return encode_octets(IDENTITY_INFO,v,out,16);
}
unsigned encode_identity_address(const Byte *v,Byte *out)
{
    if (!v || !out) return 2;
    out[0]=IDENTITY_ADDRESS;
    out[1]=v[0];
    copy_bytes(out+2,v+1,6);
    return 0;
}
unsigned encode_signing_key(const Byte *v,Byte *out)
{
    return encode_octets(SIGNING_INFO,v,out,16);
}
unsigned encode_public_key(const Byte *v,Byte *out)
{
    return encode_octets(PUBLIC_KEY,v,out,64);
}
unsigned encode_dhkey_check(const Byte *v,Byte *out)
{
    return encode_octets(DHKEY_CHECK,v,out,16);
}
unsigned encode_pair_failure(const Byte *v,Byte *out)
{
    if (!v || !out) return 2;
    out[0]=PAIR_FAILED;
    out[1]=*v;
    return 0;
}
unsigned encode_security_request(const Byte *v,Byte *out)
{
    if (!v || !out) return 2;
    out[0]=SECURITY_REQUEST;
    out[1]=*v;
    return 0;
}

unsigned send_pair_request(Security *s)
{
    if (!s) return 1;
    PairFeatures request;
    get_pair_features(s,&request);
    return send_security_packet(s->handle,7,(const Byte *)&request,encode_pair_request);
}
unsigned send_pair_response(Security *s)
{
    if (!s) return 1;
    PairFeatures response;
    get_pair_features(s,&response);
    return send_security_packet(s->handle,7,(const Byte *)&response,encode_pair_response);
}
unsigned send_pair_confirm(Security *s)
{
    Byte confirm[16];
    copy_bytes(confirm,s->confirm,16);
    return send_security_packet(s->handle,17,confirm,encode_pair_confirm);
}
unsigned send_pair_random(Security *s)
{
    Byte random[16];
    copy_bytes(random,s->random,16);
    return send_security_packet(s->handle,17,random,encode_pair_random);
}

static __attribute__((noinline)) unsigned apply_send_public_key(Security *s)
{
    if (!smp_ecc) return 0xfe;
    if (!smp_ecc->generate) return 0xfe;
    smp_ecc->generate(s->context->local,s->context->private_key);
    Byte public_key[64];
    copy_bytes(public_key,s->context->local,sizeof public_key);
    return send_security_packet(s->handle,65,public_key,encode_public_key);
}
unsigned send_public_key(Security *s)
{
    return apply_send_public_key(s);
}

unsigned send_dhkey_check(Security *s)
{
    Peer *peer=find_peer(s->handle);
    if (!s->local) s->local=pool_reserve(sizeof *s->local,SMP_OWNER);
    if (!s->local) return SMP_NO_MEMORY;
    low_fill(s->local,0,sizeof *s->local);
    s->local->size=pairing_key_size(s);
    if (s->initiator && (!smp_ecc || !smp_ecc->f5)) return 0xfe;
    Byte mac[16],expected[16],check[16];
    unsigned kind=current_gap_address_type()!=0;
    const Byte *address=current_gap_address(0)->octet;
    unsigned remote_type=peer->address_type!=0;
    const Byte *remote=peer->address.octet;
    /* f5 always orders its inputs by role. f6 orders them by sender. */
    if (s->initiator)
        smp_ecc->f5(s->context->shared,s->random,s->peer_random,kind,address,
                    remote_type,remote,mac,s->local->key);
    else
        smp_ecc->f5(s->context->shared,s->peer_random,s->random,remote_type,remote,
                    kind,address,mac,s->local->key);
    Byte peer_io[]={s->requested->io,s->requested->oob,s->requested->requirements};
    if (s->initiator && (!smp_ecc || !smp_ecc->f6)) return 0xfe;
    kind=current_gap_address_type()!=0;
    address=current_gap_address(0)->octet;
    smp_ecc->f6(mac,s->peer_random,s->random,s->tk,peer_io,peer->address_type!=0,remote,
                kind,address,s->initiator ? s->context->check:expected);
    if (!s->initiator && !equal_bytes(expected,s->context->check,16)) return 11;
    Byte local_io[]={s->config->io,s->config->oob,s->config->requirements};
    kind=current_gap_address_type()!=0;
    address=current_gap_address(0)->octet;
    smp_ecc->f6(mac,s->random,s->peer_random,s->key,local_io,kind,address,
                peer->address_type!=0,remote,check);
    return send_security_packet(s->handle,17,check,encode_dhkey_check);
}

unsigned send_encryption_info(unsigned handle,const Byte *key)
{
    return send_security_packet(handle,17,key,encode_encryption_info);
}
unsigned send_identity_address(unsigned handle,unsigned type,const Byte *address)
{
    Byte value[7];
    value[0]=type;
    copy_bytes(value+1,address,6);
    return send_security_packet(handle,8,value,encode_identity_address);
}
unsigned send_identity_key(unsigned handle,const Byte *key)
{
    return send_security_packet(handle,17,key,encode_identity_key);
}
unsigned send_master_identity(unsigned handle,unsigned diversifier,const Byte *random)
{
    Byte value[10];
    value[0]=diversifier;
    value[1]=diversifier>>8;
    copy_bytes(value+2,random,8);
    return send_security_packet(handle,11,value,encode_master_identity);
}
unsigned send_signing_key(unsigned handle,const Byte *key)
{
    return send_security_packet(handle,17,key,encode_signing_key);
}
