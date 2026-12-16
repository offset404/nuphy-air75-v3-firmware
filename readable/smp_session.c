/* BLE Security Manager state machines. The peer table, scheduler and
 * passkey completion path inspect the same phase values. */
#include "smp_internal.h"
#include "bond.h"

extern Byte security_task;
extern const Byte smp_legacy_methods[5][5],smp_secure_methods[5][5];
extern const Address smp_local_address;
extern SecurityOps smp_central;
extern const Byte *gap_identity_key(void),*gap_signing_key(void);
extern void gap_random_bytes(Byte *,unsigned);
extern unsigned next_random_word(void),radio_block_operation(const Byte *,const Byte *,Byte *);
extern void post_passkey_request(unsigned,unsigned),post_pairing_inputs(unsigned,const Byte *,const Byte *);
extern void post_pairing_request(unsigned,unsigned,unsigned,unsigned,unsigned,unsigned,unsigned);
extern void post_security_request(unsigned,unsigned,const Address *,unsigned);
extern void end_security_session(unsigned,unsigned);
extern unsigned smp_disconnect(unsigned,unsigned),smp_key_reply(unsigned,const Byte *),smp_key_unavailable(unsigned);

enum PairPhase {
    LEGACY_READY=0x10, LEGACY_INPUT, LEGACY_CONFIRM_SAVED, LEGACY_OOB, WAIT_RANDOM,
    SESSION_ENCRYPTED=0x21,
    R_ENCRYPTION,R_MASTER,R_IDENTITY,R_ADDRESS,R_SIGNING,
    I_ENCRYPTION,I_MASTER,I_IDENTITY,I_ADDRESS,I_SIGNING,
    DISTRIBUTED=0x2f,
    SECURE_READY=0x50, SECURE_INPUT, SECURE_OOB, MAKE_CONFIRM, WAIT_CONFIRM,
    ROUND_READY, ROUND_CONFIRM, CONFIRM_RECEIVED=0x59, ROUND_RANDOM,
    OOB_INPUT, OOB_RANDOM, WAIT_CHECK=0x5e
};
enum {
    JUST_WORKS=1, ENTER_PIN=2, DISPLAY_PIN=4, BOTH_ENTER=6, OOB_LOCAL=8, OOB_REMOTE=16,
    BONDING=1, AUTHENTICATED=4, SECURE=8, ENC=1, IDENTITY=2, SIGN=4,
    UNSUPPORTED=7, FAILED=8, BAD_CHECK=11, INVALID_AUTH=3
};

static unsigned negotiated(const Security *s)
{
    return s->config->distribution & s->requested->distribution;
}

static Byte pairing_method(const Security *s)
{
    const Pairing *local=s->config;
    const PairFeatures *peer=s->requested;
    if (s->context) {
        if (local->oob || peer->oob)
            return (local->oob ? OOB_LOCAL:0) | (peer->oob ? OOB_REMOTE:0);
    } else if (local->oob && peer->oob) return OOB_LOCAL|OOB_REMOTE;
    if (!((local->requirements|peer->requirements)&AUTHENTICATED)) return JUST_WORKS;
    unsigned initiator=s->initiator ? local->io:peer->io;
    unsigned responder=s->initiator ? peer->io:local->io;
    return s->context ? smp_secure_methods[responder][initiator]
                      : smp_legacy_methods[responder][initiator];
}

static unsigned start_method(Security *s)
{
    const Pairing *config=s->config;
    unsigned mode=s->method;
    unsigned bond=s->requested->requirements&3;
    if ((config->requirements&BONDING) && (s->initiator ? bond==1 : bond!=0))
        s->flags|=BONDING;
    if (s->context) s->flags|=SECURE;
    if (mode!=JUST_WORKS && !(mode&(OOB_LOCAL|OOB_REMOTE))) {
        if (mode==ENTER_PIN) post_passkey_request(s->handle,s->initiator ? 1:2);
        if (mode==DISPLAY_PIN || mode==BOTH_ENTER)
            post_passkey_request(s->handle,s->initiator ? 2:1);
        s->flags|=AUTHENTICATED;
        s->state=s->context ? SECURE_INPUT:LEGACY_INPUT;
        return 0;
    }
    if (mode&OOB_REMOTE) copy_bytes(s->tk,config->data,16);
    else low_fill(s->tk,0,16);
    low_fill(s->key,0,16);
    if (mode!=JUST_WORKS) s->flags|=AUTHENTICATED;
    gap_random_bytes(s->random,16);
    if (s->initiator) {
        if (s->context) {
            if (send_public_key(s)) return FAILED;
        } else {
            legacy_confirm(s,s->tk,s->random,s->confirm);
            if (send_pair_confirm(s)) return FAILED;
        }
    }
    if (mode==JUST_WORKS) {
        s->state=s->context ? SECURE_READY:LEGACY_READY;
        post_passkey_request(s->handle,0);
    } else s->state=s->context ? SECURE_OOB:LEGACY_OOB;
    return 0;
}

static unsigned negotiate_features(Security *s,const PairFeatures *features)
{
    if (s->requested) return FAILED;
    s->requested=pool_reserve(sizeof *features,SMP_OWNER);
    if (!s->requested) return FAILED;
    if (!s->initiator && (features->io>4 || features->oob>1)) return INVALID_AUTH;
    copy_bytes(s->requested,features,sizeof *features);
    if (!s->initiator) {
        s->method=0;
        /* Only the defined four key-distribution bits per role are negotiated. */
        s->config->distribution&=(uint16_t)(features->distribution|0xf0f0);
    }
    if (s->config->requirements & s->requested->requirements & SECURE) {
        if (s->context) return FAILED;
        s->context=pool_reserve(sizeof *s->context,SMP_OWNER);
        if (!s->context) return INVALID_AUTH;
    } else if (!s->initiator && s->context) {
        pool_release(s->context);
        s->context=NULL;
    }
    s->method=pairing_method(s);
    if (!s->initiator) send_pair_response(s);
    return start_method(s);
}

unsigned initiator_accept(Security *s,const PairFeatures *response)
{
    return negotiate_features(s,response);
}

static unsigned passkey_bit(const Security *s)
{
    return 0x80|((s->tk[s->round/8]>>(s->round%8))&1);
}
static void prepare_confirm(Security *s,unsigned value)
{
    Byte confirm[16];
    if (!smp_ecc || !smp_ecc->f4) return;
    if ((Byte)smp_ecc->f4(s->context->local,s->context->remote,s->random,value,confirm)) return;
    copy_bytes(s->confirm,confirm,16);
    send_pair_confirm(s);
    if (s->initiator) s->state=ROUND_CONFIRM;
}
static void report_oob(Security *s)
{
    Byte confirm[16];
    smp_ecc->f4(s->context->local,s->context->local,s->tk,0,confirm);
    post_pairing_inputs(s->handle,s->tk,confirm);
    s->state=OOB_INPUT;
}

/* Key packet order is encryption, central identification, identity,
 * identity address, signing. A Secure Connections link skips the first two. */
static Byte first_key(const Security *s,unsigned base)
{
    unsigned mask=negotiated(s);
    if (base==I_ENCRYPTION) mask>>=8;
    if (!s->context && (mask&ENC)) return base;
    if (mask&IDENTITY) return base+2;
    if (mask&SIGN) return base+4;
    return DISTRIBUTED;
}

static void address_block(Byte *out)
{
    Byte block[16];
    low_fill(block,0,sizeof block);
    copy_bytes(block,smp_local_address.octet,sizeof smp_local_address);
    radio_block_operation(block,block,out);
}

static void distribute_encryption(Security *s)
{
    if (!s->local) {
        s->local=pool_reserve(sizeof *s->local,SMP_OWNER);
        if (s->local && s->initiator) low_fill(s->local,0,sizeof *s->local);
    }
    if (!s->local) return;
    Encryption *local=s->local;
    if (!s->initiator || !local->size) local->size=pairing_key_size(s);
    low_fill(local->key,0,16);
    if (local->size && local->size<=16) {
        if (!s->initiator && bonds.peripheral.state) address_block(local->key);
        else gap_random_bytes(local->key,local->size);
    }
    local->diversifier=next_random_word();
    gap_random_bytes(local->random,8);
    send_encryption_info(s->handle,local->key);
}

static void distribute_keys(Security *s,unsigned base)
{
    if (s->state==SESSION_ENCRYPTED) s->state=first_key(s,base);
    unsigned next=DISTRIBUTED;
    unsigned shift=base==I_ENCRYPTION ? 8:0;
    switch (s->state-base) {
    case 0:
        distribute_encryption(s);
        next=base+1;
        break;
    case 1:
        if (s->local) send_master_identity(s->handle,s->local->diversifier,s->local->random);
        if ((negotiated(s)>>shift)&IDENTITY) next=base+2;
        else if ((negotiated(s)>>shift)&SIGN) next=base+4;
        break;
    case 2:
        send_identity_key(s->handle,gap_identity_key());
        next=base+3;
        break;
    case 3: {
        unsigned type=current_gap_address_type();
        unsigned random=shift ? type==1:type!=0;
        send_identity_address(s->handle,random,current_gap_address(!random)->octet);
        if ((negotiated(s)>>shift)&SIGN) next=base+4;
        break;
    }
    case 4:
        send_signing_key(s->handle,gap_signing_key());
        break;
    }
    if (next==DISTRIBUTED) {
        s->state=shift ? DISTRIBUTED:first_key(s,I_ENCRYPTION);
        return;
    }
    s->state=next;
    Peer *p=find_peer(s->handle);
    unsigned delay=16;
    if (p) delay=p->interval+(shift ? p->interval/2:0);
    post_delayed_bits(security_task,1,delay*2);
}
void initiator_step(Security *s)
{
    if (!s->initiator) return;
    if (s->state==ROUND_READY) {
        unsigned value=passkey_bit(s);
        gap_random_bytes(s->random,16);
        prepare_confirm(s,value);
        return;
    }
    distribute_keys(s,I_ENCRYPTION);
}
void responder_step(Security *s)
{
    if (s->state==MAKE_CONFIRM) {
        s->state=CONFIRM_RECEIVED;
        prepare_confirm(s,0);
    } else if (s->state==ROUND_READY) {
        s->state=ROUND_RANDOM;
        unsigned value=passkey_bit(s);
        gap_random_bytes(s->random,16);
        prepare_confirm(s,value);
    } else distribute_keys(s,R_ENCRYPTION);
}
void initiator_distribute(Peer *p)
{
    Security *s=p->security;
    if (negotiated(s)&0x700) {
        s->state=SESSION_ENCRYPTED;
        initiator_step(s);
        if (s->state!=DISTRIBUTED) return;
    } else s->state=DISTRIBUTED;
    end_security_session(p->handle,0);
}

static int match_material(const Encryption *key,unsigned diversifier,const Byte *random)
{
    return key && key->diversifier==diversifier && equal_bytes(random,key->random,8);
}
unsigned responder_key(unsigned handle,const Byte *random,unsigned diversifier)
{
    Peer *peer=find_peer(handle);
    Security *s=peer->security;
    Byte material[16];
    low_fill(material,0,sizeof material);
    if (s && s->handle==handle) {
        if (s->state==SESSION_ENCRYPTED) {
            if (!s->context) {
                if (!smp_s1(s->tk,s->random,s->peer_random,material)) {
                    smp_key_reply(handle,material);
                    return 1;
                }
            } else if (s->local) {
                smp_key_reply(handle,s->local->key);
                return 1;
            }
        } else if (match_material(s->local,diversifier,random)) {
            smp_key_reply(handle,s->local->key);
            return 1;
        }
    }
    peer=find_peer(handle);
    if (!peer) return 1;
    if (match_material(peer->bond,diversifier,random)) {
        if (!bond_settings.refresh || peer->bond->marker==1) {
            smp_disconnect(handle,15);
            if (pool_error) pool_error(7,2);
            return 0;
        }
        smp_key_reply(handle,peer->bond->key);
    } else if ((bonds.deferred_flags&1) && peer->address_type==bonds.deferred[0] &&
               equal_bytes(peer->address.octet,bonds.deferred+1,6)==1) {
        if (pool_error) pool_error(7,4);
        smp_disconnect(handle,15);
    } else if (bonds.peripheral.state && !(bonds.deferred_flags&2)) {
        if (pool_error) pool_error(7,3);
        address_block(material);
        smp_key_reply(handle,material);
    } else {
        if (pool_error) pool_error(7,bonds.peripheral.state ? 5:1);
        smp_key_unavailable(handle);
    }
    return 1;
}

static unsigned receive_material(Peer *peer,unsigned opcode,const Byte *value)
{
    Security *s=peer->security;
    unsigned base=s->initiator ? R_ENCRYPTION:I_ENCRYPTION;
    unsigned shift=s->initiator ? 0:8;
    if (s->state!=base+opcode-ENCRYPTION_INFO && !(s->initiator && opcode==SIGNING_INFO))
        return UNSUPPORTED;
    switch (opcode) {
    case ENCRYPTION_INFO:
        if (!s->remote) s->remote=pool_reserve(sizeof *s->remote,SMP_OWNER);
        if (!s->remote) return UNSUPPORTED;
        copy_bytes(s->remote->key,value,16);
        s->remote->size=pairing_key_size(s);
        s->state=base+1;
        return 0;
    case CENTRAL_ID:
        s->remote->diversifier=value[0]|value[1]<<8;
        copy_bytes(s->remote->random,value+2,8);
        if ((negotiated(s)>>shift)&IDENTITY) {
            s->state=base+2;
            return 0;
        }
        break;
    case IDENTITY_INFO:
        if (!s->identity)
            s->identity=pool_reserve(sizeof *s->identity,s->initiator ? 1:SMP_OWNER);
        if (!s->identity) return s->initiator ? 0:UNSUPPORTED;
        /* The two roles store the type at different points in the exchange. */
        if (s->initiator) s->identity->type=value[0];
        copy_bytes(s->identity->key,value,16);
        s->state=base+3;
        return 0;
    case IDENTITY_ADDRESS:
        if (!s->initiator) s->identity->type=value[0];
        copy_bytes(s->identity->address.octet,value+1,6);
        break;
    case SIGNING_INFO:
        if (!s->signing) s->signing=pool_reserve(sizeof *s->signing,SMP_OWNER);
        if (!s->signing) return FAILED;
        copy_bytes(s->signing->key,value,16);
        s->signing->counter=UINT32_MAX;
        break;
    }
    if (opcode!=SIGNING_INFO && ((negotiated(s)>>shift)&SIGN)) s->state=base+4;
    else if (s->initiator) initiator_distribute(peer);
    else end_security_session(peer->handle,0);
    return 0;
}

static unsigned encrypt_link(Security *s,const Byte *key)
{
    unsigned length=pairing_key_size(s);
    return smp_central.encrypt(s->handle,key,0,NULL,length) ? FAILED:0;
}
static unsigned initiator_random(Security *s,const Byte *value)
{
    Byte confirm[16],short_key[16];
    copy_bytes(s->peer_random,value,16);
    if (!s->context) {
        legacy_confirm(s,s->tk,s->peer_random,confirm);
        if (!equal_bytes(confirm,s->peer_confirm,16)) return PAIR_RANDOM;
        unsigned status=smp_s1(s->tk,s->peer_random,s->random,short_key);
        status=status ? FAILED:encrypt_link(s,short_key);
        s->state=R_ENCRYPTION;
        return status;
    }
    switch (s->state) {
    case ROUND_RANDOM:
        if (!smp_ecc || !smp_ecc->f4) return FAILED;
        if ((Byte)smp_ecc->f4(s->context->remote,s->context->local,s->peer_random,
                               passkey_bit(s),confirm)) return FAILED;
        (void)equal_bytes(s->peer_confirm,confirm,16);
        if (++s->round<20) {
            post_task_bits(security_task,1);
            s->state=ROUND_READY;
            return 0;
        }
        /* fall through */
    case CONFIRM_RECEIVED:
    case OOB_RANDOM:
        send_dhkey_check(s);
        s->state=WAIT_CHECK;
    }
    return 0;
}

unsigned initiator_packet(Peer *peer,unsigned opcode,const Byte *value)
{
    Security *s=peer->security;
    if (!s) {
        if (opcode==SECURITY_REQUEST)
            post_security_request(peer->task,peer->handle,&peer->address,*value);
        return 0;
    }
    if (s->handle!=peer->handle) return FAILED;
    if (!s->initiator) return UNSUPPORTED;
    switch ((Byte)opcode) {
    case PAIR_RESPONSE:
        return initiator_accept(s,(const PairFeatures *)value);
    case PAIR_CONFIRM: {
        copy_bytes(s->peer_confirm,value,16);
        unsigned status=send_pair_random(s);
        if (s->state==WAIT_CONFIRM) s->state=CONFIRM_RECEIVED;
        else if (s->state==ROUND_CONFIRM) s->state=ROUND_RANDOM;
        else s->state=WAIT_RANDOM;
        return status ? FAILED:0;
    }
    case PAIR_RANDOM:
        return initiator_random(s,value);
    case PAIR_FAILED:
        end_security_session(peer->handle,*value);
        return 0;
    case SECURITY_REQUEST:
        return 0;
    case ENCRYPTION_INFO: case CENTRAL_ID: case IDENTITY_INFO:
    case IDENTITY_ADDRESS: case SIGNING_INFO:
        return receive_material(peer,opcode,value);
    case PUBLIC_KEY:
        copy_bytes(s->context->remote,value,64);
        derive_dhkey(s);
        if (s->state==SECURE_READY) s->state=WAIT_CONFIRM;
        else if (s->state==SECURE_INPUT) {
            post_task_bits(security_task,1);
            s->state=ROUND_READY;
        } else if (s->state==SECURE_OOB) {
            if (!smp_ecc || !smp_ecc->f4) return FAILED;
            report_oob(s);
        }
        return 0;
    case DHKEY_CHECK: {
        if (s->state!=WAIT_CHECK) return UNSUPPORTED;
        if (!equal_bytes(value,s->context->check,16)) return BAD_CHECK;
        copy_bytes(s->context->check,value,16);
        unsigned status=encrypt_link(s,s->local->key);
        s->state=SESSION_ENCRYPTED;
        return status;
    }
    default: return UNSUPPORTED;
    }
}

static unsigned responder_random(Security *s,const Byte *value)
{
    Byte confirm[16];
    copy_bytes(s->peer_random,value,16);
    if (!s->context) {
        legacy_confirm(s,s->tk,s->peer_random,confirm);
        if (equal_bytes(confirm,s->peer_confirm,16)!=1) return PAIR_RANDOM;
        if (send_pair_random(s)) return FAILED;
        s->state=SESSION_ENCRYPTED;
        return 0;
    }
    switch (s->state) {
    case CONFIRM_RECEIVED:
        send_pair_random(s);
        s->state=WAIT_CHECK;
        break;
    case ROUND_RANDOM: {
        if (!smp_ecc || !smp_ecc->f4) return UNSUPPORTED;
        smp_ecc->f4(s->context->remote,s->context->local,s->peer_random,passkey_bit(s),confirm);
        unsigned match=equal_bytes(s->peer_confirm,confirm,16);
        send_pair_random(s);
        s->state=++s->round<20 ? ROUND_CONFIRM:WAIT_CHECK;
        return match ? 0:PAIR_RANDOM;
    }
    case OOB_RANDOM:
        if (!smp_ecc || !smp_ecc->f4) return UNSUPPORTED;
        report_oob(s);
    }
    return 0;
}

unsigned responder_packet(Peer *peer,unsigned opcode,const Byte *value)
{
    Security *s=peer->security;
    if (!s) {
        if (opcode==PAIR_REQUEST) {
            const PairFeatures *f=(const PairFeatures *)value;
            post_pairing_request(0,peer->handle,f->io,f->oob,f->requirements,f->key_size,
                                 f->distribution|(unsigned)f->reserved<<16);
        }
        return 0;
    }
    if (s->handle!=peer->handle) return FAILED;
    if (s->initiator) return UNSUPPORTED;
    switch ((Byte)opcode) {
    case PAIR_REQUEST:
        return negotiate_features(s,(const PairFeatures *)value);
    case PAIR_CONFIRM:
        copy_bytes(s->peer_confirm,value,16);
        if (s->state==ROUND_CONFIRM) {
            post_task_bits(security_task,1);
            s->state=ROUND_READY;
        } else if (s->state==LEGACY_INPUT) s->state=LEGACY_CONFIRM_SAVED;
        else {
            legacy_confirm(s,s->tk,s->random,s->confirm);
            unsigned status=send_pair_confirm(s);
            s->state=WAIT_RANDOM;
            return status ? FAILED:0;
        }
        return 0;
    case PAIR_RANDOM:
        return responder_random(s,value);
    case PAIR_FAILED:
        end_security_session(peer->handle,*value);
        return 0;
    case ENCRYPTION_INFO: case CENTRAL_ID: case IDENTITY_INFO:
    case IDENTITY_ADDRESS: case SIGNING_INFO:
        return receive_material(peer,opcode,value);
    case PUBLIC_KEY: {
        if (s->state<SECURE_READY || !s->context) return FAILED;
        copy_bytes(s->context->remote,value,64);
        unsigned status=send_public_key(s);
        derive_dhkey(s);
        if (s->state==SECURE_READY) {
            post_delayed_bits(security_task,1,peer->interval*2);
            s->state=MAKE_CONFIRM;
        } else if (s->state==SECURE_INPUT) s->state=ROUND_CONFIRM;
        else if (s->state==SECURE_OOB) s->state=OOB_RANDOM;
        return status;
    }
    case DHKEY_CHECK: {
        if (s->state!=WAIT_CHECK) return FAILED;
        copy_bytes(s->context->check,value,16);
        unsigned status=send_dhkey_check(s);
        s->state=SESSION_ENCRYPTED;
        return status;
    }
    default: return UNSUPPORTED;
    }
}
