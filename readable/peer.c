/* GAP peer lifecycle, listener delivery and session ownership. */
#include "security.h"

enum { FREE=0xffff, PERIPHERAL=4, LISTENERS=12, INVALID=2,
       BUSY=0x11, NO_MEMORY=0x13, NO_SLOT=0x15 };
typedef void (*PeerListener)(unsigned handle,unsigned change);
extern PeerListener peer_listeners[LISTENERS];
extern Byte role_link_capacity,security_task;
extern void *pool_reserve(unsigned,unsigned),pool_release(void *);
extern void low_fill(void *,unsigned,unsigned),copy_bytes(void *,const void *,unsigned);
extern int equal_bytes(const void *,const void *,unsigned);
extern unsigned bond_lookup(unsigned,const Byte *,Byte *);
extern uint16_t gap_parameters[68];
extern unsigned post_task_bits(unsigned,unsigned),clear_task_bits(unsigned,unsigned);
extern unsigned post_delayed_bits(unsigned,unsigned,unsigned);
extern unsigned host_start_encryption(unsigned,const Byte *,const Byte *,const Byte *);
extern void *message_alloc(unsigned);
extern unsigned message_send(unsigned,void *);

void notify_peer_listeners(unsigned handle,unsigned change)
{
    for (unsigned i=0;i<LISTENERS;i++)
        if (peer_listeners[i]) peer_listeners[i](handle,change);
}

void init_peer_table(void)
{
    max_subscriptions=role_link_capacity&3;
    max_peers=max_subscriptions+(role_link_capacity>>2);
    if (!max_peers) return;
    peers=pool_reserve(max_peers*sizeof *peers,0x9001);
    low_fill(peers,0,max_peers*sizeof *peers);
    for (unsigned i=0;i<max_peers;i++) peers[i].handle=FREE;
    for (unsigned i=0;i<LISTENERS;i++) peer_listeners[i]=NULL;
}

static __attribute__((noinline)) unsigned apply_bond_link_for_address(const Byte *address)
{
    Byte resolved[6]={0};
    for (unsigned i=0;i<max_peers;i++) {
        const Peer *p=peers+i;
        if (p->handle==FREE) continue;
        bond_lookup(p->address_type,p->address.octet,resolved);
        if (equal_bytes(resolved,address,6)==1) return 1;
    }
    return 0;
}
unsigned bond_link_for_address(const Byte *address)
{
    return apply_bond_link_for_address(address);
}
Peer *peer_for_task(unsigned task)
{
    for (unsigned i=0;i<max_peers;i++) {
        Peer *p=peers+i;
        if (p->handle!=FREE && p->task==task) return p;
    }
    return NULL;
}
unsigned peer_mtu(unsigned handle)
{
    Peer *p=find_peer(handle);
    return p?p->mtu:0;
}
unsigned active_peer_count(void)
{
    unsigned n=0;
    for (unsigned i=0;i<max_peers;i++) if (peers[i].flags) n++;
    return n;
}
unsigned peer_capacity(void) { return max_peers; }
unsigned subscribe_peer_events(PeerListener callback)
{
    for (unsigned i=0;i<LISTENERS;i++)
        if (!peer_listeners[i]) {
            peer_listeners[i]=callback;
            return 0;
        }
    return NO_MEMORY;
}
unsigned retire_peer(unsigned handle)
{
    Peer *p=find_peer(handle);
    if (!p) return INVALID;
    notify_peer_listeners(p->handle,1);
    if (p->bond) pool_release(p->bond);
    low_fill(p,0,sizeof *p);
    p->handle=FREE;
    return 0;
}
unsigned connection_mode(unsigned handle)
{
    Peer *p=find_peer(handle);
    return p?p->role:0;
}
unsigned update_peer_mtu(unsigned handle,unsigned mtu)
{
    Peer *p=find_peer(handle);
    if (!p || p->mtu==mtu) return 1;
    p->mtu=mtu;
    return 0;
}
unsigned role_link_count(void)
{
    unsigned n=0;
    for (unsigned i=0;i<max_peers;i++)
        if (peers[i].handle!=FREE && peers[i].role==PERIPHERAL) n++;
    return n;
}

unsigned available_peer_timer(void)
{
    unsigned used=0;
    for (unsigned i=0;i<max_peers;i++) if (peers[i].flags) used|=peers[i].timer;
    unsigned index=1;
    while (index<max_peers && (used&(1u<<(index&31)))) index++;
    return (uint16_t)(1u<<(index&31));
}
unsigned create_gap_peer(unsigned task,unsigned handle,unsigned flags,unsigned type,
                         const Address *address,unsigned role,unsigned interval,unsigned latency,
                         unsigned timeout,unsigned mtu)
{
    if (find_peer(handle)) return BUSY;
    Peer *p=find_peer(FREE);
    if (!p) return NO_SLOT;
    p->address_type=type;
    copy_bytes(&p->address,address,6);
    p->handle=handle;
    p->flags=flags;
    p->task=task;
    p->role=role;
    p->interval=interval;
    p->latency=latency;
    p->timeout=timeout;
    p->mtu=mtu;
    p->bond=NULL;
    p->timer=available_peer_timer();
    p->security=NULL;
    p->auth=NULL;
    notify_peer_listeners(handle,0);
    return 0;
}
unsigned peer_for_timer(unsigned mask)
{
    for (unsigned i=0;i<max_peers;i++)
        if (peers[i].timer==mask) return peers[i].handle;
    return FREE;
}

Peer *next_security_peer(void)
{
    for (unsigned i=0;i<max_peers;i++) {
        Peer *p=peers+i;
        Security *s=p->security;
        if (p->handle==FREE || !s) continue;
        if (s->state==0x53 || s->state==0x55) return p;
        if (s->initiator ? (s->state>=0x27 && s->state<=0x2b) :
                           (s->state>=0x21 && s->state<=0x26)) return p;
    }
    return NULL;
}
Peer *pending_security_peer(void)
{
    for (unsigned i=0;i<max_peers;i++) {
        Peer *p=peers+i;
        if (p->handle!=FREE && p->security &&
            p->security->state>=0x22 && p->security->state<=0x2b) return p;
    }
    return NULL;
}
unsigned bond_gap_parameter(unsigned index)
{
    return index<67 ? gap_parameters[index] : FREE;
}
void peer_arm_timeout(unsigned handle)
{
    unsigned delay=bond_gap_parameter(18);
    if (!delay) return;
    Peer *p=find_peer(handle);
    if (p) post_delayed_bits(security_task,p->timer,delay);
}
static __attribute__((noinline)) unsigned apply_submit_peer_key(unsigned handle,const Byte *key,unsigned diversifier,
                         const Byte *nonce,unsigned length)
{
    Byte *padded=pool_reserve(16,0x53);
    if (!padded) return NO_MEMORY;
    unsigned result=INVALID;
    if (key && length<=16) {
        Byte random[8];
        uint16_t value=diversifier;
        low_fill(padded,0,16);
        copy_bytes(padded,key,length);
        if (nonce) copy_bytes(random,nonce,8);
        else low_fill(random,0,8);
        result=host_start_encryption(handle,random,(const Byte *)&value,padded);
    }
    pool_release(padded);
    return result;
}
unsigned submit_peer_key(unsigned handle,const Byte *key,unsigned diversifier,
                         const Byte *nonce,unsigned length)
{
    return apply_submit_peer_key(handle,key,diversifier,nonce,length);
}
void release_security_state(Peer *p)
{
    Security *s=p->security;
    if (s) {
        if (s->requested) pool_release(s->requested);
        if (s->local) pool_release(s->local);
        if (s->remote) pool_release(s->remote);
        if (s->identity) pool_release(s->identity);
        if (s->signing) pool_release(s->signing);
        if (s->extra) pool_release(s->extra);
        pool_release(s);
        p->security=NULL;
    }
    clear_task_bits(security_task,p->timer);
}

void end_security_session(unsigned handle,unsigned status)
{
    Peer *p=find_peer(handle);
    if (!p || !p->security) return;
    Security *s=p->security;
    finish_authentication(status,s->initiator,s->handle,s->flags,
                          s->local,s->remote,s->identity,s->signing);
    release_security_state(p);
    if (pending_security_peer()) post_task_bits(security_task,1);
}
void peer_session_changed(unsigned handle,unsigned event)
{
    Peer *p=find_peer(handle);
    if (p && p->security && p->security->handle==handle && event==1)
        release_security_state(p);
}
static inline SecurityOps *operations(const Security *s)
{
    return s->initiator?initiator_ops:responder_ops;
}
void advance_security_session(void)
{
    Peer *p=next_security_peer();
    if (!p || !p->security) return;
    Security *s=p->security;
    SecurityOps *ops=operations(s);
    if (ops && ops->advance) ops->advance(s);
    if (s->state==0x2f) end_security_session(p->handle,0);
}
static __attribute__((noinline)) void apply_post_encryption_state(unsigned status,unsigned handle)
{
    Peer *p=find_peer(handle);
    if (!p) return;
    Byte task=gap_parameters[24];
    if (!task) task=p->task;
    Byte *m=message_alloc(6);
    if (!m) return;
    low_fill(m,0,6);
    m[0]=0xd0;
    m[1]=status;
    m[2]=14;
    m[4]=handle;
    m[5]=handle>>8;
    message_send(task,m);
}
void post_encryption_state(unsigned status,unsigned handle)
{
    apply_post_encryption_state(status,handle);
}
unsigned encryption_changed(unsigned handle,unsigned status)
{
    Peer *p=find_peer(handle);
    if (!p) return 1;
    Security *s=p->security;
    if (s && s->handle==handle && s->state==0x21) {
        if (s->initiator) {
            unsigned mask=s->configuration->distribution&s->requested->distribution;
            if (!s->extra && (mask&1)) { s->state=0x22; return 1; }
            if (mask&2) { s->state=0x24; return 1; }
            if (mask&4) { s->state=0x26; return 1; }
        }
        SecurityOps *ops=operations(s);
        if (ops && ops->advance) {
            ops->advance(s);
            if (s->state==0x2f) end_security_session(handle,0);
        }
    } else if (s && s->handle==handle && s->state==0x2a)
        end_security_session(handle,status?0x32:0);
    else {
        if (!status) p->flags|=16;
        post_encryption_state(status,handle);
    }
    return 1;
}
