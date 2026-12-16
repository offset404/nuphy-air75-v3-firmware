/* HCI → host message queues. Multi-byte members are naturally aligned in
 * the OS queues. Gaps in these records are not written by the controller. */
#include "l2cap.h"
extern void *message_alloc(unsigned);
extern unsigned message_send(unsigned,void *);
extern Byte le_task,acl_task,returned_special;
extern Half bond_packet_size;
extern void *pool_reserve(unsigned,unsigned),pool_release(void *);
extern void copy_bytes(void *,const void *,unsigned),low_fill(void *,unsigned,unsigned);
extern void copy_words(uint32_t *,const uint32_t *,unsigned);
extern void role_apply_connection(unsigned,const Half *,unsigned);

enum { LE=0x3e91, COMPLETE=1, ENHANCED=10, SYNC_LOST=16, TIMEOUT=17, CHANNEL=20 };
typedef struct { Half event; Byte type,status; Half link; Byte role,kind; Address peer; } Link;
typedef struct { Half interval,latency,timeout; Byte accuracy,pad; } Timing;
typedef struct { Link link; Timing timing; } Connected;
typedef struct { Link link; Address local_rpa,peer_rpa; Timing timing; } Enhanced;
_Static_assert(sizeof(Connected)==22 && sizeof(Enhanced)==34,"connection events");

static void set_address(Address *dst,unsigned failed,const Byte *src)
{
    if (failed) low_fill(dst,0,sizeof *dst);
    else copy_bytes(dst,src,sizeof *dst);
}
static void set_link(Link *p,Byte type,unsigned failed,Half link,Byte role,Byte kind,const Byte *peer)
{
    p->event=LE;
    p->type=type;
    p->status=failed ? 0x31 : 0;
    set_address(&p->peer,failed,peer);
    p->link=link;
    p->role=role;
    p->kind=kind;
}
static void set_timing(Timing *t,Half interval,Half latency,Half timeout,Byte accuracy)
{
    t->interval=interval;
    t->latency=latency;
    t->timeout=timeout;
    t->accuracy=accuracy;
}
void post_connected(unsigned failed,Half link,Byte role,Byte kind,const Byte *peer,
                    Half interval,Half latency,Half timeout,Byte accuracy)
{
    Connected *p=message_alloc(sizeof *p);
    if (!p) return;
    set_link(&p->link,COMPLETE,failed,link,role,kind,peer);
    set_timing(&p->timing,interval,latency,timeout,accuracy);
    message_send(le_task,p);
}

void post_enhanced_connected(unsigned failed,Half link,Byte role,Byte kind,const Byte *peer,
                             const Byte *local_rpa,const Byte *peer_rpa,
                             Half interval,Half latency,Half timeout,Byte accuracy)
{
    Enhanced *p=message_alloc(sizeof *p);
    if (!p) return;
    set_link(&p->link,ENHANCED,failed,link,role,kind,peer);
    set_address(&p->local_rpa,failed,local_rpa);
    set_address(&p->peer_rpa,failed,peer_rpa);
    set_timing(&p->timing,interval,latency,timeout,accuracy);
    message_send(le_task,p);
}
void reply_link_parameters(unsigned link,Half min,Half max,Half latency,Half timeout)
{
    if (find_peer(link)) {
        const Half values[]={min,max,latency,timeout};
        role_apply_connection(link,values,255);
    }
}
void post_sync_lost(Half sync)
{
    typedef struct { Half event; Byte type,pad; Half sync; } Lost;
    Lost *p=message_alloc(sizeof *p);
    if (!p) return;
    p->event=LE;
    p->type=SYNC_LOST;
    p->sync=sync;
    message_send(le_task,p);
}
void post_scan_timeout(void)
{
    Byte *p=message_alloc(3);
    if (!p) return;
    p[0]=(Byte)LE;
    p[1]=LE>>8;
    p[2]=TIMEOUT;
    message_send(le_task,p);
}
void post_channel_selection(Half link,Byte algorithm)
{
    typedef struct { Half event; Byte type,pad; Half link; Byte algorithm,tail; } Selection;
    Selection *p=message_alloc(sizeof *p);
    if (!p) return;
    p->event=LE;
    p->type=CHANNEL;
    p->link=link;
    p->algorithm=algorithm;
    message_send(le_task,p);
}
void post_hardware_error(Byte error)
{
    Byte *p=message_alloc(3);
    if (!p) return;
    p[0]=0x91;
    p[1]=0x1a;
    p[2]=error;
    message_send(le_task,p);
}
static __attribute__((noinline)) void apply_post_completed_packets(unsigned count,Half link,Half packets)
{
    /* Controller supplies a single handle even when count differs. */
    (void)count;
    typedef struct { Half event; Byte count,pad; Half link,packets; } Completed;
    Completed *p=message_alloc(sizeof *p);
    if (!p) return;
    p->event=0x1390;
    p->count=1;
    p->link=link;
    p->packets=packets;
    message_send(acl_task,p);
}
void post_completed_packets(unsigned count,Half link,Half packets)
{
    apply_post_completed_packets(count,link,packets);
}

/* Per-handle L2CAP reassembly. received includes the four-byte L2CAP
 * header, payload_length excludes it. The pool returns credit on release. */
_Static_assert(sizeof(Assembly)==12 && offsetof(Assembly,owned)==10 &&
               sizeof(Packet)==12 && offsetof(Packet,data)==8,"ACL queue");
extern Assembly *acl_assemblies;
enum { CONTINUE=1, START=2, ACL=0xff90, POOL=0x8001, HEADER=4,
       OK=0, BAD_FRAGMENT=1, NO_CREDIT=2, TOO_LARGE=4, DROPPED=255 };

static Packet *new_packet(Half link,Half size)
{
    Packet *p=message_alloc(sizeof *p);
    if (p) {
        p->event=ACL;
        p->link=link;
        p->type=START;
        p->size=size;
    }
    return p;
}
static unsigned whole_packet(Half link,Half size,const Byte *data)
{
    Packet *p=new_packet(link,size);
    if (!p) return DROPPED;
    /* Fast path uses the controller's aligned buffer including two
     * prefix bytes, then advances the queued pointer past this prefix. */
    unsigned capacity=size+2+3;
    p->data=pool_reserve(capacity,POOL);
    if (!p->data) {
        pool_release(p);
        return DROPPED;
    }
    returned_special--;
    copy_words((uint32_t *)p->data,(const uint32_t *)(data-2),capacity/4);
    p->data+=2;
    message_send(acl_task,p);
    return OK;
}
static unsigned start_packet(Assembly *a,unsigned length,unsigned size,const Byte *data)
{
    if (a->owned && a->data) pool_release(a->data);
    a->data=pool_reserve(length+HEADER,POOL);
    if (!a->data) return DROPPED;
    a->owned=1;
    returned_special--;
    copy_bytes(a->data,data,size);
    a->received=size;
    a->payload_length=length;
    return OK;
}
static unsigned continue_packet(Assembly *a,Half link,unsigned size,const Byte *data)
{
    unsigned total=a->payload_length+HEADER;
    unsigned result=BAD_FRAGMENT;
    if (a->received && a->received+size<=total) {
        copy_bytes(a->data+a->received,data,size);
        a->received+=size;
        if (a->received!=total) return OK;
        result=OK;
        Packet *p=new_packet(link,a->received);
        if (p) {
            p->data=a->data;
            message_send(acl_task,p);
            /* The queue owns data now. The original retains the pointer. */
            a->received=0;
            a->owned=0;
            return OK;
        }
    }
    if (a->data) {
        pool_release(a->data);
        a->data=NULL;
    }
    a->received=0;
    a->owned=0;
    return result;
}
unsigned deliver_inbound_packet(Half link,unsigned type,unsigned size,Half *buffer)
{
    const Byte *data=(const Byte *)buffer;
    if (type==START) {
        if (!returned_special) return NO_CREDIT;
        unsigned length=data[0]|((unsigned)data[1]<<8);
        if (length+HEADER>bond_packet_size) return TOO_LARGE;
        if (size==length+HEADER) return whole_packet(link,size,data);
        if (size>length+HEADER) return DROPPED;
        return start_packet(&acl_assemblies[link-1],length,size,data);
    }
    if (type==CONTINUE) return continue_packet(&acl_assemblies[link-1],link,size,data);
    return DROPPED;
}

/* Narrow the nine stack arguments at the API boundary, including signed dBm. */
extern unsigned radio_set_extended_adv(unsigned,unsigned,unsigned,unsigned,unsigned,unsigned,
    unsigned,const Byte *,Byte,int8_t,Byte,Byte,Byte,Byte,Byte,Byte,Byte);
unsigned controller_advertising_setup(unsigned handle,unsigned properties,unsigned min,unsigned max,
    unsigned channels,unsigned own_type,unsigned peer_type,const Address *peer,unsigned policy,
    int power,unsigned primary,unsigned skip,unsigned secondary,unsigned sid,unsigned notify,
    unsigned primary_option,unsigned secondary_option)
{
    return radio_set_extended_adv(handle,properties,min,max,channels,own_type,peer_type,
        (const Byte *)peer,policy,power,primary,skip,secondary,sid,notify,primary_option,secondary_option);
}
