/* Attribute Protocol packet service. Payload views borrow the incoming
 * buffer. Response encoders prepend headers to values in the shared pool. */
#include "pool_layout.h"
#include "scheduler.h"
typedef void (*AttCallback)(unsigned,unsigned);
extern AttCallback att_input_hook, att_response_hook;
extern unsigned register_event_task(TaskHandler),role_register(void);
extern unsigned l2cap_task(unsigned,unsigned),gap_task_events(unsigned,unsigned),
    att_events(unsigned,unsigned),smp_events(unsigned,unsigned),bond_task(unsigned,unsigned),
    gatt_events(unsigned,unsigned);
extern void register_controller(void),init_l2cap(unsigned),reset_gap_task(unsigned),
    start_att(unsigned),start_smp(unsigned),bond_initialize(unsigned),start_gatt(unsigned);
extern uint8_t *find_peer(unsigned);
extern unsigned disconnect_gap_link(unsigned,unsigned,unsigned),peer_has_flags(unsigned,unsigned);
extern unsigned gap_phy_update(unsigned,unsigned,unsigned,unsigned,unsigned);
extern const uint8_t att_base_uuid[16];
extern void copy_bytes(void *,const void *,unsigned),pool_release(void *);
extern int equal_bytes(const void *,const void *,unsigned);
extern unsigned att_check_signature(unsigned,unsigned,const uint8_t *,unsigned,const uint8_t *);
extern unsigned update_peer_mtu(unsigned,unsigned),peer_mtu(unsigned),l2cap_mps(void);
extern uint8_t *reserve_l2cap(unsigned,unsigned);
extern unsigned att_sign(const uint8_t *,unsigned,uint8_t *);
typedef struct { uint16_t cid,length; uint8_t *data; } ChannelPacket;
extern unsigned att_submit(unsigned,ChannelPacket *);

unsigned hid_disconnect(unsigned handle)
{
    uint8_t *task=find_peer(handle);
    return task ? disconnect_gap_link(*task,handle,19):18;
}
unsigned request_phy_update(unsigned handle,unsigned all,unsigned tx,unsigned rx,unsigned coding)
{
    return gap_phy_update(handle,all,tx,rx,coding);
}
unsigned prepare_ble_controller(void)
{
    register_controller();
    init_l2cap(register_event_task(l2cap_task));
    reset_gap_task(register_event_task(gap_task_events));
    start_att(register_event_task(att_events));
    start_smp(register_event_task(smp_events));
    bond_initialize(register_event_task(bond_task));
    start_gatt(register_event_task(gatt_events));
    return role_register();
}

unsigned ble_largest_block(void)
{
    unsigned largest=0;
    for (Block *p=pool.first;p!=pool.end;p=p->next)
        if (!p->owner && p->capacity>largest) largest=p->capacity;
    return largest;
}
uint8_t *shift_l2cap(uint8_t *data,int n)
{
    uintptr_t value=(uintptr_t)data,begin=value-n;
    for (Block *p=pool.first;p!=pool.end;p=p->next) {
        uintptr_t low=(uintptr_t)p->payload,high=(uintptr_t)p->next;
        if (value-low<high-low && begin-low<high-low)
            return (uint8_t *)begin;
    }
    return data;
}
void init_att_core(void)
{
    att_response_hook=NULL;
    att_input_hook=NULL;
}
void att_set_callback(AttCallback notify)
{
    att_response_hook=notify;
}

unsigned att_uuid_expand(const uint8_t *uuid,uint8_t *out)
{
    if (!uuid || !out) return 0;
    copy_bytes(out,att_base_uuid,16);
    out[12]=uuid[0];
    out[13]=uuid[1];
    return 1;
}
static __attribute__((noinline)) unsigned match_short_uuid(const uint8_t *full,const uint8_t *short_id)
{
    uint8_t expanded[16];
    att_uuid_expand(short_id,expanded);
    return equal_bytes(full,expanded,16);
}
unsigned att_uuid_equal(const uint8_t *a,unsigned n,const uint8_t *b,unsigned m)
{
    if (n!=2 && n!=16) return 0;
    if (n==m) return equal_bytes(a,b,n);
    if (m==2) return match_short_uuid(a,b);
    if (m==16) return match_short_uuid(b,a);
    return 0;
}
typedef struct { uint16_t event,handle; ChannelPacket packet; } Incoming;
typedef struct { uint8_t signature,command,opcode; uint16_t size; uint8_t *body; } AttPdu;
enum { SIGNED=128, COMMAND=64, SIGNATURE_BYTES=12, ATT_CID=4, INVALID_PDU=4 };
unsigned decode_att(const Incoming *in,AttPdu *pdu)
{
    unsigned n=in->packet.length,signature=0;
    if (!n) return 1;
    uint8_t *data=in->packet.data;
    unsigned tag=data[0];
    if (tag&SIGNED) {
        if (n<=SIGNATURE_BYTES) return 1;
        n-=SIGNATURE_BYTES;
        signature=att_check_signature(in->handle,1,data,n,data+n) ? 2:1;
    }
    pdu->signature=signature;
    pdu->command=(tag&COMMAND)!=0;
    pdu->opcode=tag&63;
    pdu->size=--n;
    pdu->body=n ? data+1:NULL;
    return signature==2 && pdu->command;
}

enum { DEFAULT_MTU=23, LOCAL=0xfffe };
unsigned set_att_mtu(unsigned handle,unsigned mtu)
{
    if (handle==LOCAL || mtu<DEFAULT_MTU || mtu>l2cap_mps()) return 1;
    return update_peer_mtu(handle,mtu);
}
unsigned get_att_mtu(unsigned handle)
{
    if (handle==LOCAL) return l2cap_mps();
    unsigned n=peer_mtu(handle);
    return n ? n:DEFAULT_MTU;
}
typedef unsigned (*Encoder)(uint8_t *,const void *);
unsigned att_send(unsigned handle,Encoder pack,unsigned opcode,const void *params,uint8_t *buffer)
{
    uint8_t *frame=buffer ? buffer:reserve_l2cap(get_att_mtu(handle),ATT_CID);
    if (!frame) return 19;
    frame[0]=opcode;
    uint16_t size=1;
    if (pack) size+=pack(frame+1,params);
    unsigned status;
    if (opcode&SIGNED) {
        status=25;
        if (peer_has_flags(handle,16)) goto discard;
        status=att_sign(frame,size,frame+size);
        if (status) goto discard;
        size+=SIGNATURE_BYTES;
    }
    ChannelPacket packet={ATT_CID,size,frame};
    status=att_submit(handle,&packet);
    if (!status) return 0;
discard:
    if (!buffer) pool_release(frame);
    return status;
}
unsigned att_respond(unsigned handle,Encoder pack,unsigned opcode,const void *params,uint8_t *buffer)
{
    unsigned result=att_send(handle,pack,opcode,params,buffer);
    if (!result && att_response_hook) {
        if (opcode==1) opcode=(uint8_t)(*(const uint8_t *)params+1);
        att_response_hook(handle,opcode);
    }
    return result;
}
typedef struct { uint8_t request; uint16_t handle; uint8_t reason; } AttError;
typedef struct { uint16_t count,stride; uint8_t *values; } Values;
typedef struct { uint16_t handle,offset,size; uint8_t *data; } Prepared;
typedef struct { uint16_t start,end; uint8_t length,uuid[16]; } ByType;
typedef struct { uint16_t start,end; uint8_t length,uuid[2]; uint16_t size; const uint8_t *value; } ByValue;
typedef struct { const uint8_t *handles; uint16_t count; } HandleList;
typedef struct { uint16_t handle,length; const uint8_t *value; uint8_t signature,command; } Write;
static inline void put16(uint8_t *p,const uint16_t *word)
{
    p[0]=*word;
    p[1]=*word>>8;
}
static inline unsigned get16(const uint8_t *p)
{
    return p[0] | (unsigned)p[1]<<8;
}
unsigned att_pack_error(uint8_t *out,const void *params)
{
    const AttError *e=params;
    out[0]=e->request;
    put16(out+1,&e->handle);
    out[3]=e->reason;
    return 4;
}
unsigned att_pack_mtu(uint8_t *out,const void *params)
{
    put16(out,params);
    return 2;
}
unsigned att_pack_information(uint8_t *out,const void *params)
{
    const Values *info=params;
    *out=(uint8_t)info->stride;
    return (uint16_t)(1+info->count*(*out==1 ? 4:18));
}
unsigned att_pack_ranges(uint8_t *out,const void *params)
{
    (void)out;
    return (uint16_t)(4*((const Values *)params)->count);
}
static inline unsigned pack_rows(uint8_t *out,const Values *rows)
{
    *out=rows->stride;
    return (uint16_t)(1+(unsigned)rows->count*rows->stride);
}
unsigned att_pack_by_type(uint8_t *out,const void *p) { return pack_rows(out,p); }
unsigned att_pack_groups(uint8_t *out,const void *p) { return pack_rows(out,p); }
unsigned att_pack_read(uint8_t *out,const void *p) { (void)out; return ((const Values *)p)->count; }
unsigned att_pack_blob(uint8_t *out,const void *p) { (void)out; return ((const Values *)p)->count; }
unsigned att_pack_multiple(uint8_t *out,const void *p) { (void)out; return ((const Values *)p)->count; }
unsigned att_pack_prepare(uint8_t *out,const void *params)
{
    const Prepared *p=params;
    put16(out,&p->handle);
    put16(out+2,&p->offset);
    return (uint16_t)(4+p->size);
}
unsigned att_pack_update(uint8_t *out,const void *params)
{
    const Values *p=params;
    put16(out,&p->count);
    return (uint16_t)(2+p->stride);
}

/* Request decoders share the dispatch table signature. */
#define DECODE(name) unsigned name(unsigned signature __attribute__((unused)), \
    unsigned command __attribute__((unused)),const uint8_t *data,unsigned n,void *dest)
static inline unsigned parse_word(const uint8_t *data,unsigned n,uint16_t *word)
{
    if (n!=2) return INVALID_PDU;
    *word=get16(data);
    return 0;
}
static __attribute__((noinline)) unsigned parse_pair(const uint8_t *data,unsigned n,uint16_t *pair)
{
    if (n!=4) return INVALID_PDU;
    pair[0]=get16(data);
    pair[1]=get16(data+2);
    return 0;
}
DECODE(att_parse_read) { return parse_word(data,n,dest); }
DECODE(att_parse_mtu) { return parse_word(data,n,dest); }
DECODE(att_parse_blob) { return parse_pair(data,n,dest); }
DECODE(att_parse_information) { return parse_pair(data,n,dest); }
DECODE(att_parse_find_value)
{
    if (n<6) return INVALID_PDU;
    ByValue *p=dest;
    p->start=get16(data);
    p->end=get16(data+2);
    p->length=2;
    copy_bytes(p->uuid,data+4,2);
    p->size=n-6;
    p->value=n>6 ? data+6:NULL;
    return 0;
}
DECODE(att_parse_type)
{
    if (n!=6 && n!=20) return INVALID_PDU;
    ByType *p=dest;
    p->length=n-4;
    p->start=get16(data);
    p->end=get16(data+2);
    copy_bytes(p->uuid,data+4,p->length);
    return 0;
}
static __attribute__((noinline)) unsigned parse_handles(const uint8_t *data,unsigned n,void *dest)
{
    if ((n&1) || n==2) return INVALID_PDU;
    HandleList *p=dest;
    p->handles=data;
    p->count=n/2;
    return 0;
}
DECODE(att_parse_multiple) { return parse_handles(data,n,dest); }
DECODE(att_parse_write)
{
    if (n<2) return INVALID_PDU;
    Write *p=dest;
    p->command=command;
    p->signature=signature;
    p->handle=get16(data);
    p->length=n-2;
    p->value=n>2 ? data+2:NULL;
    return 0;
}
DECODE(att_parse_prepare)
{
    if (n<4) return INVALID_PDU;
    Prepared *p=dest;
    p->handle=get16(data);
    p->offset=get16(data+2);
    p->size=n-4;
    p->data=n>4 ? (uint8_t *)data+4:NULL;
    return 0;
}
DECODE(att_parse_execute)
{
    if (n!=1) return INVALID_PDU;
    *(uint8_t *)dest=*data;
    return 0;
}

/* Response opcodes are the request code plus one. */
unsigned send_att_error(unsigned h,const AttError *e)
{
    return att_respond(h,att_pack_error,1,e,NULL);
}
unsigned att_mtu_response(unsigned h,const uint16_t *mtu)
{
    return *mtu<DEFAULT_MTU ? 2:att_respond(h,att_pack_mtu,3,mtu,NULL);
}
static inline uint8_t *prefix(uint8_t *payload,unsigned n)
{
    return payload ? shift_l2cap(payload,n):NULL;
}
unsigned send_info(unsigned h,const Values *v)
{
    uint8_t format=v->stride;
    if ((format!=1 && format!=2) || !v->count || !v->values) return 2;
    return att_respond(h,att_pack_information,5,v,shift_l2cap(v->values,2));
}
unsigned send_handle_pairs(unsigned h,const Values *v)
{
    if (!v->count || !v->values) return 2;
    return att_respond(h,att_pack_ranges,7,v,shift_l2cap(v->values,1));
}
unsigned att_type_response(unsigned h,const Values *v)
{
    if (!v->count || !v->values) return 2;
    return att_respond(h,att_pack_by_type,9,v,shift_l2cap(v->values,2));
}
unsigned att_read_response(unsigned h,const Values *v)
{
    return att_respond(h,att_pack_read,11,v,prefix(v->values,1));
}
unsigned att_blob_response(unsigned h,const Values *v)
{
    return att_respond(h,att_pack_blob,13,v,prefix(v->values,1));
}
unsigned send_multiple(unsigned h,const Values *v)
{
    if (!v->values) return 2;
    return att_respond(h,att_pack_multiple,15,v,shift_l2cap(v->values,1));
}
unsigned att_group_response(unsigned h,const Values *v)
{
    if (!v->count || !v->values) return 2;
    return att_respond(h,att_pack_groups,17,v,shift_l2cap(v->values,2));
}
unsigned send_write_ack(unsigned h) { return att_respond(h,NULL,19,NULL,NULL); }
unsigned send_prepared_ack(unsigned h,const Prepared *v)
{
    return att_respond(h,att_pack_prepare,23,v,prefix(v->data,5));
}
unsigned send_commit_ack(unsigned h) { return att_respond(h,NULL,25,NULL,NULL); }
unsigned att_notify_packet(unsigned h,const Values *v)
{
    return att_send(h,att_pack_update,27,v,prefix(v->values,3));
}
unsigned att_indicate_packet(unsigned h,const Values *v)
{
    return att_send(h,att_pack_update,29,v,prefix(v->values,3));
}
