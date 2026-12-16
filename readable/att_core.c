/* ATT task, decoded PDU ownership, server transactions and Generic Attribute service. */
#include "att_internal.h"
typedef unsigned (*Handler)(unsigned,AttPdu *,Byte *);
typedef struct {
    unsigned (*parse)(unsigned,unsigned,const Byte *,unsigned,AttData *);
    unsigned (*check)(unsigned,AttData *);
} AttMethod;
extern Handler att_handlers[2];
extern const AttMethod att_methods[];
extern Byte att_task,att_central,gap_link_task;
extern void *take_task_message(unsigned);
extern unsigned release_task_message(void *),cancel_work(unsigned);
extern void att_processed(unsigned,unsigned);
extern unsigned set_att_mtu(unsigned,unsigned);
extern Byte *reserve_l2cap(unsigned,unsigned), *shift_l2cap(Byte *,int);
extern void init_att_core(void),reset_indication(Transaction *);
extern unsigned init_gatt_server(void);
extern unsigned register_gap_handler(unsigned,unsigned),decode_att(AttEvent *,AttPdu *);
extern unsigned send_att_error(unsigned,const AttData *),peer_has_flags(unsigned,unsigned);
extern unsigned write_subscription(unsigned,Attr *,Byte *,unsigned,unsigned,unsigned);

void *att_payload(const AttData *body,unsigned opcode)
{
    switch(opcode) {
    case 6: return body->pointers[3];
    case 14: return body->pointers[0];
    case 22: case 23: return body->pointers[2];
    case 5: case 7: case 9: case 11: case 13: case 15: case 17:
    case 18: case 27: case 29: case 0x52: case 0xd2: return body->pointers[1];
    default: return NULL;
    }
}

unsigned post_att_message(unsigned task,unsigned handle,unsigned status,unsigned opcode,const AttData *body)
{
    if(task==255) return 2;
    AttEvent *e=message_alloc(sizeof(*e));
    if(!e) return 19;
    e->kind=0xb0;
    e->status=status;
    e->connection=handle;
    e->opcode=opcode;
    if(body) copy_bytes(&e->body,body,sizeof(*body));
    else low_fill(&e->body,0,sizeof(*body));
    message_send(task,e);
    return 0;
}

unsigned post_to_peer(unsigned conn,unsigned status,unsigned opcode,const AttData *body)
{
    Peer *peer=find_peer(conn);
    if(!peer) return 1;
    return post_att_message(peer->role==8 ? att_central:gap_link_task,conn,status,opcode,body);
}

/* Fill inactive union bytes deterministically instead of copying old stack data. */
void att_collision(unsigned conn,unsigned incoming,unsigned pending)
{
    AttData body={.bytes={incoming,pending}};
    post_to_peer(conn,0,0x7e,&body);
}

void att_mtu_changed(unsigned conn,unsigned mtu)
{
    (void)find_peer(conn);
    if(!set_att_mtu(conn,mtu)){
        AttData body={.words={mtu}};
        post_to_peer(conn,0,0x7f,&body);
    }
}

void cancel_att_timer(Byte *timer)
{
    if(timer && *timer<ATT_EXPIRED){
        cancel_work(*timer);
        *timer=ATT_IDLE;
    }
}

static __attribute__((noinline)) void acknowledge_received(const AttEvent *event)
{
    if(event->kind==0xb0 && !event->status &&
       (event->opcode==ATT_NOTIFY || (event->opcode==ATT_WRITE && event->body.write.command==1)))
        att_processed(event->connection,1);
}

void att_acknowledge(const AttEvent *event)
{
    acknowledge_received(event);
}

Byte *allocate_att(unsigned conn,unsigned method,unsigned size,uint16_t *actual,unsigned owner)
{
    unsigned header;
    switch(method){
    case 5: case 9: case 17: header=2; break;
    case 6: header=7; break;
    case 22: case 23: header=5; break;
    case 18: case 27: case 29: case 0x52: case 0xd2: header=3; break;
    default: header=1; break;
    }
    if(size==0xffff) size=(uint16_t)(get_att_mtu(conn)-header);
    else if(method==0xd2) size=(uint16_t)(size+12);
    Byte *p=reserve_l2cap((uint16_t)(size+header),owner);
    if(!p) return NULL;
    if(actual) *actual=size;
    return shift_l2cap(p,-(int)header);
}

unsigned indicate_changed(unsigned conn,unsigned task)
{
    Attr *a=bond_first_attribute(1,0xffff,gap_standard_uuids+0x3c,2,NULL);
    if(!a) return 1;
    AttValue value={a->handle,4,allocate_att(conn,ATT_INDICATE,4,NULL,0x23),0,0};
    if(!value.data) return 21;
    put16(value.data,1);
    put16(value.data+2,0xffff);
    unsigned status=send_indication(conn,&value,0,task);
    if(status) pool_release(value.data);
    return status;
}

void release_att(AttData *body,unsigned method)
{
    void *p=att_payload(body,method);
    if(p) pool_release(p);
}

static __attribute__((noinline)) void register_att_handler(unsigned task)
{
    init_att_core();
    att_handlers[0]=att_handlers[1]=NULL;
    att_task=task;
    register_gap_handler(task,4);
    init_gatt_server();
}

void start_att(unsigned task)
{
    register_att_handler(task);
}

static void process_pdu(AttEvent *message)
{
    AttPdu pdu;
    Byte release=1;
    unsigned conn=message->connection;
    unsigned status=decode_att(message,&pdu);
    if(!status){
        unsigned op=pdu.opcode;
        unsigned unsupported=(op<29 && ((0x14300001u>>op)&1)) || (op>=31 && op<=63);
        unsigned error=0;
        if(unsupported){
            if(att_handlers[1]) error=ATT_UNSUPPORTED;
        } else {
            Handler handler=att_handlers[!(op&1)];
            status=handler ? handler(conn,&pdu,&release):ATT_UNSUPPORTED;
            if(!(op&1)) error=status;
        }
        if(error && !pdu.command){
            AttData body={.error={pdu.opcode,0,0,error}};
            send_att_error(conn,&body);
        }
    }
    if(release && message->body.pointers[0]) pool_release(message->body.pointers[0]);
    if(status || pdu.opcode==ATT_NOTIFY) att_processed(conn,1);
}

unsigned att_events(unsigned task,unsigned events)
{
    (void)task;
    if(!(events&0x8000)) return 0;
    AttEvent *e=take_task_message(att_task);
    if(e){
        if(e->kind==0xa0) process_pdu(e);
        release_task_message(e);
    }
    return events^0x8000;
}

void indication_timeout(unsigned argument)
{
    Transaction *tx=(Transaction *)(uintptr_t)argument;
    if(!tx || tx->timer>=ATT_EXPIRED) return;
    post_att_message(tx->task,tx->handle,ATT_TIMEOUT,ATT_CONFIRM,NULL);
    tx->timer=ATT_EXPIRED;
    tx->task=255;
}

unsigned write_service_cccd(unsigned conn,Attr *a,Byte *data,unsigned size,unsigned offset,unsigned method)
{
    (void)method;
    if(standard_type(a)!=0x2902) return 1;
    return write_subscription(conn,a,data,size,offset,2);
}

static __attribute__((noinline)) void declaration(Attr *a,unsigned uuid_offset,unsigned permissions,void *data)
{
    a->type.size=2;
    a->type.uuid=gap_standard_uuids+uuid_offset;
    a->permissions=permissions;
    a->handle=0;
    a->data=data;
}

void init_gatt_service(void)
{
    att_defaults.properties=0x20;
    att_defaults.task=att_defaults.subscriber=att_defaults.queue=255;
    att_defaults.next_handle=1;
    att_tables.length=att_tables.registered=0;
    att_tables.scratch=att_tables.methods=NULL;
    att_tables.head=NULL;
    att_defaults.service.size=2;
    att_defaults.service.uuid=gap_standard_uuids+0x24;
    Attr *attrs=gatt_core_service.attrs;
    declaration(&attrs[0],0x30,1,&att_defaults.service);
    declaration(&attrs[1],0x10,1,&att_defaults.properties);
    declaration(&attrs[2],0x3c,0,NULL);
    declaration(&attrs[3],0x14,3,att_tables.cccd);
    gatt_core_service.methods=(Methods){NULL,write_service_cccd,NULL};
}

static __attribute__((noinline)) void post_cccd_change(unsigned conn,unsigned handle,unsigned value)
{
    if(att_defaults.subscriber==255) return;
    uint16_t *event=message_alloc(10);
    if(!event) return;
    event[0]=0xb1;
    event[1]=conn;
    ((Byte *)event)[4]=0;
    event[3]=handle;
    event[4]=value;
    message_send(att_defaults.subscriber,event);
}

void post_subscribed(unsigned conn,unsigned handle,unsigned value)
{
    post_cccd_change(conn,handle,value);
}

unsigned bond_service_changed(unsigned conn,unsigned task)
{
    if(!(hid_client_config(conn,att_tables.cccd)&2)) return 1;
    return indicate_changed(conn,task);
}

static __attribute__((noinline)) Transaction *find_transaction(unsigned handle)
{
    for(unsigned i=0;i<=max_subscriptions;i++){
        Transaction *tx=&att_tables.transactions[i];
        if(tx->handle==handle) return tx;
    }
    return NULL;
}

Transaction *transaction_for(unsigned handle)
{
    return find_transaction(handle);
}

void transaction_event(unsigned handle,unsigned event)
{
    if(handle==0xfffe) return;
    if(event==0){
        if(!transaction_for(handle)){
            Transaction *free=transaction_for(ATT_FREE_HANDLE);
            if(free) free->handle=handle;
        }
        return;
    }
    if(event!=1 && (event!=2 || peer_has_flags(handle,1))) return;
    Transaction *tx=transaction_for(handle);
    if(!tx) return;
    if(event==1) tx->handle=ATT_FREE_HANDLE;
    if(tx->timer!=ATT_IDLE){
        if(tx->timer!=ATT_EXPIRED) post_att_message(tx->task,handle,20,ATT_CONFIRM,NULL);
        reset_indication(tx);
        tx->timer=ATT_IDLE;
    }
    tx->pending=0;
}

unsigned att_request(unsigned conn,AttPdu *pdu,Byte *release)
{
    unsigned op=pdu->opcode;
    if(op==ATT_CONFIRM){
        Transaction *tx=transaction_for(conn);
        if(tx && tx->timer<ATT_EXPIRED){
            post_att_message(tx->task,conn,0,ATT_CONFIRM,NULL);
            reset_indication(tx);
        }
        return 0;
    }
    Transaction *tx=(op==ATT_WRITE && pdu->command==1) ? NULL:transaction_for(conn);
    if(tx && tx->pending){
        if(!(tx->pending&128)){
            att_collision(conn,op,tx->pending);
            tx->pending|=128;
        }
        return 0;
    }
    /* The dispatcher only sends even request methods to this handler. */
    if(att_defaults.task==255 || op<2 || op>24) return ATT_UNSUPPORTED;
    const AttMethod *method=&att_methods[op/2-1];
    if(!method->parse || !method->check || (op!=ATT_WRITE && (pdu->command || pdu->signed_write)))
        return ATT_UNSUPPORTED;
    AttData body={0};
    unsigned status=method->parse(pdu->signed_write,pdu->command,pdu->data,pdu->length,&body);
    if(status) return status;
    status=method->check(conn,&body);
    if(status){
        if(pdu->command) return status;
        unsigned handle=op==14 ? body.multiple.handles[0]:body.words[0];
        AttData error={.error={op,0,handle,status}};
        if(send_att_error(conn,&error)) return post_to_peer(conn,ATT_PENDING,1,&error);
    } else if(op!=ATT_FIND){
        status=post_att_message(att_defaults.task,conn,0,op,&body);
        if(status) return status;
        if(att_payload(&body,op)) *release=0;
        if(tx) tx->pending=op;
    }
    return 0;
}

void att_response_sent(unsigned conn,unsigned method)
{
    Transaction *tx=transaction_for(conn);
    if(tx && method==tx->pending+1u) tx->pending&=128;
}
