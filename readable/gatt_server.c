/* GATT server registration and dispatch. The receive queue owns the
 * request until the final acknowledge. Prepared writes transfer their
 * fragments to a per-link queue until a later execute/cancel operation. */
#include "att_internal.h"
#include "scheduler.h"
typedef struct { uint16_t id; Byte enabled,reserved; } Subscription;
typedef struct MethodNode {
    struct MethodNode *next;
    uint16_t service,pad;
    const Methods *methods;
} MethodNode;
typedef unsigned (*Request)(unsigned,AttPdu *,Byte *);
typedef void (*Response)(unsigned,unsigned);
extern Request att_handlers[2];
extern const Byte bond_ccc_uuid[];
extern AttData server_response;
extern void att_set_callback(Response);
extern unsigned subscribe_peer_events(Response),peer_has_flags(unsigned,unsigned);
extern unsigned att_request(unsigned,AttPdu *,Byte *);
extern void att_response_sent(unsigned,unsigned),transaction_event(unsigned,unsigned);
extern void init_gap_attributes(void),init_gatt_service(void),att_acknowledge(const AttEvent *);
extern void release_att(AttData *,unsigned),att_mtu_changed(unsigned,unsigned);
extern unsigned l2cap_mps(void),att_mtu_response(unsigned,const uint16_t *);
extern unsigned send_att_error(unsigned,const void *),att_read_response(unsigned,const void *);
extern unsigned att_blob_response(unsigned,const void *);
extern unsigned handle_write(AttEvent *,uint16_t *,Byte *),queue_prepared(AttEvent *,uint16_t *);
extern unsigned read_multiple(AttEvent *,uint16_t *),commit_prepared(AttEvent *,uint16_t *);
extern unsigned find_by_value(AttEvent *,uint16_t *),read_by_group(AttEvent *,uint16_t *);
extern unsigned read_by_type(AttEvent *,uint16_t *);
extern unsigned bond_read_attribute(unsigned,Attr *,unsigned,Byte *,uint16_t *,unsigned,unsigned,unsigned);
extern Attr *hid_attribute(unsigned,uint16_t *),*bond_next_attribute(const Attr *,unsigned,unsigned,uint16_t *);
extern Subscription *find_subscription(unsigned,Subscription *);
extern Prepared *prepared_for(unsigned);
extern void release_prepared(Prepared *);

enum { BAD_KEY=24, MEMORY=19, LOCAL=0xfffe, MTU=2, BY_VALUE=6,
       BY_TYPE=8, READ=10, BLOB=12, MULTIPLE=14, BY_GROUP=16, ERROR=1 };

static __attribute__((noinline)) void apply_install_request_handler(Request handler)
{
    att_handlers[1]=handler;
}
void install_request_handler(Request handler)
{
    apply_install_request_handler(handler);
}
void reset_subscriptions(Subscription *slots)
{
    for (unsigned i=0;i<max_subscriptions;i++) {
        slots[i].id=ATT_FREE_HANDLE;
        slots[i].enabled=0;
    }
}
unsigned append_service(const Service *service)
{
    if (!service->count) return BAD_ARGUMENT;
    const AttType *first=&service->records->type;
    if (!att_uuid_equal(gap_standard_uuids+0x30,2,first->uuid,first->size) &&
        !att_uuid_equal(gap_standard_uuids+0x38,2,first->uuid,first->size)) return BAD_ARGUMENT;
    if (service->key_size<7 || service->key_size>16) return BAD_KEY;
    unsigned base=att_defaults.next_handle;
    if (!base || base+service->count>65536) return ATT_BAD_HANDLE;
    ServiceNode *n=pool_reserve(sizeof *n,0x4702);
    if (!n) return MEMORY;
    low_fill(n,0,sizeof *n);
    for (unsigned i=0;i<service->count;i++) service->records[i].handle=base+i;
    att_defaults.next_handle=base+service->count;
    copy_bytes(&n->service,service,sizeof *service);
    ServiceNode **tail=&att_tables.head;
    while (*tail) tail=&(*tail)->next;
    *tail=n;
    return 0;
}

static __attribute__((noinline)) unsigned apply_register_gatt_attributes(Attr *attrs,unsigned count,unsigned key_size,const Methods *methods)
{
    if (!attrs) return BAD_ARGUMENT;
    const Service service={count,key_size,0,attrs};
    unsigned status=append_service(&service);
    if (status || !methods) return status;
    if (!attrs->handle) return BAD_ARGUMENT;
    /* Registration already consumed handles, even on method pool failure. */
    MethodNode *node=pool_reserve(sizeof *node,0x4705);
    if (!node) return MEMORY;
    node->next=NULL;
    node->service=attrs->handle;
    node->methods=methods;
    if (!att_tables.methods) att_tables.methods=node;
    else {
        MethodNode *tail=att_tables.methods;
        while (tail->next) tail=tail->next;
        tail->next=node;
    }
    return 0;
}
unsigned register_gatt_attributes(Attr *attrs,unsigned count,unsigned key_size,const Methods *methods)
{
    return apply_register_gatt_attributes(attrs,count,key_size,methods);
}
static __attribute__((noinline)) unsigned apply_hid_init_gatt(unsigned options)
{
    if (att_tables.registered) return 0;
    att_tables.registered=1;
    if (!(options&1)) return 0;
    return register_gatt_attributes(gatt_core_service.attrs,4,16,&gatt_core_service.methods);
}
unsigned hid_init_gatt(unsigned options)
{
    return apply_hid_init_gatt(options);
}
static __attribute__((noinline)) void apply_bond_task_start(unsigned task)
{
    att_defaults.subscriber=task;
}
void bond_task_start(unsigned task)
{
    apply_bond_task_start(task);
}
void hid_clear_config(unsigned handle,void *slots)
{
    if (handle==ATT_FREE_HANDLE) {
        reset_subscriptions(slots);
        return;
    }
    Subscription *client=find_subscription(handle,slots);
    if (client) {
        client->id=ATT_FREE_HANDLE;
        client->enabled=0;
    }
}
void clear_gatt_link(unsigned handle,unsigned reason)
{
    if (reason!=1 && (reason!=2 || peer_has_flags(handle,1))) return;
    Prepared *q=prepared_for(handle);
    if (q) release_prepared(q);
    uint16_t service;
    for (Attr *a=bond_first_attribute(1,ATT_FREE_HANDLE,bond_ccc_uuid,2,&service);a;
         a=bond_next_attribute(a,ATT_FREE_HANDLE,service,NULL))
        hid_clear_config(handle,a->data);
}
unsigned init_gatt_server(void)
{
    att_tables.prepared=NULL;
    att_tables.transactions=NULL;
    att_tables.cccd=NULL;
    unsigned n=max_subscriptions;
    if (n) {
        unsigned bytes=n*(sizeof(Prepared)+sizeof(Subscription))+(n+1)*sizeof(Transaction);
        Prepared *q=pool_reserve(bytes,0x4701);
        if (!q) return MEMORY;
        low_fill(q,0,bytes);
        att_tables.prepared=q;
        for (unsigned i=0;i<n;i++) q[i].connection=ATT_FREE_HANDLE;
        Transaction *t=(Transaction *)(q+n);
        att_tables.transactions=t;
        for (unsigned i=0;i<=n;i++) {
            t[i].handle=i ? ATT_FREE_HANDLE : LOCAL;
            t[i].task=ATT_IDLE;
            t[i].timer=ATT_IDLE;
        }
        att_tables.cccd=t+n+1;
    }
    install_request_handler(att_request);
    att_set_callback(att_response_sent);
    subscribe_peer_events(transaction_event);
    return 0;
}
static __attribute__((noinline)) void apply_start_gatt(unsigned task)
{
    init_gap_attributes();
    init_gatt_service();
    att_defaults.queue=task;
    reset_subscriptions(att_tables.cccd);
    att_defaults.task=task;
    subscribe_peer_events(clear_gatt_link);
}
void start_gatt(unsigned task)
{
    apply_start_gatt(task);
}

static void defer_response(unsigned conn,unsigned opcode)
{
    if (post_to_peer(conn,ATT_PENDING,opcode,&server_response))
        release_att(&server_response,opcode);
}
static void exchange_mtu(AttEvent *event)
{
    unsigned conn=event->connection;
    uint16_t *peer=event->body.words;
    uint16_t *local=server_response.words;
    *local=l2cap_mps();
    unsigned pending=att_mtu_response(conn,local);
    if (*local<=*peer) *peer=*local;
    if (pending) {
        *local=*peer;
        defer_response(conn,MTU+1);
    } else att_mtu_changed(conn,*peer);
}
static unsigned single_read(AttEvent *event,uint16_t *failed)
{
    unsigned op=event->opcode,conn=event->connection;
    uint16_t service,limit;
    uint16_t handle=event->body.words[0];
    Attr *attr=hid_attribute(handle,&service);
    *failed=handle;
    if (!attr) return ATT_BAD_HANDLE;
    Byte *data=allocate_att(conn,op+1,0xffff,&limit,op==BLOB ? 0x16 : 0x15);
    server_response.info.data=data;
    if (!data) return ATT_MEMORY;
    unsigned offset=op==BLOB ? event->body.words[1] : 0;
    unsigned status=bond_read_attribute(conn,attr,service,data,server_response.words,offset,limit,op);
    if (status) {
        pool_release(data);
        return status==ATT_PENDING ? 0 : status;
    }
    unsigned pending=op==BLOB ? att_blob_response(conn,&server_response) :
                                att_read_response(conn,&server_response);
    return pending ? ATT_PENDING : 0;
}
static unsigned dispatch(AttEvent *event,uint16_t *failed,Byte *release)
{
    switch (event->opcode) {
    case MTU: exchange_mtu(event); return 0;
    case BY_VALUE: return find_by_value(event,failed);
    case BY_TYPE: return read_by_type(event,failed);
    case READ: case BLOB: return single_read(event,failed);
    case MULTIPLE: return read_multiple(event,failed);
    case BY_GROUP: return read_by_group(event,failed);
    case ATT_WRITE: return handle_write(event,failed,release);
    case ATT_PREPARE: {
        unsigned status=queue_prepared(event,failed);
        if (!status) *release=0;
        return status;
    }
    case ATT_COMMIT: return commit_prepared(event,failed);
    default: return 0;
    }
}
static void serve(AttEvent *event)
{
    Byte release=1;
    if (!att_tables.scratch) att_tables.scratch=pool_reserve(l2cap_mps(),0x4703);
    if (att_tables.scratch) {
        uint16_t failed=0;
        low_fill(&server_response,0,sizeof server_response);
        unsigned status=dispatch(event,&failed,&release);
        if (status==ATT_PENDING) defer_response(event->connection,event->opcode+1);
        else if (status && event->status!=0x14) {
            server_response.error.method=event->opcode;
            server_response.error.handle=failed;
            server_response.error.code=status;
            if (send_att_error(event->connection,&server_response)) defer_response(event->connection,ERROR);
        }
        att_acknowledge(event);
    }
    if (release) release_att(&event->body,event->opcode);
}
unsigned gatt_events(unsigned task,unsigned events)
{
    (void)task;
    if (!(events&MESSAGE)) return 0;
    AttEvent *event=take_task_message(att_defaults.queue);
    if (event) {
        if (event->kind==0xb0) serve(event);
        release_task_message(event);
    }
    return events^MESSAGE;
}

extern Service *service_for(unsigned);
extern void cancel_att_timer(Byte *);
extern unsigned schedule_once(WorkHandler,unsigned,unsigned,Byte *);

unsigned att_start_timeout(WorkHandler callback,unsigned argument,unsigned seconds,Byte *timer)
{
    return schedule_once(callback,argument,seconds*1600,timer);
}

/* Both original entries consist entirely of "return 0". No statically
 * identified caller establishes a more specific service contract. */
unsigned att_default_result(void)
{
    return 0;
}

unsigned gatt_default_result(void)
{
    return 0;
}

unsigned hid_client_config(unsigned handle,void *table)
{
    const Subscription *slot=find_subscription(handle,table);
    return slot ? slot->enabled : 0;
}

static __attribute__((noinline)) Methods *apply_lookup_methods(unsigned handle)
{
    for (MethodNode *node=att_tables.methods;node;node=node->next)
        if (node->service==handle) return (Methods *)node->methods;
    return NULL;
}
Methods *lookup_methods(unsigned handle)
{
    return apply_lookup_methods(handle);
}

Authorizer lookup_authorizer(unsigned handle)
{
    const Methods *methods=lookup_methods(handle);
    return methods ? methods->authorize : NULL;
}

unsigned service_length(unsigned handle)
{
    const Service *service=service_for(handle);
    return service ? service->count : 0;
}

unsigned service_key_size(unsigned handle)
{
    const Service *service=service_for(handle);
    return service ? service->key_size : 16;
}

void reset_indication(Transaction *tx)
{
    cancel_att_timer(&tx->timer);
    tx->task=ATT_IDLE;
}
