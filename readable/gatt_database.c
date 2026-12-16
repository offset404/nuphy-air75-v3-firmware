/* GATT attribute traversal, access, prepared writes and range responses. */
#include "att_internal.h"
extern Byte tx_credits;
extern void post_subscribed(unsigned,unsigned,unsigned);
extern unsigned send_info(unsigned,const AttData *),send_handle_pairs(unsigned,void *),send_multiple(unsigned,void *);
extern unsigned send_write_ack(unsigned),send_commit_ack(unsigned),send_prepared_ack(unsigned,Fragment *);
extern unsigned att_notify_packet(unsigned,AttValue *),att_indicate_packet(unsigned,AttValue *);
extern unsigned att_start_timeout(void (*)(unsigned),unsigned,unsigned,Byte *);
extern unsigned gap_attribute_length(const void *);
extern int equal_bytes(const void *,const void *,unsigned);

void release_prepared(Prepared *queue)
{
    for(Fragment *f=queue->parts; f<queue->parts+ATT_FRAGMENTS && f->handle; ++f){
        if(f->data) pool_release(f->data);
        low_fill(f,0,sizeof(*f));
    }
    queue->connection=ATT_FREE_HANDLE;
}

Prepared *prepared_for(unsigned handle)
{
    for(unsigned i=0;i<max_subscriptions;i++){
        Prepared *q=&att_tables.prepared[i];
        if(q->connection==handle) return q;
    }
    return NULL;
}

/* Adjacent fragments for a single handle may be delivered as one value. */
unsigned merge_prepared(const AttData *request,Prepared *queue)
{
    (void)request;
    Fragment *first=queue->parts;
    unsigned n=0;
    uint16_t total=0;
    while(n<ATT_FRAGMENTS && first[n].handle){
        Fragment *f=&first[n];
        if(f->handle!=first->handle || f->offset!=(uint16_t)(first->offset+total)) return 0;
        total+=f->length;
        n++;
    }
    if(n<2) return 1;
    Byte *joined=total ? pool_reserve(total,0x4704):NULL;
    if(!joined) return 0;
    uint16_t pos=0;
    for(unsigned i=0;i<n;i++){
        Fragment *f=&first[i];
        if(f->data){
            copy_bytes(joined+pos,f->data,f->length);
            pos+=f->length;
            pool_release(f->data);
        }
        if(i) low_fill(f,0,sizeof(*f));
    }
    first->data=joined;
    first->length=total;
    return 1;
}

static __attribute__((noinline)) Service *find_service(unsigned handle)
{
    for(ServiceNode *n=att_tables.head;n;n=n->next)
        if(n->service.records->handle==handle) return &n->service;
    return NULL;
}

Service *service_for(unsigned handle)
{
    return find_service(handle);
}

unsigned require_service_access(unsigned conn,unsigned service)
{
    unsigned status=check_link_parameters(conn,service_key_size(service),1);
    return status==5 || status==15 ? 8:status;
}

static __attribute__((noinline)) Attr *locate_attribute(unsigned handle,uint16_t *service)
{
    for(ServiceNode *n=att_tables.head;n;n=n->next){
        Service *s=&n->service;
        unsigned start=s->records->handle;
        if(handle<start || handle>=start+s->count) continue;
        for(unsigned i=0;i<s->count;i++){
            if(s->records[i].handle==handle){
                if(service) *service=start;
                return &s->records[i];
            }
        }
    }
    return NULL;
}

Attr *hid_attribute(unsigned handle,uint16_t *service)
{
    return locate_attribute(handle,service);
}

unsigned attribute_sink(unsigned conn,unsigned handle,Byte *data,unsigned length,unsigned offset,unsigned method)
{
    uint16_t service;
    Attr *a=hid_attribute(handle,&service);
    if(!a) return ATT_BAD_HANDLE;
    Methods *m=lookup_methods(service);
    if(!m || !m->write) return ATT_INTERNAL;
    unsigned result=m->write(conn,a,data,length,offset,method);
    if(!result && method!=0xfe && standard_type(a)==0x2902) post_subscribed(conn,handle,get16(data));
    return result;
}

unsigned commit_prepared(AttEvent *event,uint16_t *error)
{
    Prepared *q=prepared_for(event->connection);
    if(q){
        unsigned status=0;
        if(event->body.bytes[0]==1){
            int single=merge_prepared(&event->body,q);
            for(unsigned i=0;i<ATT_FRAGMENTS;i++){
                Fragment *f=&q->parts[i];
                if(!single && !f->handle) break;
                unsigned final=single || i==ATT_FRAGMENTS-1 || !f[1].handle;
                status=attribute_sink(event->connection,f->handle,f->data,f->length,f->offset,
                                      final ? ATT_COMMIT:ATT_PREPARE);
                if(status==ATT_PENDING) f->data=NULL;
                else if(status) *error=f->handle;
                if(final) break;
            }
        }
        release_prepared(q);
        if(status) return status==ATT_PENDING ? 0:status;
    }
    return send_commit_ack(event->connection) ? ATT_PENDING:0;
}

void bond_subscription(unsigned conn,unsigned handle,uint16_t bits)
{
    attribute_sink(conn,handle,(Byte *)&bits,2,0,0xfe);
}

static unsigned authorize_write(unsigned conn,unsigned handle)
{
    uint16_t service;
    Attr *a=hid_attribute(handle,&service);
    if(!a) return ATT_BAD_HANDLE;
    if(!(a->permissions&0x20)) return 0;
    Authorizer check=lookup_authorizer(service);
    return check ? check(conn,a,ATT_WRITE):ATT_INTERNAL;
}

unsigned queue_prepared(AttEvent *event,uint16_t *error)
{
    Fragment *part=&event->body.fragment;
    unsigned status=authorize_write(event->connection,part->handle);
    if(!status){
        Prepared *q=prepared_for(event->connection);
        if(!q){
            q=prepared_for(ATT_FREE_HANDLE);
            if(q) q->connection=event->connection;
        }
        status=9;
        for(unsigned i=0;q && i<ATT_FRAGMENTS;i++){
            if(q->parts[i].handle) continue;
            q->parts[i]=*part;
            Fragment echo=*part;
            echo.data=allocate_att(event->connection,23,part->length,NULL,0x10);
            if(!echo.data){ status=ATT_MEMORY; break; }
            copy_bytes(echo.data,part->data,part->length);
            return send_prepared_ack(event->connection,&echo) ? ATT_PENDING:0;
        }
    }
    *error=part->handle;
    return status;
}

unsigned handle_write(AttEvent *event,uint16_t *error,Byte *release)
{
    AttValue *v=&event->body.write;
    unsigned status=authorize_write(event->connection,v->handle);
    if(!status){
        status=attribute_sink(event->connection,v->handle,v->data,v->size,0,v->command ? ATT_WRITE_CMD:event->opcode);
        if(!status) return !v->command && send_write_ack(event->connection) ? ATT_PENDING:0;
        if(status==ATT_PENDING){
            *release=0;
            return 0;
        }
    }
    *error=v->handle;
    return v->command ? 0:status;
}

static unsigned value_security(unsigned conn,unsigned handle)
{
    uint16_t service=0;
    hid_attribute(handle,&service);
    return check_link_parameters(conn,service_key_size(service),1);
}

unsigned send_indication(unsigned conn,AttValue *v,unsigned secure,unsigned task)
{
    Transaction *tx=transaction_for(conn);
    if(!tx) return 2;
    if(tx->timer==ATT_EXPIRED) return ATT_TIMEOUT;
    if(tx->timer!=ATT_IDLE) return ATT_PENDING;
    unsigned status=secure ? value_security(conn,v->handle):0;
    if(status) return status;
    status=att_indicate_packet(conn,v);
    if(!status && task!=255){
        att_start_timeout(indication_timeout,(uintptr_t)tx,30,&tx->timer);
        tx->task=task;
    }
    return status;
}

Attr *bond_first_attribute(unsigned start,unsigned end,const Byte *uuid,unsigned size,uint16_t *service)
{
    for(ServiceNode *n=att_tables.head;n;n=n->next){
        Service *s=&n->service;
        for(unsigned i=0;i<s->count;i++){
            Attr *a=&s->records[i];
            if(a->handle>=start && a->handle<=end &&
               (!size || att_uuid_equal(a->type.uuid,a->type.size,uuid,size))){
                if(service) *service=s->records->handle;
                return a;
            }
        }
    }
    return NULL;
}

unsigned check_type_range(unsigned conn,const AttRange *range)
{
    (void)conn;
    if(!range->start || range->start>range->end) return ATT_BAD_HANDLE;
    return bond_first_attribute(range->start,range->end,range->uuid,range->size,NULL) ? 0:ATT_NOT_FOUND;
}

unsigned check_value_range(unsigned conn,const AttRange *range)
{
    return check_type_range(conn,range);
}

unsigned check_group_range(unsigned conn,const AttRange *range)
{
    if(!range->start || range->start>range->end) return ATT_BAD_HANDLE;
    if(!att_uuid_equal(gap_standard_uuids+0x30,2,range->uuid,range->size)) return 16;
    return check_type_range(conn,range);
}

unsigned find_information(unsigned conn,const AttRange *range)
{
    if(!range->start || range->start>range->end) return ATT_BAD_HANDLE;
    AttData response={0};
    Byte limit=0;
    Byte *p=NULL;
    /* The stock cursor advances by one even when the table has gaps. */
    for(unsigned start=range->start; ;start++){
        Attr *a=bond_first_attribute(start,range->end,NULL,0,NULL);
        if(!a) break;
        if(!p){
            uint16_t capacity;
            p=allocate_att(conn,5,0xffff,&capacity,0x22);
            if(!p) return ATT_MEMORY;
            response.info.data=p;
            response.info.format=a->type.size==2 ? 1:2;
            limit=capacity/(a->type.size==2 ? 4:18);
        }
        unsigned width=response.info.format==1 ? 2:16;
        if(response.info.count && a->type.size!=width) break;
        put16(p,a->handle);
        copy_bytes(p+2,a->type.uuid,width);
        p+=width+2;
        if(++response.info.count>=limit || a->handle==0xffff) break;
    }
    if(!response.info.count) return ATT_NOT_FOUND;
    if(send_info(conn,&response) && post_to_peer(conn,ATT_PENDING,5,&response))
        pool_release(response.info.data);
    return 0;
}

unsigned send_notification(unsigned conn,AttValue *v,unsigned secure)
{
    if(tx_credits<2) return ATT_PENDING;
    Transaction *tx=transaction_for(conn);
    if(tx && tx->timer==ATT_EXPIRED) return ATT_TIMEOUT;
    unsigned status=secure ? value_security(conn,v->handle):0;
    return status ? status:att_notify_packet(conn,v);
}

unsigned check_prepare_access(unsigned conn,unsigned permissions,unsigned service)
{
    if(permissions&0x20) return require_service_access(conn,service);
    if(permissions&0x88) return check_link_parameters(conn,service_key_size(service),!!(permissions&8));
    return permissions&2 ? 0:3;
}

unsigned check_command_access(unsigned conn,unsigned permissions,unsigned service,const AttValue *v)
{
    unsigned status=check_prepare_access(conn,permissions,service);
    if(!(permissions&0x20) && (permissions&0x88) && status && v->command && v->signed_write) return 0;
    return status;
}

static __attribute__((noinline)) unsigned check_value_write(unsigned conn,const AttValue *v)
{
    uint16_t service;
    Attr *a=hid_attribute(v->handle,&service);
    return a ? check_command_access(conn,a->permissions,service,v):ATT_BAD_HANDLE;
}

unsigned validate_write(unsigned conn,const AttValue *v)
{
    return check_value_write(conn,v);
}

unsigned validate_prepare(unsigned conn,const Fragment *v)
{
    uint16_t service;
    Attr *a=hid_attribute(v->handle,&service);
    return a ? check_prepare_access(conn,a->permissions,service):ATT_BAD_HANDLE;
}

static int is_type(const Attr *a,unsigned offset)
{
    return att_uuid_equal(gap_standard_uuids+offset,2,a->type.uuid,a->type.size);
}

Attr *bond_next_attribute(const Attr *a,unsigned end,unsigned service,uint16_t *last)
{
    uint16_t next_service=0;
    Attr *next=a->handle==0xffff ? NULL:
        bond_first_attribute(a->handle+1,end,a->type.uuid,a->type.size,&next_service);
    unsigned boundary=a->handle;
    unsigned whole_service=is_type(a,0x30) || is_type(a,0x38);
    if(!whole_service && is_type(a,0x10)){
        if(next && next_service==service) boundary=next->handle-1;
        else { boundary=service; whole_service=1; }
    }
    if(whole_service){
        unsigned count=service_length(boundary);
        if(count) boundary+=count-1;
    }
    if(last) *last=boundary;
    return next;
}

static void include_target(unsigned start,Byte *out,uint16_t *size)
{
    uint16_t owner,end=start;
    put16(out,start);
    *size=4;
    Attr *target=hid_attribute(start,&owner);
    if(target){
        AttType *type=target->data;
        if(!bond_next_attribute(target,0xffff,owner,&end) && !is_type(target,0x38)) end=0xffff;
        if(type->size==2){
            copy_bytes(out+4,type->uuid,2);
            *size=6;
        }
    }
    put16(out+2,end);
}

unsigned bond_read_attribute(unsigned conn,Attr *a,unsigned service,Byte *out,uint16_t *size,unsigned offset,unsigned limit,unsigned method)
{
    if(a->permissions&0x10){
        Authorizer check=lookup_authorizer(service);
        if(!check) return ATT_INTERNAL;
        unsigned status=check(conn,a,10);
        if(status) return status;
    }
    Byte *data=a->data;
    unsigned type=standard_type(a);
    if(type==0x2901){
        unsigned length=gap_attribute_length(data);
        if(offset>length) return 7;
        *size=length-offset<limit ? length-offset:limit;
        copy_bytes(out,data+offset,*size);
        return 0;
    }
    if((type>=0x2800 && type<=0x2803) || (type>=0x2900 && type<=0x2904)){
        if(offset) return 11;
        switch(type){
        case 0x2800: case 0x2801: {
            const AttType *value=a->data;
            *size=value->size;
            copy_bytes(out,value->uuid,*size);
            break;
        }
        case 0x2802: include_target(get16(data),out,size); break;
        case 0x2803: {
            *size=1;
            out[0]=*data;
            Attr *value=hid_attribute(a->handle+1,NULL);
            if(value){
                *size+=2+value->type.size;
                put16(out+1,value->handle);
                copy_bytes(out+3,value->type.uuid,value->type.size);
            } else {
                *size+=4;
                low_fill(out+1,0,4);
            }
            break;
        }
        case 0x2902: *size=2; put16(out,hid_client_config(conn,data)); break;
        case 0x2904:
            *size=7;
            copy_bytes(out,data,5);
            put16(out+5,get16(data+6));
            break;
        default: *size=2; put16(out,get16(data)); break;
        }
        return 0;
    }
    Methods *m=lookup_methods(service);
    return m && m->read ? m->read(conn,a,out,size,offset,limit,method):ATT_INTERNAL;
}

static unsigned read_to_scratch(AttEvent *event,Attr *a,unsigned service,uint16_t limit)
{
    return bond_read_attribute(event->connection,a,service,att_tables.scratch,
                               &att_tables.length,0,limit,event->opcode);
}

unsigned read_multiple(AttEvent *event,uint16_t *error)
{
    int limit=(int)get_att_mtu(event->connection)-1;
    for(unsigned i=0;i<event->body.multiple.count && att_response.length<limit;i++){
        unsigned handle=event->body.multiple.handles[i];
        uint16_t service;
        Attr *a=hid_attribute(handle,&service);
        unsigned status=a ? read_to_scratch(event,a,service,limit):ATT_BAD_HANDLE;
        if(status){
            *error=handle;
            if(att_response.data) pool_release(att_response.data);
            return status;
        }
        if(!att_response.data){
            att_response.data=allocate_att(event->connection,15,0xffff,NULL,0x14);
            if(!att_response.data){ *error=handle; return ATT_MEMORY; }
        }
        if(att_tables.length+att_response.length>limit) att_tables.length=limit-att_response.length;
        copy_bytes(att_response.data+att_response.length,att_tables.scratch,att_tables.length);
        att_response.length+=att_tables.length;
    }
    return send_multiple(event->connection,&att_response) ? ATT_PENDING:0;
}

unsigned find_by_value(AttEvent *event,uint16_t *error)
{
    int mtu=get_att_mtu(event->connection);
    FindValue *query=&event->body.find;
    uint16_t service,used=0;
    Attr *a=bond_first_attribute(query->start,query->end,query->uuid,query->size,&service);
    while(a && used<mtu-5){
        unsigned match=!read_to_scratch(event,a,service,mtu-7) && query->length==att_tables.length &&
                       equal_bytes(query->value,att_tables.scratch,att_tables.length);
        if(match && !att_response.data){
            att_response.data=allocate_att(event->connection,7,0xffff,NULL,0x11);
            if(!att_response.data){ *error=query->start; return ATT_MEMORY; }
        }
        uint16_t last,found=a->handle;
        a=bond_next_attribute(a,query->end,service,&last);
        if(match && found){
            put16(att_response.data+used,found);
            put16(att_response.data+used+2,a ? last:0xffff);
            used+=4;
        }
    }
    if(!used){ *error=query->start; return ATT_NOT_FOUND; }
    att_response.length=used/4;
    return send_handle_pairs(event->connection,&att_response) ? ATT_PENDING:0;
}
