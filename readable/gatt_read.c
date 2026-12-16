/* GATT read permissions, request validation and response construction.
 * The database exposes one scratch value at a time. Only rows of equal
 * size can be returned together by Read By Type or Read By Group Type. */
#include "att_internal.h"

extern Attr *hid_attribute(unsigned handle,uint16_t *service);
extern Attr *bond_next_attribute(const Attr *,unsigned end,unsigned service,uint16_t *last);
extern unsigned bond_read_attribute(unsigned conn,Attr *,unsigned service,Byte *out,
                                    uint16_t *size,unsigned offset,unsigned limit,unsigned method);
extern unsigned att_group_response(unsigned,const AttResponse *);
extern unsigned att_type_response(unsigned,const AttResponse *);

enum {
    READ_ENABLED=1, READ_AUTHENTICATED=4, READ_AUTHORIZED=16, READ_ENCRYPTED=64,
    READ_FORBIDDEN=2, AUTHENTICATION_REQUIRED=5, AUTHORIZATION_REQUIRED=8,
    ENCRYPTION_REQUIRED=15, TYPE_REPLY=9, GROUP_REPLY=17
};

unsigned can_read_attribute(unsigned conn,unsigned permissions,unsigned service)
{
    if (permissions&READ_AUTHORIZED) {
        unsigned status=check_link_parameters(conn,service_key_size(service),1);
        if (status==AUTHENTICATION_REQUIRED || status==ENCRYPTION_REQUIRED)
            return AUTHORIZATION_REQUIRED;
        return status;
    }
    if (permissions&READ_AUTHENTICATED)
        return check_link_parameters(conn,service_key_size(service),1);
    if (permissions&READ_ENCRYPTED)
        return check_link_parameters(conn,service_key_size(service),0);
    return permissions&READ_ENABLED ? 0:READ_FORBIDDEN;
}

unsigned check_multiple_reads(unsigned conn,AttData *request)
{
    /* Handles can start on an odd byte in the incoming ATT payload.
     * The error response uses the first pair as its offending handle. */
    for (unsigned i=0;i<request->multiple.count;i++) {
        Byte *handles=(Byte *)request->multiple.handles;
        uint16_t service;
        Attr *a=hid_attribute(get16(handles+2*i),&service);
        unsigned status=a ? can_read_attribute(conn,a->permissions,service):ATT_BAD_HANDLE;
        if (status) {
            handles[0]=handles[2*i];
            handles[1]=handles[2*i+1];
            return status;
        }
    }
    return 0;
}

unsigned check_single_read(unsigned conn,AttData *request)
{
    uint16_t service;
    Attr *a=hid_attribute(request->words[0],&service);
    return a ? can_read_attribute(conn,a->permissions,service):ATT_BAD_HANDLE;
}

static unsigned fetch_value(const AttEvent *event,Attr *a,unsigned service,uint16_t limit)
{
    unsigned status=can_read_attribute(event->connection,a->permissions,service);
    if (status) return status;
    return bond_read_attribute(event->connection,a,service,att_tables.scratch,&att_tables.length,
                               0,limit,event->opcode);
}

static unsigned submit_rows(unsigned conn,unsigned used,int grouped)
{
    /* Division by zero on RV32 returns all bits set. Normal replies have
     * at least two bytes per row for the attribute handle. */
    att_response.count=att_response.stride ? used/att_response.stride:UINT16_MAX;
    unsigned status=grouped ? att_group_response(conn,&att_response)
                           : att_type_response(conn,&att_response);
    return status ? ATT_PENDING:0;
}

unsigned read_by_group(AttEvent *event,uint16_t *failed)
{
    const AttRange *range=&event->body.range;
    int mtu=(int)get_att_mtu(event->connection);
    uint16_t service,used=0;
    Attr *a=bond_first_attribute(range->start,range->end,range->uuid,range->size,&service);
    unsigned status=0;
    while (a) {
        status=fetch_value(event,a,service,mtu-6);
        if (status) {
            *failed=a->handle;
            break;
        }
        if (!used) {
            att_response.data=allocate_att(event->connection,GROUP_REPLY,0xffff,NULL,0x12);
            if (!att_response.data) {
                *failed=a->handle;
                return ATT_MEMORY;
            }
            att_response.stride=att_tables.length+4;
        } else if (att_response.stride!=att_tables.length+4 || used+att_response.stride>=mtu-5)
            break;
        /* Each row starts with the first and last handles of the group.
         * The last group in the database ends at handle 0xffff. */
        put16(att_response.data+used,a->handle);
        uint16_t last;
        a=bond_next_attribute(a,range->end,service,&last);
        put16(att_response.data+used+2,a ? last:0xffff);
        used+=4;
        copy_bytes(att_response.data+used,att_tables.scratch,att_tables.length);
        used+=att_tables.length;
    }
    if (used) return submit_rows(event->connection,used,1);
    *failed=range->start;
    return status ? status:ATT_NOT_FOUND;
}

unsigned read_by_type(AttEvent *event,uint16_t *failed)
{
    const AttRange *range=&event->body.range;
    uint16_t handle=range->start,used=0;
    int mtu=(int)get_att_mtu(event->connection);
    unsigned status=ATT_NOT_FOUND;
    while (used<mtu-3) {
        uint16_t service;
        Attr *a=bond_first_attribute(handle,range->end,range->uuid,range->size,&service);
        if (!a) break;
        handle=a->handle;
        unsigned error=fetch_value(event,a,service,mtu-4);
        if (error) {
            status=error;
            break;
        }
        if (!used) {
            att_response.data=allocate_att(event->connection,TYPE_REPLY,0xffff,NULL,0x13);
            if (!att_response.data) {
                *failed=handle;
                return ATT_MEMORY;
            }
            att_response.stride=att_tables.length+2;
        } else if (att_response.stride!=att_tables.length+2) break;
        if (used+att_tables.length>=mtu-3) break;
        put16(att_response.data+used,a->handle);
        used+=2;
        copy_bytes(att_response.data+used,att_tables.scratch,att_tables.length);
        used+=att_tables.length;
        if (handle!=0xffff) handle++;
    }
    if (used) return submit_rows(event->connection,used,0);
    *failed=handle;
    return status;
}
