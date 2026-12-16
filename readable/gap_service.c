/* Generic Access profile service. Only the device name supports partial
 * writes. The other values have fixed sizes in this service definition. */
#include "radio_abi.h"

typedef struct {
    Byte uuid_size, padding[3];
    const Byte *uuid;
    Byte permissions, reserved;
    uint16_t handle;
    Byte *data;
} Entry;
typedef unsigned (*Read)(unsigned,const Entry *,Byte *,uint16_t *,unsigned,unsigned);
typedef unsigned (*Write)(unsigned,const Entry *,const Byte *,unsigned,unsigned);
typedef struct { Read read; Write write; void (*authorize)(void); } Methods;
typedef struct { Entry entries[9]; Methods methods; } Service;
typedef struct {
    Byte appearance, resolution, resolution_properties, name, preference, reserved[3];
    uint16_t intervals[4];
} Values;
typedef struct {
    uint16_t appearance;
    Byte capacity, registered;
    void (**callback)(unsigned,unsigned);
} Options;
_Static_assert(offsetof(Service,methods)==144 && offsetof(Values,intervals)==8,"GAP attribute ABI");
extern Service gap_service;
extern Values gap_values;
extern Options gap_service_options;
extern const Byte gap_standard_uuids[];
extern void *pool_reserve(unsigned,unsigned);
extern void pool_release(void *), fill_bytes(void *,unsigned,unsigned), copy_bytes(void *,const void *,unsigned);
extern unsigned gap_attribute_length(const Byte *), register_gatt_attributes(Entry *,unsigned,unsigned,Methods *);
extern unsigned gap_start(unsigned,unsigned), configure_observer(unsigned), attach_broadcaster(void);
extern void gap_attach_identity(Byte *,Byte *,uint32_t *), set_initiator_callbacks(void), attach_peripheral(void);
extern unsigned register_central_security(void), register_peripheral_security(void);

enum { NAME=0x2a00, APPEARANCE=0x2a01, PRIVACY=0x2a02, RECONNECT=0x2a03,
       PREFERRED=0x2a04, ADDRESS_RESOLUTION=0x2aa6, KEY_MATERIAL=0x2b88 };
static unsigned uuid(const Entry *attribute)
{
    return attribute->uuid_size==2 ? attribute->uuid[0] | (attribute->uuid[1]<<8) : 0;
}

void gap_permissions(unsigned flags,Byte *permissions,Byte *properties)
{
    *permissions=(*permissions&~0xaa)|(flags&0xaa);
    if (flags&0xaa) *properties|=12;
    else if (!flags) *properties&=~12;
}

unsigned read_gap_attribute(unsigned connection,const Entry *attribute,Byte *out,
                            uint16_t *length,unsigned offset,unsigned maximum)
{
    (void)connection;
    if (offset) return 11;
    unsigned size;
    switch (uuid(attribute)) {
    case NAME:
        size=(uint16_t)gap_attribute_length(attribute->data);
        if (size>maximum) size=maximum;
        break;
    case APPEARANCE: size=2; break;
    case ADDRESS_RESOLUTION: case PRIVACY: size=1; break;
    case RECONNECT: size=6; break;
    case KEY_MATERIAL: size=24; break;
    case PREFERRED: size=attribute->data ? 8 : 0; break;
    default: *length=0; return 1;
    }
    *length=size;
    if (size) copy_bytes(out,attribute->data,size);
    return 0;
}

unsigned write_gap_attribute(unsigned connection,const Entry *attribute,const Byte *data,
                             unsigned size,unsigned offset)
{
    unsigned field=uuid(attribute);
    if (field==NAME) {
        unsigned capacity=gap_service_options.capacity;
        if (offset>(uint16_t)gap_attribute_length(attribute->data)) return 7;
        if (offset+size>capacity) return 13;
        copy_bytes(attribute->data+offset,data,size);
        fill_bytes(attribute->data+offset+size,0,capacity+1-offset-size);
    } else {
        if (field==ADDRESS_RESOLUTION) return 3;
        if (field!=APPEARANCE && field!=PRIVACY && field!=RECONNECT) return 1;
        if (offset) return 11;
        if (size!=(field==APPEARANCE ? 2u : field==PRIVACY ? 1u : 6u)) return 13;
        if (field==PRIVACY) {
            if (*data>1) return 0x80;
            *attribute->data=*data;
            return 0;
        }
        copy_bytes(attribute->data,data,size);
    }
    void (**callback)(unsigned,unsigned)=gap_service_options.callback;
    if (callback && *callback) (*callback)(connection,field-NAME);
    return 0;
}

static __attribute__((noinline)) void attribute(unsigned index,unsigned offset,void *value)
{
    Entry *attr=gap_service.entries+index;
    attr->uuid_size=2;
    attr->uuid=gap_standard_uuids+offset;
    attr->permissions=1;
    attr->handle=0;
    attr->data=value;
}

void init_gap_attributes(void)
{
    gap_service_options.callback=NULL;
    gap_service_options.registered=gap_service_options.capacity=0;
    gap_service_options.appearance=0;
    gap_values.intervals[0]=80;
    gap_values.intervals[1]=160;
    gap_values.intervals[2]=0;
    gap_values.intervals[3]=1000;
    gap_values.resolution=1;
    gap_values.name=gap_values.appearance=gap_values.preference=gap_values.resolution_properties=2;
    attribute(0,48,(void *)gap_standard_uuids);
    attribute(1,16,&gap_values.name);
    attribute(2,24,NULL);
    attribute(3,16,&gap_values.appearance);
    attribute(4,8,&gap_service_options.appearance);
    attribute(5,16,&gap_values.preference);
    attribute(6,44,gap_values.intervals);
    attribute(7,16,&gap_values.resolution_properties);
    attribute(8,12,&gap_values.resolution);
    gap_service.methods=(Methods){read_gap_attribute,write_gap_attribute,NULL};
}

static __attribute__((noinline)) unsigned set_attribute_option(unsigned field,unsigned length,const void *data)
{
    unsigned index;
    switch (field) {
    case 0: {
        if (length>248) return 24;
        Entry *attr=gap_service.entries+2;
        if (attr->data) {
            pool_release(attr->data);
            gap_service_options.capacity=0;
        }
        attr->data=pool_reserve(length+1,0x4710);
        if (!attr->data) return 24;
        fill_bytes(attr->data,0,length+1);
        copy_bytes(attr->data,data,length);
        gap_service_options.capacity=length;
        return 0;
    }
    case 1:
        if (length!=2) return 24;
        gap_service_options.appearance=*(const uint16_t *)data;
        return 0;
    case 4:
        if (length!=8) return 24;
        copy_bytes(gap_values.intervals,data,8);
        return 0;
    case 6: case 7:
        if (length!=1) return 24;
        index=field==6 ? 2 : 4;
        gap_permissions(*(const Byte *)data,&gap_service.entries[index].permissions,
                        gap_service.entries[index-1].data);
        return 0;
    case 9:
        if (length!=1) return 24;
        gap_values.resolution=*(const Byte *)data;
        return 0;
    default: return 2;
    }
}

unsigned configure_gap_value(unsigned field,unsigned length,const void *data)
{
    return set_attribute_option(field,length,data);
}

static __attribute__((noinline)) unsigned register_gap_once(unsigned flags)
{
    if (gap_service_options.registered) return 0;
    gap_service_options.registered=1;
    if (!(flags&1)) return 0;
    return register_gatt_attributes(gap_service.entries,9,16,&gap_service.methods);
}

unsigned hid_init_gap(unsigned flags)
{
    return register_gap_once(flags);
}

unsigned role_initialize_gap(unsigned task,unsigned roles,unsigned slots,
                             void *identity,void *signing,uint32_t *counter)
{
    if (roles!=1 && roles!=2 && roles!=4 && roles!=8 && roles!=12) return 2;
    unsigned result=gap_start(task,roles);
    if (result) return result;
    if (roles&12) gap_attach_identity(identity,signing,counter);
    if (roles&10) configure_observer(slots);
    if (roles&8) {
        set_initiator_callbacks();
        register_central_security();
    }
    if (roles&5) attach_broadcaster();
    if (roles&4) {
        attach_peripheral();
        register_peripheral_security();
    }
    return 0;
}
