/* Read side of three GATT services. The stack passes a 16-byte attribute
 * record and provides space for fixed-length values. Offset and MTU apply
 * only to the Report Map and the Device Information characteristics. */
#include "attribute.h"
typedef struct {
    uint16_t handle, reserved;
    uint8_t id, type, protocol, padding;
} Report;
_Static_assert(sizeof(Attribute)==16 && sizeof(Report)==8,"GATT table layout");
typedef unsigned (*ReportCallback)(unsigned id,unsigned type,unsigned uuid,
                                    unsigned read,uint16_t *length,uint8_t *data);
extern uint8_t battery_percent;
extern const uint8_t hid_protocol, report_count;
extern const uint16_t report_map_size;
extern const Report *report_table;
extern ReportCallback *report_callbacks;
extern void copy_bytes(void *, const void *, unsigned);
enum { OK=0, BAD_OFFSET=7, UNKNOWN=10, NOT_LONG=11 };
enum {
    BATTERY=0x2a19, BOOT_KEYBOARD=0x2a22, SYSTEM_ID=0x2a23,
    BOOT_OUTPUT=0x2a32, BOOT_MOUSE=0x2a33, HID_INFO=0x2a4a,
    REPORT_MAP=0x2a4b, REPORT=0x2a4d, PROTOCOL=0x2a4e, PNP_ID=0x2a50,
    EXTERNAL_REFERENCE=0x2907, REPORT_REFERENCE=0x2908
};
static unsigned uuid16(const Attribute *a) {
    return a->uuid[0] | ((unsigned)a->uuid[1]<<8);
}
static unsigned read_part(const uint8_t *value,unsigned size,uint8_t *out,
                          uint16_t *length,unsigned offset,unsigned limit) {
    if (offset>=size) return BAD_OFFSET;
    unsigned available=size-offset;
    *length=available<limit ? available : limit;
    copy_bytes(out,value+offset,*length);
    return OK;
}
static __attribute__((noinline)) unsigned battery_value(
        const Attribute *a,uint8_t *out,uint16_t *length) {
    switch (uuid16(a)) {
    case BATTERY:
        *length=1;
        *out=battery_percent;
        return OK;
    case REPORT_REFERENCE:
        *length=2;
        copy_bytes(out,a->data,2);
        return OK;
    default:
        return UNKNOWN;
    }
}
unsigned battery_read(unsigned connection,const Attribute *a,uint8_t *out,
                      uint16_t *length,unsigned offset,unsigned limit) {
    (void)connection; (void)limit;
    return offset ? NOT_LONG : battery_value(a,out,length);
}
unsigned device_info_read(unsigned connection,const Attribute *a,uint8_t *out,
                          uint16_t *length,unsigned offset,unsigned limit) {
    (void)connection;
    /* System ID, model, serial, firmware, hardware, software, vendor,
       regulatory data. The ninth characteristic is PnP ID. */
    static const uint8_t lengths[]={8,12,13,17,17,17,5,14};
    unsigned id=uuid16(a), size;
    if (id>=SYSTEM_ID && id<SYSTEM_ID+sizeof lengths) size=lengths[id-SYSTEM_ID];
    else if (id==PNP_ID) size=7;
    else {
        *length=0;
        return UNKNOWN;
    }
    return read_part(a->data,size,out,length,offset,limit);
}
unsigned hid_read(unsigned connection,const Attribute *a,uint8_t *out,
                  uint16_t *length,unsigned offset,unsigned limit) {
    (void)connection;
    unsigned id=uuid16(a);
    if (id==REPORT_MAP) return read_part(a->data,report_map_size,out,length,offset,limit);
    if (offset) return NOT_LONG;
    switch (id) {
    case REPORT: case BOOT_KEYBOARD: case BOOT_OUTPUT: case BOOT_MOUSE:
        for (unsigned i=0; i<report_count; ++i) {
            const Report *r=&report_table[i];
            if (r->handle==a->handle && r->protocol==hid_protocol)
                return report_callbacks[0](r->id,r->type,id,1,length,out);
        }
        *length=0;
        return OK;
    case HID_INFO:
        *length=4;
        break;
    case REPORT_REFERENCE: case EXTERNAL_REFERENCE:
        *length=2;
        break;
    case PROTOCOL:
        *length=1;
        *out=*a->data;
        return OK;
    default:
        return OK;
    }
    copy_bytes(out,a->data,*length);
    return OK;
}
