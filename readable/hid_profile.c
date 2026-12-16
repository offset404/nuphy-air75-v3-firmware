/* Peripheral-side HID report and Scan Parameters service handlers.
 * Handles are filled by the GATT server when it publishes the attributes. */
#include "attribute.h"
#include <stddef.h>

enum {
    CCCD=0x2902, BOOT_OUTPUT=0x2a32, CONTROL_POINT=0x2a4c,
    REPORT=0x2a4d, PROTOCOL=0x2a4e, SCAN_INTERVAL_WINDOW=0x2a4f,
    OUTPUT=2, FEATURE=3, WRITE=0, READ=1, SUBSCRIBE=2, UNSUBSCRIBE=3,
    UNKNOWN=10, NOT_LONG=11, BAD_LENGTH=13, BAD_VALUE=0x80,
    NOTIFICATION=0x1b, NOTIFY=1
};

typedef struct {
    uint16_t value_handle, config_handle;
    uint8_t id, type, protocol, reserved;
} ReportMap;
typedef struct {
    unsigned (*report)(unsigned, unsigned, unsigned, unsigned, uint16_t *, uint8_t *);
    void (*control)(unsigned);
} HidCallbacks;
typedef struct {
    uint8_t boot, unused0, feature, unused1, output;
    uint8_t padding[7];
    void (*output_changed)(unsigned);
} LedReports;
typedef struct { uint16_t handle, length; uint8_t *data; } Notification;
_Static_assert(sizeof(Attribute)==16 && sizeof(ReportMap)==8 &&
               offsetof(LedReports,output_changed)==12,"HID profile ABI");

extern const uint8_t hid_protocol, report_count;
extern uint8_t peripheral_task;
extern const ReportMap *report_table;
extern const HidCallbacks *report_callbacks;
extern LedReports hid_led_reports;
extern unsigned write_subscription(unsigned,const Attribute *,const uint8_t *,unsigned,unsigned,unsigned);
extern void stop_radio_event(unsigned,unsigned);
extern void copy_bytes(void *,const void *,unsigned);

static unsigned uuid16(const Attribute *attr)
{
    return attr->uuid[0] | (attr->uuid[1]<<8);
}

unsigned hid_write(unsigned connection,const Attribute *attr,uint8_t *value,
                   uint16_t length,unsigned offset)
{
    if (offset) return NOT_LONG;
    unsigned uuid = uuid16(attr);
    if (uuid == REPORT || uuid == BOOT_OUTPUT) {
        for (unsigned i=0; i<report_count; ++i) {
            const ReportMap *r = &report_table[i];
            if (r->value_handle==attr->handle && r->protocol==hid_protocol)
                return report_callbacks->report(r->id,r->type,uuid,WRITE,&length,value);
        }
    } else if (uuid == CCCD) {
        unsigned status = write_subscription(connection,attr,value,length,offset,NOTIFY);
        if (status) return status;
        for (unsigned i=0; i<report_count; ++i) {
            const ReportMap *r = &report_table[i];
            if (r->config_handle != attr->handle) continue;
            unsigned event = value[0]==NOTIFY && !value[1] ? SUBSCRIBE : UNSUBSCRIBE;
            report_callbacks->report(r->id,r->type,uuid,event,&length,value);
            break;  /* The subscription result takes precedence over the hook. */
        }
    } else if (uuid == CONTROL_POINT || uuid == PROTOCOL) {
        if (length != 1) return BAD_LENGTH;
        unsigned mode = value[0];
        if (mode > 1) return BAD_VALUE;
        if (uuid == PROTOCOL) {
            *(uint8_t *)attr->data = mode;
            mode += 2;
        }
        report_callbacks->control(mode);
    }
    return 0;
}

unsigned hid_store_output(unsigned id,unsigned type,unsigned uuid,unsigned length,
                          const uint8_t *data)
{
    (void)id;
    if (uuid == BOOT_OUTPUT) {
        if (length != 1) return BAD_LENGTH;
        hid_led_reports.boot = *data;
    } else if (uuid == REPORT) {
        if (type != OUTPUT && type != FEATURE) return UNKNOWN;
        if (length != 1) return BAD_LENGTH;
        if (type == OUTPUT) {
            hid_led_reports.output = *data;
            if (hid_led_reports.output_changed) hid_led_reports.output_changed(*data);
        } else {
            hid_led_reports.feature = *data;
        }
    }
    return 0;
}

unsigned hid_load_output(unsigned id,unsigned type,unsigned uuid,uint16_t *length,
                         uint8_t *data)
{
    (void)id;
    if (uuid == BOOT_OUTPUT) {
        *data = hid_led_reports.boot;
    } else if (uuid == REPORT && type == OUTPUT) {
        *data = hid_led_reports.output;
        /* Firmware invokes the same host-LED callback on reads. */
        if (hid_led_reports.output_changed) hid_led_reports.output_changed(*data);
    } else if (uuid == REPORT && type == FEATURE) {
        *data = hid_led_reports.feature;
    } else {
        *length = 0;
        return 0;
    }
    *length = 1;
    return 0;
}

static __attribute__((noinline)) unsigned write_profile(unsigned id,unsigned type,
                                                       unsigned uuid,uint16_t *length,
                                                       uint8_t *data)
{
    /* This profile consumes the low byte of the GATT length on writes. */
    if (uuid == REPORT && type == OUTPUT) {
        if ((uint8_t)*length != 1) return BAD_LENGTH;
        stop_radio_event(peripheral_task,0x10);
    }
    return hid_store_output(id,type,uuid,(uint8_t)*length,data);
}

unsigned hid_profile_access(unsigned id,unsigned type,unsigned uuid,unsigned operation,
                            uint16_t *length,uint8_t *data)
{
    if (operation == READ) return hid_load_output(id,type,uuid,length,data);
    if (operation != WRITE) return 0;
    return write_profile(id,type,uuid,length,data);
}

extern Attribute hid_attributes[42];
extern const uint8_t hid_att_callbacks[];
extern uint8_t hid_cccd[5][16], hid_extra_cccd[16];
extern ReportMap hid_registered_reports[20];
extern const uint16_t hid_references[][2];
extern void hid_clear_config(unsigned,void *);
extern unsigned register_gatt_attributes(Attribute *,unsigned,unsigned,const void *);
extern unsigned battery_property(unsigned,void *);
extern void store_tagged(unsigned,ReportMap *);

static void map_report(unsigned index,unsigned attr_index,unsigned notify,
                       unsigned reference,unsigned protocol)
{
    ReportMap *r = &hid_registered_reports[index];
    r->value_handle = hid_attributes[attr_index].handle;
    r->config_handle = notify ? hid_attributes[attr_index+1].handle : 0;
    uint16_t pair = hid_references[reference][0];
    r->id = pair;
    r->type = pair >> 8;
    r->protocol = protocol;
}

unsigned register_hid_profile(void)
{
    /* Registration order matters: descriptor handles are assigned here.
     * The table advertises capacity 20. Only its first ten slots are set. */
    hid_clear_config(0xffff,hid_cccd[2]);
    hid_clear_config(0xffff,hid_cccd[0]);
    hid_clear_config(0xffff,hid_cccd[1]);
    hid_clear_config(0xffff,hid_extra_cccd);
    hid_clear_config(0xffff,hid_cccd[4]);
    hid_clear_config(0xffff,hid_cccd[3]);
    unsigned result = register_gatt_attributes(hid_attributes,42,16,hid_att_callbacks);
    battery_property(2,(void *)hid_attributes[1].data);
    map_report(0,12,1,2,1);
    map_report(1,16,0,3,1);
    map_report(2,19,1,6,0);
    map_report(3,22,0,3,0);
    map_report(4,24,0,1,1);
    map_report(5,27,1,6,1);
    map_report(6,31,1,0,1);
    map_report(7,35,1,5,1);
    map_report(8,39,1,4,1);
    battery_property(3,&hid_registered_reports[9]);
    store_tagged(20,hid_registered_reports);
    return result;
}

extern void (*scan_parameter_changed)(unsigned);
extern uint8_t scan_cccd[];
#include "att_record.h"
extern Attr scan_attributes[6];
extern unsigned hid_client_config(unsigned,const void *);
extern uint8_t *hid_allocate(unsigned,unsigned,unsigned,uint16_t *,unsigned);
extern int hid_notify(unsigned,Notification *,unsigned);
extern void hid_release_notification(Notification *,unsigned);

static __attribute__((noinline)) unsigned set_scan_interval(const Attribute *attr,
                                                          const uint8_t *value,unsigned length)
{
    if (length != 4) return BAD_LENGTH;
    copy_bytes((void *)attr->data,value,4);
    scan_parameter_changed(1);
    return 0;
}

unsigned scan_parameter_write(unsigned connection,const Attribute *attr,const uint8_t *value,
                              unsigned length,unsigned offset)
{
    if (offset) return NOT_LONG;
    unsigned uuid = uuid16(attr);
    if (uuid == CCCD) return write_subscription(connection,attr,value,length,offset,NOTIFY);
    if (uuid != SCAN_INTERVAL_WINDOW) return UNKNOWN;
    return set_scan_interval(attr,value,length);
}

void hid_refresh_scan(unsigned connection)
{
    if (!(hid_client_config(connection,scan_cccd) & NOTIFY)) return;
    uint8_t *value = hid_allocate(connection,NOTIFICATION,1,0,0);
    if (!value) return;
    Notification refresh = {scan_attributes[5].handle,1,value};
    *value = 0;
    if (hid_notify(connection,&refresh,0))
        hid_release_notification(&refresh,NOTIFICATION);
}
