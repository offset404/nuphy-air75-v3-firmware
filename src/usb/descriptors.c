/* Reconstructed USB and radio HID data for Air75 V3 ANSI 1.0.23.6.
 * Data is little endian. HID short items below encode the type, tag,
 * and operand width. Widths are kept even where a shorter item would work. */
#include "transport.h"
#define LE16(x) ((x) & 255), (((x) >> 8) & 255)
#define ITEM(tag, type, size) (((tag) << 4) | ((type) << 2) | (size))
#define INPUT(v)       ITEM(8, 0, 1), (v)
#define OUTPUT(v)      ITEM(9, 0, 1), (v)
#define COLLECTION(v)  ITEM(10, 0, 1), (v)
#define END_COLLECTION ITEM(12, 0, 0)
#define PAGE(v)        ITEM(0, 1, 1), (v)
#define PAGE16(v)      ITEM(0, 1, 2), LE16(v)
#define LOG_MIN(v)     ITEM(1, 1, 1), (uint8_t)(v)
#define LOG_MAX(v)     ITEM(2, 1, 1), (v)
#define LOG_MAX16(v)   ITEM(2, 1, 2), LE16(v)
#define BITS(v)        ITEM(7, 1, 1), (v)
#define ID(v)          ITEM(8, 1, 1), (v)
#define COUNT(v)       ITEM(9, 1, 1), (v)
#define USE(v)         ITEM(0, 2, 1), (v)
#define USE16(v)       ITEM(0, 2, 2), LE16(v)
#define MIN_USE(v)     ITEM(1, 2, 1), (v)
#define MAX_USE(v)     ITEM(2, 2, 1), (v)
#define MAX_USE16(v)   ITEM(2, 2, 2), LE16(v)
enum usage_page {
    DESKTOP=1, KEYS=7, LEDS=8, BUTTONS=9, CONSUMER=12
};
enum collection_type { PHYSICAL=0, APPLICATION=1 };
enum io_flags { ARRAY=0, CONSTANT=1, VARIABLE=2, RELATIVE=4 };
enum desktop_usage {
    POINTER=1, MOUSE=2, KEYBOARD=6, X_AXIS=0x30, Y_AXIS=0x31,
    WHEEL=0x38, SYSTEM_CONTROL=0x80
};
enum consumer_usage { CONSUMER_CONTROL=1, AC_PAN=0x238 };
#define BOOL_RANGE LOG_MIN(0), LOG_MAX(1)
#define MODIFIERS MIN_USE(0xe0), MAX_USE(0xe7)
#define KEYBOARD_COLLECTION PAGE(DESKTOP), USE(KEYBOARD), COLLECTION(APPLICATION)
#define BYTE_MOTION(n) LOG_MIN(-127), LOG_MAX(127), COUNT(n), BITS(8), INPUT(VARIABLE|RELATIVE)
#define MOUSE_REPORT \
    PAGE(DESKTOP), USE(MOUSE), COLLECTION(APPLICATION), ID(REPORT_MOUSE), \
        USE(POINTER), COLLECTION(PHYSICAL), \
            PAGE(BUTTONS), MIN_USE(1), MAX_USE(8), BOOL_RANGE, COUNT(8), BITS(1), INPUT(VARIABLE), \
            PAGE(DESKTOP), USE(X_AXIS), USE(Y_AXIS), BYTE_MOTION(2), \
            USE(WHEEL), BYTE_MOTION(1), PAGE(CONSUMER), USE16(AC_PAN), BYTE_MOTION(1), \
        END_COLLECTION, END_COLLECTION
/* The keyboard emits a 16-bit usage on this collection, not an F-key code.
 * Consumer usage 0x029f falls inside the declared range through 0x02a0. */
#define CONTROL_REPORT(page, usage, report, limit) \
    PAGE(page), USE(usage), COLLECTION(APPLICATION), ID(report), \
        MIN_USE(1), MAX_USE16(limit), LOG_MIN(1), LOG_MAX16(limit), \
        COUNT(1), BITS(16), INPUT(ARRAY), END_COLLECTION
#define CONTROLS \
    CONTROL_REPORT(DESKTOP, SYSTEM_CONTROL, REPORT_SYSTEM, 0xb7), \
    CONTROL_REPORT(CONSUMER, CONSUMER_CONTROL, REPORT_CONSUMER, 0x2a0)

const uint8_t usb_pointer_controls[] = { MOUSE_REPORT, CONTROLS };
const uint8_t usb_six_keys[] = {
    KEYBOARD_COLLECTION,
        PAGE(KEYS), MODIFIERS, BOOL_RANGE, BITS(1), COUNT(8), INPUT(VARIABLE),
        COUNT(1), BITS(8), INPUT(CONSTANT),
        COUNT(3), BITS(1), PAGE(LEDS), MIN_USE(1), MAX_USE(3), OUTPUT(VARIABLE),
        COUNT(5), BITS(1), OUTPUT(CONSTANT),
        COUNT(6), BITS(8), LOG_MAX16(255), PAGE(KEYS), MIN_USE(0), MAX_USE(0x91), INPUT(ARRAY),
    END_COLLECTION
};
const uint8_t usb_nkro[] = {
    KEYBOARD_COLLECTION,
        PAGE(KEYS), COUNT(8), BITS(1), BOOL_RANGE, MODIFIERS, INPUT(VARIABLE),
        PAGE(KEYS), COUNT(144), BITS(1), BOOL_RANGE, MIN_USE(0), MAX_USE(143), INPUT(VARIABLE),
        PAGE(LEDS), COUNT(3), BITS(1), MIN_USE(1), MAX_USE(3), OUTPUT(VARIABLE),
        COUNT(5), BITS(1), OUTPUT(CONSTANT),
    END_COLLECTION
};
/* The zero high byte in the original two-byte usage page is intentional. */
const uint8_t usb_config_channel[] = {
    PAGE16(1), USE(0), COLLECTION(APPLICATION),
        USE(2), LOG_MIN(0), LOG_MAX16(255), COUNT(64), BITS(8), INPUT(VARIABLE),
        USE(2), LOG_MIN(0), LOG_MAX16(255), COUNT(64), BITS(8), OUTPUT(VARIABLE),
    END_COLLECTION
};
/* Separate report map. Unlike USB IF0/IF1, the two keyboards here carry IDs.
 * Five LED bits are defined, compared with only three on the wired link. */
const uint8_t radio_hid_map[] = {
    KEYBOARD_COLLECTION,
        PAGE(KEYS), ID(REPORT_BITMAP), MODIFIERS, BOOL_RANGE, BITS(1), COUNT(8), INPUT(VARIABLE),
        PAGE(LEDS), COUNT(5), BITS(1), MIN_USE(1), MAX_USE(5), OUTPUT(VARIABLE),
        COUNT(1), BITS(3), OUTPUT(CONSTANT),
        COUNT(144), BITS(1), BOOL_RANGE, PAGE(KEYS), MIN_USE(0), MAX_USE(143), INPUT(VARIABLE),
    END_COLLECTION,
    KEYBOARD_COLLECTION, ID(REPORT_KEYS),
        PAGE(KEYS), MODIFIERS, BOOL_RANGE, BITS(1), COUNT(8), INPUT(VARIABLE),
        COUNT(1), BITS(8), INPUT(CONSTANT),
        COUNT(5), BITS(1), PAGE(LEDS), MIN_USE(1), MAX_USE(5), OUTPUT(VARIABLE),
        COUNT(1), BITS(3), OUTPUT(CONSTANT),
        COUNT(6), BITS(8), LOG_MIN(0), LOG_MAX16(255), PAGE(KEYS), MIN_USE(0), MAX_USE16(255), INPUT(ARRAY),
    END_COLLECTION, CONTROLS, MOUSE_REPORT
};

#define PACKED __attribute__((packed))
enum usb_type {
    DEVICE_DESC=1, CONFIG_DESC=2, STRING_DESC=3, INTERFACE_DESC=4, ENDPOINT_DESC=5,
    HID_DESC=0x21, REPORT_DESC=0x22
};
enum usb_attributes {
    CLASS_HID=3, SUBCLASS_BOOT=1, PROTOCOL_KEYBOARD=1, INTERRUPT=3,
    DIRECTION_IN=0x80, REMOTE_WAKEUP=0x20, CONFIG_REQUIRED_BIT=0x80
};
typedef struct PACKED {
    uint8_t length, type;
    uint16_t usb_version;
    uint8_t device_class, subclass, protocol, ep0_size;
    uint16_t vendor, product, release;
    uint8_t manufacturer, product_string, serial, configurations;
} Device;
typedef struct PACKED {
    uint8_t length, type;
    uint16_t total_length;
    uint8_t interfaces, value, string_index, attributes, power_2mA;
} Config;
typedef struct PACKED {
    uint8_t length, type, number, alternate, endpoints, class_code, subclass, protocol, string_index;
} Interface;
typedef struct PACKED {
    uint8_t length, type;
    uint16_t hid_version;
    uint8_t country, descriptions, subordinate_type;
    uint16_t report_length;
} Hid;
typedef struct PACKED {
    uint8_t length, type, address, attributes;
    uint16_t packet_size;
    uint8_t interval;
} Endpoint;
typedef struct PACKED { Interface iface; Hid hid; Endpoint in; } InputOnly;
typedef struct PACKED { Interface iface; Hid hid; Endpoint in, out; } InOut;
typedef struct PACKED {
    Config header;
    InputOnly primary;
    InOut bitmap;
    InputOnly mouse_media;
    InOut config_channel;
} UsbConfiguration;
#define IFACE(n,eps,sub,proto) {sizeof(Interface), INTERFACE_DESC, n, 0, eps, CLASS_HID, sub, proto, 0}
#define HID_FOR(map) {sizeof(Hid), HID_DESC, 0x0111, 0, 1, REPORT_DESC, sizeof(map)}
#define EP(addr,sz) {sizeof(Endpoint), ENDPOINT_DESC, addr, INTERRUPT, sz, 1}

const UsbConfiguration usb_configuration = {
    .header = {sizeof(Config), CONFIG_DESC, sizeof(UsbConfiguration), 4, 1, 0,
               CONFIG_REQUIRED_BIT|REMOTE_WAKEUP, 100/2},
    .primary = {
        IFACE(0, 1, SUBCLASS_BOOT, PROTOCOL_KEYBOARD), HID_FOR(usb_six_keys),
        EP(DIRECTION_IN|1, sizeof(SixKeyReport))
    },
    .bitmap = {
        IFACE(1, 2, 0, 0), HID_FOR(usb_nkro),
        EP(DIRECTION_IN|2, 64), EP(2, 64)
    },
    .mouse_media = {
        IFACE(2, 1, 0, 0), HID_FOR(usb_pointer_controls),
        EP(DIRECTION_IN|3, 8)
    },
    .config_channel = {
        IFACE(3, 2, 0, 0), HID_FOR(usb_config_channel),
        EP(DIRECTION_IN|4, 64), EP(4, 64)
    }
};
const Device usb_device = {
    .length=sizeof(Device), .type=DEVICE_DESC, .usb_version=0x110, .ep0_size=64,
    .vendor=0x19f5, .product=0x1028, .release=1,
    .manufacturer=1, .product_string=2, .serial=3, .configurations=1
};
/* Literal firmware spelling. This is a template, not evidence of which
 * name a particular host receives after initialization. */
typedef struct PACKED { uint8_t length, type; uint16_t text[18]; } Name;
const Name usb_name_template = {sizeof(Name), STRING_DESC, {
    'N','u','P','h','y',' ','K','e','y','b','o','r','d',' ','0','7','2','0'
}};
typedef struct PACKED { uint8_t length, type; uint16_t language; } LanguageList;
const LanguageList usb_languages = {sizeof(LanguageList), STRING_DESC, 0x0409};
_Static_assert(sizeof(UsbConfiguration)==123 && sizeof(Device)==18, "USB wire layout");
