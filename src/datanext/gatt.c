/* BLE service layouts, reconstructed from static data and the registration
 * callers (see references.tsv). No host Bluetooth code. The 32-bit addresses
 * below use the firmware's RV32 memory map, not host linker addresses.
 *
 * A UUID pointer references a two-byte UUID in a four-byte aligned slot.
 * A Primary Service value instead points at { length, uuid_address }.
 * Attribute handles begin at zero. At registration they occupy byte 10.
 * For example, 0x2d240 loads the handles of rows 2 and 3 at offsets 42 and 58.
 * Permissions are kept as numeric masks. Do not infer access policy from
 * characteristic property bits or change them independently. */
#include "resource.h"
typedef struct { uint32_t size; TargetAddress uuid; } TypeRef;
typedef struct {
    TypeRef type;
    uint16_t flags, handle;
    TargetAddress value;
} Attribute;
typedef struct { TargetAddress read, write, other; } Callbacks;
_Static_assert(sizeof(Attribute)==16 && offsetof(Attribute,handle)==10, "GATT ABI");
_Static_assert(sizeof(Callbacks)==12, "GATT callback ABI");
typedef struct { uint16_t version; uint8_t country, flags; } HidInformation;

enum Location {
    LOC_BATTERY_LEVEL = 0x596ac,
    LOC_BATTERY_SERVICE = 0x596b0,
    LOC_BATTERY_REF = 0x596b4,
    LOC_REGULATORY = 0x596bc,
    LOC_FIRMWARE = 0x596c0,
    LOC_HARDWARE = 0x596c4,
    LOC_MAKER_TEXT = 0x596c8,
    LOC_MANUFACTURER = 0x596d0,
    LOC_MODEL = 0x596d4,
    LOC_PNP = 0x596d8,
    LOC_SERIAL = 0x596dc,
    LOC_INFO_SERVICE = 0x596e0,
    LOC_INFO_REF = 0x596e4,
    LOC_SOFTWARE = 0x596ec,
    LOC_SYSTEM_ID = 0x596f0,
    LOC_BOOT_KEYBOARD_INPUT = 0x596f4,
    LOC_BOOT_KEYBOARD_OUTPUT = 0x596f8,
    LOC_HID_CONTROL = 0x596fc,
    LOC_HID_DATA = 0x59700,
    LOC_HID_INFO = 0x59704,
    LOC_PROTOCOL_MODE = 0x59708,
    LOC_REPORT_MAP = 0x5970c,
    LOC_REPORT = 0x59710,
    LOC_HID_SERVICE = 0x59714,
    LOC_HID_REF = 0x59718,
    LOC_SCAN_INTERVAL = 0x59720,
    LOC_SCAN_REFRESH = 0x59724,
    LOC_SCAN_SERVICE = 0x59728,
    LOC_SCAN_REF = 0x5972c,
    LOC_GAP_REF = 0x59734,
    LOC_APPEARANCE = 0x5973c,
    LOC_ADDRESS_RESOLUTION = 0x59740,
    LOC_DECLARATION = 0x59744,
    LOC_CCCD = 0x59748,
    LOC_DEVICE_NAME = 0x5974c,
    LOC_EXTERNAL_REF = 0x59750,
    LOC_GAP_SERVICE = 0x59754,
    LOC_GATT_SERVICE = 0x59758,
    LOC_INCLUDE = 0x5975c,
    LOC_PREFERRED_PARAMS = 0x59760,
    LOC_PRIMARY = 0x59764,
    LOC_REPORT_REF = 0x59768,
    LOC_SECONDARY = 0x5976c,
    LOC_SERVICE_CHANGED = 0x59770,
};

SLOT(466ac) const uint32_t data_ble_battery_level = 0x2a19;
SLOT(466b0) const uint32_t data_ble_battery_service = 0x180f;
SLOT(466b4) const TypeRef data_ble_battery_ref = { 2, LOC_BATTERY_SERVICE };
SLOT(466bc) const uint32_t data_ble_regulatory = 0x2a2a;
SLOT(466c0) const uint32_t data_ble_firmware = 0x2a26;
SLOT(466c4) const uint32_t data_ble_hardware = 0x2a27;
SLOT(466c8) const char data_ble_maker_text[8] = "Nuphy";
SLOT(466d0) const uint32_t data_ble_manufacturer = 0x2a29;
SLOT(466d4) const uint32_t data_ble_model = 0x2a24;
SLOT(466d8) const uint32_t data_ble_pnp = 0x2a50;
SLOT(466dc) const uint32_t data_ble_serial = 0x2a25;
SLOT(466e0) const uint32_t data_ble_info_service = 0x180a;
SLOT(466e4) const TypeRef data_ble_info_ref = { 2, LOC_INFO_SERVICE };
SLOT(466ec) const uint32_t data_ble_software = 0x2a28;
SLOT(466f0) const uint32_t data_ble_system_id = 0x2a23;
SLOT(466f4) const uint32_t data_ble_boot_keyboard_input = 0x2a22;
SLOT(466f8) const uint32_t data_ble_boot_keyboard_output = 0x2a32;
SLOT(466fc) const uint32_t data_ble_hid_control = 0x2a4c;
SLOT(46700) const HidInformation data_ble_hid_data = { 0x0111, 0, 1 };
SLOT(46704) const uint32_t data_ble_hid_info = 0x2a4a;
SLOT(46708) const uint32_t data_ble_protocol_mode = 0x2a4e;
SLOT(4670c) const uint32_t data_ble_report_map = 0x2a4b;
SLOT(46710) const uint32_t data_ble_report = 0x2a4d;
SLOT(46714) const uint32_t data_ble_hid_service = 0x1812;
SLOT(46718) const TypeRef data_ble_hid_ref = { 2, LOC_HID_SERVICE };
SLOT(46720) const uint32_t data_ble_scan_interval = 0x2a4f;
SLOT(46724) const uint32_t data_ble_scan_refresh = 0x2a31;
SLOT(46728) const uint32_t data_ble_scan_service = 0x1813;
SLOT(4672c) const TypeRef data_ble_scan_ref = { 2, LOC_SCAN_SERVICE };
SLOT(46734) const TypeRef data_ble_gap_ref = { 2, LOC_GAP_SERVICE };
SLOT(4673c) const uint32_t data_ble_appearance = 0x2a01;
SLOT(46740) const uint32_t data_ble_address_resolution = 0x2aa6;
SLOT(46744) const uint32_t data_ble_declaration = 0x2803;
SLOT(46748) const uint32_t data_ble_cccd = 0x2902;
SLOT(4674c) const uint32_t data_ble_device_name = 0x2a00;
SLOT(46750) const uint32_t data_ble_external_ref = 0x2907;
SLOT(46754) const uint32_t data_ble_gap_service = 0x1800;
SLOT(46758) const uint32_t data_ble_gatt_service = 0x1801;
SLOT(4675c) const uint32_t data_ble_include = 0x2802;
SLOT(46760) const uint32_t data_ble_preferred_params = 0x2a04;
SLOT(46764) const uint32_t data_ble_primary = 0x2800;
SLOT(46768) const uint32_t data_ble_report_ref = 0x2908;
SLOT(4676c) const uint32_t data_ble_secondary = 0x2801;
SLOT(46770) const uint32_t data_ble_service_changed = 0x2a05;

#define ROW(type, flags, ptr) { { 2, LOC_##type }, (flags), 0, (ptr) }
#define CHARACTERISTIC(value_location) ROW(DECLARATION, 1, value_location)
#define SERVICE(reference) ROW(PRIMARY, 1, reference)

/* Table referenced at 0x2d1c6, startup RAM 0x200027a4. */
SLOT(46b00) const Attribute data_attrs_battery[] = {
    SERVICE(LOC_BATTERY_REF),
    CHARACTERISTIC(0x20002e2f),
    ROW(BATTERY_LEVEL, 0x01, 0x20002e2e),
    ROW(CCCD, 0x03, 0x20005764),
    ROW(REPORT_REF, 0x01, 0x20002e30),
};
SIZE_IS(attrs_battery, 5 * sizeof(Attribute));
SLOT(46b50) const Callbacks data_callbacks_battery = { 0x2d0ca, 0x2d060, 0x0 };

/* Table referenced at 0x2d4f8, startup RAM 0x20002800. */
SLOT(46b5c) const Attribute data_attrs_device_info[] = {
    SERVICE(LOC_INFO_REF),
    CHARACTERISTIC(0x20002e42),
    ROW(SYSTEM_ID, 0x01, 0x20003138),
    CHARACTERISTIC(0x20002e36),
    ROW(MODEL, 0x01, 0x580d8),
    CHARACTERISTIC(0x20002e40),
    ROW(SERIAL, 0x01, 0x580e8),
    CHARACTERISTIC(0x20002e33),
    ROW(FIRMWARE, 0x01, 0x580b0),
    CHARACTERISTIC(0x20002e34),
    ROW(HARDWARE, 0x01, 0x580c4),
    CHARACTERISTIC(0x20002e41),
    ROW(SOFTWARE, 0x01, 0x580f8),
    CHARACTERISTIC(0x20002e35),
    ROW(MANUFACTURER, 0x01, LOC_MAKER_TEXT),
    CHARACTERISTIC(0x20002e32),
    ROW(REGULATORY, 0x01, 0x580a0),
    CHARACTERISTIC(0x20002e3f),
    ROW(PNP, 0x01, 0x20002e38),
};
SIZE_IS(attrs_device_info, 19 * sizeof(Attribute));
SLOT(46c8c) const Callbacks data_callbacks_device_info = { 0x2d2fa, 0x0, 0x0 };

/* Table referenced at 0x2ecca, startup RAM 0x20002974. */
SLOT(46cd0) const Attribute data_attrs_hid[] = {
    SERVICE(LOC_HID_REF),
    ROW(INCLUDE, 0x01, 0x2000319c),
    CHARACTERISTIC(0x20002e52),
    ROW(HID_INFO, 0x40, LOC_HID_DATA),
    CHARACTERISTIC(0x20002e4f),
    ROW(HID_CONTROL, 0x80, 0x20003192),
    CHARACTERISTIC(0x20002e54),
    ROW(PROTOCOL_MODE, 0xc0, 0x20002e53),
    CHARACTERISTIC(0x20002e5e),
    ROW(REPORT_MAP, 0x40, 0x58378),
    ROW(EXTERNAL_REF, 0x01, 0x20002e50),
    CHARACTERISTIC(0x20002e59),
    ROW(REPORT, 0x40, 0x20003197),
    ROW(CCCD, 0x81, 0x200057a0),
    ROW(REPORT_REF, 0x01, 0x20002e68),
    CHARACTERISTIC(0x20002e5a),
    ROW(REPORT, 0xc0, 0x20003198),
    ROW(REPORT_REF, 0x01, 0x20002e6c),
    CHARACTERISTIC(0x20002e55),
    ROW(BOOT_KEYBOARD_INPUT, 0x40, 0x20003193),
    ROW(CCCD, 0x81, 0x20005780),
    CHARACTERISTIC(0x20002e56),
    ROW(BOOT_KEYBOARD_OUTPUT, 0xc0, 0x20003194),
    CHARACTERISTIC(0x20002e58),
    ROW(REPORT, 0xc0, 0x20003196),
    ROW(REPORT_REF, 0x01, 0x20002e64),
    CHARACTERISTIC(0x20002e77),
    ROW(REPORT, 0x40, 0x2000319b),
    ROW(CCCD, 0x81, 0x20005870),
    ROW(REPORT_REF, 0x01, 0x20002e78),
    CHARACTERISTIC(0x20002e57),
    ROW(REPORT, 0x40, 0x20003195),
    ROW(CCCD, 0x81, 0x20005790),
    ROW(REPORT_REF, 0x01, 0x20002e60),
    CHARACTERISTIC(0x20002e76),
    ROW(REPORT, 0x40, 0x2000319a),
    ROW(CCCD, 0x81, 0x200057c0),
    ROW(REPORT_REF, 0x01, 0x20002e74),
    CHARACTERISTIC(0x20002e5f),
    ROW(REPORT, 0x40, 0x20003199),
    ROW(CCCD, 0x81, 0x200057b0),
    ROW(REPORT_REF, 0x01, 0x20002e70),
};
SIZE_IS(attrs_hid, 42 * sizeof(Attribute));
SLOT(46f70) const Callbacks data_callbacks_hid = { 0x2dd5a, 0x2de9c, 0x0 };

/* Table referenced at 0x2efce, startup RAM 0x20002c20. */
SLOT(46f7c) const Attribute data_attrs_scan[] = {
    SERVICE(LOC_SCAN_REF),
    CHARACTERISTIC(0x20002e7a),
    ROW(SCAN_INTERVAL, 0x80, 0x200031a4),
    CHARACTERISTIC(0x20002e7b),
    ROW(SCAN_REFRESH, 0x00, 0x200031a8),
    ROW(CCCD, 0x81, 0x20005880),
};
SIZE_IS(attrs_scan, 6 * sizeof(Attribute));
SLOT(46fdc) const Callbacks data_callbacks_scan = { 0x2ef3a, 0x2ef3e, 0x0 };

/* Table referenced at 0x37004, startup RAM 0x20002c9c. */
SLOT(46ff8) const Attribute data_attrs_gap[] = {
    SERVICE(LOC_GAP_REF),
    CHARACTERISTIC(0x20002e9b),
    ROW(DEVICE_NAME, 0x01, 0x0),
    CHARACTERISTIC(0x20002e98),
    ROW(APPEARANCE, 0x01, 0x2000328c),
    CHARACTERISTIC(0x20002e9c),
    ROW(PREFERRED_PARAMS, 0x01, 0x20002ea0),
    CHARACTERISTIC(0x20002e9a),
    ROW(ADDRESS_RESOLUTION, 0x01, 0x20002e99),
};
SIZE_IS(attrs_gap, 9 * sizeof(Attribute));
SLOT(47088) const Callbacks data_callbacks_gap = { 0x36d20, 0x36e76, 0x0 };

/* Table referenced at 0x37990, startup RAM 0x20002d38. */
SLOT(47094) const Attribute data_attrs_gatt[] = {
    SERVICE(0x20002eac),
    CHARACTERISTIC(0x20002eb7),
    ROW(SERVICE_CHANGED, 0x00, 0x0),
    ROW(CCCD, 0x03, 0x0),
};
SIZE_IS(attrs_gatt, 4 * sizeof(Attribute));
SLOT(470d4) const Callbacks data_callbacks_gatt = { 0x0, 0x37ad4, 0x0 };

