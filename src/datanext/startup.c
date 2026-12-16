/* RAM defaults, copied at reset. These const objects describe the initial
 * contents only. The firmware writes the corresponding RAM during use.
 * The GP-relative instructions use gp=200035e8. Field names are inferred.
 * Counters and flags without a clear purpose are identified by their reader. */
#include "resource.h"

/* 1c7d0..1c800 advances the low 16 bits with seed*2053+0x3619. */
SLOT(47144) const uint16_t data_light_seed = 1337;
SLOT(47148) const struct { TargetAddress keyboard, bitmap, callback; }
    data_input_addresses = {0x20002ef8,0x2000346c,0x1af1a};
/* 1826c..1828e resets six of these fields. 1b39a,1b3c0 compare elapsed
 * time with the two repeat intervals. 1b438 multiplies delay by ten. */
typedef struct { uint8_t delay, interval, speed, ramp; } Repeat;
SLOT(47154) const struct { Repeat motion, wheel; }
    data_mouse_repeat = { {1,20,10,30}, {1,80,8,40} };
SLOT(4715c) const struct {
    uint8_t frame, previous, changed, mode, last;
} data_effect_state = {0,255,0,255,255};
SLOT(47164) const uint32_t data_effect_state_word = 3;
/* 20e50..20e78 returns the old break, after checking the new value
 * lies between 20006fd4 and 20007c00. */
SLOT(47168) const TargetAddress data_heap_break = 0x20006fd4;

SLOT(4716c) const struct {
    uint8_t pin_enable, first_sample, level, update;
    uint8_t timer_enabled, initial, change, display_a, display_b;
} data_status_initial = {1,1,100,1, 1,1,1,9,9};
SLOT(47178) const struct {
    uint8_t mode, reset_a, reset_b, connection_changed;
    uint8_t state, reserved, charge, input;
    uint8_t last_bits, initial_23c50, initial_26352, initial_2449c;
} data_mode_initial = {4,1,1,1, 0,0,100,0, 0xf0,1,1,1};
SLOT(47184) const struct {
    uint8_t task, slot_a, slot_b, slot_c;
} data_config_slots = {255,255,255,255};
SLOT(47188) const uint8_t data_bitmap_gate = 1; /* 2034a and 2038e */
SLOT(47189) const uint8_t data_usb_initial = 1; /* 2a640 and 2a668 */

/* BLE data referenced by the six attribute arrays in gatt.c.
 * The property bytes are at the value pointers of declaration rows.
 * They are distinct from the GATT attribute permission masks. */
enum { READ=2, WRITE_CMD=4, WRITE_REQ=8, NOTIFY=16, INDICATE=32 };
typedef struct { uint8_t id, kind; } ReportRef;
enum { INPUT=1, OUTPUT=2, FEATURE=3 };
SLOT(4718a) const struct {
    uint8_t level, properties;
    ReportRef ref;
} data_battery_initial = {100, READ|NOTIFY, {9,INPUT}};
SLOT(4718e) const struct {
    uint8_t regulatory, firmware, hardware, manufacturer, model;
} data_info_properties_a = {READ,READ,READ,READ,READ};
SLOT(47194) const struct {
    uint8_t source, vendor_lo, vendor_hi, product_lo, product_hi, version_lo, version_hi;
} data_ble_pnp_id = { 1,0xd7,0x07,0x00,0x00,0x10,0x01 };
SLOT(4719b) const struct {
    uint8_t pnp, serial, software, system_id;
} data_info_properties_b = {READ,READ,READ,READ};
SLOT(471a0) const struct { uint32_t period, enabled; }
    data_hid_timer = {60000,1};
SLOT(471a8) const struct {
    uint16_t handle;
    uint8_t index, control;
    uint16_t external_uuid;
    uint8_t info, protocol;
    uint8_t protocol_flags, boot_input, boot_output, report_04;
    uint8_t feature, report_06, report_06_output;
} data_hid_initial = {
    0xfffe, 255, WRITE_CMD, 0x2a19, READ, 1,
    READ|WRITE_CMD, READ|NOTIFY, READ|WRITE_CMD|WRITE_REQ, READ|NOTIFY,
    READ|WRITE_REQ, READ|NOTIFY, READ|WRITE_CMD|WRITE_REQ
};
SLOT(471b8) const struct {
    uint16_t report_map_length;
    uint8_t map, report_02;
} data_hid_status = {249,READ,READ|NOTIFY};

/* Property declarations and Report Reference descriptors share the same
 * RAM page. The HID initializer at 2ecf0..2ee00 reads these as byte pairs. */
typedef struct { ReportRef ref; uint16_t pad; } ReportSlot;
SLOT(471bc) const ReportSlot data_ref_04 = { .ref={4,INPUT} };
SLOT(471c0) const ReportSlot data_ref_0b = { .ref={11,FEATURE} };
SLOT(471c4) const ReportSlot data_ref_06_in = { .ref={6,INPUT} };
SLOT(471c8) const ReportSlot data_ref_06_out = { .ref={6,OUTPUT} };
SLOT(471cc) const ReportSlot data_ref_02 = { .ref={2,INPUT} };
SLOT(471d0) const struct {
    ReportRef ref; uint8_t report_03, report_01;
} data_ref_03 = { {3,INPUT}, READ|NOTIFY, READ|NOTIFY };
SLOT(471d4) const struct {
    ReportRef ref; uint8_t scan_interval, scan_refresh;
} data_ref_01 = { {1,INPUT}, WRITE_CMD, NOTIFY };

SLOT(471d8) const uint8_t data_rf_flag_30504 = 1;
SLOT(471dc) const uint32_t data_rf_period = 8000;
SLOT(471e0) const uint32_t data_rf_state = 1;
SLOT(471e4) const struct {
    uint8_t status, index, previous, selected, next;
} data_rf_selection = {255,255,255,61,255}; /* 2fc54..2fc7a */
SLOT(471ec) const uint8_t data_rf_task = 6;
/* 31fee..3200a advances a 32-bit LCG with multiplier 214013 and
 * increment 2531011. A callback may perturb the prior state. */
SLOT(471f0) const uint32_t data_controller_seed = 0x012f81c3;
SLOT(471f4) const struct {
    uint8_t appearance, resolution_value, resolution, device_name, parameters;
} data_gap_initial = {READ,1,READ,READ,READ};
SLOT(471fc) const struct {
    uint16_t minimum, maximum, latency, timeout;
} data_connection_parameters = {80,160,0,1000};
SLOT(47204) const struct { uint8_t task_a, task_b; }
    data_gatt_tasks = {255,255};
SLOT(47208) const struct {
    uint32_t size; TargetAddress uuid;
    uint16_t first_handle; uint8_t task, changed;
} data_gatt_initial = {2,0x59758,1,255,INDICATE};
/* Reset writes at 47820..47898. The two selectors at 47ae8 and 47aee
 * are also returned by the table rooted at 47a44. */
SLOT(47214) const struct {
    uint8_t flag_47890, setting_47ae8, mode_4788a, flag_4784c;
    uint8_t flag_47898, setting_47aee, flag_47820, flag_47894;
} data_controller_initial = {1,5,2,1, 1,16,1,1};
/* 54dd4 and 54dde pass this pointer to allocation/free helpers. */
SLOT(4721c) const TargetAddress data_allocator_context = 0x20002d84;
