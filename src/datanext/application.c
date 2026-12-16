/* Application literals. PC addresses in the comments use execution-time addresses.
 * Preserve string format placeholders and slot widths. */
#include "resource.h"
#define MESSAGE(off, name, capacity, text) \
    _Static_assert(sizeof(text) <= (capacity), "String exceeds its slot"); \
    SLOT(off) const char data_##name[capacity] = text

MESSAGE(42210, debug_label, 8, "debug");
MESSAGE(4255c, dynamic_key_format, 40, "dynamic_keycode: %x, raw_keycode: %x\n");
MESSAGE(42584, tap_hold_message, 16, "more tap hold\n");
MESSAGE(42594, keymap_range_error, 28, "Keymap ID out of range: %d\n");
MESSAGE(425b0, priority_error, 32, "Unknown priority level: 0x%02X\n");
MESSAGE(4318c, ble_device_text, 12, "Air75 V3");
MESSAGE(43198, ble_name_format, 8, "%s-%d"); /* 20fa6 adds one to slot index */
MESSAGE(4426c, mode_not_wireless, 36, "current mode is not wireless mode \n");
MESSAGE(44290, rf_switch_message, 40, "=========switch to rf 24========== \n\n");
MESSAGE(442b8, ble_switch_format, 48, "=========switch to ble channel %d ========== \n\n");
MESSAGE(442e8, sleep_message, 20, "kbd shuld sleep\n");
MESSAGE(442fc, ble_connected_format, 32, "ble connected, remote mac %s \n");
MESSAGE(4431c, ble_disconnected, 20, "ble disconnected \n");
MESSAGE(44330, usb_log_disabled, 20, "[USBLOG] disabled\r\n");
MESSAGE(44344, usb_log_enabled, 20, "[USBLOG] enabled\r\n");
MESSAGE(44358, rf_connected, 20, "rf has connected \n");
MESSAGE(4436c, rf_disconnected, 36, "========rf has disconnect======\n");
MESSAGE(4483c, reboot_message, 20, "Reboot execute.\n");
MESSAGE(44850, mode_not_ble, 32, "current mode is no ble mode \n");

/* 1918a..191b2 and 1a144..1a178 each pass the same zero-page pointer to
 * 155ca, splitting the destination into chunks at 256-byte boundaries. */
SLOT(425d0) const uint8_t data_page_clear_ac1[256] = {0}; /* 4096 bytes at 0xac1 */
SLOT(426d0) const uint8_t data_page_clear_025[256] = {0}; /* 1024 bytes at 0x025 */

/* The constants are passed to soft-float helpers at 17e0c..17f10. */
SLOT(42248) const struct { float scale, rounding, step, two, four; }
    data_scale_constants = {255.0f, 0.5f, 43.0f, 2.0f, 4.0f};
/* 21080..210bc consume both float and double values from this group.
 * 56340 also happens to be the exclusive limit of the LED routing table. */
SLOT(43340) const struct { float scale, unit; double gain, tenth; }
    data_measurement_scale = {1.0f/20480.0f, 1.0f, 2.112, 0.1};
SLOT(43424) const float data_millivolt_scale = 1000.0f;

/* Addresses correspond to register/config setup, direct RGB writers,
 * flush (15b60), an empty slot and the helper at 15946. */
SLOT(43148) const struct {
    TargetAddress setup, set_one, set_all, transform, flush, unused, aux;
} data_lighting_callbacks = {
    0x15e86, 0x1589e, 0x159d8, 0x15a9c, 0x15b60, 0, 0x15946
};

/* 15a42..15a54 builds a bank offset of (8-1)*(32-1) = 217.
 * 15ba2,15bec transmit 216 channels, then clear the dirty byte. */
typedef struct { uint8_t pwm[216], dirty; } LedBank;
SLOT(46774) const LedBank data_led_power_on[2] = {
    { .dirty=1 }, { .dirty=0 }
};
SIZE_IS(led_power_on, 434);

/* Usage Page 1. Separate consumers at 16226 and 1ad46. */
enum { POWER_DOWN=0x81, SLEEP=0x82, WAKE_UP=0x83 };
SLOT(46678) const uint16_t data_system_send[4] = { POWER_DOWN, SLEEP, WAKE_UP, 0 };
SLOT(46680) const uint16_t data_system_translate[4] = { POWER_DOWN, SLEEP, WAKE_UP, 0 };

/* 1c53e..1c55a interpolates base + (slope * (phase & 15) >> 4). */
typedef struct { uint8_t base, slope; } Segment;
SLOT(46688) const Segment data_wave_segments[4] = {
    {0,49}, {49,41}, {90,27}, {117,10}
};
SLOT(46698) const uint8_t data_fade_steps[8] = {255,191,127,63};
SLOT(466a0) const uint8_t data_intensity_levels[8] = {0,51,102,153,204,255};

/* 296dc..29772 inserts UTF-16 code units for "NuPhy" and "Air75 V3".
 * The transmitted descriptors use the declared lengths, not all 52 bytes. */
typedef struct { uint8_t length, type; uint16_t text[5]; } UsbMaker;
typedef struct { uint8_t length, type; uint16_t text[25]; } UsbProductBuffer;
SLOT(46ac0) const UsbMaker data_usb_maker_template = { .length=12, .type=3 };
SLOT(46acc) const UsbProductBuffer data_usb_product_buffer = { .length=18, .type=3 };
