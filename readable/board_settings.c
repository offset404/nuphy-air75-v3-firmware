/* EP4 settings shared with the lighting and persistent profile services. */
#include <stdint.h>

typedef uint8_t Byte;
typedef struct { Byte r,g,b; } Color;
typedef void (*Hook)(void);
/* Byte fields in the same eight-byte record used by the indicator task. */
extern Byte side_raw_level, side_mode, mid_level, mid_speed_index;
extern Byte side_automatic, side_palette, side_option, side_custom;
extern Byte logging_enabled;
extern int8_t side_flashes;
extern Byte option_request, mid_speed, settings_pending, config_marker[2];
extern Hook settings_reset_callback;
extern const Color side_colors[];
extern Color side_custom_color;
extern void copy_bytes(void *,const void *,unsigned);
extern void (*const read_light_config)(Byte *,unsigned,unsigned);
extern void io_save(const void *,unsigned,unsigned), mid_read(void *,unsigned,unsigned);
extern unsigned io_platform_bank(void), highest_active_layer(void);
extern void fill_lights(unsigned,unsigned,unsigned), side_flush(void), high_delay(unsigned);
extern void rtc_flash_operation(unsigned,unsigned,void *,unsigned);
extern void cfg_save_irq(unsigned *), soft_reset(void);
extern void *clear_name(void *,int,unsigned);
extern unsigned usb_ep4(const void *,Byte);

/* The existing binding calls this intensity. Offset +4 in the main
 * settings record also serves the host animation speed field. */
void side_set_intensity(unsigned value)
{
    mid_speed = value;
    settings_pending |= 1;
}

int cfg_get_speed(void)
{
    return mid_speed;
}

void raise_intensity(void)
{
    unsigned next = mid_speed + 64;
    side_set_intensity(next > 255 ? 255 : next);
}

void lower_intensity(void)
{
    side_set_intensity(mid_speed < 64 ? 0 : mid_speed - 64);
}

void cfg_effect_read(Byte *output,unsigned start,unsigned count)
{
    read_light_config(output,start,count);
}

/* The old setting determines writability. Deliberately do not clamp
 * incoming pattern/speed parameters. */
void cfg_set_pattern(unsigned pattern)
{
    if (side_mode <= 4) side_mode = pattern;
}

void cfg_set_step(unsigned speed)
{
    if (mid_speed_index <= 3) mid_speed_index = speed;
}

void cfg_set_option_led(unsigned automatic)
{
    side_automatic = automatic;
}

unsigned cfg_rgb_level(void)
{
    return side_raw_level == 1 ? mid_level : (Byte)(20*mid_level);
}

void cfg_set_level(unsigned value)
{
    side_raw_level = 1;
    mid_level = value;
}

void cfg_group_rgb(Byte *out,unsigned unused,unsigned packed)
{
    (void)unused;
    Byte index = packed >> 8;
    const Color *source = (packed >> 24)==1 ? &side_custom_color : side_colors+index;
    copy_bytes(out,source,sizeof(Color));
}

void cfg_primary_color(Byte *out)
{
    const Color *source = side_custom == 1 ? &side_custom_color : side_colors+side_palette;
    copy_bytes(out,source,sizeof(Color));
}

void cfg_group_set(Byte *pixel)
{
    copy_bytes(&side_custom_color,pixel,sizeof(Color));
    io_save(&side_custom_color,io_platform_bank() ? 1158 : 1098,sizeof(Color));
    side_custom = 1;
}

void mid_step_level(unsigned up)
{
    if (side_raw_level) {
        mid_level /= 20;
        side_raw_level = 0;
    }
    if (up) {
        if (mid_level != 5) ++mid_level;
    } else if (mid_level) --mid_level;
}

void mid_step_speed(unsigned faster)
{
    unsigned current = mid_speed_index > 4 ? 2 : mid_speed_index;
    if (faster) {
        if (current) mid_speed_index = current - 1;
    } else if (current != 4) mid_speed_index = current + 1;
}

void count_flashes(unsigned event)
{
    if (side_mode == 4 && event == 1 && side_flashes < 10) ++side_flashes;
}

void high_test_rgb(void)
{
    for (unsigned i=0; i<3; ++i) {
        fill_lights(i==0 ? 255:0, i==1 ? 255:0, i==2 ? 255:0);
        side_flush();
        high_delay(1000);
    }
}

unsigned cfg_get_option(void) { return side_option; }
Byte read_option(void) { return side_option; }

void cfg_set_option(unsigned option)
{
    side_option = option;
    option_request = 1;
}

enum { RECORD_BYTES=0x3b0, RECORD_START=0x75 };
unsigned cfg_record_size(void) { return RECORD_BYTES; }

/* The two original guards treat the offset as unsigned and the count
 * as signed. The EP4 parser supplies a bounded, nonnegative count. */
static inline int in_record(unsigned offset,unsigned count)
{
    return offset <= RECORD_BYTES && (int)count <= RECORD_BYTES-(int)offset;
}

void cfg_record_write(unsigned offset,unsigned count,Byte *src)
{
    if (in_record(offset,count)) io_save(src,offset+RECORD_START,count);
}

void cfg_record_read(unsigned offset,unsigned count,Byte *dst)
{
    if (in_record(offset,count)) mid_read(dst,offset+RECORD_START,count);
}

enum { ERASE=9, PROGRAM=10, READ=11 };

void set_mode_byte(unsigned mode)
{
    Byte header[4];
    rtc_flash_operation(READ,0,header,sizeof header);
    if (header[0] != mode) {
        rtc_flash_operation(ERASE,0,0,0x100);
        header[0] = mode;
        rtc_flash_operation(PROGRAM,0,header,sizeof header);
    }
}

void cfg_record_mode(void)
{
    unsigned saved;
    set_mode_byte(0x55);
    cfg_save_irq(&saved);
    soft_reset();
}

void erase_settings(void)
{
    rtc_flash_operation(ERASE,0x5000,0,0x2000);
    if (settings_reset_callback) settings_reset_callback();
}

void radio_callback(Hook callback)
{
    settings_reset_callback = callback;
}

unsigned high_logging(void) { return logging_enabled; }

void high_toggle_logging(void)
{
    config_marker[1] = !config_marker[1];
    rtc_flash_operation(PROGRAM,4,config_marker,2);
}

void report_keyboard_state(void)
{
    Byte report[64];
    clear_name(report,0,sizeof report);
    report[0] = 0xa2;
    report[1] = highest_active_layer();
    report[2] = io_platform_bank();
    usb_ep4(report,sizeof report);
}

void report_ack(void)
{
    Byte report[64];
    clear_name(report+2,0,sizeof report-2);
    report[0] = 0xf2;
    report[1] = 1;
    usb_ep4(report,sizeof report);
}
