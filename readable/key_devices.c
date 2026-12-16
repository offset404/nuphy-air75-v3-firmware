/* State shared with the GPIO scanner, pointer repeat logic and RGB renderer. */
#include "key_devices.h"

enum { ROWS=6,COLUMNS=16 };
extern Debounce debounce_state;
extern uint16_t pending_matrix[ROWS], stable_matrix[ROWS];
extern void rtc_delay(unsigned), *cfg_allocate(unsigned);
extern void copy_bytes(void *,const void *,unsigned);
extern int equal_bytes(const void *,const void *,unsigned);
extern void read_matrix_row(uint16_t *snapshot,uint8_t row),matrix_tick_hook(void);
extern unsigned debounce(const uint16_t *pending,uint16_t *stable,unsigned rows,int changed);
extern uint32_t ticks(void);
extern uint16_t ticks16(void);

void wait_for_contacts(void) { rtc_delay(100); }
__attribute__((noipa))
void row_release_delay(void) { rtc_delay(5); }
void after_row(unsigned row,unsigned active)
{
    (void)row;
    (void)active;
    row_release_delay();
}

/* Exact GPIO settling interval between driving the row and sampling
 * columns. These are the only two timing instructions in this file. */
void settle_pins(void)
{
    __asm__ volatile("nop\n\tnop" ::: "memory");
}

static __attribute__((noinline)) void apply_initialize_debounce(unsigned rows)
{
    /* Called once for the six physical rows. As in the original scanner,
     * successful allocation is a board initialization precondition. */
    debounce_state.remaining=cfg_allocate(rows*COLUMNS);
    for (unsigned row=0;row<rows;row++)
        for (unsigned col=0;col<COLUMNS;col++)
            debounce_state.remaining[row][col]=0;
}
void initialize_debounce(unsigned rows)
{
    apply_initialize_debounce(rows);
}
static __attribute__((noinline)) unsigned apply_scan_matrix(void)
{
    uint16_t snapshot[ROWS]={0};
    for (uint8_t row=0;row<ROWS;row++) read_matrix_row(snapshot,row);
    int changed=!equal_bytes(pending_matrix,snapshot,sizeof snapshot);
    if (changed) copy_bytes(pending_matrix,snapshot,sizeof snapshot);
    unsigned result=debounce(pending_matrix,stable_matrix,ROWS,changed);
    matrix_tick_hook();
    return result;
}
unsigned scan_matrix(void)
{
    return apply_scan_matrix();
}
static __attribute__((noinline)) uint16_t apply_scan_lookup(unsigned row)
{
    return stable_matrix[row];
}
uint16_t scan_lookup(unsigned row)
{
    return apply_scan_lookup(row);
}

extern PointerState pointer_state;
extern uint16_t moved_at, scrolled_at;
extern void submit_pointer(const PointerPayload *);
void release_pointer(void)
{
    pointer_state=(PointerState){0};
}
static __attribute__((noinline)) void apply_send_pointer(void)
{
    const PointerPayload *p=&pointer_state.held;
    uint16_t now=ticks16();
    if (p->dx || p->dy) moved_at=now;
    if (p->wheel || p->pan) scrolled_at=now;
    submit_pointer(p);
}
void send_pointer(void)
{
    apply_send_pointer();
}

extern uint8_t current_leds(void),host_led_bits;
extern uint32_t host_led_update_tick;
extern unsigned allow_led_update(uint8_t);
extern void before_led_update(uint8_t),display_host_leds(uint8_t);
unsigned apply_led_state(uint8_t leds)
{
    unsigned allowed=allow_led_update(leds);
    if (allowed) display_host_leds(leds);
    return allowed;
}
void refresh_lights(uint8_t leds)
{
    before_led_update(leds);
    apply_led_state(leds);
}
static __attribute__((noinline)) void apply_update_host_leds(void)
{
    uint8_t leds=current_leds();
    if (leds!=host_led_bits) {
        host_led_bits=leds;
        host_led_update_tick=ticks();
        refresh_lights(leds);
    }
}
void update_host_leds(void)
{
    apply_update_host_leds();
}

extern LightSettings lighting_settings;
extern uint8_t settings_pending;
extern uint32_t light_idle_counter;
extern void (*const flush_lights)(void);
extern void update_changed_region(const uint8_t *source,unsigned address,unsigned length);

static __attribute__((noinline)) void apply_persist_lighting(void)
{
    update_changed_region((const uint8_t *)&lighting_settings,24,sizeof lighting_settings);
    settings_pending=0;
}
void persist_lighting(void)
{
    apply_persist_lighting();
}
void side_flush(void) { flush_lights(); }
static __attribute__((noinline)) void apply_toggle_lamp(void)
{
    light_idle_counter=0;
    lighting_settings.mode^=1;
    settings_pending|=1;
}
void toggle_lamp(void)
{
    apply_toggle_lamp();
}
/* Changing on/off state resets the idle counter. Even an idempotent
 * request normalizes both mode bits and marks the settings dirty. */
static __attribute__((noinline)) void set_side_power(unsigned on)
{
    if (!!(lighting_settings.mode&3)!=on) light_idle_counter=0;
    lighting_settings.mode=(lighting_settings.mode&~3)|on;
    settings_pending|=1;
}
void side_enable(void) { set_side_power(1); }
void cfg_side_off(void) { set_side_power(0); }
static __attribute__((noinline)) unsigned apply_cfg_hue(void)
{
    return lighting_settings.color.hue;
}
unsigned cfg_hue(void)
{
    return apply_cfg_hue();
}
static __attribute__((noinline)) unsigned apply_cfg_saturation(void)
{
    return lighting_settings.color.saturation;
}
unsigned cfg_saturation(void)
{
    return apply_cfg_saturation();
}
static __attribute__((noinline)) unsigned apply_cfg_get_value(void)
{
    return lighting_settings.color.value;
}
unsigned cfg_get_value(void)
{
    return apply_cfg_get_value();
}
