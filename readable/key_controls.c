/* Keyboard, modifiers, and layer latches. The held and generated modifier
 * bytes have different lifetimes and must be cleared independently. */
#include "input.h"
#include "key_options.h"

extern uint8_t base_layers,active_layers,layer_latch,latched,held,additional;
extern uint16_t key_options;
extern unsigned live_action(uint32_t position),highest_bit8(unsigned mask);
extern void flush_keys(void),clear_keys(void),submit_system(uint16_t),submit_consumer(uint16_t);
extern void release_pointer(void),send_pointer(void);
extern void latch_changed(uint8_t),key_hook(unsigned),deactivate_layer(unsigned);
extern uint8_t layer_filter(uint8_t),key_filter(uint8_t);
extern unsigned pin_state(void);
extern void report_keyboard_state(void);
extern void prepare_reset(unsigned),repeat_delay(unsigned),restart_to_loader(void),restart_device(void);
extern void cfg_flush_pixels(void),input_service_hook(void),poll_services(void);
extern void transport_action(void),transport_detach(void),initialize_key_input(void),transport_restore(void);
extern void start_macro(unsigned index);

void begin_tap(KeyRecord *event)
{
    const Input *key=&event->input;
    if (key->type==1)
        live_action(key->column | key->row<<8 | (uint32_t)key->tick<<16);
}
static __attribute__((noinline)) uint8_t apply_modifiers(void)
{
    return held;
}
uint8_t modifiers(void)
{
    return apply_modifiers();
}
void add_modifiers(uint8_t mask) { held|=mask; }
void remove_modifiers(uint8_t mask) { held&=~mask; }
static __attribute__((noinline)) void apply_clear_modifiers(void)
{
    held=0;
}
void clear_modifiers(void)
{
    apply_clear_modifiers();
}
void add_extra_modifiers(uint8_t mask) { additional|=mask; }
void remove_extra_modifiers(uint8_t mask) { additional&=~mask; }
static __attribute__((noinline)) void apply_clear_extra_modifiers(void)
{
    additional=0;
}
void clear_extra_modifiers(void)
{
    apply_clear_extra_modifiers();
}
static __attribute__((noinline)) void apply_mods_down(unsigned mask)
{
    if (mask) {
        add_modifiers(mask);
        flush_keys();
    }
}
void mods_down(unsigned mask)
{
    apply_mods_down(mask);
}
static __attribute__((noinline)) void apply_mods_up(unsigned mask)
{
    if (mask) {
        remove_modifiers(mask);
        flush_keys();
    }
}
void mods_up(unsigned mask)
{
    apply_mods_up(mask);
}
static __attribute__((noinline)) void apply_clear_input_reports(void)
{
    clear_modifiers();
    clear_keys();
    submit_system(0);
    submit_consumer(0);
    clear_extra_modifiers();
    flush_keys();
    release_pointer();
    send_pointer();
}
void clear_input_reports(void)
{
    apply_clear_input_reports();
}

static __attribute__((noinline)) void apply_set_layer_bits(uint8_t mask)
{
    base_layers=layer_filter(mask);
}
void set_layer_bits(uint8_t mask)
{
    apply_set_layer_bits(mask);
}
static __attribute__((noinline)) void apply_set_active_bits(uint8_t mask)
{
    active_layers=key_filter(mask);
    if (pin_state()) report_keyboard_state();
}
void set_active_bits(uint8_t mask)
{
    apply_set_active_bits(mask);
}
void reset_layers(void) { set_active_bits(0); }
void select_only_layer(unsigned layer) { set_active_bits(1u<<(layer&31)); }
void enable_key_bits(uint8_t mask) { set_active_bits(active_layers|mask); }
void retain_key_bits(uint8_t mask) { set_active_bits(active_layers&mask); }
void toggle_key_bits(uint8_t mask) { set_active_bits(active_layers^mask); }
static __attribute__((noinline)) unsigned apply_highest_active_layer(void)
{
    return highest_bit8(active_layers|base_layers);
}
unsigned highest_active_layer(void)
{
    return apply_highest_active_layer();
}

enum { LATCH_BITS=3, LATCH_MASK=(1u<<LATCH_BITS)-1 };
static __attribute__((noinline)) unsigned apply_layer_index(void)
{
    return layer_latch>>LATCH_BITS;
}
unsigned layer_index(void)
{
    return apply_layer_index();
}
static __attribute__((noinline)) unsigned apply_layer_flags(void)
{
    return layer_latch&LATCH_MASK;
}
unsigned layer_flags(void)
{
    return apply_layer_flags();
}
static __attribute__((noinline)) unsigned apply_has_layer_flags(void)
{
    return layer_flags()!=0;
}
unsigned has_layer_flags(void)
{
    return apply_has_layer_flags();
}
static __attribute__((noinline)) void apply_unlatch_b(uint8_t mask)
{
    if (latched&mask) {
        latched&=~mask;
        latch_changed(latched);
    }
}
void unlatch_b(uint8_t mask)
{
    apply_unlatch_b(mask);
}
static __attribute__((noinline)) void apply_clear_layer_flags(unsigned mask)
{
    uint8_t old=layer_latch;
    layer_latch&=~mask;
    if (!(layer_latch&LATCH_MASK) && layer_latch!=old && (key_options&ONE_SHOT)) {
        deactivate_layer(layer_latch>>LATCH_BITS);
        layer_latch=0;
        key_hook(0);
    }
}
void clear_layer_flags(unsigned mask)
{
    apply_clear_layer_flags(mask);
}

/* A compact action uses four modifier bits plus a right-side selector.
 * Apply the Alt exchange first, then Control, then disable Command. */
unsigned remap_modifier_bits(unsigned mask)
{
    enum { CONTROL=1, ALT=4, GUI=8, RIGHT=16 };
    unsigned options=key_options;
    if ((options&(mask&RIGHT ? SWAP_RALT : SWAP_LALT)) &&
        !!(mask&ALT)!=!!(mask&GUI))
        mask^=ALT|GUI;
    if ((options&(mask&RIGHT ? SWAP_RCTL : SWAP_LCTL)) &&
        !!(mask&CONTROL)!=!!(mask&GUI))
        mask^=CONTROL|GUI;
    if (options&DISABLE_GUI) mask&=0xff^(RIGHT|GUI);
    return mask;
}

void command_reset(void)
{
    clear_input_reports();
    prepare_reset(1);
    repeat_delay(250);
    restart_to_loader();
}
void reset_from_key(void)
{
    clear_input_reports();
    prepare_reset(0);
    repeat_delay(250);
    restart_device();
}
unsigned macro_key(unsigned code,KeyRecord *record)
{
    if (!record->input.pressed) return 1;
    if ((uint16_t)(code-0x7700)<128) {
        start_macro((uint8_t)code);
        return 0;
    }
    return record->input.pressed;
}
void select_callback(int enabled,void (*off)(void),void (*on)(void))
{
    (enabled ? on : off)();
}
void reset_input_transport(void)
{
    transport_detach();
    initialize_key_input();
    transport_restore();
}
void run_input_services(void)
{
    cfg_flush_pixels();
    input_service_hook();
    poll_services();
}
void scan_postprocess(void) { transport_action(); }
