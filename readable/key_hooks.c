/* Stock extension points. Each empty default is exactly one return
 * instruction in the reference. Some defaults are intentionally shared.
 * Keep those forwarding calls editable even when the default is inert. */
#include "input.h"

extern void latch_default(unsigned),layer_default(unsigned);
extern void startup_default(void),matrix_default(void);

void observe_timeout(Input input) { (void)input; }
void observe_record(KeyRecord record) { (void)record; }
void pre_layer(void) {}
void pre_action(void) {}
__attribute__((noipa))
uint8_t default_base_layers(uint8_t mask) { return mask; }
uint8_t layer_filter(uint8_t mask) { return default_base_layers(mask); }
__attribute__((noipa))
uint8_t default_active_layers(uint8_t mask) { return mask; }
uint8_t key_filter(uint8_t mask) { return default_active_layers(mask); }
void latch_a_hook(unsigned bits) { latch_default(bits); }
__attribute__((noipa))
void default_latch_change(uint8_t bits) { (void)bits; }
void latch_changed(uint8_t bits) { default_latch_change(bits); }
void key_hook(unsigned layer) { layer_default(layer); }
unsigned accept_keycode(unsigned code) { (void)code; return 1; }
unsigned final_filter(KeyRecord *record) { (void)record; return 1; }
unsigned sleep_hook(unsigned mode) { (void)mode; return 1; }
unsigned command_hook(uint8_t key) { (void)key; return 0; }
unsigned console_hook(uint8_t key) { (void)key; return 0; }

__attribute__((noipa))
void profile_defaults_applied(void) {}
void profile_hook(void) { profile_defaults_applied(); }
void profile_begin(void) {}
void profile_options(uint8_t options) { (void)options; }
void post_profile(void) {}
void start_hook(void) { startup_default(); }
void input_service_hook(void) {}
void before_keys(void) {}
void matrix_hook(void) { matrix_default(); }
__attribute__((noipa))
void matrix_scan_complete(void) {}
void matrix_tick_hook(void) { matrix_scan_complete(); }
unsigned scan_enabled(void) { return 1; }
__attribute__((noipa))
unsigned effects_enabled(void) { return 1; }
unsigned encoder_enabled(void) { return effects_enabled(); }
unsigned dispatch_enabled(void) { return effects_enabled(); }
unsigned cfg_filter(void) { return 0; }

void post_layer_hook(void) {}
void before_led_update(uint8_t leds) { (void)leds; }
unsigned allow_led_update(uint8_t leds) { (void)leds; return 1; }
void display_host_leds(uint8_t leds) { (void)leds; }
unsigned host_led_override(void) { return 0; }
unsigned additional_lights(unsigned row,unsigned col,uint8_t *indices)
{
    (void)row;
    (void)col;
    (void)indices;
    return 0;
}
__attribute__((noipa))
unsigned allow_frame_commit(void) { return 1; }
unsigned finish_frame(void) { return allow_frame_commit(); }
unsigned allow_page_commit(void) { return 1; }
