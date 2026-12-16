/* Functions with out-of-line default hooks. Keep calls to the intermediate
 * forwarding symbols, even when the factory default is inert. */
#include <stdint.h>
#include <stddef.h>

extern uint8_t layer_latch, modifier_latch;
extern uint16_t key_options;
extern uint32_t event_state;
extern uint16_t stable_matrix[6], pending_matrix[6];
extern const char parameters_text[];
extern void latch_a_hook(unsigned), key_hook(unsigned), activate_layer(unsigned);
extern void event_hook(unsigned), start_hook(void), matrix_hook(void);
extern void set_key_table(unsigned (*table)(void));
extern unsigned profile_table(void);
extern void prepare_profile(void), post_profile(void);
extern void matrix_pins_init(void), initialize_debounce(unsigned rows);
extern void fill_bytes(void *, unsigned, unsigned);
extern void log_parameters(const char *, ...);
extern void parameters_default(unsigned, unsigned, unsigned);

static __attribute__((noipa)) void clear_latched_modifiers(uint8_t mask)
{
    if (modifier_latch & mask) {
        modifier_latch &= ~mask;
        latch_a_hook(modifier_latch);
    }
}

static __attribute__((noipa)) void activate_latched_layer(unsigned layer, unsigned flags)
{
    if (!(key_options & 0x400)) {
        activate_layer(layer);
        return;
    }
    layer_latch = (layer << 3) | flags;
    activate_layer(layer);
    key_hook(layer_latch >> 3);
}

void prepare_inputs(void)
{
    set_key_table(profile_table);
    prepare_profile();
    post_profile();
    start_hook();
}

static __attribute__((noipa)) void reset_matrix_scanner(void)
{
    matrix_pins_init();
    fill_bytes(stable_matrix, 0, sizeof stable_matrix);
    fill_bytes(pending_matrix, 0, sizeof pending_matrix);
    initialize_debounce(6);
    matrix_hook();
}

void signal_event(void)
{
    event_state = 1;
    event_hook(1);
}

void connection_parameters(unsigned handle, unsigned interval, unsigned latency, unsigned timeout)
{
    log_parameters(parameters_text, handle, interval, latency, timeout);
    parameters_default(interval, latency, timeout);
}

void unlatch_a(uint8_t mask) { clear_latched_modifiers(mask); }

void arm_layer(unsigned layer, unsigned flags) { activate_latched_layer(layer, flags); }

void initialize_matrix(void) { reset_matrix_scanner(); }
