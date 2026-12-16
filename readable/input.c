/* Key and encoder event production. The event type and timestamp determine
 * how to interpret the two position bytes. Unused padding is zeroed here. */
#include <stdint.h>
#include <stdbool.h>
enum { IDLE, MATRIX, ENCODER_A, ENCODER_B };
#include "input.h"
typedef struct {
    uint32_t encoder, any, matrix;
    uint16_t idle;
} LastActivity;
_Static_assert(sizeof(KeyRecord)==16 && sizeof(Input)==12,"key ABI");
extern LastActivity activity;
extern Encoder encoder;
extern uint8_t input_flags;
extern uint16_t previous_rows[6];
extern uint32_t ticks(void);
extern uint16_t ticks16(void), scan_lookup(unsigned row);
extern unsigned scan_enabled(void),scan_matrix(void),dispatch_enabled(void);
extern void clear_extra_modifiers(void),handle_record(KeyRecord *record);
extern void sample_encoder(void), repeat_delay(unsigned count);
extern unsigned encoder_enabled(void);
extern void before_keys(void);
extern void before_change(unsigned row,unsigned col,unsigned pressed);
extern void after_change(unsigned row,unsigned col,unsigned pressed);
extern void poll_pointer(void),poll_timers(void),update_host_leds(void);

__attribute__((optimize("O2"))) void process_input(const Input *input) {
    if (input->pressed) clear_extra_modifiers();
    KeyRecord record={*input,0};
    if (!input->type || filter_record(&record)) {
        KeyRecord copy=record;
        handle_record(&copy);
    }
}
static void emit(unsigned type,unsigned row,unsigned column,unsigned pressed) {
    Input event={column,row,ticks16(),type,pressed,{0}};
    process_input(&event);
}
unsigned drain_encoder(void) {
    if (encoder.reset) {
        encoder.reset=0;
        encoder.tail=encoder.head;
        encoder.consumed=encoder.written;
    }
    sample_encoder();
    unsigned enabled=encoder_enabled();
    if (!enabled || encoder.tail==encoder.head) return 0;
    while (encoder.tail!=encoder.head) {
        uint8_t value=encoder.queue[encoder.tail];
        encoder.tail=(encoder.tail+1)&3;
        ++encoder.consumed;
        unsigned type=value&0x80 ? ENCODER_A : ENCODER_B;
        unsigned row=value&0x80 ? 0xfd : 0xfc;
        emit(type,row,value&0x7f,1);
        repeat_delay(1);
        emit(type,row,value&0x7f,0);
        repeat_delay(1);
    }
    return enabled;
}
static bool matrix_changed(void) {
    if (!scan_enabled()) return false;
    scan_matrix();
    for (unsigned row=0; row<6; ++row)
        if (scan_lookup(row)!=previous_rows[row]) return true;
    return false;
}
static void dispatch_rows(void) {
    if (input_flags&2) before_keys();
    unsigned enabled=dispatch_enabled();
    for (unsigned row=0; row<6; ++row) {
        uint16_t next=scan_lookup(row), changed=next^previous_rows[row];
        if (!changed) continue;
        for (unsigned column=0; column<16; ++column) {
            uint16_t bit=1u<<column;
            if (!(changed&bit)) continue;
            unsigned pressed=!!(next&bit);
            before_change(row,column,pressed);
            if (enabled) emit(MATRIX,row,column,pressed);
            after_change(row,column,pressed);
        }
        previous_rows[row]=next;
    }
}
void poll_inputs(void) {
    if (matrix_changed()) {
        dispatch_rows();
        activity.any=activity.matrix=ticks();
    } else {
        uint16_t now=ticks16();
        if (now!=activity.idle) {
            emit(IDLE,0,0,0);
            activity.idle=now;
        }
    }
    if (drain_encoder()) activity.encoder=activity.any=ticks();
    poll_pointer();
    poll_timers();
    update_host_leds();
}
