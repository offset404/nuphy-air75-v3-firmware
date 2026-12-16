/* The original code at each of the first eight addresses is exactly one
 * c.jr ra instruction. These are the final targets of real tail calls.
 * Preserving these inert defaults is deliberate. Tests require byte identity. */
#include <stdint.h>

void encoder_ready_default(void) {}
void latch_default(unsigned bits) { (void)bits; }
void layer_default(unsigned layer) { (void)layer; }
void startup_default(void) {}
void matrix_default(void) {}
void event_default(unsigned event) { (void)event; }
void parameters_default(unsigned interval, unsigned latency, unsigned timeout)
{
    (void)interval;
    (void)latency;
    (void)timeout;
}

void discard_formatted_char(unsigned ch) { (void)ch; }

/* 0x2000090e: the entire observable behavior is a0 = 255 followed by
 * return. key_helpers_checks.py injects an ON argument into 0x1bf94.
 * That fixture provides no evidence about a production caller or prototype. */
unsigned unidentified_constant_ff(void) { return 255; }
