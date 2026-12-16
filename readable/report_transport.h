#pragma once
#include <stdint.h>

/* Air75 V3, US layout. The radio and USB transport layers share the same
 * five leading RAM-dispatched operations. Fields beyond these five have
 * not been proven to use the same calling convention. */
enum report_id {
    REPORT_KEYS = 1,
    REPORT_MOUSE = 2,
    REPORT_SYSTEM = 3,
    REPORT_CONSUMER = 4,
    REPORT_BITMAP = 6
};
typedef struct {
    uint8_t modifier, reserved, keys[6];
} SixKeyReport;
typedef struct {
    uint8_t report_id, modifier, bitmap[18];
} BitmapReport;
typedef struct {
    uint8_t buttons;
    int8_t dx, dy, wheel, pan;
} PointerPayload;
typedef struct {
    uint8_t report_id;
    uint8_t low, high;
} ControlReport;
typedef struct {
    uint8_t (*read_leds)(void);
    int (*primary)(const SixKeyReport *);
    int (*bitmap)(const BitmapReport *);
    int (*pointer)(const PointerPayload *);
    int (*control)(const ControlReport *);
} ReportTransport;
_Static_assert(sizeof(SixKeyReport)==8 && sizeof(BitmapReport)==20 &&
               sizeof(PointerPayload)==5 && sizeof(ControlReport)==3,
               "USB buffer layout");
_Static_assert(sizeof(ReportTransport)==20, "RV32 function pointers");

/* The mutable transport has seven additional words. Both radio
 * transports register just the 20-byte report prefix. The suffix fields
 * are named for observed call sites, not a reconstructed public ABI. */
typedef void (*TransportHook)(void);
typedef struct {
    ReportTransport reports;
    TransportHook action;
    TransportHook action_aux;
    TransportHook ready_marker;
    TransportHook start;
    TransportHook after_detach;
    const void *context;
    TransportHook reboot;
} TransportState;
_Static_assert(sizeof(TransportState)==48, "transport snapshot size");
