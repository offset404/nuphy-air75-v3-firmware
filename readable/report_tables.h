/* The wired table has seven additional entries. The two radio paths only
 * install the HID report prefix. All addresses refer to the application ABI.
 * data_build.py verifies that each installed callback remains an entry. */
#include "report_transport.h"

typedef uint8_t (*LedReader)(void);
typedef int (*KeyboardSender)(const SixKeyReport *);
typedef int (*BitmapSender)(const BitmapReport *);
typedef int (*PointerSender)(const PointerPayload *);
typedef int (*ControlSender)(const ControlReport *);

const ReportTransport data_stripped_transport = {
    .read_leds = (LedReader)0x2a632,
    .primary   = (KeyboardSender)0x2728e,
    .bitmap    = (BitmapSender)0x27252,
    .pointer   = (PointerSender)0x2725e,
    .control   = (ControlSender)0x27248
};
const ReportTransport data_tagged_transport = {
    .read_leds = (LedReader)0x2a632,
    .primary   = (KeyboardSender)0x2a75a,
    .bitmap    = (BitmapSender)0x2a750,
    .pointer   = (PointerSender)0x2a764,
    .control   = (ControlSender)0x2a746
};
const TransportState data_wired_transport = {
    .reports = {
        .read_leds = (LedReader)0x2a632,
        .primary   = (KeyboardSender)0x29518,
        .bitmap    = (BitmapSender)0x29512,
        .pointer   = (PointerSender)0x294ec,
        .control   = (ControlSender)0x294e8
    },
    .action       = (TransportHook)0x2945c,
    .action_aux   = (TransportHook)0x1bcce,
    .ready_marker = (TransportHook)0x29470,
    .start        = (TransportHook)0x29460,
    .after_detach = (TransportHook)0x2945e,
    .context      = (const void *)0x200020fe,
    .reboot       = (TransportHook)0x29620
};
