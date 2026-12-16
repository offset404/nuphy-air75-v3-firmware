#pragma once

/* Persistent keyboard settings shared with remap_key. */
enum {
    CTRL_CAPS=1, CAPS_AS_CTRL=2, SWAP_LALT=4, SWAP_RALT=8,
    DISABLE_GUI=16, ESC_GRAVE=32, BACKSPACE_SLASH=64,
    REPORT_MODE=0x80, SWAP_LCTL=0x100, SWAP_RCTL=0x200, ONE_SHOT=0x400, ESC_CAPS=0x800
};
