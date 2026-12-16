#include "factory_tables.h"

/* Factory defaults only. Changing this bank changes the fallback map. An
 * active user layout in persistent memory can still override these entries.
 *
 * 0x07e48..0x07e62 indexes 16-bit entries by ((layer*6 + row)*16 + col).
 * Rows have holes because the matrix also includes the encoder push switch.
 * The names here describe physical positions in the stock layout. Codes in
 * the 0x7e family whose actions haven't been established retain numeric IDs. */
enum Key {
    NO = 0, TR = 1,             /* no switch, transparent to lower layer */
    A = 4, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V, W, X, Y, Z,
    N1 = 30, N2, N3, N4, N5, N6, N7, N8, N9, N0,
    ENTER = 40, ESC, BSPC, TAB, SPACE, MINUS, EQUAL, LBRC, RBRC, BSLASH,
    SEMI = 51, QUOTE, GRAVE, COMMA, DOT, SLASH, CAPS,
    F1 = 58, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12,
    INS = 73, HOME, PGUP, DEL, END, PGDN, RIGHT, LEFT, DOWN, UP,
    MAC_F1 = 0x69, MAC_F2 = 0x6a,
    MUTE = 0xa8, VOL_UP, VOL_DN, NEXT, PREV, STOP, PLAY,
    BR_UP = 0xbd, BR_DN = 0xbe,
    LCTL = 0xe0, LSFT, LALT, LGUI, RCTL, RSFT, RALT, RGUI,
    RF24 = 0x7e02, BT1, BT2, BT3,
    MISSION = 0x7e06, MAC_F4, MAC_F5, MAC_F6 = 0x7e16,
};

enum Bank { MAC, MAC_FN, MAC_M, MAC_X, WIN, WIN_FN, WIN_M, WIN_X };
#define MO(layer) (0x5220u + (layer))
#define RGBK(id)  (0x7800u + (id))
#define NP(id)    (0x7e00u + (id))

/* Internal key 0xa8..0xc2 -> USB Consumer Page usage. The lookup at 0x07c1c
 * adds 0x58 modulo 256, doubles that index and loads a halfword. */
RESOURCE(consumer)
const uint16_t data_consumer_usages[] = {
    0x0e2, 0x0e9, 0x0ea, /* mute, volume up, volume down */
    0x0b5, 0x0b6, 0x0b7, 0x0cd, /* next, previous, stop, play/pause */
    0x183, 0x0cc, 0x18a, 0x192, 0x194,
    0x221, 0x223, 0x224, 0x225, 0x226, 0x227, 0x22a,
    0x0b3, 0x0b4, 0x06f, 0x070, /* fast forward, rewind, display brightness +/- */
    0x19f, 0x1cb, 0x29f, 0x2a0,
};
CHECK_SIZE(data_consumer_usages, 54);

/* 0x07e68..0x07e8e uses 2*layer + (direction ^ 1). */
RESOURCE(encoder)
const EncoderPair data_encoder[LAYERS] = {
    [MAC]    = {VOL_DN, VOL_UP}, [MAC_FN] = {VOL_DN, VOL_UP},
    [MAC_M]  = {VOL_DN, VOL_UP}, [MAC_X]  = {VOL_DN, VOL_UP},
    [WIN]    = {VOL_DN, VOL_UP}, [WIN_FN] = {VOL_DN, VOL_UP},
    [WIN_M]  = {VOL_DN, VOL_UP}, [WIN_X]  = {VOL_DN, VOL_UP},
};
CHECK_SIZE(data_encoder, 32);

/* Force 16 entries per row so accidental column shifts fail to compile. */
#define ROW(a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p) {a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p}

/* The physical F3 key (r0,c3) is MISSION on MAC and F3 on MAC_FN.
 * Encoder push is r3,c12. Fn+M and Fn+X select the auxiliary maps.
 * The original WIN_M r5,c12 references MO(2), even though this is layer 6. */
RESOURCE(keymap)
const uint16_t data_keymap[LAYERS][ROWS][COLS] = {
    [MAC] = { /* layer 0, 0x42828 */
        ROW(ESC, MAC_F1, MAC_F2, MISSION, MAC_F4, MAC_F5, MAC_F6, PREV, PLAY, NEXT, MUTE, VOL_DN, VOL_UP, NP(0x0b), INS, NO),
        ROW(GRAVE, N1, N2, N3, N4, N5, N6, N7, N8, N9, N0, MINUS, EQUAL, BSPC, NO, PGUP),
        ROW(TAB, Q, W, E, R, T, Y, U, I, O, P, LBRC, RBRC, BSLASH, NO, PGDN),
        ROW(CAPS, A, S, D, F, G, H, J, K, L, SEMI, QUOTE, MUTE, ENTER, NO, HOME),
        ROW(LSFT, NO, Z, X, C, V, B, N, M, COMMA, DOT, SLASH, RSFT, NO, UP, END),
        ROW(LCTL, LALT, LGUI, NO, NO, NO, SPACE, NO, NO, NO, RGUI, MO(1), RCTL, LEFT, DOWN, RIGHT),
    },
    [MAC_FN] = { /* layer 1, 0x428e8 */
        ROW(TR, F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12, NP(0x0a), TR, NO),
        ROW(TR, BT1, BT2, BT3, RF24, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO, TR),
        ROW(NP(0x18), TR, TR, TR, TR, TR, TR, TR, TR, TR, NP(0x3b), NP(0x13), NP(0x14), NP(0x15), NO, TR),
        ROW(TR, TR, TR, TR, TR, TR, NP(0x58), NP(0x59), NP(0x5a), NP(0x5b), TR, TR, MUTE, TR, NO, TR),
        ROW(TR, NO, TR, MO(3), NP(0x19), TR, TR, TR, MO(2), RGBK(0x2a), RGBK(0x29), TR, TR, NO, RGBK(0x27), TR),
        ROW(TR, TR, TR, NO, NO, NO, TR, NO, NO, NO, TR, TR, MO(1), RGBK(0x21), RGBK(0x28), RGBK(0x23)),
    },
    [MAC_M] = { /* layer 2, 0x429a8 */
        ROW(TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO),
        ROW(TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO, TR),
        ROW(TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO, TR),
        ROW(TR, TR, TR, NP(0x27), TR, TR, TR, TR, TR, TR, TR, TR, MUTE, TR, NO, TR),
        ROW(TR, NO, TR, TR, TR, TR, TR, TR, TR, NP(0x12), NP(0x11), NP(0x3c), TR, NO, NP(0x0d), TR),
        ROW(TR, TR, TR, NO, NO, NO, TR, NO, NO, NO, TR, TR, MO(2), NP(0x0f), NP(0x0e), NP(0x10)),
    },
    [MAC_X] = { /* layer 3, 0x42a68 */
        ROW(TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO),
        ROW(TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO, TR),
        ROW(TR, TR, TR, NP(0x44), TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO, TR),
        ROW(TR, TR, TR, TR, NP(0x3d), TR, NP(0x53), TR, TR, TR, TR, TR, MUTE, TR, NO, TR),
        ROW(TR, NO, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO, PGUP, TR),
        ROW(TR, TR, TR, NO, NO, NO, NP(0x54), NO, NO, NO, TR, TR, TR, HOME, PGDN, END),
    },
    [WIN] = { /* layer 4, 0x42b28 */
        ROW(ESC, F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12, NP(0x0b), INS, NO),
        ROW(GRAVE, N1, N2, N3, N4, N5, N6, N7, N8, N9, N0, MINUS, EQUAL, BSPC, NO, PGUP),
        ROW(TAB, Q, W, E, R, T, Y, U, I, O, P, LBRC, RBRC, BSLASH, NO, PGDN),
        ROW(CAPS, A, S, D, F, G, H, J, K, L, SEMI, QUOTE, MUTE, ENTER, NO, HOME),
        ROW(LSFT, NO, Z, X, C, V, B, N, M, COMMA, DOT, SLASH, RSFT, NO, UP, END),
        ROW(LCTL, LGUI, LALT, NO, NO, NO, SPACE, NO, NO, NO, RALT, MO(5), RCTL, LEFT, DOWN, RIGHT),
    },
    [WIN_FN] = { /* layer 5, 0x42be8 */
        ROW(TR, BR_DN, BR_UP, F3, F4, F5, F6, PREV, PLAY, NEXT, MUTE, VOL_DN, VOL_UP, NP(0x0a), TR, NO),
        ROW(TR, BT1, BT2, BT3, RF24, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO, TR),
        ROW(NP(0x18), TR, TR, TR, TR, TR, TR, TR, TR, TR, NP(0x3b), NP(0x13), NP(0x14), NP(0x15), NO, TR),
        ROW(TR, TR, TR, TR, TR, TR, NP(0x58), NP(0x59), NP(0x5a), NP(0x5b), TR, TR, MUTE, TR, NO, TR),
        ROW(TR, NO, TR, MO(7), NP(0x19), TR, TR, NP(0x57), MO(6), RGBK(0x2a), RGBK(0x29), TR, TR, NO, RGBK(0x27), TR),
        ROW(TR, TR, TR, NO, NO, NO, TR, NO, NO, NO, TR, TR, MO(5), RGBK(0x21), RGBK(0x28), RGBK(0x23)),
    },
    [WIN_M] = { /* layer 6, 0x42ca8 */
        ROW(TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO),
        ROW(TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO, TR),
        ROW(TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO, TR),
        ROW(TR, TR, TR, NP(0x27), TR, TR, TR, TR, TR, TR, TR, TR, MUTE, TR, NO, TR),
        ROW(TR, NO, TR, TR, TR, TR, TR, TR, TR, NP(0x12), NP(0x11), NP(0x3c), TR, NO, NP(0x0d), TR),
        ROW(TR, TR, TR, NO, NO, NO, TR, NO, NO, NO, TR, TR, MO(2), NP(0x0f), NP(0x0e), NP(0x10)),
    },
    [WIN_X] = { /* layer 7, 0x42d68 */
        ROW(TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO),
        ROW(TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO, TR),
        ROW(TR, TR, TR, NP(0x44), TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO, TR),
        ROW(TR, TR, TR, TR, NP(0x3d), TR, NP(0x53), TR, TR, TR, TR, TR, MUTE, TR, NO, TR),
        ROW(TR, NO, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, TR, NO, PGUP, TR),
        ROW(TR, TR, TR, NO, NO, NO, NP(0x54), NO, NO, NO, TR, TR, TR, HOME, PGDN, END),
    },
};
CHECK_SIZE(data_keymap, 1536);

/* Matrix scanner at 0x08110 reads 16 active-low columns. The high bit
 * selects the second GPIO input register (0x400010c4 versus 0x400010a4).
 * These are wiring masks, independent of the keymap's user-visible codes. */
#define PA(pin) (UINT32_C(1) << (pin))
#define PB(pin) (UINT32_C(0x80000000) | PA(pin))
RESOURCE(columns)
const uint32_t data_column_pins[COLS] = {
    PA(0), PA(1), PA(2), PA(3), PA(15), PA(14), PA(13), PA(12),
    PB(7), PB(6), PB(5), PB(4), PB(3), PB(2), PB(1), PB(0),
};
RESOURCE(rows)
const uint32_t data_row_pins[ROWS] = {
    PB(16), PB(17), PB(8), PB(9), PB(19), PB(18),
};
CHECK_SIZE(data_column_pins, 64);
CHECK_SIZE(data_row_pins, 24);
