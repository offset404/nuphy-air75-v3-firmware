#include "factory_tables.h"

/* Logical lights 0..82 follow the keys, 83 is the knob. Two strips occupy
 * 84..93 and 94..103. There are three different coordinate systems here.
 * Matrix row/column selects a logical light, x/y feeds spatial effects, and
 * route[logical_id] gives the physical bank and PWM channel for each color. */

/* The driver copies four bytes at a time at 0x028a6. At 0x02ab4 the main
 * light loop ends at the start of the strips, offset 0x432f0. Channels for
 * keys run upwards while channels for the strips run downwards. The macro
 * argument is the lowest numbered channel in each triple. */
#define KEY(bank, n)   { (bank), (n), (n)+1, (n)+2 }
#define STRIP(bank, n) { (bank), (n)+2, (n)+1, (n) }
RESOURCE(routes)
const ChannelRoute data_led_routes[LIGHTS] = {
    /* Function row, logical 0..14 */
    KEY(0,  12), KEY(0,  30), KEY(0,   9), KEY(0,  27), KEY(0,   6),
    KEY(0,  24), KEY(0,   3), KEY(0,  21), KEY(1, 183), KEY(1, 186),
    KEY(1, 195), KEY(1, 192), KEY(1, 189), KEY(1,   6), KEY(1,   3),
    /* Number row, logical 15..29 */
    KEY(0, 183), KEY(0, 147), KEY(0, 111), KEY(0,  75), KEY(0,  39),
    KEY(0,  57), KEY(0,  93), KEY(0, 129), KEY(1, 165), KEY(1, 147),
    KEY(1, 129), KEY(1, 111), KEY(1,  57), KEY(1,  75), KEY(1,  93),
    /* Tab row, logical 30..44 */
    KEY(0, 186), KEY(0, 150), KEY(0, 114), KEY(0,  78), KEY(0,  42),
    KEY(0,  60), KEY(0,  96), KEY(0, 132), KEY(1, 168), KEY(1, 150),
    KEY(1, 132), KEY(1, 114), KEY(1,  60), KEY(1,  78), KEY(1,  96),
    /* Caps row, logical 45..58 */
    KEY(0, 189), KEY(0, 153), KEY(0, 117), KEY(0,  81), KEY(0,  45),
    KEY(0,  63), KEY(0,  99), KEY(0, 135), KEY(1, 171), KEY(1, 153),
    KEY(1, 135), KEY(1, 117), KEY(1,  81), KEY(1,  99),
    /* Shift row, logical 59..72 */
    KEY(0, 192), KEY(0, 120), KEY(0,  84), KEY(0,  48), KEY(0,  66),
    KEY(0, 102), KEY(0, 138), KEY(1, 174), KEY(1, 156), KEY(1, 138),
    KEY(1, 120), KEY(1,  66), KEY(1,  48), KEY(1, 102),
    /* Space row, logical 73..82 */
    KEY(0, 195), KEY(0, 159), KEY(0, 123), KEY(0, 105), KEY(1, 141),
    KEY(1, 123), KEY(1,  69), KEY(1,  87), KEY(1,  51), KEY(1, 105),
    /* Knob, logical 83 */
    KEY(1,  21),
    /* Left side, logical 84..93 */
    STRIP(0,   0), STRIP(0,  18), STRIP(0, 126), STRIP(0,  90), STRIP(0,  54),
    STRIP(0,  36), STRIP(0,  72), STRIP(0, 108), STRIP(0, 144), STRIP(0, 180),
    /* Right side, logical 94..103 */
    STRIP(1, 162), STRIP(1, 144), STRIP(1, 126), STRIP(1, 180), STRIP(1,   0),
    STRIP(1,  54), STRIP(1,  36), STRIP(1,  72), STRIP(1, 108), STRIP(1,  90),
};
CHECK_SIZE(data_led_routes, 416);

/* The startup copy at 0x02454 moves the section beginning at file offset
 * 0x46774 to 0x20002418. This layout is therefore at 0x200025cc in RAM.
 * The pattern renderer (0x09f4c) indexes led[row][col] and skips 0xff.
 * The final attribute bytes are preserved by light ID. Their exact
 * meanings have not been independently established. */
#define NONE 0xff
RESOURCE(geometry)
const LightLayout data_led_geometry = {
    .led = {
        {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, NONE },
        { 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, NONE, 29 },
        { 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, NONE, 44 },
        { 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 83, 57, NONE, 58 },
        { 59, NONE, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, NONE, 71, 72 },
        { 73, 74, 75, NONE, NONE, NONE, 76, NONE, NONE, NONE, 77, 78, 79, 80, 81, 82 },
    },
    .position = {
        /* Function row, logical 0..14 */
        {  8,11}, { 28,11}, { 38,11}, { 53,11}, { 68,11},
        { 83,11}, { 98,11}, {113,11}, {128,11}, {143,11},
        {158,11}, {173,11}, {188,11}, {203,11}, {218,11},
        /* Number row, logical 15..29 */
        {  8,23}, { 23,23}, { 33,23}, { 50,23}, { 65,23},
        { 75,23}, { 90,23}, {105,23}, {118,23}, {133,23},
        {147,23}, {160,23}, {175,23}, {195,23}, {223,23},
        /* Tab row, logical 30..44 */
        { 12,33}, { 30,33}, { 42,33}, { 56,33}, { 72,33},
        { 83,33}, { 98,33}, {115,33}, {128,33}, {140,33},
        {152,33}, {164,33}, {180,33}, {198,33}, {223,33},
        /* Caps row, logical 45..58 */
        { 15,44}, { 33,44}, { 44,44}, { 58,44}, { 74,44},
        { 85,44}, {102,44}, {118,44}, {132,44}, {143,44},
        {158,44}, {168,44}, {195,44}, {223,44},
        /* Shift row, logical 59..72 */
        { 18,52}, { 52,52}, { 70,52}, { 78,52}, { 90,52},
        {105,52}, {120,52}, {135,52}, {150,52}, {162,52},
        {185,52}, {180,52}, {218,52}, {223,52},
        /* Space row, logical 73..82 */
        { 13,63}, { 28,63}, { 40,63}, { 90,63}, {148,63},
        {164,63}, {192,63}, {205,63}, {218,63}, {223,63},
        /* Knob, logical 83 */
        {225,11},
        /* Left side, logical 84..93 */
        {  3, 2}, {  3, 3}, {  3, 4}, {  3, 5}, {  3, 6},
        {  3, 7}, {  3, 8}, {  3, 9}, {  3,10}, {  3,11},
        /* Right side, logical 94..103 */
        {225, 2}, {225, 3}, {225, 4}, {225, 5}, {225, 6},
        {225, 7}, {225, 8}, {225, 9}, {225,10}, {225,11},
    },
    .flags = {
        /* Function row, logical 0..14 */
        2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
        /* Number row, logical 15..29 */
        4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
        /* Tab row, logical 30..44 */
        4, 4, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
        /* Caps row, logical 45..58 */
        4, 2, 2, 2, 1, 4, 4, 1, 4, 4, 4, 4, 4, 4,
        /* Shift row, logical 59..72 */
        4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 3, 4,
        /* Space row, logical 73..82 */
        4, 4, 4, 4, 4, 4, 4, 2, 2, 2,
        /* Knob, logical 83 */
        4,
        /* Left side, logical 84..93 */
        4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
        /* Right side, logical 94..103 */
        4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    },
};
CHECK_SIZE(data_led_geometry, 408);

/* At 0x09ef8 the shape renderer accepts indices 0..7. It reads a count
 * at 0x46690, then scans that many (row,col) pairs at 0x42fb8 + 50*id.
 * Editing a SHAPE list updates both the points and the count. Unused
 * slots are zero-filled, so even (0,0) is a valid point within the count.
 * Rows begin at the function row. Shape 5 and shape 6 are opposite arrows. */
#define P(r,c) { (r), (c) }
#define SHAPE_0 \
    P(1,8), P(1,9), P(1,11), P(1,12), \
    P(2,7), P(2,8), P(2,9), P(2,10), P(2,11), P(2,12), \
    P(3,7), P(3,8), P(3,9), P(3,10), P(3,11), \
    P(4,9), P(4,10), P(4,11), \
    P(5,10)
#define SHAPE_1 \
    P(1,6), P(1,8), \
    P(2,3), P(2,10), \
    P(3,3), P(3,9), \
    P(4,5), P(4,6), P(4,7), P(4,8)
#define SHAPE_2 \
    P(0,6), P(0,8), \
    P(2,4), P(2,5), P(2,6), P(2,7), P(2,8), \
    P(3,3), P(3,9), \
    P(4,3), P(4,10)
#define SHAPE_3 \
    P(0,5), P(0,6), P(0,10), P(0,11), \
    P(1,5), P(1,6), P(1,7), P(1,9), P(1,10), P(1,11), \
    P(2,5), P(2,6), P(2,7), P(2,8), P(2,9), \
    P(3,4), P(3,5), P(3,6), P(3,8), P(3,9), P(3,10), \
    P(4,5), P(4,6), P(4,10), P(4,11)
#define SHAPE_4 \
    P(0,7), P(0,8), P(0,9), \
    P(1,6), P(1,7), P(1,8), \
    P(2,5), P(2,6), P(2,7), \
    P(3,5), P(3,6), P(3,7), \
    P(4,7), P(4,8), P(4,9)
#define SHAPE_5 \
    P(0,9), \
    P(1,10), \
    P(2,4), P(2,5), P(2,6), P(2,7), P(2,8), P(2,9), P(2,10), \
    P(3,9), \
    P(4,9)
#define SHAPE_6 \
    P(0,6), \
    P(1,5), \
    P(2,4), P(2,5), P(2,6), P(2,7), P(2,8), P(2,9), P(2,10), \
    P(3,4), \
    P(4,5)
#define SHAPE_7 \
    P(0,5), P(0,6), P(0,8), P(0,9), \
    P(1,5), P(1,6), P(1,7), P(1,8), P(1,9), \
    P(2,6), P(2,7), \
    P(3,4), P(3,5), P(3,6), P(3,7), P(3,8), \
    P(4,4), P(4,5), P(4,7), P(4,8), P(4,9)

#define SHAPE_SIZE(...) (sizeof((MatrixPoint[]){__VA_ARGS__}) / sizeof(MatrixPoint))
RESOURCE(shapes)
const MatrixPoint data_light_shapes[PATTERNS][MAX_POINTS] = {
    { SHAPE_0 }, { SHAPE_1 }, { SHAPE_2 }, { SHAPE_3 },
    { SHAPE_4 }, { SHAPE_5 }, { SHAPE_6 }, { SHAPE_7 },
};
RESOURCE(counts)
const uint8_t data_shape_counts[PATTERNS] = {
    SHAPE_SIZE(SHAPE_0), SHAPE_SIZE(SHAPE_1),
    SHAPE_SIZE(SHAPE_2), SHAPE_SIZE(SHAPE_3),
    SHAPE_SIZE(SHAPE_4), SHAPE_SIZE(SHAPE_5),
    SHAPE_SIZE(SHAPE_6), SHAPE_SIZE(SHAPE_7),
};
CHECK_SIZE(data_light_shapes, 400);
CHECK_SIZE(data_shape_counts, 8);
