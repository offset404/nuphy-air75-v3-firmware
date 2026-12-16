#include "factory_tables.h"

/* Side-light effect resources. RGB triples are logical colors, upstream
 * of the different bank/channel wiring in lighting.c. In each palette the
 * selector is an unsigned byte. Unassigned entries are black. */
#define RED     {255,   0,   0}
#define WHITE   {255, 255, 255}
#define VIOLET  { 78,   0, 255}
#define WARM    {255,  32,   0}
#define ORANGE  {255,  64,   0}
#define GREEN   {  0, 128,   0}
#define TEAL    {  0, 128, 128}
#define BLUE    {  0,   0, 128}
#define PINK    {255,   0, 160}
#define CORAL   {255,  48,  48}

RESOURCE(palette_a) /* 0x0e34a, 0x0e384 and 0x0fb12 */
const RGB data_palette_a[256] = {
    RED, WHITE, WARM, ORANGE, GREEN, TEAL, BLUE, PINK, CORAL,
};
RESOURCE(palette_b) /* 0x0f890..0x0f8ac */
const RGB data_palette_b[256] = {
    WHITE, VIOLET, RED, WARM, ORANGE, GREEN, TEAL, BLUE, PINK, CORAL,
};
CHECK_SIZE(data_palette_a, 768);
CHECK_SIZE(data_palette_b, 768);

/* The side animation at 0x0fdba wraps at index 223. The original 224
 * colors are seven 32-sample transitions with a floor of 8. The first
 * five transitions generate the same warm/cool arcs used in a shorter
 * animation (0x0fbe6 through the endpoint selected at 0x0fbee). */
#define RISE(pixel) \
    pixel(8),   pixel(8),   pixel(8),   pixel(8),   pixel(10),  pixel(14),  pixel(18),  pixel(22), \
    pixel(26),  pixel(32),  pixel(38),  pixel(44),  pixel(50),  pixel(57),  pixel(65),  pixel(73), \
    pixel(81),  pixel(89),  pixel(99),  pixel(109), pixel(119), pixel(129), pixel(140), pixel(152), \
    pixel(164), pixel(176), pixel(188), pixel(200), pixel(213), pixel(227), pixel(241), pixel(255)
#define FALL(pixel) \
    pixel(248), pixel(234), pixel(220), pixel(206), pixel(194), pixel(182), pixel(170), pixel(158), \
    pixel(146), pixel(134), pixel(124), pixel(114), pixel(104), pixel(94),  pixel(85),  pixel(77), \
    pixel(69),  pixel(61),  pixel(53),  pixel(47),  pixel(41),  pixel(35),  pixel(29),  pixel(24), \
    pixel(20),  pixel(16),  pixel(12),  pixel(8),   pixel(8),   pixel(8),   pixel(8),   pixel(8)
#define RED_YELLOW(v)    {255,   v,   8}
#define YELLOW_GREEN(v)  {  v, 255,   8}
#define GREEN_CYAN(v)    {  8, 255,   v}
#define CYAN_BLUE(v)     {  8,   v, 255}
#define BLUE_MAGENTA(v)  {  v,   8, 255}
#define MAGENTA_WHITE(v) {255,   v, 255}
#define WHITE_RED(v)     {255,   v,   v}
RESOURCE(spectrum)
const RGB data_spectrum[] = {
    RISE(RED_YELLOW), FALL(YELLOW_GREEN), RISE(GREEN_CYAN), FALL(CYAN_BLUE),
    RISE(BLUE_MAGENTA), RISE(MAGENTA_WHITE), FALL(WHITE_RED),
};
CHECK_SIZE(data_spectrum, 224 * 3);

/* The renderer multiplies each channel by (sample + 1) and shifts right
 * eight bits (0x0fb28..0x0fb6e). The 128-step cycle can fade to black.
 * The shorter spatial cycle leaves residual light. Sample 27 = 76 is the
 * factory value, preserving a small discontinuity on the rising edge. */
#define PEAK \
     77,  81,  85,  89,  94,  99, 104, 109, 114, 119, 124, 129, 134, 140, 146, 152, \
    158, 164, 170, 176, 182, 188, 194, 200, 206, 213, 220, 227, 234, 241, 248, 255, \
    255, 248, 241, 234, 227, 220, 213, 206, 200, 194, 188, 182, 176, 170, 164, 158, \
    152, 146, 140, 134, 129, 124, 119, 114, 109, 104,  99,  94,  89,  85,  81,  77
#define LOWER_FALL \
     73, 69, 65, 61, 57, 53, 49, 45, 42, 39, 36, 33, 30, 27, 24, 22
RESOURCE(pulse)
const uint8_t data_pulse[] = {
     0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 12, 14, 16, 18, 20,
    22, 24, 27, 30, 33, 36, 39, 42, 45, 49, 53, 57, 61, 65, 69, 73,
    PEAK, LOWER_FALL,
    20, 18, 16, 14, 12, 10,  9,  8,  7,  6,  5,  4,  3,  2,  1,  0,
};
RESOURCE(wave)
const uint8_t data_wave[] = {
    22, 23, 24, 25, 27, 28, 30, 31, 33, 34, 36, 37, 39, 40, 42, 43,
    45, 47, 49, 51, 53, 55, 57, 59, 61, 63, 65, 76, 69, 71, 73, 75,
    PEAK, LOWER_FALL,
};
CHECK_SIZE(data_pulse, 128);
CHECK_SIZE(data_wave, 112);

/* The two ten-light strips are traversed in parallel at 0x0fb76..0x0fba0.
 * Each pair gives one LED index on each side, highest y first. */
#define PAIR(n) { MATRIX_LIGHTS + (n), MATRIX_LIGHTS + STRIP_LEN + (n) }
RESOURCE(strip_pairs)
const uint8_t data_strip_pairs[STRIP_LEN][2] = {
    PAIR(9), PAIR(8), PAIR(7), PAIR(6), PAIR(5),
    PAIR(4), PAIR(3), PAIR(2), PAIR(1), PAIR(0),
};
CHECK_SIZE(data_strip_pairs, 20);

/* Speed setting indexes one of five thresholds. Keep the values in
 * firmware ticks. Their wall-clock duration depends on the scheduler. */
RESOURCE(timing)
const uint8_t data_effect_ticks[5][5] = {
    {28, 38, 50, 64, 80}, /* +0  at 0x0fd46 */
    {14, 19, 25, 32, 40}, /* +5  at 0x0fc90 */
    {50, 50, 50, 50, 50}, /* +10 at 0x0fbaa */
    {14, 19, 25, 32, 40}, /* +15 at 0x0faae */
    {50, 50, 50, 50, 50},
};
CHECK_SIZE(data_effect_ticks, 25);
