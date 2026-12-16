#include "factory_tables.h"

/* Each dispatcher bounds-checks a selector, looks up one signed word,
 * adds the table base, then branches. Destinations below are CODE offsets
 * in the application, not the raw words. Duplicates share the same case.
 * Keep each base synchronized with its position in build.py. */
RESOURCE(intervals)
const uint16_t data_intervals[] = {500, 250, 150, 100, 75, 50, 30, 20}; /* 0x1f9e2 */

/* Quadrature transitions. Repeating a state and illegal diagonal transitions
 * give zero. The four legal edges in each direction give opposite signs. */
RESOURCE(quadrature)
const int8_t data_quadrature[4][4] = {
    { 0,-1, 1, 0}, { 1, 0, 0,-1}, {-1, 0, 0, 1}, { 0, 1,-1, 0}
};

/* Dispatch at 0x033fc, selector 0..11 */
#define TO(label) ((int32_t)(label) - 0x42194)
RESOURCE(keyclass)
const int32_t data_keyclass[] = {
    TO(0x03410), TO(0x03410), TO(0x03590), TO(0x03590), TO(0x03560), TO(0x0357e),
    TO(0x03448), TO(0x03448), TO(0x0346e), TO(0x0354a), TO(0x03526), TO(0x03526),
};
#undef TO
CHECK_SIZE(data_keyclass, 12 * 4);

/* Dispatch at 0x03538, selector 0..4 */
#define TO(label) ((int32_t)(label) - 0x421c4)
RESOURCE(keysubtype)
const int32_t data_keysubtype[] = {
    TO(0x03612), TO(0x035ec), TO(0x035de), TO(0x035d0), TO(0x035fa),
};
#undef TO
CHECK_SIZE(data_keysubtype, 5 * 4);

/* Dispatch at 0x04d3a, selector 0..6 */
#define TO(label) ((int32_t)(label) - 0x42218)
RESOURCE(dispatch_4d3a)
const int32_t data_dispatch_4d3a[] = {
    TO(0x04d4c), TO(0x04d50), TO(0x04d72), TO(0x04d7a), TO(0x04d82), TO(0x04d8a),
    TO(0x04d4c),
};
#undef TO
CHECK_SIZE(data_dispatch_4d3a, 7 * 4);

/* Dispatch at 0x04fcc, selector 0..4 */
#define TO(label) ((int32_t)(label) - 0x42234)
RESOURCE(dispatch_4fcc)
const int32_t data_dispatch_4fcc[] = {
    TO(0x04fe4), TO(0x0502a), TO(0x05030), TO(0x05016), TO(0x05020),
};
#undef TO
CHECK_SIZE(data_dispatch_4fcc, 5 * 4);

/* Dispatch at 0x0504a, selector 0..62 */
#define TO(label) ((int32_t)(label) - 0x4225c)
RESOURCE(dispatch_504a)
const int32_t data_dispatch_504a[] = {
    TO(0x050e4), TO(0x050ec), TO(0x05100), TO(0x05076), TO(0x05176), TO(0x05176),
    TO(0x05076), TO(0x05176), TO(0x05176), TO(0x05132), TO(0x05176), TO(0x05154),
    TO(0x05090), TO(0x05176), TO(0x05176), TO(0x05176), TO(0x05176), TO(0x05076),
    TO(0x05176), TO(0x05176), TO(0x05076), TO(0x05176), TO(0x050b2), TO(0x05176),
    TO(0x05176), TO(0x050e0), TO(0x050e0), TO(0x050e0), TO(0x050e0), TO(0x050e0),
    TO(0x050e0), TO(0x050e0), TO(0x050e0), TO(0x050e0), TO(0x0507e), TO(0x05176),
    TO(0x050e4), TO(0x0512a), TO(0x05176), TO(0x05176), TO(0x05176), TO(0x05176),
    TO(0x05176), TO(0x05176), TO(0x05176), TO(0x05176), TO(0x05176), TO(0x05176),
    TO(0x0507e), TO(0x05176), TO(0x05176), TO(0x05076), TO(0x05176), TO(0x05060),
    TO(0x05060), TO(0x05060), TO(0x05060), TO(0x05060), TO(0x05060), TO(0x05060),
    TO(0x05060), TO(0x05060), TO(0x0507e),
};
#undef TO
CHECK_SIZE(data_dispatch_504a, 63 * 4);

/* Dispatch at 0x051d4, selector 0..45 */
#define TO(label) ((int32_t)(label) - 0x42358)
RESOURCE(dispatch_51d4)
const int32_t data_dispatch_51d4[] = {
    TO(0x0522a), TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x052dc),
    TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x052d6), TO(0x051a8), TO(0x051a8),
    TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8),
    TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8),
    TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8),
    TO(0x052d6), TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8),
    TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x051a8),
    TO(0x051a8), TO(0x051a8), TO(0x051a8), TO(0x0522a),
};
#undef TO
CHECK_SIZE(data_dispatch_51d4, 46 * 4);

/* Dispatch at 0x051f6, selector 0..75 */
#define TO(label) ((int32_t)(label) - 0x42410)
RESOURCE(dispatch_51f6)
const int32_t data_dispatch_51f6[] = {
    TO(0x0526c), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a),
    TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a),
    TO(0x0522a), TO(0x052c2), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a),
    TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0529e),
    TO(0x0529e), TO(0x0529e), TO(0x0529e), TO(0x0529e), TO(0x0529e), TO(0x0529e),
    TO(0x0529e), TO(0x0529e), TO(0x0529e), TO(0x0522a), TO(0x052c2), TO(0x0522a),
    TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a),
    TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a),
    TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a),
    TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a),
    TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a),
    TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a), TO(0x0522a),
    TO(0x0522e), TO(0x0529a), TO(0x05250), TO(0x05296),
};
#undef TO
CHECK_SIZE(data_dispatch_51f6, 76 * 4);

/* Dispatch at 0x052b0, selector 0..6 */
#define TO(label) ((int32_t)(label) - 0x42540)
RESOURCE(dispatch_52b0)
const int32_t data_dispatch_52b0[] = {
    TO(0x0532e), TO(0x05322), TO(0x05316), TO(0x0530a), TO(0x052fe), TO(0x052f2),
    TO(0x052e6),
};
#undef TO
CHECK_SIZE(data_dispatch_52b0, 7 * 4);

/* Dispatch at 0x08d18, selector 0..33 */
#define TO(label) ((int32_t)(label) - 0x42e80)
RESOURCE(dispatch_8d18)
const int32_t data_dispatch_8d18[] = {
    TO(0x08f4c), TO(0x08f36), TO(0x08f2a), TO(0x08f1c), TO(0x08f0e), TO(0x08f02),
    TO(0x08ef4), TO(0x08ee8), TO(0x08edc), TO(0x08ece), TO(0x08eb4), TO(0x08ea6),
    TO(0x08e98), TO(0x08e8a), TO(0x08e7c), TO(0x08e60), TO(0x08e4e), TO(0x08e3c),
    TO(0x08e1c), TO(0x08e0c), TO(0x08e00), TO(0x08ddc), TO(0x08dce), TO(0x08dc0),
    TO(0x08db2), TO(0x08da4), TO(0x08d94), TO(0x08d88), TO(0x08d62), TO(0x08d5a),
    TO(0x08d52), TO(0x08d2a), TO(0x08f58), TO(0x08f6a),
};
#undef TO
CHECK_SIZE(data_dispatch_8d18, 34 * 4);

/* Dispatch at 0x08fd6, selector 0..20 */
#define TO(label) ((int32_t)(label) - 0x42f08)
RESOURCE(dispatch_8fd6)
const int32_t data_dispatch_8fd6[] = {
    TO(0x08fe8), TO(0x09004), TO(0x0901c), TO(0x09034), TO(0x0904c), TO(0x09064),
    TO(0x0907c), TO(0x09094), TO(0x090ac), TO(0x090c4), TO(0x090dc), TO(0x090f4),
    TO(0x090fe), TO(0x08ffa), TO(0x08fec), TO(0x08fec), TO(0x08fec), TO(0x08fec),
    TO(0x08fec), TO(0x08fec), TO(0x08fec),
};
#undef TO
CHECK_SIZE(data_dispatch_8fd6, 21 * 4);

/* Dispatch at 0x0af88, selector 0..22 */
#define TO(label) ((int32_t)(label) - 0x42f5c)
RESOURCE(effect_dispatch)
const int32_t data_effect_dispatch[] = {
    TO(0x0c210), TO(0x0c11a), TO(0x0c276), TO(0x0c26a), TO(0x0c282), TO(0x0b826),
    TO(0x0bc72), TO(0x0bb28), TO(0x0b9a8), TO(0x0b832), TO(0x0bf9a), TO(0x0bdc6),
    TO(0x0c28e), TO(0x0b60e), TO(0x0b4c0), TO(0x0b4b6), TO(0x0b39e), TO(0x0b394),
    TO(0x0b38a), TO(0x0b23c), TO(0x0b050), TO(0x0afce), TO(0x0c25e),
};
#undef TO
CHECK_SIZE(data_effect_dispatch, 23 * 4);

/* Dispatch at 0x0da4e, selector 0..4 */
#define TO(label) ((int32_t)(label) - 0x43164)
RESOURCE(dispatch_da4e)
const int32_t data_dispatch_da4e[] = {
    TO(0x0da98), TO(0x0dac0), TO(0x0dae8), TO(0x0da7a), TO(0x0da60),
};
#undef TO
CHECK_SIZE(data_dispatch_da4e, 5 * 4);

/* Dispatch at 0x0db16, selector 0..4 */
#define TO(label) ((int32_t)(label) - 0x43178)
RESOURCE(dispatch_db16)
const int32_t data_dispatch_db16[] = {
    TO(0x0db60), TO(0x0db88), TO(0x0dbb0), TO(0x0db42), TO(0x0db28),
};
#undef TO
CHECK_SIZE(data_dispatch_db16, 5 * 4);

/* Dispatch at 0x0f874, selector 0..4 */
#define TO(label) ((int32_t)(label) - 0x43428)
RESOURCE(side_dispatch)
const int32_t data_side_dispatch[] = {
    TO(0x0fd42), TO(0x0fc8c), TO(0x0fba6), TO(0x0faaa), TO(0x0f886),
};
#undef TO
CHECK_SIZE(data_side_dispatch, 5 * 4);
