/* Numeric formatting and arithmetic tables. Preserve all literal precision. */
#include "resource.h"
/* 2b594..2ba12. The positive/negative limits and normalization constants
 * are selected separately. Use explicit binary64 values, not libm calls. */
SLOT(44e60) const struct {
    double largest, smallest;
    double log10_two, one_half_added, coefficient, log10_one_half_added;
    double log2_ten, half, ln_ten, ln_two, one_fourteenth;
    double ten, six, two, one;
    double tiny, million, billion, minus_billion;
} data_decimal_constants = {
    DBL_MAX, -DBL_MAX, 0.301029995663981, 1.5, 0.289529654602168,
    0.1760912590558, 3.321928094887362, 0.5, 2.302585092994046,
    0.6931471805599453, 1.0/14.0, 10, 6, 2, 1, 1e-4, 1e6, 1e9, -1e9
};
/* Formatter stores special values backwards. */
SLOT(44ef8) const struct { char positive[8], plain[4], negative[8]; }
    data_infinity_labels = { "fni+", "fni", "fni-" };
SLOT(44f10) const double data_power_of_ten[10] = {
    1, 10, 100, 1000, 10000, 100000, 1e6, 1e7, 1e8, 1e9
};
/* 49f42..49f58 terminates the list on 255. */
SLOT(46354) const uint8_t data_prime_candidates[24] = {
    7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67,71,73,79,83,89,97,255
};
/* The byte-indexed table yields x.bit_length(), including 0 -> 0. */
SLOT(46578) const uint8_t data_bit_length[256] = {
    [0]=0, [1]=1, [2 ... 3]=2, [4 ... 7]=3, [8 ... 15]=4, [16 ... 31]=5,
    [32 ... 63]=6, [64 ... 127]=7, [128 ... 255]=8
};
/* The RAM time-conversion helper at 20002080 uses 1000/32768 and 1/2. */
SLOT(47224) const struct { double ms_per_tick, half, us_per_tick; }
    data_32k_conversion = { 1e3/32768, 0.5, 1e6/32768 };
