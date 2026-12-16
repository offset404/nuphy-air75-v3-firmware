/* The RV32 compiler implements variable 64-bit shifts by calling the
 * runtime. Build the two runtime helpers using only 32-bit variable shifts.
 * Defined C counts lie in 0..63. Preserve the board's masked extension
 * for larger nonnegative machine counts as well. */
#include <stdint.h>

static inline uint64_t join_halves(uint32_t high,uint32_t low)
{
    return ((uint64_t)high << 32) | low;
}

uint64_t shift_right64(uint64_t value,unsigned count)
{
    uint32_t high=value>>32, low=value;
    if (!count) return value;
    if (count>=32) return high>>(count&31);
    return join_halves(high>>count, (low>>count) | (high<<(32-count)));
}

uint64_t shift_left64(uint64_t value,unsigned count)
{
    uint32_t high=value>>32, low=value;
    if (!count) return value;
    if (count>=32) return join_halves(low<<(count&31),0);
    return join_halves((high<<count) | (low>>(32-count)), low<<count);
}
