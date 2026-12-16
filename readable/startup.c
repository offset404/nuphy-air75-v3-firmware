/* All bounds and load addresses are supplied by the linker. Copy only the
 * two initialized ranges. The four-byte gap below .data and the space
 * between BSS and the stack top must not be cleared. */
#include <stdint.h>

extern const uint32_t __ram_load[], __data_load[];
extern uint32_t __ram_vectors[], __data_start[], __bss_start[];
extern uint32_t __ram_limit[], __bss_limit[];

static inline void copy_region(uint32_t *dst, const uint32_t *src, uint32_t *end)
{
    while (dst != end) *dst++ = *src++;
}

void initialize_ram(void)
{
    copy_region(__ram_vectors, __ram_load, __ram_limit);
    copy_region(__data_start, __data_load, __bss_start);
    for (uint32_t *p = __bss_start; p != __bss_limit; ++p) *p = 0;
}
