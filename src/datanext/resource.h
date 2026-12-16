#ifndef AIR75_LITERALS_H
#define AIR75_LITERALS_H
#include <stdint.h>
#include <stddef.h>
#include <float.h>
/* PC-relative tables use at-run-time addresses. Pointers here are encoded
 * target addresses, never build-host pointers. Never dereference them on a PC.
 * SLOT arguments are file offsets. Startup copies offsets 46774..4723b to RAM. */
typedef uint32_t TargetAddress;
#define SLOT(offset) __attribute__((section(".air." #offset), aligned(1), used))
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define SIZE_IS(name, n) _Static_assert(sizeof(data_##name)==(n), "Fixed slot size: " #name)
#endif
