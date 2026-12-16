#pragma once
#include <stdint.h>
/* Runtime attribute descriptor shared by the bond manager, HID service
 * and GATT database. The handle is assigned at service registration. */
typedef struct { uint8_t size,pad[3]; const uint8_t *uuid; } AttType;
typedef struct Attr { AttType type; uint8_t permissions,pad; uint16_t handle; void *data; } Attr;
