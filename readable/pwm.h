#pragma once
#include <stdint.h>

enum { KEYS=84, OUTPUTS=104, CHANNELS=216 };
typedef uint8_t byte;
typedef struct { byte bank,red,green,blue; } Route;
typedef struct { byte channels[CHANNELS],dirty; } PwmBank;
_Static_assert(sizeof(Route)==4 && sizeof(PwmBank)==217, "LED routing ABI");
extern const Route channel_routes[OUTPUTS];
extern PwmBank pwm[2];
