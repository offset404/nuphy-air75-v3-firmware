#ifndef AIR75_ANSI_FACTORY_TABLES_H
#define AIR75_ANSI_FACTORY_TABLES_H

#include <stdint.h>

/* Constants recovered from the stock Air75 V3 ANSI 1.0.23.6 application.
 * Offsets in comments refer to the application file, before its flash base.
 * Each tagged section is one independently extractable resource. */
#define RESOURCE(name) __attribute__((used, section(".air75." #name)))
#define CHECK_SIZE(name, n) _Static_assert(sizeof(name) == (n), #name " changed size")

enum {
    ROWS = 6, COLS = 16, LAYERS = 8,
    MATRIX_LIGHTS = 84, STRIP_LEN = 10, LIGHTS = MATRIX_LIGHTS + 2 * STRIP_LEN,
    PATTERNS = 8, MAX_POINTS = 25,
};

typedef struct { uint8_t row, col; } MatrixPoint;
typedef struct { uint8_t x, y; } LightPoint;
typedef struct { uint8_t red, green, blue; } RGB;
typedef struct { uint8_t bank, red, green, blue; } ChannelRoute;
typedef struct {
    uint8_t led[ROWS][COLS];
    LightPoint position[LIGHTS];
    uint8_t flags[LIGHTS];
} LightLayout;
typedef struct { uint16_t negative, positive; } EncoderPair;

CHECK_SIZE(MatrixPoint, 2);
CHECK_SIZE(LightPoint, 2);
CHECK_SIZE(RGB, 3);
CHECK_SIZE(ChannelRoute, 4);
CHECK_SIZE(LightLayout, 408);
CHECK_SIZE(EncoderPair, 4);

#endif
