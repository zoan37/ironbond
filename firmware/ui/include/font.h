#pragma once

#include <stdint.h>

// 1-bit bitmap font, one byte per row (MSB = leftmost pixel), 8 pixels wide.
typedef struct {
    uint8_t width, height, first, count;
    const uint8_t *bits;  // count * height bytes
} font_t;

extern const font_t font_8x16;
