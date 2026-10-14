#pragma once

#include <stdint.h>

// RGB565, native byte order. Drivers convert to whatever the panel wants.
typedef uint16_t hw_color_t;

#define HW_RGB(r, g, b) ((hw_color_t)((((r) & 0xF8) << 8) | (((g) & 0xFC) << 3) | ((b) >> 3)))

typedef struct hw_display hw_display_t;
struct hw_display {
    uint16_t width, height;
    void (*fill_rect)(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, hw_color_t c);
    // pixels is w*h, row-major.
    void (*blit)(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, const hw_color_t *pixels);
    void *ctx;
};

// The board's display, ready to draw on after hw_init().
hw_display_t *hw_display(void);
