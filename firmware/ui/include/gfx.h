#pragma once

#include <stdint.h>

#include "font.h"
#include "hw/display.h"

#define C_BLACK HW_RGB(0, 0, 0)
#define C_WHITE HW_RGB(255, 255, 255)
#define C_GREY HW_RGB(140, 140, 140)
#define C_DARK HW_RGB(40, 40, 48)
#define C_RED HW_RGB(220, 40, 40)
#define C_GREEN HW_RGB(40, 180, 90)
#define C_AMBER HW_RGB(240, 170, 0)

void gfx_clear(hw_display_t *d, hw_color_t bg);

// Draw one line of text at an integer scale (1 = 8x16 cells). Non-ASCII draws as '?'.
// Returns the x just past the last character.
uint16_t gfx_text(hw_display_t *d, uint16_t x, uint16_t y, const char *s, uint8_t scale, hw_color_t fg,
                  hw_color_t bg);

// Text centered horizontally in the full display width.
void gfx_text_centered(hw_display_t *d, uint16_t y, const char *s, uint8_t scale, hw_color_t fg, hw_color_t bg);

// Hard-wrap text to max_cols characters per line. Returns the number of lines drawn.
int gfx_text_wrapped(hw_display_t *d, uint16_t x, uint16_t y, const char *s, int max_cols, uint8_t scale,
                     hw_color_t fg, hw_color_t bg);
