#pragma once

#include <stdint.h>

#include "font.h"
#include "hw/display.h"

// Ironbond "Obsidian, Forged Gold & PQ Cyan" palette
#define C_BLACK  HW_RGB(10, 12, 16)    // deep obsidian canvas
#define C_BG     C_BLACK
#define C_PANEL  HW_RGB(20, 24, 33)    // elevated card surface
#define C_BORDER HW_RGB(48, 58, 76)    // crisp steel hairline
#define C_DARK   HW_RGB(30, 35, 46)    // muted surface / button idle
#define C_WHITE  HW_RGB(242, 245, 250) // crisp off-white text
#define C_GREY   HW_RGB(136, 148, 168) // steel secondary text
#define C_RED    HW_RGB(228, 52, 68)   // danger / reject crimson
#define C_GREEN  HW_RGB(42, 198, 118)  // verified / approve emerald
#define C_AMBER  HW_RGB(245, 180, 56)  // forged iron-gold (addresses, caution)
#define C_GOLD   C_AMBER
#define C_PQ     HW_RGB(0, 212, 255)   // post-quantum electric cyan

void gfx_clear(hw_display_t *d, hw_color_t bg);

void gfx_hline(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, hw_color_t c);
void gfx_rect(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, hw_color_t c);
void gfx_panel(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, hw_color_t fill, hw_color_t border);
void gfx_pill(hw_display_t *d, uint16_t x, uint16_t y, const char *label, hw_color_t fg, hw_color_t bg);

// Geometric 16x16 Iron Bond crest (interlocking iron ring + glowing PQ core).
void gfx_ironbond_crest(hw_display_t *d, uint16_t x, uint16_t y, hw_color_t bg);

// Draw one line of text at an integer scale (1 = 8x16 cells). Non-ASCII draws as '?'.
// Returns the x just past the last character.
uint16_t gfx_text(hw_display_t *d, uint16_t x, uint16_t y, const char *s, uint8_t scale, hw_color_t fg,
                  hw_color_t bg);

// Text centered horizontally in the full display width.
void gfx_text_centered(hw_display_t *d, uint16_t y, const char *s, uint8_t scale, hw_color_t fg, hw_color_t bg);

// Word-wrap text to max_cols characters per line. Returns the number of lines drawn.
int gfx_text_wrapped(hw_display_t *d, uint16_t x, uint16_t y, const char *s, int max_cols, uint8_t scale,
                     hw_color_t fg, hw_color_t bg);
