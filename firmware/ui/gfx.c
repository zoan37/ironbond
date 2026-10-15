#include "gfx.h"

#include <string.h>

#define MAX_SCALE 3

static hw_color_t glyph_buf[8 * MAX_SCALE * 16 * MAX_SCALE];

void gfx_clear(hw_display_t *d, hw_color_t bg)
{
    d->fill_rect(d, 0, 0, d->width, d->height, bg);
}

static void draw_glyph(hw_display_t *d, uint16_t x, uint16_t y, char c, uint8_t s, hw_color_t fg, hw_color_t bg)
{
    const font_t *f = &font_8x16;
    unsigned idx = (unsigned char)c - f->first;
    if (idx >= f->count)
        idx = '?' - f->first;
    const uint8_t *rows = f->bits + idx * f->height;
    uint16_t w = f->width * s;
    for (uint16_t py = 0; py < f->height * s; py++) {
        uint8_t bits = rows[py / s];
        for (uint16_t px = 0; px < w; px++)
            glyph_buf[py * w + px] = (bits & (0x80 >> (px / s))) ? fg : bg;
    }
    d->blit(d, x, y, w, f->height * s, glyph_buf);
}

uint16_t gfx_text(hw_display_t *d, uint16_t x, uint16_t y, const char *s, uint8_t scale, hw_color_t fg,
                  hw_color_t bg)
{
    if (scale < 1)
        scale = 1;
    if (scale > MAX_SCALE)
        scale = MAX_SCALE;
    for (; *s; s++) {
        draw_glyph(d, x, y, *s, scale, fg, bg);
        x += font_8x16.width * scale;
    }
    return x;
}

void gfx_text_centered(hw_display_t *d, uint16_t y, const char *s, uint8_t scale, hw_color_t fg, hw_color_t bg)
{
    int w = (int)strlen(s) * font_8x16.width * scale;
    gfx_text(d, w < d->width ? (d->width - w) / 2 : 0, y, s, scale, fg, bg);
}

int gfx_text_wrapped(hw_display_t *d, uint16_t x, uint16_t y, const char *s, int max_cols, uint8_t scale,
                     hw_color_t fg, hw_color_t bg)
{
    // Breaks at spaces; a word longer than a line is split.
    char line[64];
    int lines = 0;
    if (max_cols > (int)sizeof(line) - 1)
        max_cols = sizeof(line) - 1;
    while (*s) {
        int n = 0, last_space = 0;
        while (s[n] && n < max_cols) {
            if (s[n] == ' ')
                last_space = n;
            n++;
        }
        int take = (s[n] && last_space) ? last_space : n;
        memcpy(line, s, take);
        line[take] = 0;
        gfx_text(d, x, y + lines * font_8x16.height * scale, line, scale, fg, bg);
        lines++;
        s += take;
        while (*s == ' ')
            s++;
    }
    return lines;
}
