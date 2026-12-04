#include "gfx.h"

#include <string.h>

#define MAX_SCALE 3

static hw_color_t glyph_buf[8 * MAX_SCALE * 16 * MAX_SCALE];

void gfx_clear(hw_display_t *d, hw_color_t bg)
{
    d->fill_rect(d, 0, 0, d->width, d->height, bg);
}

void gfx_hline(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, hw_color_t c)
{
    d->fill_rect(d, x, y, w, 1, c);
}

void gfx_rect(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, hw_color_t c)
{
    if (w < 2 || h < 2)
        return;
    d->fill_rect(d, x, y, w, 1, c);
    d->fill_rect(d, x, y + h - 1, w, 1, c);
    d->fill_rect(d, x, y, 1, h, c);
    d->fill_rect(d, x + w - 1, y, 1, h, c);
}

void gfx_panel(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, hw_color_t fill, hw_color_t border)
{
    d->fill_rect(d, x, y, w, h, fill);
    gfx_rect(d, x, y, w, h, border);
}

void gfx_pill(hw_display_t *d, uint16_t x, uint16_t y, const char *label, hw_color_t fg, hw_color_t bg)
{
    uint16_t w = (uint16_t)(strlen(label) * 8 + 10);
    d->fill_rect(d, x + 1, y, w - 2, 18, bg);
    d->fill_rect(d, x, y + 1, w, 16, bg);
    gfx_text(d, x + 5, y + 1, label, 1, fg, bg);
}

// 16x16 Iron Bond crest: forged gold octagonal shield with a glowing PQ cyan lattice diamond core.
void gfx_ironbond_crest(hw_display_t *d, uint16_t x, uint16_t y, hw_color_t bg)
{
    static const char *art[16] = {
        "....GGGGGGGG....",
        "..GG........GG..",
        ".G..GGGGGGGG..G.",
        ".G.G........G.G.",
        "G..G...CC...G..G",
        "G..G..CCCC..G..G",
        "G..G.CCWWCC.G..G",
        "G..GCCWWWWCCG..G",
        "G..GCCWWWWCCG..G",
        "G..G.CCWWCC.G..G",
        "G..G..CCCC..G..G",
        "G..G...CC...G..G",
        ".G.G........G.G.",
        ".G..GGGGGGGG..G.",
        "..GG........GG..",
        "....GGGGGGGG....",
    };
    hw_color_t px[16 * 16];
    for (int r = 0; r < 16; r++) {
        for (int c = 0; c < 16; c++) {
            char ch = art[r][c];
            px[r * 16 + c] = ch == 'G' ? C_GOLD : ch == 'C' ? C_PQ : ch == 'W' ? C_WHITE : bg;
        }
    }
    d->blit(d, x, y, 16, 16, px);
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
