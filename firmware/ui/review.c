#include "review.h"

#include <string.h>

#include "gfx.h"

#define LINE 16

// "0xAbCd..." -> "0xAbCd 1234 ..." so a human can compare it in chunks.
static void group4(char *out, size_t cap, const char *in)
{
    size_t o = 0, start = (strncmp(in, "0x", 2) == 0) ? 2 : 0;
    for (size_t i = 0; in[i] && o + 2 < cap; i++) {
        if (i > start && (i - start) % 4 == 0)
            out[o++] = ' ';
        out[o++] = in[i];
    }
    out[o] = 0;
}

// Draw space-separated groups, breaking lines only between groups.
static int draw_groups(hw_display_t *d, uint16_t y, const char *s, int max_cols)
{
    char line[64];
    int lines = 0;
    while (*s) {
        int n = 0, last_fit = 0;
        while (s[n] && n < max_cols && n < (int)sizeof(line) - 1) {
            n++;
            if (s[n] == ' ' || s[n] == 0)
                last_fit = n;
        }
        if (last_fit == 0)
            last_fit = n;
        memcpy(line, s, last_fit);
        line[last_fit] = 0;
        gfx_text(d, 8, y + lines * LINE, line, 1, C_AMBER, C_BLACK);
        lines++;
        s += last_fit;
        while (*s == ' ')
            s++;
    }
    return lines;
}

void review_draw(hw_display_t *d, const review_t *r)
{
    int cols = d->width / 8;
    gfx_clear(d, C_BLACK);

    d->fill_rect(d, 0, 0, d->width, 40, r->network_color);
    gfx_text_centered(d, 4, r->network, 2, C_BLACK, r->network_color);

    uint16_t y = 50;
    gfx_text(d, 8, y, r->action, 2, C_WHITE, C_BLACK);
    y += 2 * LINE + 8;

    for (int i = 0; i < r->nfields; i++) {
        const review_field_t *f = &r->fields[i];
        gfx_text(d, 8, y, f->label, 1, C_GREY, C_BLACK);
        y += LINE;
        if (f->is_address) {
            char grouped[128];
            group4(grouped, sizeof(grouped), f->value);
            y += draw_groups(d, y, grouped, cols - 2) * LINE;
        } else {
            y += gfx_text_wrapped(d, 8, y, f->value, cols - 2, 1, C_WHITE, C_BLACK) * LINE;
        }
        y += 6;
    }

    uint16_t bar = d->height - 36;
    if (r->hint) {
        d->fill_rect(d, 0, bar, d->width, 36, C_DARK);
        gfx_text_centered(d, bar + 10, r->hint, 1, C_GREY, C_DARK);
        return;
    }
    d->fill_rect(d, 0, bar, d->width / 2 - 1, 36, C_RED);
    d->fill_rect(d, d->width / 2 + 1, bar, d->width / 2 - 1, 36, C_GREEN);
    gfx_text(d, 12, bar + 10, "X Reject", 1, C_WHITE, C_RED);
    gfx_text(d, d->width - 12 - 10 * 8, bar + 10, "Approve OK", 1, C_BLACK, C_GREEN);
}
