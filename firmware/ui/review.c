#include "review.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "gfx.h"

#define LINE 16
#define BAR_H 36

static hw_color_t rgb(uint32_t c)
{
    return HW_RGB((c >> 16) & 0xff, (c >> 8) & 0xff, c & 0xff);
}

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

// Word-wrap at spaces (hard-break words longer than a line). Returns lines drawn.
static int draw_wrapped(hw_display_t *d, uint16_t x, uint16_t y, const char *s, int cols, hw_color_t fg,
                        hw_color_t bg)
{
    char line[64];
    int lines = 0;
    if (cols > (int)sizeof(line) - 1)
        cols = sizeof(line) - 1;
    while (*s) {
        int n = 0, last_space = 0;
        while (s[n] && n < cols) {
            if (s[n] == ' ')
                last_space = n;
            n++;
        }
        int take = (s[n] && last_space) ? last_space : n;
        memcpy(line, s, take);
        line[take] = 0;
        gfx_text(d, x, y + lines * LINE, line, 1, fg, bg);
        lines++;
        s += take;
        while (*s == ' ')
            s++;
    }
    return lines;
}

static void banner(hw_display_t *d, const char *text, hw_color_t bg, hw_color_t fg)
{
    d->fill_rect(d, 0, 0, d->width, 40, bg);
    gfx_text_centered(d, 4, text, (strlen(text) * 16 <= d->width) ? 2 : 1, fg, bg);
}

static void bottom_bar(hw_display_t *d, const char *hint, risk_t risk)
{
    uint16_t bar = d->height - BAR_H;
    if (hint || risk != RISK_NONE) {
        hw_color_t bg = risk == RISK_DANGER ? C_RED : risk == RISK_WARN ? C_AMBER : C_DARK;
        hw_color_t fg = risk == RISK_NONE ? C_GREY : C_BLACK;
        d->fill_rect(d, 0, bar, d->width, BAR_H, bg);
        gfx_text_centered(d, bar + 10, hint ? hint : "X reject   hold OK", 1, fg, bg);
        return;
    }
    d->fill_rect(d, 0, bar, d->width / 2 - 1, BAR_H, C_RED);
    d->fill_rect(d, d->width / 2 + 1, bar, d->width / 2 - 1, BAR_H, C_GREEN);
    gfx_text(d, 12, bar + 10, "X Reject", 1, C_WHITE, C_RED);
    gfx_text(d, d->width - 12 - 10 * 8, bar + 10, "Approve OK", 1, C_BLACK, C_GREEN);
}

// Lays the review out line by line across pages, so nothing is ever drawn
// below the bottom bar where the user can't see it. Draws only `page`.
typedef struct {
    hw_display_t *d;
    int page, cur;
    uint16_t y, top, bottom;
} layout_t;

static void lay_text(layout_t *L, const char *text, uint8_t scale, hw_color_t fg)
{
    if (L->cur == L->page)
        gfx_text(L->d, 8, L->y, text, scale, fg, C_BLACK);
    L->y += scale * LINE;
}

// Break before something of height `need` that doesn't fit (unless the page is empty).
static void lay_need(layout_t *L, uint16_t need)
{
    if (L->y + need > L->bottom && L->y > L->top) {
        L->cur++;
        L->y = L->top;
    }
}

// Lines draw_wrapped / lay_wrapped will use for s.
static int wrap_count(const char *s, int cols)
{
    int lines = 0;
    if (cols > 63)
        cols = 63;
    do {
        int n = 0, last_space = 0;
        while (s[n] && n < cols) {
            if (s[n] == ' ')
                last_space = n;
            n++;
        }
        s += (s[n] && last_space) ? last_space : n;
        while (*s == ' ')
            s++;
        lines++;
    } while (*s);
    return lines;
}

// Word-wrap like draw_wrapped, one line at a time, under an optional label. A
// field that fits on one page is never split across pages (addresses must be
// compared in one piece); only longer ones continue on the next page.
static void lay_wrapped(layout_t *L, const char *s, int cols, hw_color_t fg, const char *label)
{
    char line[64];
    bool first = true;
    if (cols > (int)sizeof(line) - 1)
        cols = sizeof(line) - 1;
    uint16_t whole = (uint16_t)((wrap_count(s, cols) + (label ? 1 : 0)) * LINE);
    if (whole <= L->bottom - L->top)
        lay_need(L, whole);
    while (*s || first) {
        int n = 0, last_space = 0;
        while (s[n] && n < cols) {
            if (s[n] == ' ')
                last_space = n;
            n++;
        }
        int take = (s[n] && last_space) ? last_space : n;
        memcpy(line, s, take);
        line[take] = 0;
        if (first && label) {
            lay_need(L, 2 * LINE);  // a label never ends a page alone
            lay_text(L, label, 1, C_GREY);
        } else {
            lay_need(L, LINE);
        }
        lay_text(L, line, 1, fg);
        first = false;
        s += take;
        while (*s == ' ')
            s++;
    }
}

int review_draw_page(hw_display_t *d, const intent_t *in, const char *hint, int page)
{
    int cols = d->width / 8 - 2;
    layout_t L = {.d = d, .page = page, .top = 50, .bottom = d->height - BAR_H - 4};
    L.y = L.top;
    gfx_clear(d, C_BLACK);
    banner(d, in->network, rgb(in->network_rgb), C_BLACK);

    hw_color_t action_fg = in->risk == RISK_DANGER ? C_RED : in->risk == RISK_WARN ? C_AMBER : C_WHITE;
    if ((int)strlen(in->action) * 16 <= d->width - 16) {
        lay_text(&L, in->action, 2, action_fg);
        L.y += 8;
    } else {
        lay_wrapped(&L, in->action, cols, action_fg, NULL);
        L.y += 8;
    }
    for (int i = 0; i < in->nfields; i++) {
        const intent_field_t *f = &in->fields[i];
        if (f->is_address) {
            char grouped[sizeof(f->value) + sizeof(f->value) / 4 + 2];  // a space per 4 characters
            group4(grouped, sizeof(grouped), f->value);
            lay_wrapped(&L, grouped, cols, C_AMBER, f->label);
        } else {
            lay_wrapped(&L, f->value, cols, C_WHITE, f->label);
        }
        L.y += 6;
    }
    int pages = L.cur + 1;
    if (pages > 1 && page < pages - 1) {
        char bar[48];
        snprintf(bar, sizeof(bar), "X reject  OK more (%d/%d)", page + 1, pages);
        bottom_bar(d, hint ? hint : bar, RISK_NONE);
    } else {
        bottom_bar(d, hint, in->risk);
    }
    return pages;
}

void review_draw(hw_display_t *d, const intent_t *in, const char *hint)
{
    review_draw_page(d, in, hint, 0);
}

void review_draw_warning(hw_display_t *d, const intent_t *in)
{
    bool danger = in->risk == RISK_DANGER;
    hw_color_t bg = danger ? C_RED : C_AMBER, fg = danger ? C_WHITE : C_BLACK;
    gfx_clear(d, bg);
    gfx_text_centered(d, 24, danger ? "DANGER" : "CAUTION", 3, fg, bg);
    gfx_text_centered(d, 80, in->action, 1, fg, bg);
    draw_wrapped(d, 12, 110, in->warning, (d->width - 24) / 8, fg, bg);
    uint16_t bar = d->height - BAR_H;
    d->fill_rect(d, 0, bar, d->width, BAR_H, C_BLACK);
    gfx_text_centered(d, bar + 10, "X reject   OK details", 1, C_WHITE, C_BLACK);
}

void review_draw_refused(hw_display_t *d, const char *network, const char *why)
{
    gfx_clear(d, C_BLACK);
    banner(d, network ? network : "REQUEST", C_DARK, C_WHITE);
    gfx_text_centered(d, 60, "Refused", 2, C_RED, C_BLACK);
    draw_wrapped(d, 12, 110, why, (d->width - 24) / 8, C_WHITE, C_BLACK);
    draw_wrapped(d, 12, 190, "This device only signs what it can show you in full. Nothing was signed.",
                 (d->width - 24) / 8, C_GREY, C_BLACK);
    bottom_bar(d, "X dismiss", RISK_NONE);
}

void review_draw_hold(hw_display_t *d, int permille, risk_t risk)
{
    uint16_t bar = d->height - BAR_H;
    hw_color_t fill = risk == RISK_DANGER ? C_RED : risk == RISK_WARN ? C_AMBER : C_GREEN;
    uint16_t w = (uint16_t)((uint32_t)d->width * (permille < 0 ? 0 : permille > 1000 ? 1000 : permille) / 1000);
    d->fill_rect(d, 0, bar, w, BAR_H, fill);
    d->fill_rect(d, w, bar, d->width - w, BAR_H, C_DARK);
    gfx_text_centered(d, bar + 10, "keep holding...", 1, C_WHITE, C_DARK);
}

void review_draw_result(hw_display_t *d, int approved, const char *detail)
{
    hw_color_t bg = approved ? C_GREEN : C_DARK;
    gfx_clear(d, C_BLACK);
    d->fill_rect(d, 0, d->height / 2 - 60, d->width, 120, bg);
    gfx_text_centered(d, d->height / 2 - 48, approved ? "Signed" : "Rejected", 3, approved ? C_BLACK : C_WHITE, bg);
    if (detail)
        draw_wrapped(d, 12, d->height / 2 + 4, detail, (d->width - 24) / 8, approved ? C_BLACK : C_GREY, bg);
}
