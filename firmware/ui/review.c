#include "review.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "gfx.h"

#define LINE 16
#define BAR_H 38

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

// Sleek Ironbond header: dark obsidian panel, left accent bar, bottom accent hairline.
static void banner(hw_display_t *d, const char *text, hw_color_t accent)
{
    d->fill_rect(d, 0, 0, d->width, 38, C_PANEL);
    d->fill_rect(d, 0, 0, 5, 38, accent);
    d->fill_rect(d, 0, 38, d->width, 2, accent);
    uint8_t scale = (strlen(text) * 16 + 18 <= d->width) ? 2 : 1;
    uint16_t y = scale == 2 ? 4 : 11;
    gfx_text(d, 12, y, text, scale, C_WHITE, C_PANEL);
}

static void bottom_bar(hw_display_t *d, const char *hint, risk_t risk)
{
    uint16_t bar = d->height - BAR_H;
    gfx_hline(d, 0, bar - 1, d->width, C_BORDER);
    if (hint || risk != RISK_NONE) {
        hw_color_t bg = risk == RISK_DANGER ? C_RED : risk == RISK_WARN ? C_AMBER : C_PANEL;
        hw_color_t fg = risk == RISK_DANGER ? C_WHITE : risk == RISK_WARN ? C_BLACK : C_GREY;
        d->fill_rect(d, 0, bar, d->width, BAR_H, bg);
        gfx_text_centered(d, bar + 11, hint ? hint : "X reject   hold OK", 1, fg, bg);
        return;
    }
    d->fill_rect(d, 0, bar, d->width, BAR_H, C_BG);
    uint16_t half = d->width / 2;
    gfx_panel(d, 4, bar + 3, half - 6, BAR_H - 6, C_PANEL, C_RED);
    gfx_text(d, 16, bar + 11, "X Reject", 1, C_RED, C_PANEL);
    gfx_panel(d, half + 2, bar + 3, d->width - half - 6, BAR_H - 6, C_GREEN, C_GREEN);
    gfx_text(d, half + 14, bar + 11, "Approve OK", 1, C_BLACK, C_GREEN);
}

typedef struct {
    hw_display_t *d;
    int page, cur;
    uint16_t y, top, bottom;
} layout_t;

static void lay_text(layout_t *L, const char *text, uint8_t scale, hw_color_t fg)
{
    if (L->cur == L->page)
        gfx_text(L->d, 10, L->y, text, scale, fg, C_BG);
    L->y += scale * LINE;
}

static void lay_rule(layout_t *L)
{
    if (L->cur == L->page)
        gfx_hline(L->d, 10, L->y + 2, L->d->width - 20, C_BORDER);
    L->y += 6;
}

static void lay_need(layout_t *L, uint16_t need)
{
    if (L->y + need > L->bottom && L->y > L->top) {
        L->cur++;
        L->y = L->top;
    }
}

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
            lay_need(L, 2 * LINE);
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

// Byte-exact wrap: breaks strictly at `cols` without skipping spaces, so every
// byte (including spaces at column boundaries) renders at its exact position.
static void lay_exact(layout_t *L, const char *s, int cols, hw_color_t fg, const char *label)
{
    char line[64];
    size_t len = strlen(s);
    if (cols > (int)sizeof(line) - 1)
        cols = sizeof(line) - 1;
    int lines = len ? (int)((len + (size_t)cols - 1) / (size_t)cols) : 1;
    uint16_t whole = (uint16_t)((lines + (label ? 1 : 0)) * LINE);
    if (whole <= L->bottom - L->top)
        lay_need(L, whole);
    bool first = true;
    size_t pos = 0;
    do {
        size_t take = len - pos;
        if ((int)take > cols)
            take = (size_t)cols;
        memcpy(line, s + pos, take);
        line[take] = 0;
        if (first && label) {
            lay_need(L, 2 * LINE);
            lay_text(L, label, 1, C_GREY);
        } else {
            lay_need(L, LINE);
        }
        lay_text(L, line, 1, fg);
        first = false;
        pos += take;
    } while (pos < len);
}

int review_draw_page(hw_display_t *d, const intent_t *in, const char *hint, int page)
{
    int cols = (d->width - 20) / 8;
    layout_t L = {.d = d, .page = page, .top = 48, .bottom = d->height - BAR_H - 4};
    L.y = L.top;
    gfx_clear(d, C_BG);
    banner(d, in->network, rgb(in->network_rgb));

    hw_color_t action_fg = in->risk == RISK_DANGER ? C_RED : in->risk == RISK_WARN ? C_AMBER : C_WHITE;
    if ((int)strlen(in->action) * 16 <= d->width - 20) {
        lay_text(&L, in->action, 2, action_fg);
        lay_rule(&L);
    } else {
        lay_wrapped(&L, in->action, cols, action_fg, NULL);
        lay_rule(&L);
    }
    for (int i = 0; i < in->nfields; i++) {
        const intent_field_t *f = &in->fields[i];
        if (f->is_address == 1) {
            char grouped[sizeof(f->value) + sizeof(f->value) / 4 + 2];
            group4(grouped, sizeof(grouped), f->value);
            hw_color_t addr_c = strncmp(f->value, "ibpq1", 5) == 0 ? C_PQ : C_GOLD;
            lay_wrapped(&L, grouped, cols, addr_c, f->label);
        } else if (f->is_address == 2) {
            lay_exact(&L, f->value, cols, C_WHITE, f->label);
        } else {
            lay_wrapped(&L, f->value, cols, C_WHITE, f->label);
        }
        L.y += 5;
    }
    int pages = L.cur + 1;
    if (pages > 1 && page < pages - 1) {
        char bar[48];
        snprintf(bar, sizeof(bar), "X reject   OK next (%d/%d)", page + 1, pages);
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
    gfx_rect(d, 4, 4, d->width - 8, d->height - BAR_H - 8, fg);
    gfx_text_centered(d, 24, danger ? "DANGER" : "CAUTION", 3, fg, bg);
    gfx_text_centered(d, 80, in->action, 1, fg, bg);
    draw_wrapped(d, 14, 110, in->warning, (d->width - 28) / 8, fg, bg);
    uint16_t bar = d->height - BAR_H;
    d->fill_rect(d, 0, bar, d->width, BAR_H, C_BG);
    gfx_text_centered(d, bar + 11, "X reject   OK details", 1, C_WHITE, C_BG);
}

void review_draw_refused(hw_display_t *d, const char *network, const char *why)
{
    gfx_clear(d, C_BG);
    banner(d, network ? network : "REFUSED", C_RED);
    gfx_text_centered(d, 56, "REFUSED", 2, C_RED, C_BG);
    gfx_panel(d, 10, 96, d->width - 20, 112, C_PANEL, C_BORDER);
    draw_wrapped(d, 18, 106, why, (d->width - 36) / 8, C_WHITE, C_PANEL);
    draw_wrapped(d, 12, 222, "Ironbond never blind-signs. Nothing was signed.",
                 (d->width - 24) / 8, C_GREY, C_BG);
    bottom_bar(d, "X dismiss", RISK_NONE);
}

void review_draw_hold(hw_display_t *d, int permille, risk_t risk)
{
    uint16_t bar = d->height - BAR_H;
    int pct = permille < 0 ? 0 : permille > 1000 ? 1000 : permille;
    hw_color_t fill = risk == RISK_DANGER ? C_RED : risk == RISK_WARN ? C_AMBER : C_PQ;
    uint16_t w = (uint16_t)((uint32_t)d->width * pct / 1000);
    d->fill_rect(d, 0, bar, w, BAR_H, fill);
    d->fill_rect(d, w, bar, d->width - w, BAR_H, C_PANEL);
    char msg[24];
    snprintf(msg, sizeof(msg), "HOLDING %d%%", pct / 10);
    gfx_text_centered(d, bar + 11, msg, 1, C_WHITE, C_PANEL);
}

void review_draw_result(hw_display_t *d, int approved, const char *detail)
{
    hw_color_t accent = approved ? C_GREEN : C_RED;
    gfx_clear(d, C_BG);
    gfx_panel(d, 10, d->height / 2 - 70, d->width - 20, 140, C_PANEL, accent);
    d->fill_rect(d, 10, d->height / 2 - 70, d->width - 20, 4, accent);
    gfx_text_centered(d, d->height / 2 - 50, approved ? "SIGNED" : "REJECTED", 3, accent, C_PANEL);
    if (detail)
        draw_wrapped(d, 20, d->height / 2 + 8, detail, (d->width - 40) / 8, C_WHITE, C_PANEL);
}
