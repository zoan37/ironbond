#include "pinflow.h"

#include <stdio.h>
#include <string.h>

#include "buttons.h"
#include "gfx.h"
#include "hw/hw.h"
#include "keystore.h"

static const char RING[] = "D0123456789";  // D = done
#define RING_LEN 11
#define REPEAT_DELAY_MS 400
#define REPEAT_EVERY_MS 90

static hw_display_t *disp;
static HW_SECRET_BSS char pin[KS_PIN_MAX + 1];
static int len, pos, cancellable;
static const char *title, *note;
static uint8_t repeat_btn;
static uint32_t held_since, last_repeat;

static void randomize(void)
{
    uint8_t r;
    // Rejection-sample [0, 249] so each digit 0..9 has exact probability 25/250 (no modulo bias).
    do {
        hw_rng_fill(&r, 1);
    } while (r >= 250u);
    pos = 1 + (r % 10);  // a random digit, never DONE
    hw_zeroize(&r, sizeof(r));
}

static void draw(void)
{
    char buf[40];
    gfx_clear(disp, C_BLACK);
    disp->fill_rect(disp, 0, 0, disp->width, 40, C_GREY);
    gfx_text_centered(disp, 4, title, 2, C_BLACK, C_GREY);
    if (note)
        gfx_text_centered(disp, 50, note, 1, C_AMBER, C_BLACK);

    // Masked entry.
    for (int i = 0; i < KS_PIN_MAX && i < 16; i++) {
        hw_color_t c = i < len ? C_WHITE : C_DARK;
        disp->fill_rect(disp, 16 + i * 13, 82, 9, 9, i < KS_PIN_MIN || i < len ? c : C_BLACK);
    }
    snprintf(buf, sizeof(buf), len < KS_PIN_MIN ? "%d digits (min %d)" : "%d digits", len, KS_PIN_MIN);
    gfx_text_centered(disp, 100, buf, 1, C_GREY, C_BLACK);

    int cx = disp->width / 2;
    for (int d = -2; d <= 2; d++) {
        char c = RING[(pos + d + RING_LEN) % RING_LEN];
        const char *l = c == 'D' ? "DONE" : (char[]){c, 0};
        if (d == 0) {
            disp->fill_rect(disp, cx - 40, 130, 80, 60, C_GREEN);
            int sc = c == 'D' ? 2 : 3;
            gfx_text(disp, cx - (int)strlen(l) * 4 * sc, 160 - 8 * sc, l, sc, C_BLACK, C_GREEN);
        } else {
            gfx_text(disp, cx + d * 46 + (d < 0 ? -12 : 12) - (int)strlen(l) * 4, 152, l, 1, C_GREY, C_BLACK);
        }
    }
    gfx_text_centered(disp, 210, "wheel starts at a random digit", 1, C_GREY, C_BLACK);

    uint16_t bar = disp->height - 36;
    disp->fill_rect(disp, 0, bar, disp->width, 36, C_DARK);
    gfx_text_centered(disp, bar + 10, len || !cancellable ? "< > pick  X del  OK add" : "< > pick  X cancel  OK add", 1,
                      C_GREY, C_DARK);
}

void pinflow_wipe(void)
{
    hw_zeroize(pin, sizeof(pin));
    len = 0;
}

const char *pinflow_pin(void)
{
    return pin;
}

void pinflow_start(hw_display_t *d, const char *t, const char *n, int can_cancel)
{
    disp = d;
    title = t;
    note = n;
    cancellable = can_cancel;
    pinflow_wipe();
    randomize();
    repeat_btn = 0;
    draw();
}

pinflow_result_t pinflow_tick(uint8_t pressed, uint8_t held)
{
    uint32_t now = hw_millis();
    uint8_t spin = held & (BTN_MASK(BTN_LEFT) | BTN_MASK(BTN_RIGHT));
    if (!spin)
        repeat_btn = 0;
    else if (spin != repeat_btn)
        repeat_btn = spin, held_since = last_repeat = now;
    else if (now - held_since > REPEAT_DELAY_MS && now - last_repeat > REPEAT_EVERY_MS) {
        last_repeat = now;
        pos = (pos + (spin & BTN_MASK(BTN_LEFT) ? RING_LEN - 1 : 1)) % RING_LEN;
        draw();
    }

    if (pressed & BTN_MASK(BTN_LEFT)) {
        pos = (pos + RING_LEN - 1) % RING_LEN;
    } else if (pressed & BTN_MASK(BTN_RIGHT)) {
        pos = (pos + 1) % RING_LEN;
    } else if (pressed & BTN_MASK(BTN_REJECT)) {
        if (!len) {
            if (cancellable) {
                pinflow_wipe();
                return PINFLOW_CANCELLED;
            }
        } else {
            pin[--len] = 0;
        }
    } else if (pressed & BTN_MASK(BTN_APPROVE)) {
        if (RING[pos] == 'D') {
            if (len >= KS_PIN_MIN)
                return PINFLOW_DONE;
        } else if (len < KS_PIN_MAX) {
            pin[len++] = RING[pos];
            pin[len] = 0;
            randomize();  // re-randomize after every digit, too
        }
    } else {
        return PINFLOW_ACTIVE;
    }
    draw();
    return PINFLOW_ACTIVE;
}
