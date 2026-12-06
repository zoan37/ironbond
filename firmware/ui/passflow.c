#include "passflow.h"

#include <stdio.h>
#include <string.h>

#include "buttons.h"
#include "consteq.h"
#include "eth.h"
#include "gfx.h"
#include "hw/hw.h"
#include "wallet.h"

// Slot 0 is DONE; the rest is printable ASCII grouped the way people think about it.
static const char RING[] = "\x01" "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
#define RING_LEN ((int)sizeof(RING) - 1)
#define REPEAT_DELAY_MS 400
#define REPEAT_EVERY_MS 70

typedef enum { P_ENTRY, P_CONFIRM, P_RETYPE, P_RETYPE_BAD } stage_t;

static hw_display_t *disp;
static stage_t stage;
static int pos;
static HW_SECRET_BSS char text[WALLET_MAX_PASSPHRASE + 1];
static int len;
static HW_SECRET_BSS char first_text[WALLET_MAX_PASSPHRASE + 1];
static int first_len;
static uint32_t held_since, last_repeat;
static uint8_t repeat_btn;
static HW_SECRET_BSS char shown_fp[12], shown_addr[ETH_ADDR_STR];
// The passphrase in use before this flow: the preview applies a candidate, and
// anything but "OK use it" puts this one back.
static HW_SECRET_BSS char orig[WALLET_MAX_PASSPHRASE + 1];
static bool have_orig;
static bool apply_ok;
static bool retype_verified;
static bool peeking;

static const char *group_name(char c)
{
    if (c == 1)
        return "finish";
    if (c >= 'a' && c <= 'z')
        return "lowercase";
    if (c >= 'A' && c <= 'Z')
        return "UPPERCASE";
    if (c >= '0' && c <= '9')
        return "digits";
    return c == ' ' ? "space" : "symbols";
}

static void label(char c, char *out, size_t cap)
{
    if (c == 1)
        snprintf(out, cap, "DONE");
    else if (c == ' ')
        snprintf(out, cap, "SPC");
    else
        snprintf(out, cap, "%c", c);
}

static void draw_passphrase(uint16_t y, const char *s, int n, bool masked)
{
    char cell[2] = {0, 0};
    for (int i = 0; i < n; i++) {
        cell[0] = masked ? '*' : s[i];
        gfx_text(disp, (uint16_t)(8 + (i % 28) * 8), (uint16_t)(y + (i / 28) * 16), cell, 1, C_AMBER,
                 (!masked && s[i] == ' ') ? C_DARK : C_BLACK);
    }
    hw_zeroize(cell, sizeof(cell));
}

static void draw_entry(void)
{
    char buf[48], l[6];
    bool is_retype = (stage == P_RETYPE);
    gfx_clear(disp, C_BLACK);
    disp->fill_rect(disp, 0, 0, disp->width, 40, is_retype ? C_GREEN : C_AMBER);
    gfx_text_centered(disp, 4, is_retype ? "VERIFY 2x" : "PASSPHRASE", 2, C_BLACK, is_retype ? C_GREEN : C_AMBER);

    if (len)
        draw_passphrase(50, text, len, true);
    else
        gfx_text(disp, 8, 50, is_retype ? "(re-enter exact passphrase)" : "(empty = standard wallet)", 1, C_GREY,
                 C_BLACK);
    snprintf(buf, sizeof(buf), "%d/%d", len, WALLET_MAX_PASSPHRASE);
    gfx_text(disp, disp->width - 8 - (int)strlen(buf) * 8, 116, buf, 1, C_GREY, C_BLACK);

    // Wheel: the selected slot large in the middle, two neighbours each side.
    int cx = disp->width / 2;
    for (int d = -2; d <= 2; d++) {
        char c = RING[(pos + d + RING_LEN) % RING_LEN];
        label(c, l, sizeof(l));
        if (d == 0) {
            disp->fill_rect(disp, cx - 40, 140, 80, 60, C_GREEN);
            int sc = strlen(l) > 1 ? 2 : 3;
            gfx_text(disp, cx - (int)strlen(l) * 4 * sc, 170 - 8 * sc, l, sc, C_BLACK, C_GREEN);
        } else {
            int x = cx + d * 46 + (d < 0 ? -12 : 12) - (int)strlen(l) * 4;
            gfx_text(disp, x, 162, l, 1, C_GREY, C_BLACK);
        }
    }
    gfx_text_centered(disp, 210, group_name(RING[pos]), 1, C_GREY, C_BLACK);
    gfx_text_centered(disp, 240, "hold < or > to spin fast", 1, C_GREY, C_BLACK);

    uint16_t bar = disp->height - 36;
    disp->fill_rect(disp, 0, bar, disp->width, 36, C_DARK);
    gfx_text_centered(disp, bar + 10, len ? "< > pick  X del  OK add" : "< > pick  X cancel  OK add", 1, C_GREY,
                      C_DARK);
}

static void draw_confirm(void)
{
    char buf[40];
    gfx_clear(disp, C_BLACK);
    disp->fill_rect(disp, 0, 0, disp->width, 40, C_GREEN);
    gfx_text_centered(disp, 4, "CHECK WALLET", 2, C_BLACK, C_GREEN);
    if (len) {
        snprintf(buf, sizeof(buf), peeking ? "Passphrase (%d chars):" : "Passphrase (%d, hidden):", len);
        gfx_text(disp, 8, 50, buf, 1, C_GREY, C_BLACK);
        draw_passphrase(68, text, len, !peeking);
    } else {
        gfx_text(disp, 8, 50, "No passphrase (standard)", 1, C_GREY, C_BLACK);
    }
    gfx_text(disp, 8, 120, "Wallet fingerprint", 1, C_GREY, C_BLACK);
    gfx_text(disp, 8, 138, shown_fp, 2, C_WHITE, C_BLACK);
    gfx_text(disp, 8, 176, "First address", 1, C_GREY, C_BLACK);
    gfx_text_wrapped(disp, 8, 194, shown_addr, 28, 1, C_AMBER, C_BLACK);
    if (retype_verified)
        gfx_text(disp, 8, 236, "2x MATCHED! Save fingerprint.", 1, C_GREEN, C_BLACK);
    else if (len && (text[0] == ' ' || text[len - 1] == ' '))
        gfx_text(disp, 8, 236, "Note: leading/trailing space!", 1, C_AMBER, C_BLACK);
    else if (len)
        gfx_text(disp, 8, 236, "Hold < peek  > verify 2x", 1, C_WHITE, C_BLACK);
    else
        gfx_text(disp, 8, 236, "Same fingerprint as always?", 1, C_WHITE, C_BLACK);
    uint16_t bar = disp->height - 36;
    disp->fill_rect(disp, 0, bar, disp->width, 36, C_DARK);
    gfx_text_centered(disp, bar + 10, "X re-enter   OK use it", 1, C_GREY, C_DARK);
}

static void draw_retype_bad(void)
{
    gfx_clear(disp, C_BLACK);
    disp->fill_rect(disp, 0, 0, disp->width, 40, C_AMBER);
    gfx_text_centered(disp, 4, "NO MATCH", 2, C_BLACK, C_AMBER);
    gfx_text_wrapped(disp, 8, 66, "Your 2nd entry did not match the 1st entry.", 28, 1, C_WHITE, C_BLACK);
    gfx_text_wrapped(disp, 8, 126, "Check capitalization, symbols, and spaces.", 28, 1, C_GREY, C_BLACK);
    uint16_t bar = disp->height - 36;
    disp->fill_rect(disp, 0, bar, disp->width, 36, C_DARK);
    gfx_text_centered(disp, bar + 10, "X edit 1st   OK try 2nd", 1, C_GREY, C_DARK);
}

static void apply(void)
{
    uint8_t priv[32];
    uint32_t fp = 0;
    const char *why;
    gfx_clear(disp, C_BLACK);
    gfx_text_centered(disp, disp->height / 2 - 8, "Applying...", 1, C_GREY, C_BLACK);
    if (wallet_set_passphrase(text) == 0 && wallet_fingerprint(&fp) == 0 &&
        wallet_derive_eth_key("m/44'/60'/0'/0/0", priv, &why) == 0) {
        snprintf(shown_fp, sizeof(shown_fp), "%08lx", (unsigned long)fp);
        eth_address(priv, shown_addr);
        apply_ok = true;
    } else {
        snprintf(shown_fp, sizeof(shown_fp), "error");
        shown_addr[0] = 0;
        apply_ok = false;
    }
    hw_zeroize(priv, sizeof(priv));
    stage = P_CONFIRM;
    draw_confirm();
}

static void finish(void)
{
    hw_zeroize(text, sizeof(text));
    hw_zeroize(first_text, sizeof(first_text));
    len = 0;
    first_len = 0;
    retype_verified = false;
    peeking = false;
}

static void restore_orig(void)
{
    if (have_orig)
        wallet_set_passphrase(orig);
}

static void forget_orig(void)
{
    hw_zeroize(orig, sizeof(orig));
    have_orig = false;
}

void passflow_clear_ram(void)
{
    finish();
    forget_orig();
    hw_zeroize(shown_fp, sizeof(shown_fp));
    hw_zeroize(shown_addr, sizeof(shown_addr));
    apply_ok = false;
}

void passflow_start(hw_display_t *d)
{
    disp = d;
    finish();
    uint8_t ent[32], n;
    have_orig = wallet_export(ent, &n, orig) == 0;
    hw_zeroize(ent, sizeof(ent));
    pos = 1;
    stage = P_ENTRY;
    repeat_btn = 0;
    draw_entry();
}

static void spin(int dir)
{
    pos = (pos + dir + RING_LEN) % RING_LEN;
    draw_entry();
}

passflow_result_t passflow_tick(uint8_t pressed, uint8_t held)
{
    if (stage == P_CONFIRM) {
        bool want_peek = (len > 0) && ((held & BTN_MASK(BTN_LEFT)) != 0);
        if (want_peek != peeking) {
            peeking = want_peek;
            draw_confirm();
        }
        if ((pressed & BTN_MASK(BTN_APPROVE)) && apply_ok) {
            passflow_clear_ram();
            return PASSFLOW_DONE;
        }
        if ((pressed & BTN_MASK(BTN_RIGHT)) && len > 0 && apply_ok) {
            memcpy(first_text, text, sizeof(first_text));
            first_len = len;
            hw_zeroize(text, sizeof(text));
            len = 0;
            pos = 1;
            peeking = false;
            repeat_btn = 0;
            stage = P_RETYPE;
            draw_entry();
            return PASSFLOW_ACTIVE;
        }
        if (pressed & BTN_MASK(BTN_REJECT)) {
            restore_orig();  // not accepted: the previous passphrase is back in use
            peeking = false;
            retype_verified = false;
            stage = P_ENTRY;
            draw_entry();
        }
        return PASSFLOW_ACTIVE;
    }

    if (stage == P_RETYPE_BAD) {
        if (pressed & BTN_MASK(BTN_APPROVE)) {
            hw_zeroize(text, sizeof(text));
            len = 0;
            pos = 1;
            repeat_btn = 0;
            stage = P_RETYPE;
            draw_entry();
        } else if (pressed & BTN_MASK(BTN_REJECT)) {
            memcpy(text, first_text, sizeof(text));
            len = first_len;
            hw_zeroize(first_text, sizeof(first_text));
            first_len = 0;
            restore_orig();
            retype_verified = false;
            stage = P_ENTRY;
            draw_entry();
        }
        return PASSFLOW_ACTIVE;
    }

    uint32_t now = hw_millis();
    // Auto-repeat while < or > is held.
    uint8_t spin_held = held & (BTN_MASK(BTN_LEFT) | BTN_MASK(BTN_RIGHT));
    if (!spin_held) {
        repeat_btn = 0;
    } else if (spin_held != repeat_btn) {
        repeat_btn = spin_held;
        held_since = last_repeat = now;
    } else if (now - held_since > REPEAT_DELAY_MS && now - last_repeat > REPEAT_EVERY_MS) {
        last_repeat = now;
        spin(spin_held & BTN_MASK(BTN_LEFT) ? -1 : 1);
    }

    if (pressed & BTN_MASK(BTN_LEFT))
        spin(-1);
    else if (pressed & BTN_MASK(BTN_RIGHT))
        spin(1);
    else if (pressed & BTN_MASK(BTN_REJECT)) {
        if (!len) {
            if (stage == P_RETYPE) {
                memcpy(text, first_text, sizeof(text));
                len = first_len;
                hw_zeroize(first_text, sizeof(first_text));
                first_len = 0;
                stage = P_CONFIRM;
                draw_confirm();
                return PASSFLOW_ACTIVE;
            }
            restore_orig();
            passflow_clear_ram();
            return PASSFLOW_CANCELLED;
        }
        text[--len] = 0;
        draw_entry();
    } else if (pressed & BTN_MASK(BTN_APPROVE)) {
        if (RING[pos] == 1) {
            if (stage == P_RETYPE) {
                bool same = (len == first_len) &&
                            consteq((const uint8_t *)text, (const uint8_t *)first_text, (size_t)first_len);
                if (same) {
                    hw_zeroize(first_text, sizeof(first_text));
                    first_len = 0;
                    retype_verified = true;
                    peeking = false;
                    stage = P_CONFIRM;
                    draw_confirm();
                } else {
                    hw_zeroize(text, sizeof(text));
                    len = 0;
                    stage = P_RETYPE_BAD;
                    draw_retype_bad();
                }
            } else {
                retype_verified = false;
                peeking = false;
                apply();
            }
        } else if (len < WALLET_MAX_PASSPHRASE) {
            text[len++] = RING[pos];
            text[len] = 0;
            draw_entry();
        }
    }
    return PASSFLOW_ACTIVE;
}
