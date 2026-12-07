#include "restoreflow.h"

#include <stdio.h>
#include <string.h>

#include "bip39.h"
#include "buttons.h"
#include "eth.h"
#include "gfx.h"
#include "hw/hw.h"
#include "keystore.h"
#include "wallet.h"

#define REPEAT_DELAY_MS 400
#define REPEAT_EVERY_MS 90
#define ACCEPT 1  // ring slot meaning "use this word"

typedef enum { R_COUNT, R_WORD, R_BAD, R_CONFIRM } stage_t;

static hw_display_t *disp;
static stage_t stage;
static int nwords, count_choice, cur;  // cur: index of the word being entered
static HW_SECRET_BSS int words[24];
static HW_SECRET_BSS char prefix[9];
static HW_SECRET_BSS char ring[28];  // ACCEPT (optional) + valid next letters
static int ring_len, pos;
static HW_SECRET_BSS int accept_idx;
static uint8_t repeat_btn;
static uint32_t held_since, last_repeat;
// The wallet as it was before, to put back if the user cancels at the end.
static HW_SECRET_BSS uint8_t prev_entropy[32];
static uint8_t prev_len;
static HW_SECRET_BSS char prev_pass[WALLET_MAX_PASSPHRASE + 1];
static bool had_prev;

static const int COUNTS[] = {12, 18, 24};

static void wipe(void)
{
    hw_zeroize(words, sizeof(words));
    hw_zeroize(prefix, sizeof(prefix));
    hw_zeroize(ring, sizeof(ring));
    accept_idx = -1;
    ring_len = 0;
    pos = 0;
    cur = 0;
}

static void wipe_prev(void)
{
    hw_zeroize(prev_entropy, sizeof(prev_entropy));
    hw_zeroize(prev_pass, sizeof(prev_pass));
    prev_len = 0;
    had_prev = false;
}

void restore_clear_ram(void)
{
    wipe();
    wipe_prev();
}

static void bar(const char *hint)
{
    uint16_t y = disp->height - 36;
    disp->fill_rect(disp, 0, y, disp->width, 36, C_DARK);
    gfx_text_centered(disp, y + 10, hint, 1, C_GREY, C_DARK);
}

static void header(const char *t, hw_color_t c)
{
    gfx_clear(disp, C_BLACK);
    disp->fill_rect(disp, 0, 0, disp->width, 40, c);
    gfx_text_centered(disp, 4, t, 2, C_BLACK, c);
}

// Rebuild the wheel for the current prefix.
static void update_ring(void)
{
    char next[27];
    int exact, first, n = bip39_prefix(prefix, next, &exact, &first);
    ring_len = 0;
    accept_idx = -1;
    if (n == 1) {  // unique: the only choice is to accept it
        accept_idx = first;
        ring[ring_len++] = ACCEPT;
    } else {
        if (exact >= 0) {
            accept_idx = exact;
            ring[ring_len++] = ACCEPT;
        }
        for (int i = 0; next[i]; i++)
            ring[ring_len++] = next[i];
    }
    ring[ring_len] = 0;
    pos = 0;
    hw_zeroize(next, sizeof(next));
}

static void draw_word(void)
{
    char buf[48];
    snprintf(buf, sizeof(buf), "RESTORE %d/%d", cur + 1, nwords);
    header(buf, C_GREEN);

    // Prefix typed so far, then the matching words.
    snprintf(buf, sizeof(buf), "%s_", prefix);
    gfx_text(disp, 8, 50, buf, 2, C_WHITE, C_BLACK);
    char next[27];
    int exact, first, n = bip39_prefix(prefix, next, &exact, &first);
    snprintf(buf, sizeof(buf), "%d matching word%s", n, n == 1 ? "" : "s");
    gfx_text(disp, 8, 86, buf, 1, C_GREY, C_BLACK);
    for (int i = 0; i < 3 && first + i < BIP39_WORDLIST_LEN && i < n; i++)
        gfx_text(disp, 8 + i * 76, 104, bip39_wordlist[first + i], 1, C_AMBER, C_BLACK);

    int cx = disp->width / 2;
    for (int d = -2; d <= 2; d++) {
        if (ring_len < 2 && d != 0)
            continue;
        char c = ring[(pos + d + ring_len * 3) % ring_len];
        char l[12];
        if (c == ACCEPT)
            snprintf(l, sizeof(l), "%s", bip39_wordlist[accept_idx]);
        else
            l[0] = c, l[1] = 0;
        if (d == 0) {
            int w = (int)strlen(l) * (c == ACCEPT ? 16 : 24) + 24;
            disp->fill_rect(disp, cx - w / 2, 136, w, 56, C_GREEN);
            gfx_text(disp, cx - (int)strlen(l) * (c == ACCEPT ? 8 : 12), c == ACCEPT ? 148 : 140, l,
                     c == ACCEPT ? 2 : 3, C_BLACK, C_GREEN);
        } else if (c != ACCEPT) {
            gfx_text(disp, cx + d * 40 + (d < 0 ? -24 : 24) - 4, 156, l, 1, C_GREY, C_BLACK);
        } else {
            gfx_text(disp, cx + d * 40 + (d < 0 ? -24 : 24) - 8, 156, "OK", 1, C_GREY, C_BLACK);
        }
        hw_zeroize(l, sizeof(l));
    }
    gfx_text_centered(disp, 206, ring[pos] == ACCEPT ? "OK: use this word" : "only letters that fit a word", 1,
                      C_GREY, C_BLACK);
    if (cur > 0) {
        snprintf(buf, sizeof(buf), "prev: %d %s", cur, bip39_wordlist[words[cur - 1]]);
        gfx_text(disp, 8, 232, buf, 1, C_GREY, C_BLACK);
    }
    bar(prefix[0] ? "< > pick  X del  OK add" : (cur ? "< > pick  X back  OK add" : "< > pick  X quit  OK add"));
    hw_zeroize(buf, sizeof(buf));
    hw_zeroize(next, sizeof(next));
}

static void draw(void)
{
    char buf[48];
    switch (stage) {
    case R_COUNT:
        header("RESTORE", C_GREEN);
        gfx_text(disp, 8, 56, "How many words is your", 1, C_WHITE, C_BLACK);
        gfx_text(disp, 8, 74, "backup?", 1, C_WHITE, C_BLACK);
        for (int i = 0; i < 3; i++) {
            hw_color_t bg = i == count_choice ? C_GREEN : C_DARK;
            disp->fill_rect(disp, 20 + i * 70, 110, 60, 50, bg);
            snprintf(buf, sizeof(buf), "%d", COUNTS[i]);
            gfx_text(disp, 20 + i * 70 + 14, 120, buf, 2, i == count_choice ? C_BLACK : C_WHITE, bg);
        }
        gfx_text(disp, 8, 190, "Enter words here only.", 1, C_GREY, C_BLACK);
        gfx_text(disp, 8, 208, "Never on a computer/phone.", 1, C_GREY, C_BLACK);
        bar("< > choose  X quit  OK start");
        break;
    case R_WORD:
        draw_word();
        break;
    case R_BAD:
        header("CHECKSUM", C_RED);
        gfx_text_wrapped(disp, 8, 52, "These words don't form a valid backup: at least one is wrong.", 28, 1, C_WHITE,
                         C_BLACK);
        for (int i = 0; i < nwords; i++) {
            snprintf(buf, sizeof(buf), "%2d %s", i + 1, bip39_wordlist[words[i]]);
            gfx_text(disp, i < (nwords + 1) / 2 ? 8 : disp->width / 2 + 4, 104 + (i % ((nwords + 1) / 2)) * 14, buf,
                     1, C_AMBER, C_BLACK);
        }
        bar("X fix last word  OK redo all");
        break;
    case R_CONFIRM:
        break;  // drawn by finish()
    }
    hw_zeroize(buf, sizeof(buf));
}

static void build_mnemonic(char *out, size_t cap)
{
    size_t o = 0;
    for (int i = 0; i < nwords; i++)
        o += (size_t)snprintf(out + o, cap - o, "%s%s", i ? " " : "", bip39_wordlist[words[i]]);
}

static void finish(void)
{
    char m[BIP39_MAX_MNEMONIC], buf[48], addr[ETH_ADDR_STR] = "";
    uint8_t priv[32];
    uint32_t fp = 0;
    const char *why;
    build_mnemonic(m, sizeof(m));
    if (bip39_check(m, NULL, NULL)) {
        hw_zeroize(m, sizeof(m));
        stage = R_BAD;
        draw();
        return;
    }
    gfx_clear(disp, C_BLACK);
    gfx_text_centered(disp, disp->height / 2 - 8, "Checking...", 1, C_GREY, C_BLACK);
    int set_rc = wallet_set_mnemonic(m, "");
    hw_zeroize(m, sizeof(m));
    if (set_rc != 0) {
        stage = R_BAD;
        draw();
        return;
    }
    wallet_fingerprint(&fp);
    if (wallet_derive_eth_key("m/44'/60'/0'/0/0", priv, &why) == 0)
        eth_address(priv, addr);
    hw_zeroize(priv, sizeof(priv));

    header("CHECK WALLET", C_GREEN);
    gfx_text(disp, 8, 52, "Checksum OK.", 1, C_GREEN, C_BLACK);
    gfx_text(disp, 8, 80, "Wallet fingerprint", 1, C_GREY, C_BLACK);
    snprintf(buf, sizeof(buf), "%08lx", (unsigned long)fp);
    gfx_text(disp, 8, 98, buf, 2, C_WHITE, C_BLACK);
    gfx_text(disp, 8, 136, "First address", 1, C_GREY, C_BLACK);
    gfx_text_wrapped(disp, 8, 154, addr, 28, 1, C_AMBER, C_BLACK);
    gfx_text_wrapped(disp, 8, 196,
                     keystore_exists() ? "Using it replaces the stored seed: set a new PIN after." : "Is this your wallet?",
                     28, 1, C_WHITE, C_BLACK);
    bar("X cancel   OK use it");
    stage = R_CONFIRM;
}

void restore_start(hw_display_t *d)
{
    disp = d;
    wipe();
    wipe_prev();
    had_prev = wallet_export(prev_entropy, &prev_len, prev_pass) == 0;
    stage = R_COUNT;
    count_choice = 2;  // 24 words
    repeat_btn = 0;
    draw();
}

static void start_word(int i)
{
    cur = i;
    prefix[0] = 0;
    update_ring();
    stage = R_WORD;
}

static restore_result_t cancel(void)
{
    if (had_prev)
        wallet_set_entropy(prev_entropy, prev_len, prev_pass);
    else
        wallet_clear();
    wipe();
    wipe_prev();
    return RESTORE_CANCELLED;
}

restore_result_t restore_tick(uint8_t pressed, uint8_t held)
{
    bool left = pressed & BTN_MASK(BTN_LEFT), right = pressed & BTN_MASK(BTN_RIGHT);
    bool ok = pressed & BTN_MASK(BTN_APPROVE), x = pressed & BTN_MASK(BTN_REJECT);

    if (stage == R_WORD && ring_len > 1) {  // auto-repeat on the wheel
        uint32_t now = hw_millis();
        uint8_t spin = held & (BTN_MASK(BTN_LEFT) | BTN_MASK(BTN_RIGHT));
        if (!spin)
            repeat_btn = 0;
        else if (spin != repeat_btn)
            repeat_btn = spin, held_since = last_repeat = now;
        else if (now - held_since > REPEAT_DELAY_MS && now - last_repeat > REPEAT_EVERY_MS) {
            last_repeat = now;
            pos = (pos + (spin & BTN_MASK(BTN_LEFT) ? ring_len - 1 : 1)) % ring_len;
            draw();
        }
    }
    if (!pressed)
        return RESTORE_ACTIVE;

    switch (stage) {
    case R_COUNT:
        if (left)
            count_choice = (count_choice + 2) % 3;
        else if (right)
            count_choice = (count_choice + 1) % 3;
        else if (x)
            return cancel();
        else if (ok) {
            nwords = COUNTS[count_choice];
            start_word(0);
        }
        break;
    case R_WORD:
        if (left)
            pos = (pos + ring_len - 1) % ring_len;
        else if (right)
            pos = (pos + 1) % ring_len;
        else if (x) {
            size_t pl = strlen(prefix);
            if (pl) {
                prefix[pl - 1] = 0;
                update_ring();
            } else if (cur > 0) {
                start_word(cur - 1);  // re-enter the previous word
            } else {
                return cancel();
            }
        } else if (ok) {
            if (ring[pos] == ACCEPT) {
                words[cur] = accept_idx;
                if (cur + 1 == nwords) {
                    finish();
                    return RESTORE_ACTIVE;
                }
                start_word(cur + 1);
            } else {
                size_t pl = strlen(prefix);
                if (pl + 1 < sizeof(prefix)) {
                    prefix[pl] = ring[pos];
                    prefix[pl + 1] = 0;
                    update_ring();
                }
            }
        }
        break;
    case R_BAD:
        if (x)
            start_word(nwords - 1);
        else if (ok)
            start_word(0);
        break;
    case R_CONFIRM:
        if (x) {
            return cancel();
        } else if (ok) {
            // The stored seed (if any) stays until this one is stored with a new PIN
            // (SECURITY page), which only works if the chips belong to these words.
            wipe();
            wipe_prev();
            return RESTORE_DONE;
        }
        return RESTORE_ACTIVE;
    }
    draw();
    return RESTORE_ACTIVE;
}
