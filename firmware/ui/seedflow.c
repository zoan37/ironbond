#include "seedflow.h"

#include <stdio.h>
#include <string.h>

#include "bip39.h"
#include "buttons.h"
#include "entropy.h"
#include "gfx.h"
#include "hw/hw.h"
#include "se.h"
#include "wallet.h"

#define DONE_CHOICE 7  // after enough rolls, the value picker gains a "DONE" choice
#define CHECKS 24      // verify every word #1..#24 in shuffled order (100% backup coverage)
#define OPTIONS 4

typedef enum {
    S_DICE,
    S_DICE_CONFIRM,
    S_DICE_BAD,
    S_DEVICE_WORDS,
    S_SEED_WORDS,
    S_CONFIRM_QUIT,
    S_CHECK,
    S_CHECK_WRONG,
    S_FINISHED,
    S_ERROR
} stage_t;

static hw_display_t *disp;
static stage_t stage, quit_return_stage;
static HW_SECRET_BSS char dice[1025];  // up to 1024 physical dice rolls (~2647 bits) + NUL
static int nrolls, choice;
static HW_SECRET_BSS uint8_t device[32];
static HW_SECRET_BSS char device_words[BIP39_MAX_MNEMONIC], seed_words[BIP39_MAX_MNEMONIC];
static HW_SECRET_BSS int check_pos[CHECKS], options[OPTIONS];
static int check_i, opt_sel;
static bool check_started;
static const char *error_msg;
static char trng_summary[36];

static void wipe(void)
{
    hw_zeroize(dice, sizeof(dice));
    hw_zeroize(device, sizeof(device));
    hw_zeroize(device_words, sizeof(device_words));
    hw_zeroize(seed_words, sizeof(seed_words));
    hw_zeroize(check_pos, sizeof(check_pos));
    hw_zeroize(options, sizeof(options));
    hw_zeroize(trng_summary, sizeof(trng_summary));
    check_i = 0;
    check_started = false;
    opt_sel = 0;
    nrolls = 0;
}

void seedflow_clear_ram(void)
{
    wipe();
    stage = S_DICE;
}

static uint32_t rand_below(uint32_t n)
{
    uint32_t r;
    hw_rng_fill(&r, sizeof(r));
    return r % n;  // bias is irrelevant for picking quiz positions
}

static void header(const char *title, hw_color_t bg)
{
    gfx_clear(disp, C_BLACK);
    disp->fill_rect(disp, 0, 0, disp->width, 40, bg);
    gfx_text_centered(disp, 4, title, 2, C_BLACK, bg);
}

static void footer(const char *hint)
{
    uint16_t bar = disp->height - 36;
    disp->fill_rect(disp, 0, bar, disp->width, 36, C_DARK);
    gfx_text_centered(disp, bar + 10, hint, 1, C_GREY, C_DARK);
}

static void word_at(const char *words, int idx, char *out, size_t cap)
{
    const char *p = words;
    for (int i = 0; i < idx && p; i++) {
        p = strchr(p, ' ');
        if (p)
            p++;
    }
    size_t n = 0;
    while (p && p[n] && p[n] != ' ' && n + 1 < cap)
        n++;
    memcpy(out, p ? p : "", n);
    out[n] = 0;
}

// 24 words in two columns, numbered top to bottom like a backup card.
static void draw_words(const char *words, uint16_t y0, uint16_t step, hw_color_t fg)
{
    char w[16], cell[24];
    for (int i = 0; i < 24; i++) {
        word_at(words, i, w, sizeof(w));
        snprintf(cell, sizeof(cell), "%2d %s", i + 1, w);
        uint16_t x = (i < 12) ? 8 : disp->width / 2 + 4;
        gfx_text(disp, x, (uint16_t)(y0 + (i % 12) * step), cell, 1, fg, C_BLACK);
    }
    hw_zeroize(w, sizeof(w));
    hw_zeroize(cell, sizeof(cell));
}

static void draw(void)
{
    char line[64];
    switch (stage) {
    case S_DICE: {
        header("DICE", C_AMBER);
        if (nrolls + 1 >= (int)sizeof(dice))
            snprintf(line, sizeof(line), "%d rolls: max (pick DONE)", nrolls);
        else if (nrolls >= ENTROPY_MIN_DICE)
            snprintf(line, sizeof(line), "%d rolls: ok (more is fine)", nrolls);
        else
            snprintf(line, sizeof(line), "Roll %d of %d", nrolls + 1, ENTROPY_MIN_DICE);
        gfx_text_centered(disp, 52, line, 1, C_WHITE, C_BLACK);
        snprintf(line, sizeof(line), "%d bits so far", nrolls * 2585 / 1000);
        gfx_text_centered(disp, 72, line, 1, C_GREY, C_BLACK);
        // Value picker: 1..6, plus DONE once there are enough rolls.
        int maxc = nrolls >= ENTROPY_MIN_DICE ? DONE_CHOICE : 6;
        uint16_t bw = disp->width / maxc;
        for (int v = 1; v <= maxc; v++) {
            hw_color_t bg = v == choice ? C_GREEN : C_DARK;
            disp->fill_rect(disp, (v - 1) * bw + 2, 104, bw - 4, 56, bg);
            if (v == DONE_CHOICE)
                gfx_text(disp, (v - 1) * bw + (bw - 32) / 2, 124, "DONE", 1, C_WHITE, bg);
            else {
                char c[2] = {(char)('0' + v), 0};
                gfx_text(disp, (v - 1) * bw + (bw - 24) / 2, 108, c, 3, v == choice ? C_BLACK : C_WHITE, bg);
            }
        }
        // Last rolls, so typos are visible.
        int show = nrolls < 26 ? nrolls : 26;
        snprintf(line, sizeof(line), "%.*s", show, dice + nrolls - show);
        gfx_text(disp, 8, 180, "Last rolls:", 1, C_GREY, C_BLACK);
        gfx_text(disp, 8, 198, line, 1, C_WHITE, C_BLACK);
        gfx_text(disp, 8, 230, "Roll real dice. Never pick", 1, C_GREY, C_BLACK);
        gfx_text(disp, 8, 248, "numbers yourself.", 1, C_GREY, C_BLACK);
        footer(nrolls ? "< > pick  X undo  OK enter" : "< > pick  X quit  OK enter");
        break;
    }
    case S_DICE_CONFIRM:
        header("MIX DICE?", C_AMBER);
        snprintf(line, sizeof(line), "Finish with %d dice rolls?", nrolls);
        gfx_text_centered(disp, 70, line, 1, C_WHITE, C_BLACK);
        snprintf(line, sizeof(line), "%d bits of dice entropy", nrolls * 2585 / 1000);
        gfx_text_centered(disp, 96, line, 1, C_GREY, C_BLACK);
        gfx_text_wrapped(disp, 8, 136, "Note this roll count if you will run verify_seed.py offline.", 28, 1, C_AMBER,
                         C_BLACK);
        footer("X more rolls   OK mix now");
        break;
    case S_DICE_BAD:
        header("DICE", C_RED);
        gfx_text(disp, 8, 60, "Those don't look like", 1, C_WHITE, C_BLACK);
        gfx_text(disp, 8, 78, "real dice rolls (a face", 1, C_WHITE, C_BLACK);
        gfx_text(disp, 8, 96, "almost never comes up, or", 1, C_WHITE, C_BLACK);
        gfx_text(disp, 8, 114, "long runs/sequences).", 1, C_WHITE, C_BLACK);
        gfx_text(disp, 8, 150, "X: go back to undo typos.", 1, C_AMBER, C_BLACK);
        gfx_text(disp, 8, 170, "OK: wipe and roll again.", 1, C_GREY, C_BLACK);
        footer("X back   OK start over");
        break;
    case S_DEVICE_WORDS:
        header(hw_rng_is_hardware() ? "DEVICE WORDS" : "SIMULATED RNG", hw_rng_is_hardware() ? C_GREY : C_AMBER);
        gfx_text(disp, 8, 44, "SECRET w/ dice! Destroy after", 1, C_AMBER, C_BLACK);
        draw_words(device_words, 64, 16, C_GREY);
        gfx_text(disp, 8, 262, trng_summary, 1, C_GREY, C_BLACK);
        footer("X quit   OK continue");
        break;
    case S_SEED_WORDS:
        header("YOUR SEED", C_GREEN);
        gfx_text(disp, 8, 46, "Write down all 24, in order:", 1, C_WHITE, C_BLACK);
        draw_words(seed_words, 66, 18, C_AMBER);
        footer("X quit   OK written down");
        break;
    case S_CONFIRM_QUIT:
        header("DISCARD SEED?", C_RED);
        gfx_text_wrapped(disp, 8, 70, "Quitting now erases your 99+ dice rolls and generated seed.", 28, 1, C_WHITE,
                         C_BLACK);
        gfx_text_wrapped(disp, 8, 136, "Press X to go back to your words, or OK to discard.", 28, 1, C_AMBER, C_BLACK);
        footer("X go back   OK discard");
        break;
    case S_CHECK: {
        char w[16];
        header("BACKUP CHECK", C_GREEN);
        snprintf(line, sizeof(line), "Check %d of %d", check_i + 1, CHECKS);
        gfx_text_centered(disp, 52, line, 1, C_GREY, C_BLACK);
        snprintf(line, sizeof(line), "Word #%d?", check_pos[check_i] + 1);
        gfx_text_centered(disp, 74, line, 2, C_WHITE, C_BLACK);
        for (int i = 0; i < OPTIONS; i++) {
            hw_color_t bg = i == opt_sel ? C_GREEN : C_DARK;
            disp->fill_rect(disp, 20, 120 + i * 38, disp->width - 40, 32, bg);
            snprintf(w, sizeof(w), "%s", bip39_wordlist[options[i]]);
            gfx_text_centered(disp, 128 + i * 38, w, 1, i == opt_sel ? C_BLACK : C_WHITE, bg);
        }
        hw_zeroize(w, sizeof(w));
        footer("< > move   OK pick");
        break;
    }
    case S_CHECK_WRONG:
        header("BACKUP CHECK", C_RED);
        snprintf(line, sizeof(line), "That isn't word #%d.", check_pos[check_i] + 1);
        gfx_text(disp, 8, 70, line, 1, C_WHITE, C_BLACK);
        gfx_text(disp, 8, 100, "Check your written copy", 1, C_WHITE, C_BLACK);
        gfx_text(disp, 8, 118, "against the screen again.", 1, C_WHITE, C_BLACK);
        footer("OK show words again");
        break;
    case S_FINISHED:
        header("SEED READY", C_GREEN);
        gfx_text(disp, 8, 60, "Your new seed is active.", 1, C_WHITE, C_BLACK);
        gfx_text(disp, 8, 160, "Never type your 24 words", 1, C_WHITE, C_BLACK);
        gfx_text(disp, 8, 178, "into a computer or phone.", 1, C_WHITE, C_BLACK);
        if (hw_rng_is_hardware() && !se_is_simulated(0) && !se_is_simulated(1) && !se_is_simulated(2)) {
            if (hw_device_bind_is_hardware()) {
                gfx_text(disp, 8, 90, "Set a PIN next to seal it", 1, C_AMBER, C_BLACK);
                gfx_text(disp, 8, 108, "into the 3 secure chips,", 1, C_AMBER, C_BLACK);
                gfx_text(disp, 8, 126, "or it clears on power-off.", 1, C_AMBER, C_BLACK);
            } else {
                gfx_text(disp, 8, 90, "RDP0 active: PIN storage", 1, C_RED, C_BLACK);
                gfx_text(disp, 8, 108, "requires RDP1 first.", 1, C_RED, C_BLACK);
                gfx_text(disp, 8, 126, "Seed is RAM-only for now.", 1, C_AMBER, C_BLACK);
            }
        } else {
            gfx_text(disp, 8, 90, "Dev/sim build: kept in", 1, C_AMBER, C_BLACK);
            gfx_text(disp, 8, 108, "RAM only. Throwaway", 1, C_AMBER, C_BLACK);
            gfx_text(disp, 8, 126, "test seeds only.", 1, C_AMBER, C_BLACK);
        }
        footer("OK done");
        break;
    case S_ERROR:
        header("ERROR", C_RED);
        gfx_text_wrapped(disp, 8, 60, error_msg, 28, 1, C_WHITE, C_BLACK);
        footer("OK back");
        break;
    }
    hw_zeroize(line, sizeof(line));
}

static void setup_check(void)
{
    // Verify all 24 words in random shuffled order (Fisher-Yates).
    for (int i = 0; i < CHECKS; i++)
        check_pos[i] = i;
    for (int i = CHECKS - 1; i > 0; i--) {
        int j = (int)rand_below((uint32_t)(i + 1));
        int tmp = check_pos[i];
        check_pos[i] = check_pos[j];
        check_pos[j] = tmp;
    }
    check_i = 0;
}

static void setup_options(void)
{
    char w[16];
    word_at(seed_words, check_pos[check_i], w, sizeof(w));
    int correct = bip39_word_index(w, strlen(w));
    hw_zeroize(w, sizeof(w));
    if (correct < 0)
        correct = 0;
    int slot = (int)rand_below(OPTIONS);
    for (int i = 0; i < OPTIONS; i++) {
        if (i == slot) {
            options[i] = correct;
            continue;
        }
        int cand, dup;
        do {
            cand = (int)rand_below(BIP39_WORDLIST_LEN);
            dup = cand == correct;
            for (int j = 0; j < i; j++)
                dup |= options[j] == cand;
        } while (dup);
        options[i] = cand;
    }
    opt_sel = 0;
}

static void make_seed(void)
{
    static const char *const se_src_names[SE_COUNT] = {"tropic01", "optiga", "atecc608"};
    static HW_SECRET_BSS uint8_t samples[ENTROPY_MAX_SOURCES][ENTROPY_SAMPLE_LEN];
    entropy_source_t srcs[ENTROPY_MAX_SOURCES];
    uint8_t ent[32];
    size_t nsrcs = 0;

    header("MIXING RNG", C_AMBER);
    gfx_text_centered(disp, 110, "Sampling hardware TRNGs...", 1, C_WHITE, C_BLACK);

    hw_rng_fill(samples[0], ENTROPY_SAMPLE_LEN);
    srcs[nsrcs++] = (entropy_source_t){"mcu", samples[0], ENTROPY_SAMPLE_LEN};

    bool atecc_prelock = false;
    for (int i = 0; i < SE_COUNT && nsrcs < ENTROPY_MAX_SOURCES; i++) {
        if (se_is_simulated(i))
            continue;
        se_rc_t sr = se_random(i, samples[nsrcs], ENTROPY_SAMPLE_LEN);
        if (sr == SE_NOT_READY && i == 2) {
            // Fresh factory-unlocked ATECC608 cannot generate hardware TRNG until first PIN setup locks config;
            // STM32U585 + TROPIC01 + OPTIGA (3,072 bytes) + 99+ dice still provide full multi-vendor entropy.
            hw_zeroize(samples[nsrcs], ENTROPY_SAMPLE_LEN);
            atecc_prelock = true;
            continue;
        }
        if (sr != SE_OK) {
            hw_zeroize(samples, sizeof(samples));
            wipe();
            error_msg = i == 0 ? "TROPIC01 TRNG failed"
                      : i == 1 ? "OPTIGA Trust M TRNG failed"
                               : "ATECC608 TRNG failed";
            stage = S_ERROR;
            return;
        }
        srcs[nsrcs] = (entropy_source_t){se_src_names[i], samples[nsrcs], ENTROPY_SAMPLE_LEN};
        nsrcs++;
    }
    if (nsrcs == 4)
        snprintf(trng_summary, sizeof(trng_summary), "RNG: MCU+TR01+OPTG+608B");
    else if (nsrcs == 3 && atecc_prelock)
        snprintf(trng_summary, sizeof(trng_summary), "RNG: MCU+TR01+OPTG (608 pre)");
    else if (nsrcs == 1)
        snprintf(trng_summary, sizeof(trng_summary), "RNG: MCU only (dev/sim)");
    else
        snprintf(trng_summary, sizeof(trng_summary), "RNG: %zu hardware sources", nsrcs);

    for (size_t i = 0; i < nsrcs; i++) {
        if (entropy_health_check(srcs[i].data, srcs[i].len) != ENTROPY_OK) {
            hw_zeroize(samples, sizeof(samples));
            wipe();
            error_msg = strcmp(srcs[i].name, "mcu") == 0        ? "MCU TRNG failed health test"
                      : strcmp(srcs[i].name, "tropic01") == 0   ? "TROPIC01 TRNG failed health test"
                      : strcmp(srcs[i].name, "optiga") == 0     ? "OPTIGA TRNG failed health test"
                                                                : "ATECC608 TRNG failed health test";
            stage = S_ERROR;
            return;
        }
    }

    entropy_err_t e = entropy_device(srcs, nsrcs, device);
    hw_zeroize(samples, sizeof(samples));
    if (e == ENTROPY_OK)
        e = entropy_final(device, dice, ent);
    if (e != ENTROPY_OK) {
        hw_zeroize(ent, sizeof(ent));
        wipe();
        error_msg = entropy_strerror(e);
        stage = S_ERROR;
        return;
    }
    if (bip39_from_entropy(device, 32, device_words, sizeof(device_words)) != 0 ||
        bip39_from_entropy(ent, 32, seed_words, sizeof(seed_words)) != 0) {
        hw_zeroize(ent, sizeof(ent));
        wipe();
        error_msg = "Mnemonic encoding failed";
        stage = S_ERROR;
        return;
    }
    hw_zeroize(ent, sizeof(ent));
    // dice[] and device[] are no longer needed once device_words & seed_words are formatted.
    hw_zeroize(dice, sizeof(dice));
    hw_zeroize(device, sizeof(device));
    nrolls = 0;
    stage = S_DEVICE_WORDS;
}

void seedflow_start(hw_display_t *d)
{
    disp = d;
    wipe();
    choice = 1;
    stage = S_DICE;
    draw();
}

seedflow_result_t seedflow_tick(uint8_t pressed)
{
    bool left = pressed & BTN_MASK(BTN_LEFT), right = pressed & BTN_MASK(BTN_RIGHT);
    bool ok = pressed & BTN_MASK(BTN_APPROVE), x = pressed & BTN_MASK(BTN_REJECT);
    if (!pressed)
        return SEEDFLOW_ACTIVE;

    switch (stage) {
    case S_DICE: {
        int maxc = nrolls >= ENTROPY_MIN_DICE ? DONE_CHOICE : 6;
        if (left)
            choice = choice == 1 ? maxc : choice - 1;
        else if (right)
            choice = choice == maxc ? 1 : choice + 1;
        else if (x) {
            if (!nrolls) {
                wipe();
                return SEEDFLOW_ABORTED;
            }
            dice[--nrolls] = 0;
        } else if (ok) {
            if (choice == DONE_CHOICE) {
                if (entropy_dice_sanity(dice) != ENTROPY_OK)
                    stage = S_DICE_BAD;
                else
                    stage = S_DICE_CONFIRM;
            } else if (nrolls + 1 < (int)sizeof(dice)) {
                dice[nrolls++] = (char)('0' + choice);
                dice[nrolls] = 0;
            }
        }
        if (choice > (nrolls >= ENTROPY_MIN_DICE ? DONE_CHOICE : 6))
            choice = 1;
        break;
    }
    case S_DICE_CONFIRM:
        if (x)
            stage = S_DICE;
        else if (ok)
            make_seed();
        break;
    case S_DICE_BAD:
        if (x) {
            // Keep collected rolls so typos can be undone instead of forcing a full re-roll.
            stage = S_DICE;
        } else if (ok) {
            wipe();
            choice = 1;
            stage = S_DICE;
        }
        break;
    case S_DEVICE_WORDS:
        if (x) {
            quit_return_stage = S_DEVICE_WORDS;
            stage = S_CONFIRM_QUIT;
        } else if (ok) {
            hw_zeroize(device_words, sizeof(device_words));
            stage = S_SEED_WORDS;
        }
        break;
    case S_SEED_WORDS:
        if (x) {
            quit_return_stage = S_SEED_WORDS;
            stage = S_CONFIRM_QUIT;
        } else if (ok) {
            if (!check_started) {
                setup_check();
                check_started = true;
            }
            setup_options();
            stage = S_CHECK;
        }
        break;
    case S_CONFIRM_QUIT:
        if (x) {
            stage = quit_return_stage;
        } else if (ok) {
            wipe();
            return SEEDFLOW_ABORTED;
        }
        break;
    case S_CHECK:
        if (left)
            opt_sel = (opt_sel + OPTIONS - 1) % OPTIONS;
        else if (right)
            opt_sel = (opt_sel + 1) % OPTIONS;
        else if (ok) {
            char w[16];
            word_at(seed_words, check_pos[check_i], w, sizeof(w));
            bool match = strcmp(bip39_wordlist[options[opt_sel]], w) == 0;
            hw_zeroize(w, sizeof(w));
            if (!match) {
                stage = S_CHECK_WRONG;
            } else if (++check_i == CHECKS) {
                if (wallet_set_mnemonic(seed_words, "") == 0)
                    stage = S_FINISHED;
                else {
                    error_msg = "Seed rejected by the wallet";
                    stage = S_ERROR;
                }
                wipe();
            } else {
                setup_options();
            }
        }
        break;
    case S_CHECK_WRONG:
        if (ok) {
            // Restart & reshuffle the backup check so peeking at S_SEED_WORDS cannot turn the quiz open-book.
            check_started = false;
            check_i = 0;
            stage = S_SEED_WORDS;
        }
        break;
    case S_FINISHED:
        if (ok)
            return SEEDFLOW_DONE;
        break;
    case S_ERROR:
        if (ok) {
            wipe();
            return SEEDFLOW_ABORTED;
        }
        break;
    }
    draw();
    return SEEDFLOW_ACTIVE;
}
