#include "security.h"

#include <stdio.h>
#include <string.h>

#include "buttons.h"
#include "gfx.h"
#include "hw/hw.h"
#include "keystore.h"
#include "pinflow.h"
#include "review.h"
#include "se.h"
#include "wallet.h"

typedef enum { S_IDLE, S_UNLOCK, S_MESSAGE, S_NEW, S_CONFIRM, S_REMEMBER } state_t;

static hw_display_t *disp;
static state_t state;
static state_t after_message;  // where OK on a message screen goes
static char first[KS_PIN_MAX + 1], note[40];

static void message(const char *title, hw_color_t color, const char *l1, const char *l2, const char *l3,
                    state_t next)
{
    gfx_clear(disp, C_BLACK);
    disp->fill_rect(disp, 0, 0, disp->width, 40, color);
    gfx_text_centered(disp, 4, title, 2, C_BLACK, color);
    const char *lines[] = {l1, l2, l3};
    for (int i = 0; i < 3; i++)
        if (lines[i])
            gfx_text_wrapped(disp, 8, 60 + i * 56, lines[i], 28, 1, i ? C_GREY : C_WHITE, C_BLACK);
    uint16_t bar = disp->height - 36;
    disp->fill_rect(disp, 0, bar, disp->width, 36, C_DARK);
    gfx_text_centered(disp, bar + 10, "OK continue", 1, C_GREY, C_DARK);
    state = S_MESSAGE;
    after_message = next;
}

static void start_unlock(void)
{
    snprintf(note, sizeof(note), "%d attempts left", keystore_attempts_left());
    pinflow_start(disp, "UNLOCK", note, 0);
    state = S_UNLOCK;
}

static void start_new(void)
{
    pinflow_start(disp, "NEW PIN", "6-16 digits, 8+ recommended", 1);
    state = S_NEW;
}

bool security_init(hw_display_t *d)
{
    disp = d;
    state = S_IDLE;
    if (!keystore_exists())
        return false;
    wallet_clear();
    start_unlock();
    return true;
}

void security_draw_page(void)
{
    intent_t in;
    char s[64];
    bool sim = se_is_simulated(0) || !hw_device_bind_is_hardware();
    if (!keystore_exists()) {
        intent_init(&in, "SECURITY", 0x8C96FF, "No PIN set");
        intent_add(&in, "Now", "Seed lives in RAM only: gone at power-off", 0);
        intent_add(&in, "With a PIN", "Seed stored encrypted; needs PIN + all 3 secure chips", 0);
        intent_add(&in, "Secure chips", sim ? "SIMULATED (dev)" : "TROPIC01 + OPTIGA + ATECC608", 0);
        review_draw(disp, &in, "OK set PIN   < > pages");
        return;
    }
    intent_init(&in, "SECURITY", 0x8C96FF, "PIN set");
    snprintf(s, sizeof(s), "%d of %d", keystore_attempts_left(), KS_ATTEMPTS);
    intent_add(&in, "Attempts left", s, 0);
    intent_add(&in, "Passphrase", wallet_has_passphrase() ? "on this session" : "none this session", 0);
    intent_add(&in, "Secure chips", sim ? "SIMULATED (dev)" : "TROPIC01 + OPTIGA + ATECC608", 0);
    review_draw(disp, &in, "OK lock now   < > pages");
}

void security_page_ok(void)
{
    if (keystore_exists()) {
        wallet_clear();  // forget everything in RAM; the stored seed needs the PIN again
        start_unlock();
    } else if (wallet_has_seed()) {
        start_new();
    }
}

static void save(bool remember_passphrase)
{
    ks_secret_t s;
    char pass[WALLET_MAX_PASSPHRASE + 1];
    memset(&s, 0, sizeof(s));
    gfx_clear(disp, C_BLACK);
    gfx_text_centered(disp, disp->height / 2 - 8, "Securing seed...", 1, C_GREY, C_BLACK);
    ks_rc_t rc = KS_ERROR;
    if (wallet_export(s.entropy, &s.entropy_len, pass) == 0) {
        if (remember_passphrase)
            snprintf(s.passphrase, sizeof(s.passphrase), "%s", pass);
        rc = keystore_setup(first, &s);
    }
    hw_zeroize(&s, sizeof(s));
    hw_zeroize(pass, sizeof(pass));
    hw_zeroize(first, sizeof(first));
    if (rc == KS_OK)
        message("PIN SET", C_GREEN, "Your seed is stored encrypted.", "Needs this PIN and all three secure chips.",
                "The device starts locked from now on.", S_IDLE);
    else if (rc == KS_BOUND)
        message("OTHER WORDS", C_RED, "The secure chips belong to another seed.", "Restore the words they were set up with",
                "to use them again. Nothing was changed.", S_IDLE);
    else
        message("ERROR", C_RED, "Could not store the seed.", "Nothing was changed.", NULL, S_IDLE);
}

bool security_tick(uint8_t pressed, uint8_t held)
{
    switch (state) {
    case S_IDLE:
        return false;

    case S_MESSAGE:
        if (pressed & BTN_MASK(BTN_APPROVE)) {
            if (after_message == S_UNLOCK)
                start_unlock();
            else if (after_message == S_NEW)
                start_new();
            else
                state = S_IDLE;
        }
        return state != S_IDLE;

    case S_UNLOCK: {
        if (pinflow_tick(pressed, held) != PINFLOW_DONE)
            return true;
        gfx_clear(disp, C_BLACK);
        gfx_text_centered(disp, disp->height / 2 - 8, "Unlocking...", 1, C_GREY, C_BLACK);
        ks_secret_t s;
        int left = 0;
        ks_rc_t rc = keystore_unlock(pinflow_pin(), &s, &left);
        pinflow_wipe();
        if (rc == KS_OK) {
            wallet_set_entropy(s.entropy, s.entropy_len, s.passphrase);
            hw_zeroize(&s, sizeof(s));
            state = S_IDLE;
            return false;
        }
        hw_zeroize(&s, sizeof(s));
        if (rc == KS_WRONG_PIN) {
            char l[40];
            snprintf(l, sizeof(l), "%d attempt%s left.", left, left == 1 ? "" : "s");
            message("WRONG PIN", left <= 3 ? C_RED : C_AMBER, l,
                    left <= 3 ? "At 0 the device erases its keys." : NULL, NULL, S_UNLOCK);
        } else if (rc == KS_WIPED || rc == KS_NO_SEED) {
            wallet_use_test_seed();  // dev build: fall back to the public test seed
            message("ERASED", C_RED, "Too many wrong PINs: the secure chips destroyed their secrets.",
                    "Restore from your 24-word backup.", "(Dev build: test seed loaded.)", S_IDLE);
        } else {
            message("ERROR", C_RED, "Unlock failed (storage or chip error).", "Try again.", NULL, S_UNLOCK);
        }
        return true;
    }

    case S_NEW: {
        pinflow_result_t r = pinflow_tick(pressed, held);
        if (r == PINFLOW_CANCELLED) {
            state = S_IDLE;
            return false;
        }
        if (r == PINFLOW_DONE) {
            snprintf(first, sizeof(first), "%s", pinflow_pin());
            pinflow_wipe();
            pinflow_start(disp, "CONFIRM PIN", "Enter it once more", 1);
            state = S_CONFIRM;
        }
        return true;
    }

    case S_CONFIRM: {
        pinflow_result_t r = pinflow_tick(pressed, held);
        if (r == PINFLOW_CANCELLED) {
            hw_zeroize(first, sizeof(first));
            state = S_IDLE;
            return false;
        }
        if (r != PINFLOW_DONE)
            return true;
        bool same = !strcmp(first, pinflow_pin());
        pinflow_wipe();
        if (!same) {
            hw_zeroize(first, sizeof(first));
            message("NO MATCH", C_AMBER, "The two PINs were different.", "Let's start over.", NULL, S_NEW);
            return true;
        }
        if (wallet_has_passphrase()) {
            gfx_clear(disp, C_BLACK);
            disp->fill_rect(disp, 0, 0, disp->width, 40, C_AMBER);
            gfx_text_centered(disp, 4, "PASSPHRASE", 2, C_BLACK, C_AMBER);
            gfx_text_wrapped(disp, 8, 56, "Remember your passphrase on this device, unlocked by the PIN?", 28, 1,
                             C_WHITE, C_BLACK);
            gfx_text_wrapped(disp, 8, 120, "Yes: no typing it each time. A stolen 24-word backup still opens nothing.",
                             28, 1, C_GREY, C_BLACK);
            gfx_text_wrapped(disp, 8, 196, "No: type it every session (safest).", 28, 1, C_GREY, C_BLACK);
            uint16_t bar = disp->height - 36;
            disp->fill_rect(disp, 0, bar, disp->width, 36, C_DARK);
            gfx_text_centered(disp, bar + 10, "X no   OK remember", 1, C_GREY, C_DARK);
            state = S_REMEMBER;
            return true;
        }
        save(false);
        return true;
    }

    case S_REMEMBER:
        if (pressed & (BTN_MASK(BTN_APPROVE) | BTN_MASK(BTN_REJECT)))
            save(pressed & BTN_MASK(BTN_APPROVE));
        return true;
    }
    return false;
}
