#include "security.h"

#include <stdio.h>
#include <string.h>

#include "app.h"
#include "buttons.h"
#include "consteq.h"
#include "gfx.h"
#include "host.h"
#include "hw/hw.h"
#include "keystore.h"
#include "passflow.h"
#include "pinflow.h"
#include "policy.h"
#include "restoreflow.h"
#include "review.h"
#include "se.h"
#include "seedflow.h"
#include "wallet.h"

typedef enum {
    S_IDLE,
    S_UNLOCK,
    S_MANAGE,
    S_AUTH_CHANGE,
    S_CONFIRM_RESET,
    S_AUTH_RESET,
    S_MESSAGE,
    S_NEW,
    S_CONFIRM,
    S_REMEMBER,
    S_FORGET,
} state_t;

static hw_display_t *disp;
static state_t state;
static state_t after_message;  // where OK on a message screen goes
static bool msg_can_recover;   // X on this message screen escapes lock to S_IDLE for RESTORE recovery
static HW_SECRET_BSS char first[KS_PIN_MAX + 1];
static char note[40];
static uint32_t remember_since;
static bool remember_released;
static uint32_t reset_hold_start;
static int reset_last_pm;
#define REMEMBER_GUARD_MS 500u
#define RESET_HOLD_MS 3000u

static void message_ex(const char *title, hw_color_t color, const char *l1, const char *l2, const char *l3,
                       state_t next, bool can_recover)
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
    gfx_text_centered(disp, bar + 10, can_recover ? "X recover   OK try again" : "OK continue", 1, C_GREY, C_DARK);
    state = S_MESSAGE;
    after_message = next;
    msg_can_recover = can_recover;
}

static void message(const char *title, hw_color_t color, const char *l1, const char *l2, const char *l3,
                    state_t next)
{
    message_ex(title, color, l1, l2, l3, next, false);
}

static bool stored_active;           // the RAM wallet came from (or was just saved to) the keystore
static bool stored_has_passphrase;   // the keystore blob currently remembers a passphrase in flash
static bool stored_matches_session;  // active RAM passphrase matches what is stored in flash
static uint32_t stored_fp;           // public BIP32 fingerprint of the wallet stored in flash
static bool stored_fp_valid;

void security_clear_ram(void)
{
    hw_zeroize(first, sizeof(first));
    hw_zeroize(note, sizeof(note));
    stored_active = false;
    stored_has_passphrase = false;
    stored_matches_session = false;
    stored_fp = 0;
    stored_fp_valid = false;
    msg_can_recover = false;
    reset_hold_start = 0;
    reset_last_pm = -1;
    state = S_IDLE;
}

extern void ironbond_se_clear_ram(void);

static void clear_all_ram(void)
{
    hw_zeroize(first, sizeof(first));
    hw_zeroize(note, sizeof(note));
    wallet_clear();
    policy_clear_ram();
    passflow_clear_ram();
    pinflow_wipe();
    restore_clear_ram();
    seedflow_clear_ram();
    host_clear_ram();
    app_clear_ram();
    ironbond_se_clear_ram();
    stored_active = false;
    stored_has_passphrase = false;
    stored_matches_session = false;
    stored_fp = 0;
    stored_fp_valid = false;
}

void security_seed_replaced(void)
{
    stored_active = false;
    stored_matches_session = false;
    stored_fp = 0;
    stored_fp_valid = false;
}

void security_passphrase_changed(void)
{
    // Compare the public BIP32 master fingerprint so re-entering the exact saved passphrase
    // does not trigger a false mismatch, without keeping plaintext passphrase in security.c.
    uint32_t cur_fp = 0;
    if (!stored_has_passphrase)
        stored_matches_session = !wallet_has_passphrase();
    else
        stored_matches_session =
            stored_fp_valid && wallet_has_passphrase() && wallet_fingerprint(&cur_fp) == 0 && cur_fp == stored_fp;
}

bool security_can_lock(void)
{
    return stored_active || (keystore_exists() && !keystore_setup_interrupted());
}

bool security_seed_stored(void)
{
    return stored_active && keystore_exists() && !keystore_setup_interrupted();
}

bool security_passphrase_stored(void)
{
    return stored_active && stored_has_passphrase && keystore_exists() && !keystore_setup_interrupted();
}

bool security_passphrase_matches_stored(void)
{
    return security_seed_stored() && stored_matches_session;
}

bool security_is_locked(void)
{
    return state == S_UNLOCK || (state == S_MESSAGE && after_message == S_UNLOCK);
}

static bool any_se_simulated(void)
{
    return se_is_simulated(0) || se_is_simulated(1) || se_is_simulated(2);
}

static void fmt_attempts(char *buf, size_t cap, int left, bool full)
{
    if (left < 0)
        snprintf(buf, cap, "Chip error (unknown)");
    else if (full)
        snprintf(buf, cap, "%d of %d", left, KS_ATTEMPTS);
    else
        snprintf(buf, cap, "%d attempt%s left", left, left == 1 ? "" : "s");
}

static void start_unlock(void)
{
    int left = keystore_attempts_left();
    if (left <= 0) {
        if (left == 0) {
            uint8_t se0_left = 1;
            if (se_attempts_left(0, &se0_left) == SE_OK && se0_left == 0)
                (void)keystore_erase();  // complete any previously interrupted lockout wipe
        }
        message_ex("RECOVERY NEEDED", C_RED,
                   left == 0 ? "A secure chip has 0 attempts left." : "A secure chip could not be read.",
                   "Press X to reach RESTORE with your", "24 words, or OK to retry unlock.", S_UNLOCK, true);
        return;
    }
    fmt_attempts(note, sizeof(note), left, false);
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
    stored_active = false;
    stored_has_passphrase = false;
    stored_matches_session = false;
    stored_fp = 0;
    stored_fp_valid = false;
    if (keystore_setup_interrupted()) {
        wallet_clear();
        message("INTERRUPTED", C_RED, "PIN setup was interrupted.", "Restore from your 24-word backup",
                "and set a new PIN.", S_IDLE);
        return true;
    }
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
    bool sim_se = any_se_simulated();
    bool hw_bind = hw_device_bind_is_hardware();
    bool rdp0_hw = !sim_se && !hw_bind;
    if (keystore_storage_error()) {
        intent_init(&in, "SECURITY", 0xFF4040, "STORAGE DAMAGED");
        intent_add(&in, "Flash error", "Stored seed could not be read cleanly", 0);
        intent_add(&in, "Recovery", "Restore from your 24-word backup after flash repair", 0);
        review_draw(disp, &in, "< > pages");
        return;
    }
    if (keystore_setup_interrupted()) {
        intent_init(&in, "SECURITY", 0xFF4040, "SETUP INTERRUPTED");
        intent_add(&in, "Status", "A previous PIN setup did not finish", 0);
        intent_add(&in, "Recovery", "Restore your 24 words, then set a new PIN here", 0);
        review_draw(disp, &in, wallet_has_seed() ? "< > pages   OK set PIN" : "< > pages");
        return;
    }
    if (!keystore_exists()) {
        intent_init(&in, "SECURITY", rdp0_hw ? 0xF0AA00 : 0x8C96FF, rdp0_hw ? "Enable RDP1 first" : "No PIN set");
        intent_add(&in, "Now", "Seed lives in RAM only: gone at power-off", 0);
        intent_add(&in, "With a PIN",
                   sim_se    ? "Seed stored, but chips are SIMULATED: a flash copy allows offline PIN guessing"
                   : rdp0_hw ? "Requires STM32 RDP >= 1 (DHUK key); PIN setup fails at RDP0"
                             : "Seed stored encrypted; needs PIN + all 3 secure chips",
                   0);
        intent_add(&in, "Secure chips",
                   sim_se ? "SIMULATED (dev)" : rdp0_hw ? "TROPIC01+OPTG+608B (RDP0!)" : "TROPIC01 + OPTIGA + ATECC608",
                   0);
        review_draw(disp, &in, "< > pages   OK set PIN");
        return;
    }
    if (wallet_has_seed() && !stored_active) {  // created or restored since: not the stored seed
        intent_init(&in, "SECURITY", 0x8C96FF, "Not stored yet");
        intent_add(&in, "This seed", "lives in RAM only; another seed is stored under a PIN", 0);
        intent_add(&in, "OK", "stores this one with a new PIN, replacing the stored seed", 0);
        intent_add(&in, "Only works", "for the words the chips were set up with (same words, e.g. a forgotten PIN)", 0);
        review_draw(disp, &in, "< > pages   OK set PIN");
        return;
    }
    intent_init(&in, "SECURITY", 0x8C96FF, "PIN set");
    if (keystore_refill_failed())
        intent_add(&in, "WARNING", "Chip refill failed: keep 24-word backup ready", 0);
    fmt_attempts(s, sizeof(s), keystore_attempts_left(), true);
    intent_add(&in, "Attempts left", s, 0);
    const char *pdesc = stored_has_passphrase
                            ? (stored_matches_session ? "remembered & active" : "saved differs from session!")
                            : (wallet_has_passphrase() ? "session only (not saved)" : "none");
    intent_add(&in, "Passphrase", pdesc, 0);
    intent_add(&in, "Secure chips",
               sim_se ? "SIMULATED (dev)" : rdp0_hw ? "TROPIC01+OPTG+608B (RDP0!)" : "TROPIC01 + OPTIGA + ATECC608", 0);
    review_draw(disp, &in, "< >  X manage  OK lock");
}

static __attribute__((noinline)) void sec_scrub_stack(void)
{
    uint8_t z[512];
    hw_zeroize(z, sizeof(z));
}

bool security_lock_now(void)
{
    if (!stored_active && !keystore_exists())
        return false;
    host_cancel_pending("Device locked");
    clear_all_ram();
    sec_scrub_stack();
    start_unlock();
    return true;
}

bool security_page_ok(void)
{
    // Always allow locking an unlocked stored session even if flashstore later hit a read error.
    if (stored_active || (keystore_exists() && !keystore_setup_interrupted() && !wallet_has_seed()))
        return security_lock_now();
    if (keystore_storage_error())
        return false;
    if (keystore_setup_interrupted()) {
        if (wallet_has_seed()) {
            start_new();
            return true;
        }
        return false;
    }
    if (wallet_has_seed()) {
        start_new();  // keystore_setup refuses (OTHER WORDS) if the chips belong to another seed
        return true;
    }
    return false;
}

static void draw_manage(void)
{
    gfx_clear(disp, C_BLACK);
    disp->fill_rect(disp, 0, 0, disp->width, 40, C_AMBER);
    gfx_text_centered(disp, 4, "SECURITY", 2, C_BLACK, C_AMBER);
    gfx_text_wrapped(disp, 8, 56, "OK   Change PIN / passphrase", 28, 1, C_WHITE, C_BLACK);
    gfx_text_wrapped(disp, 8, 108, ">    Erase device (wipe keys)", 28, 1, C_RED, C_BLACK);
    gfx_text_wrapped(disp, 8, 144, "Erases stored seed, policy books, and SE secrets. Restore anytime with your 24 words.",
                     28, 1, C_GREY, C_BLACK);
    uint16_t bar = disp->height - 36;
    disp->fill_rect(disp, 0, bar, disp->width, 36, C_DARK);
    gfx_text_centered(disp, bar + 10, "X back   > erase   OK PIN", 1, C_GREY, C_DARK);
}

static void draw_confirm_reset(int permille)
{
    if (permille < 0) {
        gfx_clear(disp, C_BLACK);
        disp->fill_rect(disp, 0, 0, disp->width, 40, C_RED);
        gfx_text_centered(disp, 4, "ERASE DEVICE", 2, C_BLACK, C_RED);
        gfx_text_wrapped(disp, 8, 52, "DANGER: Erases stored seed, SE secrets, and policy/agent-replay history.", 28, 1,
                         C_WHITE, C_BLACK);
        gfx_text_wrapped(disp, 8, 128, "Verify your 24-word backup first! (Chips stay safely bound to your 24 words.)",
                         28, 1, C_AMBER, C_BLACK);
        gfx_text_wrapped(disp, 8, 198, "Hold OK for 3 seconds, then enter your current PIN to erase.", 28, 1, C_GREY,
                         C_BLACK);
        permille = 0;
    }
    uint16_t bar = disp->height - 36;
    disp->fill_rect(disp, 0, bar, disp->width, 36, C_DARK);
    if (permille > 0) {
        uint16_t fill = (uint16_t)((uint32_t)disp->width * (uint32_t)permille / 1000u);
        if (fill > disp->width)
            fill = disp->width;
        disp->fill_rect(disp, 0, bar, fill, 36, C_RED);
        gfx_text_centered(disp, bar + 10, "HOLDING OK...", 1, C_WHITE, fill > disp->width / 2 ? C_RED : C_DARK);
    } else {
        gfx_text_centered(disp, bar + 10, "X cancel   HOLD OK 3s", 1, C_GREY, C_DARK);
    }
}

bool security_page_manage(void)
{
    if (keystore_storage_error() || keystore_setup_interrupted())
        return false;
    if (!keystore_exists() || !stored_active || !wallet_has_seed())
        return false;
    draw_manage();
    state = S_MANAGE;
    return true;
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
    bool sim_se = any_se_simulated();
    bool hw_bind = hw_device_bind_is_hardware();
    if (rc == KS_OK) {
        stored_active = true;
        stored_has_passphrase = remember_passphrase;
        stored_matches_session = (remember_passphrase == wallet_has_passphrase());
        stored_fp = 0;
        stored_fp_valid = stored_matches_session && (wallet_fingerprint(&stored_fp) == 0);
    } else if (keystore_setup_interrupted()) {
        // Pending marker is set: the previous PIN blob can no longer unlock, while the seed
        // is still alive in RAM. Clear stored_active so auto-lock will not wipe RAM before retry.
        stored_active = false;
        stored_has_passphrase = false;
        stored_matches_session = false;
        stored_fp = 0;
        stored_fp_valid = false;
    }
    if (rc == KS_OK && (sim_se || !hw_bind))  // no real SE/DHUK: PIN only stops someone pressing buttons
        message("PIN SET (DEV)", C_AMBER, "Stored, but hardware protection is SIMULATED:",
                "a copy of this board's flash lets anyone try every PIN in minutes.",
                "Small test amounts only. The device starts locked.", S_IDLE);
    else if (rc == KS_OK)
        message("PIN SET", C_GREEN,
                remember_passphrase ? "Seed + passphrase stored encrypted." : "Seed stored (passphrase NOT saved).",
                "Needs this PIN and all three secure chips.", "The device starts locked from now on.", S_IDLE);
    else if (keystore_setup_interrupted()) {
        const char *err = keystore_last_error();
        message("PIN INTERRUPTED", C_RED, "Old PIN no longer works; seed is in RAM.",
                (err && err[0]) ? err : "Keep your 24-word backup ready.", "Press OK to retry setting a PIN now.", S_NEW);
    } else if (rc == KS_BOUND)
        message("OTHER WORDS", C_RED, "The secure chips belong to another seed.", "Restore the words they were set up with",
                "to use them again. Nothing was changed.", S_IDLE);
    else if (!sim_se && !hw_bind)
        message("RDP0 ACTIVE", C_RED, "STM32 read protection (RDP1) is off.",
                "Enable RDP >= 1 before setting a PIN.", "Keep your 24-word backup ready.", S_IDLE);
    else {
        const char *err = keystore_last_error();
        message("ERROR", C_RED, "Could not store the seed.",
                (err && err[0]) ? err : "If your PIN stops working, restore from", "your recovery words.", S_IDLE);
    }
}

bool security_tick(uint8_t pressed, uint8_t held)
{
    switch (state) {
    case S_IDLE:
        return false;

    case S_MESSAGE:
        if (msg_can_recover && (pressed & BTN_MASK(BTN_REJECT))) {
            msg_can_recover = false;
            clear_all_ram();
            state = S_IDLE;
            return false;
        }
        if (pressed & BTN_MASK(BTN_APPROVE)) {
            msg_can_recover = false;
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
            bool remembered = (s.passphrase[0] != 0);
            int set_rc = wallet_set_entropy(s.entropy, s.entropy_len, s.passphrase);
            hw_zeroize(&s, sizeof(s));
            if (set_rc == 0) {
                stored_active = true;
                stored_has_passphrase = remembered;
                stored_matches_session = true;
                stored_fp = 0;
                stored_fp_valid = (wallet_fingerprint(&stored_fp) == 0);
                state = S_IDLE;
                return false;
            }
            message_ex("ERROR", C_RED, "Decrypted seed was invalid.", "Press X to reach RESTORE with your",
                       "24-word backup.", S_UNLOCK, true);
            return true;
        }
        hw_zeroize(&s, sizeof(s));
        if (rc == KS_WRONG_PIN) {
            if (left < 0) {
                message_ex("WRONG PIN", C_RED, "Chip error (attempts unknown).", "Press X to recover with 24 words.",
                           NULL, S_UNLOCK, true);
            } else {
                char l[40];
                snprintf(l, sizeof(l), "%d attempt%s left.", left, left == 1 ? "" : "s");
                message("WRONG PIN", left <= 3 ? C_RED : C_AMBER, l,
                        left <= 3 ? "At 0 the device erases its keys." : NULL, NULL, S_UNLOCK);
            }
        } else if (rc == KS_INTERRUPTED) {
            message("INTERRUPTED", C_RED, "PIN setup was interrupted.", "Restore from your 24-word backup",
                    "and set a new PIN.", S_IDLE);
        } else if (rc == KS_WIPED || rc == KS_WIPE_FAILED || rc == KS_NO_SEED) {
            clear_all_ram();
            if (hw_test_seed_allowed())
                wallet_use_test_seed();  // simulator: fall back to the public test seed
            message(rc == KS_WIPE_FAILED ? "KEYS LOCKED" : "ERASED", C_RED,
                    rc == KS_WIPED         ? "Too many wrong PINs: the secure chips destroyed their secrets."
                    : rc == KS_WIPE_FAILED ? "Attempts reached 0 (some chip wipe failed); keys are locked."
                                           : "No stored seed was found.",
                    "Restore from your 24-word backup.", NULL, S_IDLE);
        } else {
            message_ex("ERROR", C_RED, "Unlock failed (chip or storage error).", "Press X to recover with 24 words,",
                       "or OK to try again.", S_UNLOCK, true);
        }
        return true;
    }

    case S_MANAGE:
        if (pressed & BTN_MASK(BTN_REJECT)) {
            state = S_IDLE;
            return false;
        }
        if (pressed & BTN_MASK(BTN_APPROVE)) {
            pinflow_start(disp, "CURRENT PIN", "Verify PIN to change PIN/pass", 1);
            state = S_AUTH_CHANGE;
            return true;
        }
        if (pressed & BTN_MASK(BTN_RIGHT)) {
            remember_since = hw_millis();
            remember_released = false;
            reset_hold_start = 0;
            reset_last_pm = -1;
            draw_confirm_reset(-1);
            state = S_CONFIRM_RESET;
            return true;
        }
        return true;

    case S_CONFIRM_RESET: {
        bool ok_held = (held & BTN_MASK(BTN_APPROVE)) != 0;
        if (!ok_held) {
            remember_released = true;
            if (reset_hold_start != 0) {
                reset_hold_start = 0;
                reset_last_pm = 0;
                draw_confirm_reset(0);
            }
        }
        if (pressed & BTN_MASK(BTN_REJECT)) {
            reset_hold_start = 0;
            state = S_IDLE;
            return false;
        }
        uint32_t now = hw_millis();
        if (ok_held && remember_released && (now - remember_since >= REMEMBER_GUARD_MS)) {
            if (reset_hold_start == 0)
                reset_hold_start = now;
            uint32_t elapsed = now - reset_hold_start;
            if (elapsed >= RESET_HOLD_MS) {
                reset_hold_start = 0;
                pinflow_start(disp, "ERASE DEVICE", "Enter current PIN to erase", 1);
                state = S_AUTH_RESET;
                return true;
            }
            int pm = (int)(elapsed * 1000u / RESET_HOLD_MS);
            if (pm / 50 != reset_last_pm / 50) {
                reset_last_pm = pm;
                draw_confirm_reset(pm);
            }
        }
        return true;
    }

    case S_AUTH_RESET: {
        pinflow_result_t r = pinflow_tick(pressed, held);
        if (r == PINFLOW_CANCELLED) {
            state = S_IDLE;
            return false;
        }
        if (r != PINFLOW_DONE)
            return true;
        gfx_clear(disp, C_BLACK);
        gfx_text_centered(disp, disp->height / 2 - 8, "Erasing keys...", 1, C_GREY, C_BLACK);
        int left = 0;
        ks_rc_t rc = keystore_factory_reset(pinflow_pin(), &left);
        pinflow_wipe();
        if (rc == KS_OK || rc == KS_PARTIAL_RESET) {
            // Always derive base wallet fingerprint (empty passphrase) so base policy books
            // are scrubbed even when erase is run from a passphrase session.
            bool pol_ok = false;
            if (wallet_set_passphrase("") == 0) {
                uint32_t base_fp = 0;
                if (wallet_fingerprint(&base_fp) == 0 && policy_erase_fingerprint(base_fp) == 0)
                    pol_ok = true;
            }
            if (!pol_ok)
                rc = KS_PARTIAL_RESET;
            clear_all_ram();
            if (hw_test_seed_allowed())
                wallet_use_test_seed();
            if (rc == KS_OK)
                message("DEVICE ERASED", C_GREEN, "Stored seed, SE secrets, and policy books erased.",
                        "Restore anytime with your 24-word backup.", NULL, S_IDLE);
            else
                message("PARTIAL ERASE", C_AMBER, "Stored seed erased, but a chip or policy wipe failed.",
                        "Restore from your 24-word backup.", NULL, S_IDLE);
            return true;
        }
        if (rc == KS_WRONG_PIN) {
            char l[40];
            fmt_attempts(l, sizeof(l), left, false);
            message("WRONG PIN", left <= 3 ? C_RED : C_AMBER, l, "Device erase cancelled.", NULL, S_IDLE);
        } else if (rc == KS_WIPED || rc == KS_WIPE_FAILED || rc == KS_NO_SEED || left == 0 || !keystore_exists()) {
            clear_all_ram();
            if (hw_test_seed_allowed())
                wallet_use_test_seed();
            message("ERASED", C_RED, "Too many wrong PINs: keys locked/erased.", "Restore from your 24-word backup.",
                    NULL, S_IDLE);
        } else {
            message("ERROR", C_RED, "Could not erase stored seed.", "Nothing was changed.", NULL, S_IDLE);
        }
        return true;
    }

    case S_AUTH_CHANGE: {
        pinflow_result_t r = pinflow_tick(pressed, held);
        if (r == PINFLOW_CANCELLED) {
            state = S_IDLE;
            return false;
        }
        if (r != PINFLOW_DONE)
            return true;
        gfx_clear(disp, C_BLACK);
        gfx_text_centered(disp, disp->height / 2 - 8, "Verifying PIN...", 1, C_GREY, C_BLACK);
        ks_secret_t s;
        int left = 0;
        ks_rc_t rc = keystore_unlock(pinflow_pin(), &s, &left);
        pinflow_wipe();
        hw_zeroize(&s, sizeof(s));
        if (rc == KS_OK) {
            start_new();
            return true;
        }
        if (rc == KS_WRONG_PIN) {
            char l[40];
            fmt_attempts(l, sizeof(l), left, false);
            message("WRONG PIN", left <= 3 ? C_RED : C_AMBER, l, "PIN change cancelled.", NULL, S_IDLE);
        } else if (rc == KS_WIPED || rc == KS_WIPE_FAILED || rc == KS_NO_SEED || left == 0 || !keystore_exists()) {
            // Lockout triggered destruction: ALWAYS wipe RAM even if a chip erase returned an error.
            clear_all_ram();
            if (hw_test_seed_allowed())
                wallet_use_test_seed();
            message("ERASED", C_RED, "Too many wrong PINs: keys locked/erased.", "Restore from your 24-word backup.",
                    NULL, S_IDLE);
        } else {
            message("ERROR", C_RED, "Could not verify current PIN.", "Nothing was changed.", NULL, S_IDLE);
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
        const char *second = pinflow_pin();
        size_t l1 = strlen(first), l2 = strlen(second);
        bool same = l1 == l2 && consteq((const uint8_t *)first, (const uint8_t *)second, l1);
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
            gfx_text_wrapped(disp, 8, 52, "Save your passphrase on this device under the PIN?", 28, 1, C_WHITE,
                             C_BLACK);
            gfx_text_wrapped(disp, 8, 112, "Yes: PIN alone opens this hidden wallet (no coerced-PIN deniability).", 28,
                             1, C_AMBER, C_BLACK);
            gfx_text_wrapped(disp, 8, 192, "No: type it every session (safest; retires any saved copy).", 28, 1, C_GREY,
                             C_BLACK);
            uint16_t bar = disp->height - 36;
            disp->fill_rect(disp, 0, bar, disp->width, 36, C_DARK);
            gfx_text_centered(disp, bar + 10, "X no   OK remember", 1, C_GREY, C_DARK);
            remember_since = hw_millis();
            remember_released = false;
            state = S_REMEMBER;
            return true;
        }
        if (stored_has_passphrase) {
            gfx_clear(disp, C_BLACK);
            disp->fill_rect(disp, 0, 0, disp->width, 40, C_AMBER);
            gfx_text_centered(disp, 4, "FORGET PASS?", 2, C_BLACK, C_AMBER);
            gfx_text_wrapped(disp, 8, 56, "No passphrase is active now, but one was saved in flash.", 28, 1, C_WHITE,
                             C_BLACK);
            gfx_text_wrapped(disp, 8, 126, "OK rotates all 3 chip keys so the old saved passphrase cannot be opened.",
                             28, 1, C_GREY, C_BLACK);
            uint16_t bar = disp->height - 36;
            disp->fill_rect(disp, 0, bar, disp->width, 36, C_DARK);
            gfx_text_centered(disp, bar + 10, "X cancel   OK forget & save", 1, C_GREY, C_DARK);
            remember_since = hw_millis();
            remember_released = false;
            state = S_FORGET;
            return true;
        }
        save(false);
        return true;
    }

    case S_REMEMBER:
        if (!(held & (BTN_MASK(BTN_APPROVE) | BTN_MASK(BTN_REJECT))))
            remember_released = true;
        if ((pressed & BTN_MASK(BTN_REJECT)) &&
            (!stored_has_passphrase || (remember_released && hw_millis() - remember_since >= REMEMBER_GUARD_MS))) {
            save(false);
        } else if ((pressed & BTN_MASK(BTN_APPROVE)) && remember_released &&
                   hw_millis() - remember_since >= REMEMBER_GUARD_MS) {
            save(true);
        }
        return true;

    case S_FORGET:
        if (!(held & BTN_MASK(BTN_APPROVE)))
            remember_released = true;
        if (pressed & BTN_MASK(BTN_REJECT)) {
            hw_zeroize(first, sizeof(first));
            state = S_IDLE;
            return false;
        } else if ((pressed & BTN_MASK(BTN_APPROVE)) && remember_released &&
                   hw_millis() - remember_since >= REMEMBER_GUARD_MS) {
            save(false);
        }
        return true;
    }
    return false;
}
