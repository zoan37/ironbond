// The keystore's three secure elements on the real chips (se.h): TROPIC01 on SPI,
// OPTIGA Trust M and ATECC608 on I2C. Linked instead of the software model
// (wallet/soft_se.c) when IRONBOND_REAL_SE is set (the STM32U585 port).
#include <stdio.h>
#include <string.h>

#include "atecc.h"
#include "hw/hw.h"
#include "libtropic_trezor_crypto.h"
#include "se.h"
#include "se_atecc.h"
#include "se_optiga.h"
#include "se_tropic01.h"

static const char *const names[SE_COUNT] = {"TROPIC01", "OPTIGA Trust M", "ATECC608"};

static HW_SECRET_BSS lt_ctx_trezor_crypto_t tr_crypto;
static HW_SECRET_BSS lt_handle_t tr;

void hw_se_clear_ram(void);
void hw_se_clear_ram(void)
{
    hw_zeroize(&tr, sizeof(tr));
    hw_zeroize(&tr_crypto, sizeof(tr_crypto));
}

static lt_handle_t *tr01(void)  // a fresh handle per call: the driver opens and closes its own session
{
    memset(&tr, 0, sizeof(tr));
    tr.l3.crypto_ctx = &tr_crypto;
    return &tr;
}

extern const char *__attribute__((weak)) tr01_last_diag(void);
extern const char *__attribute__((weak)) opt_last_diag(void);
extern const char *__attribute__((weak)) atc_last_diag(void);

const char *se_last_diag(int idx);
const char *se_last_diag(int idx)
{
    if (idx == 0 && tr01_last_diag)
        return tr01_last_diag();
    if (idx == 1 && opt_last_diag)
        return opt_last_diag();
    if (idx == 2 && atc_last_diag)
        return atc_last_diag();
    return "";
}

const char *se_name(int idx)
{
    return idx >= 0 && idx < SE_COUNT ? names[idx] : "?";
}

bool se_is_simulated(int idx)
{
    (void)idx;
    return false;
}

bool se_probe(int idx)
{
    switch (idx) {
    case 0:
        return tr01_probe(tr01());
    case 1:
        if (hw_i2c_probe(HW_I2C_SE2, 0x30))
            return true;
        hw_delay_ms(2);  // first START wakes OPTIGA from low-power idle
        return hw_i2c_probe(HW_I2C_SE2, 0x30);
    case 2: {
        bool ok = atecc_wake() == ATECC_OK;
        atecc_sleep();
        return ok;
    }
    default:
        return false;
    }
}

se_bind_state_t se_bind_state(void)
{
    se_bind_state_t a = atc_bind_state();
    se_bind_state_t o = opt_bind_state();
    if (a == SE_BIND_UNKNOWN || o == SE_BIND_UNKNOWN)
        return SE_BIND_UNKNOWN;
    if (a == SE_BIND_BOUND || o == SE_BIND_BOUND)
        return SE_BIND_BOUND;
    return SE_BIND_FRESH;
}

int se_selftest_ro(char *out, size_t cap)
{
    char b0[64], b1[64], b2[64];
    int r0 = tr01_selftest_ro(tr01(), b0, sizeof(b0));
    int r1 = opt_selftest_ro(b1, sizeof(b1));
    int r2 = atc_selftest_ro(b2, sizeof(b2));
    snprintf(out, cap, "%s | %s | %s", b0, b1, b2);
    return (r0 == 0 && r1 == 0 && r2 == 0) ? 0 : -1;
}

se_rc_t se_random(int idx, uint8_t *out, size_t len)
{
    switch (idx) {
    case 0:
        return tr01_random(tr01(), out, len);
    case 1:
        return opt_random(out, len);
    case 2:
        return atc_random(out, len);
    default:
        return SE_ERROR;
    }
}

se_rc_t se_check_reset(int idx, const uint8_t reset_key[32])
{
    switch (idx) {
    case 0:
        return SE_OK;  // TROPIC01 has no reset-key binding
    case 1:
        return opt_check_reset(reset_key);
    case 2:
        return atc_check_reset(reset_key);
    default:
        return SE_ERROR;
    }
}

se_rc_t se_provision(int idx, const uint8_t proof[32], uint8_t max_attempts, const uint8_t reset_key[32],
                     uint8_t secret[32])
{
    switch (idx) {
    case 0:
        return tr01_provision(tr01(), proof, max_attempts, secret);  // TROPIC01 needs no reset key (se.h)
    case 1:
        return opt_provision(proof, max_attempts, reset_key, secret);
    case 2:
        return atc_provision(proof, max_attempts, reset_key, secret);
    default:
        return SE_ERROR;
    }
}

se_rc_t se_release(int idx, const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left)
{
    switch (idx) {
    case 0:
        return tr01_release(tr01(), proof, secret, attempts_left);
    case 1:
        return opt_release(proof, secret, attempts_left);
    case 2:
        return atc_release(proof, secret, attempts_left);
    default:
        return SE_ERROR;
    }
}

se_rc_t se_refill(int idx, const uint8_t reset_key[32])
{
    switch (idx) {
    case 0:
        return SE_OK;  // refills itself on a successful release
    case 1:
        return opt_refill(reset_key);
    case 2:
        return atc_refill(reset_key);
    default:
        return SE_ERROR;
    }
}

se_rc_t se_attempts_left(int idx, uint8_t *left)
{
    switch (idx) {
    case 0:
        return tr01_attempts_left(tr01(), left);
    case 1:
        return opt_attempts_left(left);
    case 2:
        return atc_attempts_left(left);
    default:
        return SE_ERROR;
    }
}

se_rc_t se_wipe(int idx)
{
    if (idx == 0)
        return tr01_wipe(tr01());
    if (idx == 1)
        return opt_wipe();
    if (idx == 2)
        return atc_wipe();
    return SE_ERROR;
}

se_rc_t se_rebind(int idx, const uint8_t old_reset_key[32], const uint8_t new_reset_key[32])
{
    if (idx == 0)
        return SE_OK;  // TROPIC01 has no reset-key binding
    if (idx == 1)
        return opt_rebind(old_reset_key, new_reset_key);
    if (idx == 2)
        return atc_rebind(old_reset_key, new_reset_key);
    return SE_ERROR;
}
