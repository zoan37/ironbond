// Software model of a PIN-gated secure element (dev only). Same behaviour as
// the real chips will have; none of their physical protection:
// - a chip is bound to the reset key it was first set up with (se.h);
// - SE3 models the ATECC608: a successful release doesn't refill its counter,
//   only se_refill with the reset key does.
#include <string.h>

#include "consteq.h"
#include "ct.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/zeroize.h"
#include "se.h"

typedef struct {
    uint8_t magic[4];  // "CSSE"
    uint8_t version, max_attempts, attempts_left, has_secret;
    uint8_t proof[32];
    uint8_t secret[32];
    uint8_t reset_key[32];  // version 2
} record_t;
#define RECORD_V1_LEN (8 + 32 + 32)  // before reset keys: still read, bound on first re-provision

static const char *const names[SE_COUNT] = {"TROPIC01", "OPTIGA Trust M", "ATECC608"};
static const char *const keys[SE_COUNT] = {"se1", "se2", "se3"};
static const bool refills_itself[SE_COUNT] = {true, true, false};
static const bool uses_reset_key[SE_COUNT] = {false, true, true};  // TROPIC01 needs none (se_tropic01.c)

const char *se_name(int idx)
{
    return idx >= 0 && idx < SE_COUNT ? names[idx] : "?";
}

bool se_is_simulated(int idx)
{
    (void)idx;
    return true;
}

bool se_probe(int idx)
{
    (void)idx;
    return false;
}

static bool key_ok(const record_t *r, const uint8_t reset_key[32]);
static int load(int idx, record_t *r);

se_bind_state_t se_bind_state(void)
{
    static const uint8_t zero[32] = {0};
    record_t r;
    se_bind_state_t st = SE_BIND_FRESH;
    for (int i = 0; i < SE_COUNT; i++) {
        if (!uses_reset_key[i])
            continue;
        memset(&r, 0, sizeof(r));
        int got = hw_storage_read(keys[i], (uint8_t *)&r, sizeof(r));
        if (got == HW_STORAGE_NOT_FOUND)
            continue;
        if (got == HW_STORAGE_ERROR) {
            st = SE_BIND_UNKNOWN;
            break;
        }
        if ((got != (int)sizeof(r) && got != RECORD_V1_LEN) || memcmp(r.magic, "CSSE", 4)) {
            st = SE_BIND_UNKNOWN;
            break;
        }
        if (got == (int)sizeof(r) && r.version >= 2 && !consteq(r.reset_key, zero, 32)) {
            st = SE_BIND_BOUND;
            break;
        }
    }
    hw_zeroize(&r, sizeof(r));
    return st;
}

int se_selftest_ro(char *out, size_t cap)
{
    if (out && cap)
        out[0] = '\0';
    return 0;
}

se_rc_t se_random(int idx, uint8_t *out, size_t len)
{
    (void)idx;
    if (out && len)
        hw_zeroize(out, len);
    return SE_ERROR;  // simulated SE is not an independent hardware RNG
}

// Return 0 = valid record loaded, 1 = absent (HW_STORAGE_NOT_FOUND), -1 = I/O or format error.
static int load(int idx, record_t *r)
{
    memset(r, 0, sizeof(*r));
    int n = hw_storage_read(keys[idx], (uint8_t *)r, sizeof(*r));
    if (n == HW_STORAGE_NOT_FOUND)
        return 1;
    if ((n != (int)sizeof(*r) && n != RECORD_V1_LEN) || memcmp(r->magic, "CSSE", 4))
        return -1;
    if (n == RECORD_V1_LEN) {  // v1: the byte after the counter was padding; the secret was always there
        r->has_secret = 1;
        r->version = 1;
    }
    return 0;
}

static int store(int idx, const record_t *r)
{
    return hw_storage_write(keys[idx], (const uint8_t *)r, sizeof(*r));
}

static bool key_ok(const record_t *r, const uint8_t reset_key[32])
{
    static const uint8_t zero[32];
    if (r->version < 2 || consteq(r->reset_key, zero, 32))
        return true;  // not bound yet
    int ok = consteq(r->reset_key, reset_key, 32);
    ct_declassify(&ok, sizeof(ok));
    return ok;
}

se_rc_t se_check_reset(int idx, const uint8_t reset_key[32])
{
    record_t r;
    if (idx < 0 || idx >= SE_COUNT)
        return SE_ERROR;
    if (!uses_reset_key[idx])
        return SE_OK;
    se_rc_t rc = SE_OK;
    int lr = load(idx, &r);
    if (lr < 0)
        rc = SE_ERROR;
    else if (lr == 0 && !key_ok(&r, reset_key))
        rc = SE_BOUND;
    hw_zeroize(&r, sizeof(r));
    return rc;
}

se_rc_t se_provision(int idx, const uint8_t proof[32], uint8_t max_attempts, const uint8_t reset_key[32],
                     uint8_t secret[32])
{
    record_t r;
    if (idx < 0 || idx >= SE_COUNT || !max_attempts)
        return SE_ERROR;
    if (uses_reset_key[idx]) {
        int lr = load(idx, &r);
        if (lr < 0) {
            hw_zeroize(&r, sizeof(r));
            return SE_ERROR;
        }
        if (lr == 0 && !key_ok(&r, reset_key)) {
            hw_zeroize(&r, sizeof(r));
            return SE_BOUND;
        }
    }
    memset(&r, 0, sizeof(r));
    memcpy(r.magic, "CSSE", 4);
    r.version = 2, r.max_attempts = max_attempts, r.attempts_left = max_attempts, r.has_secret = 1;
    memcpy(r.proof, proof, 32);
    if (uses_reset_key[idx])
        memcpy(r.reset_key, reset_key, 32);
    hw_rng_fill(r.secret, 32);  // the real chips use their own TRNG
    se_rc_t rc = store(idx, &r) == 0 ? SE_OK : SE_ERROR;
    if (rc == SE_OK)
        memcpy(secret, r.secret, 32);
    hw_zeroize(&r, sizeof(r));
    return rc;
}

se_rc_t se_release(int idx, const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left)
{
    record_t r;
    se_rc_t rc;
    if (idx < 0 || idx >= SE_COUNT || load(idx, &r))
        return SE_ERROR;
    if (r.attempts_left == 0 || !r.has_secret) {
        rc = SE_LOCKED;
        goto out;
    }
    // Spend the attempt first and make it durable, then check.
    r.attempts_left--;
    if (store(idx, &r)) {
        rc = SE_ERROR;
        goto out;
    }
    int match = consteq(r.proof, proof, 32);
    ct_declassify(&match, sizeof(match));  // right/wrong PIN is visible anyway
    if (match) {
        memcpy(secret, r.secret, 32);
        if (refills_itself[idx])
            r.attempts_left = r.max_attempts;
        rc = store(idx, &r) == 0 ? SE_OK : SE_ERROR;
    } else if (r.attempts_left == 0) {
        hw_zeroize(r.secret, sizeof(r.secret));  // out of attempts: the secret is destroyed
        r.has_secret = 0;
        store(idx, &r);
        rc = SE_LOCKED;
    } else {
        rc = SE_WRONG_PIN;
    }
out:
    if (attempts_left)
        *attempts_left = r.attempts_left;
    hw_zeroize(&r, sizeof(r));
    return rc;
}

se_rc_t se_refill(int idx, const uint8_t reset_key[32])
{
    record_t r;
    if (idx < 0 || idx >= SE_COUNT || load(idx, &r))
        return SE_ERROR;
    se_rc_t rc = SE_OK;
    if (!refills_itself[idx] && r.has_secret) {
        if (!key_ok(&r, reset_key))
            rc = SE_BOUND;
        else {
            r.attempts_left = r.max_attempts;
            rc = store(idx, &r) == 0 ? SE_OK : SE_ERROR;
        }
    }
    hw_zeroize(&r, sizeof(r));
    return rc;
}

se_rc_t se_attempts_left(int idx, uint8_t *left)
{
    record_t r;
    if (idx < 0 || idx >= SE_COUNT || load(idx, &r))
        return SE_ERROR;
    *left = r.has_secret ? r.attempts_left : 0;
    hw_zeroize(&r, sizeof(r));
    return SE_OK;
}

se_rc_t se_wipe(int idx)
{
    record_t r;
    if (idx < 0 || idx >= SE_COUNT)
        return SE_ERROR;
    int got = hw_storage_read(keys[idx], (uint8_t *)&r, sizeof(r));
    if (got == HW_STORAGE_NOT_FOUND)
        return SE_OK;
    if (load(idx, &r))
        return SE_ERROR;
    hw_zeroize(r.secret, sizeof(r.secret));
    hw_zeroize(r.proof, sizeof(r.proof));
    r.has_secret = 0, r.attempts_left = 0;
    int rc = (r.version < 2) ? hw_storage_erase(keys[idx]) : store(idx, &r);
    hw_zeroize(&r, sizeof(r));
    return rc == 0 ? SE_OK : SE_ERROR;
}

se_rc_t se_rebind(int idx, const uint8_t old_reset_key[32], const uint8_t new_reset_key[32])
{
    record_t r;
    if (idx < 0 || idx >= SE_COUNT)
        return SE_ERROR;
    if (!uses_reset_key[idx])
        return SE_OK;
    int got = hw_storage_read(keys[idx], (uint8_t *)&r, sizeof(r));
    if (got == HW_STORAGE_NOT_FOUND)
        return SE_OK;
    if (load(idx, &r))
        return SE_ERROR;
    if (!key_ok(&r, old_reset_key)) {
        hw_zeroize(&r, sizeof(r));
        return SE_BOUND;
    }
    memcpy(r.reset_key, new_reset_key, 32);
    r.version = 2;
    int rc = store(idx, &r);
    hw_zeroize(&r, sizeof(r));
    return rc == 0 ? SE_OK : SE_ERROR;
}
