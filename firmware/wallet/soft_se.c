// Software model of a PIN-gated secure element (dev only). Same behaviour as
// the real chips will have; none of their physical protection.
#include <string.h>

#include "consteq.h"
#include "ct.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/zeroize.h"
#include "se.h"

typedef struct {
    uint8_t magic[4];  // "CSSE"
    uint8_t version, max_attempts, attempts_left, pad;
    uint8_t proof[32];
    uint8_t secret[32];
} record_t;

static const char *const names[SE_COUNT] = {"TROPIC01", "OPTIGA Trust M", "ATECC608"};
static const char *const keys[SE_COUNT] = {"se1", "se2", "se3"};

const char *se_name(int idx)
{
    return idx >= 0 && idx < SE_COUNT ? names[idx] : "?";
}

bool se_is_simulated(int idx)
{
    (void)idx;
    return true;
}

static int load(int idx, record_t *r)
{
    return hw_storage_read(keys[idx], (uint8_t *)r, sizeof(*r)) == (int)sizeof(*r) && !memcmp(r->magic, "CSSE", 4)
               ? 0
               : -1;
}

static int store(int idx, const record_t *r)
{
    return hw_storage_write(keys[idx], (const uint8_t *)r, sizeof(*r));
}

se_rc_t se_provision(int idx, const uint8_t proof[32], uint8_t max_attempts, uint8_t secret[32])
{
    if (idx < 0 || idx >= SE_COUNT || !max_attempts)
        return SE_ERROR;
    record_t r = {.magic = {'C', 'S', 'S', 'E'}, .version = 1, .max_attempts = max_attempts,
                  .attempts_left = max_attempts};
    memcpy(r.proof, proof, 32);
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
    if (r.attempts_left == 0) {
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
        r.attempts_left = r.max_attempts;
        rc = store(idx, &r) == 0 ? SE_OK : SE_ERROR;
    } else if (r.attempts_left == 0) {
        hw_zeroize(r.secret, sizeof(r.secret));  // out of attempts: the secret is destroyed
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

se_rc_t se_attempts_left(int idx, uint8_t *left)
{
    record_t r;
    if (idx < 0 || idx >= SE_COUNT || load(idx, &r))
        return SE_ERROR;
    *left = r.attempts_left;
    hw_zeroize(&r, sizeof(r));
    return SE_OK;
}

void se_wipe(int idx)
{
    if (idx >= 0 && idx < SE_COUNT)
        hw_storage_erase(keys[idx]);
}
