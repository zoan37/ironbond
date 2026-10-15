#include "keystore.h"

#include <stdio.h>
#include <string.h>

#include "chacha20poly1305/rfc7539.h"
#include "consteq.h"
#include "hkdf.h"
#include "hmac.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/zeroize.h"
#include "pbkdf2.h"
#include "se.h"

// Stretch is not the security boundary (the SE counters are); it only slows
// online guessing. Tune per device: ~0.5 s on the STM32U585.
#define PIN_STRETCH_ITERATIONS 10000
#define BLOB_KEY "seed"

// magic "CSKS" | version | flags | salt[16] | nonce[12] | ciphertext[PAYLOAD] | tag[16]
// Payload is fixed-size so the blob doesn't leak the passphrase length.
#define PAYLOAD_LEN (1 + 32 + 1 + 64)
#define HDR_LEN (4 + 1 + 1 + 16 + 12)
#define BLOB_LEN (HDR_LEN + PAYLOAD_LEN + 16)

bool keystore_pin_valid(const char *pin)
{
    size_t n = strlen(pin);
    if (n < KS_PIN_MIN || n > KS_PIN_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        if (pin[i] < '0' || pin[i] > '9')
            return false;
    return true;
}

bool keystore_exists(void)
{
    uint8_t blob[BLOB_LEN];
    return hw_storage_read(BLOB_KEY, blob, sizeof(blob)) == BLOB_LEN && !memcmp(blob, "CSKS", 4);
}

// P = PBKDF2(pin, salt); pin_i = HMAC(P, "clearsign/se-pin/<i>").
static void derive_pin_material(const char *pin, const uint8_t salt[16], uint8_t P[32], uint8_t proofs[SE_COUNT][32])
{
    uint8_t s[32 + 16];
    memcpy(s, "clearsign/pin/v1................", 16);
    memcpy(s + 16, salt, 16);
    pbkdf2_hmac_sha256((const uint8_t *)pin, strlen(pin), s, 32, PIN_STRETCH_ITERATIONS, P, 32);
    for (int i = 0; i < SE_COUNT; i++) {
        char label[32];
        int n = snprintf(label, sizeof(label), "clearsign/se-pin/%d", i + 1);
        hmac_sha256(P, 32, (const uint8_t *)label, (uint32_t)n, proofs[i]);
    }
    hw_zeroize(s, sizeof(s));
}

// k = HKDF(ikm = s1 || s2 || s3 || bind(P), salt, "clearsign/seed-key/v1")
static int derive_key(const uint8_t secrets[SE_COUNT][32], const uint8_t P[32], const uint8_t salt[16], uint8_t k[32])
{
    uint8_t ikm[SE_COUNT * 32 + 32];
    for (int i = 0; i < SE_COUNT; i++)
        memcpy(ikm + 32 * i, secrets[i], 32);
    if (hw_device_bind(P, ikm + SE_COUNT * 32))
        return -1;
    static const char info[] = "clearsign/seed-key/v1";
    hkdf_sha256(salt, 16, ikm, sizeof(ikm), (const uint8_t *)info, sizeof(info) - 1, k, 32);
    hw_zeroize(ikm, sizeof(ikm));
    return 0;
}

static void pack(const ks_secret_t *s, uint8_t p[PAYLOAD_LEN])
{
    memset(p, 0, PAYLOAD_LEN);
    p[0] = s->entropy_len;
    memcpy(p + 1, s->entropy, 32);
    size_t pl = strnlen(s->passphrase, 64);
    p[33] = (uint8_t)pl;
    memcpy(p + 34, s->passphrase, pl);
}

static int unpack(const uint8_t p[PAYLOAD_LEN], ks_secret_t *s)
{
    if (p[0] < 16 || p[0] > 32 || p[0] % 4 || p[33] > 64)
        return -1;
    memset(s, 0, sizeof(*s));
    s->entropy_len = p[0];
    memcpy(s->entropy, p + 1, 32);
    memcpy(s->passphrase, p + 34, p[33]);
    return 0;
}

static int write_blob(const uint8_t k[32], const uint8_t salt[16], const ks_secret_t *s)
{
    uint8_t blob[BLOB_LEN], payload[PAYLOAD_LEN];
    chacha20poly1305_ctx c;
    memcpy(blob, "CSKS", 4);
    blob[4] = 1, blob[5] = s->passphrase[0] ? 1 : 0;
    memcpy(blob + 6, salt, 16);
    hw_rng_fill(blob + 22, 12);  // fresh nonce for every write
    pack(s, payload);
    rfc7539_init(&c, k, blob + 22);
    rfc7539_auth(&c, blob, HDR_LEN);  // the header is authenticated too
    chacha20poly1305_encrypt(&c, payload, blob + HDR_LEN, PAYLOAD_LEN);
    rfc7539_finish(&c, HDR_LEN, PAYLOAD_LEN, blob + HDR_LEN + PAYLOAD_LEN);
    int rc = hw_storage_write(BLOB_KEY, blob, sizeof(blob));
    hw_zeroize(payload, sizeof(payload));
    hw_zeroize(&c, sizeof(c));
    return rc;
}

ks_rc_t keystore_setup(const char *pin, const ks_secret_t *s)
{
    uint8_t salt[16], P[32], proofs[SE_COUNT][32], secrets[SE_COUNT][32], k[32];
    ks_rc_t rc = KS_ERROR;
    if (!keystore_pin_valid(pin) || s->entropy_len < 16 || s->entropy_len > 32)
        return KS_ERROR;
    hw_rng_fill(salt, sizeof(salt));
    derive_pin_material(pin, salt, P, proofs);
    for (int i = 0; i < SE_COUNT; i++)
        if (se_provision(i, proofs[i], KS_ATTEMPTS, secrets[i]) != SE_OK)
            goto out;
    if (derive_key(secrets, P, salt, k) == 0 && write_blob(k, salt, s) == 0)
        rc = KS_OK;
out:
    hw_zeroize(P, sizeof(P));
    hw_zeroize(proofs, sizeof(proofs));
    hw_zeroize(secrets, sizeof(secrets));
    hw_zeroize(k, sizeof(k));
    return rc;
}

int keystore_attempts_left(void)
{
    int min = KS_ATTEMPTS;
    for (int i = 0; i < SE_COUNT; i++) {
        uint8_t left;
        if (se_attempts_left(i, &left) != SE_OK)
            return 0;
        if (left < min)
            min = left;
    }
    return min;
}

void keystore_erase(void)
{
    hw_storage_erase(BLOB_KEY);
    for (int i = 0; i < SE_COUNT; i++)
        se_wipe(i);
}

// Unlocks and returns the key (and salt) so callers can decrypt or re-encrypt.
static ks_rc_t open_key(const char *pin, uint8_t blob[BLOB_LEN], uint8_t k[32], int *attempts_left)
{
    uint8_t P[32], proofs[SE_COUNT][32], secrets[SE_COUNT][32];
    ks_rc_t rc = KS_ERROR;
    *attempts_left = keystore_attempts_left();
    if (hw_storage_read(BLOB_KEY, blob, BLOB_LEN) != BLOB_LEN || memcmp(blob, "CSKS", 4) || blob[4] != 1)
        return KS_NO_SEED;
    if (!keystore_pin_valid(pin))
        return KS_WRONG_PIN;  // malformed input never reaches a chip or costs an attempt
    derive_pin_material(pin, blob + 6, P, proofs);
    // SE1 first; stop at the first refusal, so a wrong PIN normally costs one
    // attempt on one chip. Going around the MCU meets each chip's own counter.
    for (int i = 0; i < SE_COUNT; i++) {
        uint8_t left = 0;
        se_rc_t r = se_release(i, proofs[i], secrets[i], &left);
        if (r == SE_WRONG_PIN) {
            *attempts_left = keystore_attempts_left();
            rc = KS_WRONG_PIN;
            goto out;
        }
        if (r != SE_OK) {
            keystore_erase();  // a chip has destroyed its secret: the blob can never open again
            *attempts_left = 0;
            rc = KS_WIPED;
            goto out;
        }
    }
    rc = derive_key(secrets, P, blob + 6, k) == 0 ? KS_OK : KS_ERROR;
    *attempts_left = KS_ATTEMPTS;
out:
    hw_zeroize(P, sizeof(P));
    hw_zeroize(proofs, sizeof(proofs));
    hw_zeroize(secrets, sizeof(secrets));
    return rc;
}

ks_rc_t keystore_unlock(const char *pin, ks_secret_t *out, int *attempts_left)
{
    uint8_t blob[BLOB_LEN], k[32], payload[PAYLOAD_LEN], tag[16];
    chacha20poly1305_ctx c;
    ks_rc_t rc = open_key(pin, blob, k, attempts_left);
    if (rc != KS_OK)
        goto out;
    rfc7539_init(&c, k, blob + 22);
    rfc7539_auth(&c, blob, HDR_LEN);
    chacha20poly1305_decrypt(&c, blob + HDR_LEN, payload, PAYLOAD_LEN);
    rfc7539_finish(&c, HDR_LEN, PAYLOAD_LEN, tag);
    if (!consteq(tag, blob + HDR_LEN + PAYLOAD_LEN, 16) || unpack(payload, out))
        rc = KS_ERROR;  // corrupted blob, or a chip returned the wrong secret
out:
    hw_zeroize(k, sizeof(k));
    hw_zeroize(payload, sizeof(payload));
    hw_zeroize(&c, sizeof(c));
    return rc;
}

ks_rc_t keystore_update(const char *pin, const ks_secret_t *s, int *attempts_left)
{
    uint8_t blob[BLOB_LEN], k[32];
    ks_rc_t rc = open_key(pin, blob, k, attempts_left);
    if (rc == KS_OK && write_blob(k, blob + 6, s))
        rc = KS_ERROR;
    hw_zeroize(k, sizeof(k));
    return rc;
}
