#include "keystore.h"

#include <stdio.h>
#include <string.h>

#include "chacha20poly1305/rfc7539.h"
#include "consteq.h"
#include "ct.h"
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
#define PENDING_KEY "ks_pend"
#define KS_AUTH_OK  0x5A6B3C9Du
#define KS_AUTH_INV (~KS_AUTH_OK)

static bool last_refill_failed;
static char last_setup_err[48];
static volatile uint32_t ks_unlock_auth;
static volatile uint32_t ks_unlock_auth_inv;

extern const char *__attribute__((weak)) se_last_diag(int idx);

const char *keystore_last_error(void)
{
    return last_setup_err;
}

static void set_setup_err(const char *tag, int idx, int rc)
{
    const char *d = (idx >= 0 && se_last_diag) ? se_last_diag(idx) : "";
    if (idx >= 0 && d && d[0])
        snprintf(last_setup_err, sizeof(last_setup_err), "%s SE%d:%s (%d)", tag, idx, d, rc);
    else if (idx >= 0)
        snprintf(last_setup_err, sizeof(last_setup_err), "%s SE%d (%d)", tag, idx, rc);
    else
        snprintf(last_setup_err, sizeof(last_setup_err), "%s (%d)", tag, rc);
}

// magic "IBKS" | version | flags | salt[16] | nonce[12] | ciphertext[PAYLOAD] | tag[16]
// Payload is fixed-size so the blob doesn't leak the passphrase length.
#define PAYLOAD_LEN (1 + 32 + 1 + 64)
#define HDR_LEN (4 + 1 + 1 + 16 + 12)
#define BLOB_LEN (HDR_LEN + PAYLOAD_LEN + 16)

static bool ks_secret_valid(const ks_secret_t *s)
{
    if (!s)
        return false;
    uint32_t bad = (uint32_t)(s->entropy_len < 16) | (uint32_t)(s->entropy_len > 32) |
                   (uint32_t)((s->entropy_len & 3) != 0);
    uint32_t ended = 0;
    for (int i = 0; i < 65; i++) {
        uint32_t is_z = ct_is_zero8((uint8_t)s->passphrase[i]);
        ended |= is_z;
        uint32_t bad_ch = (uint32_t)((uint8_t)(s->passphrase[i] - 0x20) > 0x5E);
        bad |= bad_ch & (1u - ended);
    }
    bad |= 1u - ended;  // passphrase must be NUL-terminated within 65 bytes
    ct_declassify(&bad, sizeof(bad));
    return !bad;
}

bool keystore_pin_valid(const char *pin)
{
    size_t n = ct_strlen_public(pin);  // the length is public: one dot per digit on screen
    if (n < KS_PIN_MIN || n > KS_PIN_MAX)
        return false;
    uint32_t bad = 0;  // no early exit on the digits themselves
    for (size_t i = 0; i < n; i++)
        bad |= (uint32_t)((uint8_t)(pin[i] - '0') > 9);
    ct_declassify(&bad, sizeof(bad));  // only the yes/no answer is revealed
    return !bad;
}

bool keystore_exists(void)
{
    uint8_t blob[BLOB_LEN];
    return hw_storage_read(BLOB_KEY, blob, sizeof(blob)) == BLOB_LEN && !memcmp(blob, "IBKS", 4);
}

bool keystore_storage_error(void)
{
    uint8_t blob[BLOB_LEN];
    if (hw_storage_read(BLOB_KEY, blob, sizeof(blob)) == HW_STORAGE_ERROR)
        return true;
    uint8_t pend[1];
    return hw_storage_read(PENDING_KEY, pend, sizeof(pend)) == HW_STORAGE_ERROR;
}

bool keystore_setup_interrupted(void)
{
    uint8_t pend[1];
    return hw_storage_read(PENDING_KEY, pend, sizeof(pend)) >= 0;
}

bool keystore_refill_failed(void)
{
    return last_refill_failed;
}

// P = PBKDF2(pin, salt).
static void stretch(const char *pin, const uint8_t salt[16], uint8_t P[32])
{
    uint8_t s[32 + 16];
    memcpy(s, "ironbond/pin/v1.................", 16);
    memcpy(s + 16, salt, 16);
    pbkdf2_hmac_sha256((const uint8_t *)pin, (uint32_t)ct_strlen_public(pin), s, 32, PIN_STRETCH_ITERATIONS, P, 32);
    hw_zeroize(s, sizeof(s));
}

#define KS_VERSION 3  // what setup writes; 1 and 2 still open (v1 is moved up at unlock)

// The key the PIN proofs are made with. v3: K = bind(P), through this MCU's
// hardware key (SAES/DHUK on the U585), so what TROPIC01 sees - pin_1 - can't be
// checked against PIN guesses by anyone without this MCU: not a backdoored chip,
// not something on the SPI bus. v1/v2: K = P (PIN + salt only).
static int pin_key(int version, const uint8_t P[32], uint8_t K[32])
{
    if (version < 3) {
        memcpy(K, P, 32);
        return 0;
    }
    return hw_device_bind(P, K);
}

// The PIN proof for chip i (0-based), keyed with K = pin_key(P).
// Blob v3: pin_i = HMAC(K, "ironbond/se-pin/v3/<i+1>" || s_1 || ... || s_i).
// Blob v2, chained: pin_i = HMAC(P, "ironbond/se-pin/v2/<i+1>" || s_1 || ... || s_i),
// so only SE1 (TROPIC01) can ever tell whether a PIN guess is right: the others'
// proofs need the earlier chips' secrets. PIN-guess resistance is then TROPIC01's
// alone (no counter to glitch: a wrong guess destroys a Mac-and-Destroy slot),
// not the weakest chip's; docs/key-storage.md.
// Blob v1 (before 2026-10-15): pin_i = HMAC(P, "ironbond/se-pin/<i+1>"), unchained.
static void proof_for(int version, int i, const uint8_t P[32], const uint8_t secrets[SE_COUNT][32], uint8_t out[32])
{
    char label[32];
    int n = snprintf(label, sizeof(label),
                     version >= 3 ? "ironbond/se-pin/v3/%d" : version == 2 ? "ironbond/se-pin/v2/%d" : "ironbond/se-pin/%d",
                     i + 1);
    HMAC_SHA256_CTX h;
    hmac_sha256_Init(&h, P, 32);
    hmac_sha256_Update(&h, (const uint8_t *)label, (uint32_t)n);
    if (version >= 2)
        for (int j = 0; j < i; j++)
            hmac_sha256_Update(&h, secrets[j], 32);
    hmac_sha256_Final(&h, out);
    hw_zeroize(&h, sizeof(h));
}

// Each chip's reset key, from the recovery words' entropy (not the passphrase,
// which can change): R_i = HKDF(len || entropy, zero-padded to 32 bytes,
// "ironbond/se-reset/v1", "se<i+1>"). Never stored in the MCU; restoring the same
// words re-derives it. Fixed-size input, padded without branching: the word count
// comes from the decrypted seed, so the hash must not depend on it.
static void reset_key(int i, const ks_secret_t *s, uint8_t out[32])
{
    static const char salt[] = "ironbond/se-reset/v1";
    uint8_t ikm[1 + 32];
    char info[8];
    ikm[0] = s->entropy_len;
    for (uint32_t j = 0; j < 32; j++)
        ikm[1 + j] = s->entropy[j] & (uint8_t)(0u - ((j - (uint32_t)s->entropy_len) >> 31));  // j < len ? byte : 0
    int n = snprintf(info, sizeof(info), "se%d", i + 1);
    hkdf_sha256((const uint8_t *)salt, sizeof(salt) - 1, ikm, sizeof(ikm), (const uint8_t *)info, (size_t)n, out, 32);
    hw_zeroize(ikm, sizeof(ikm));
}

// k = HKDF(ikm = s1 || s2 || s3 || bind(P), salt, "ironbond/seed-key/v1")
static int derive_key(const uint8_t secrets[SE_COUNT][32], const uint8_t P[32], const uint8_t salt[16], uint8_t k[32])
{
    uint8_t ikm[SE_COUNT * 32 + 32];
    int rc = -1;
    for (int i = 0; i < SE_COUNT; i++)
        memcpy(ikm + 32 * i, secrets[i], 32);
    if (hw_device_bind(P, ikm + SE_COUNT * 32) == 0) {
        static const char info[] = "ironbond/seed-key/v1";
        hkdf_sha256(salt, 16, ikm, sizeof(ikm), (const uint8_t *)info, sizeof(info) - 1, k, 32);
        rc = 0;
    }
    hw_zeroize(ikm, sizeof(ikm));
    return rc;
}

static void pack(const ks_secret_t *s, uint8_t p[PAYLOAD_LEN])
{
    memset(p, 0, PAYLOAD_LEN);
    p[0] = s->entropy_len;
    memcpy(p + 1, s->entropy, 32);
    // Constant time: the passphrase's length is secret, so no length-dependent copy.
    uint32_t done = 0, pl = 0;
    for (int i = 0; i < 64; i++) {
        done |= ct_is_zero8((uint8_t)s->passphrase[i]);
        pl += 1 - done;
        p[34 + i] = (uint8_t)(s->passphrase[i] & (uint8_t)(0u - (1 - done)));  // zero from the terminator on
    }
    p[33] = (uint8_t)pl;
}

static int unpack(const uint8_t p[PAYLOAD_LEN], ks_secret_t *s)
{
    // Constant time: validity is checked without branching on the secret bytes,
    // and the passphrase is copied whole (pack zero-padded it), not by its length.
    uint32_t bad = (uint32_t)(p[0] < 16) | (uint32_t)(p[0] > 32) | (uint32_t)((p[0] & 3) != 0) | (uint32_t)(p[33] > 64);
    ct_declassify(&bad, sizeof(bad));  // only "corrupted or not" is revealed
    if (bad)
        return -1;
    memset(s, 0, sizeof(*s));
    s->entropy_len = p[0];
    memcpy(s->entropy, p + 1, 32);
    memcpy(s->passphrase, p + 34, 64);
    s->passphrase[64] = 0;
    return 0;
}

static int write_blob(int version, const uint8_t k[32], const uint8_t salt[16], const ks_secret_t *s)
{
    uint8_t blob[BLOB_LEN];
    _Alignas(4) uint8_t payload[PAYLOAD_LEN];
    _Alignas(4) uint8_t ct[PAYLOAD_LEN];
    _Alignas(4) uint8_t akey[32];
    _Alignas(4) uint8_t nonce[12];
    chacha20poly1305_ctx c;
    memcpy(blob, "IBKS", 4);
    blob[4] = (uint8_t)version, blob[5] = 0;  // reserved flags: never leak passphrase presence in plaintext header
    memcpy(blob + 6, salt, 16);
    hw_rng_fill(nonce, sizeof(nonce));  // fresh nonce for every write (4-byte aligned for rfc7539_init)
    memcpy(blob + 22, nonce, sizeof(nonce));
    memcpy(akey, k, sizeof(akey));
    pack(s, payload);
    rfc7539_init(&c, akey, nonce);
    rfc7539_auth(&c, blob, HDR_LEN);  // the header is authenticated too
    chacha20poly1305_encrypt(&c, payload, ct, PAYLOAD_LEN);
    rfc7539_finish(&c, HDR_LEN, PAYLOAD_LEN, blob + HDR_LEN + PAYLOAD_LEN);
    memcpy(blob + HDR_LEN, ct, PAYLOAD_LEN);
    int rc = hw_storage_write(BLOB_KEY, blob, sizeof(blob));
    hw_zeroize(ct, sizeof(ct));
    hw_zeroize(akey, sizeof(akey));
    hw_zeroize(nonce, sizeof(nonce));
    hw_zeroize(payload, sizeof(payload));
    hw_zeroize(&c, sizeof(c));
    return rc;
}

ks_rc_t keystore_setup(const char *pin, const ks_secret_t *s)
{
    static const uint8_t pend[1] = {1};
    uint8_t salt[16], P[32], K[32], proof[32], R[32], secrets[SE_COUNT][32], k[32];
    ks_rc_t rc = KS_ERROR;
    last_setup_err[0] = '\0';
    if (!keystore_pin_valid(pin) || !ks_secret_valid(s)) {
        set_setup_err("args", -1, -1);
        return KS_ERROR;
    }
    hw_rng_fill(salt, sizeof(salt));
    stretch(pin, salt, P);
    if (pin_key(KS_VERSION, P, K)) {
        set_setup_err("dhuk", -1, -1);
        goto out;
    }
    // Non-destructive preflight: verify every reset-key-bound chip accepts these
    // recovery words BEFORE mutating TROPIC01 or any other chip.
    for (int i = 0; i < SE_COUNT; i++) {
        reset_key(i, s, R);
        se_rc_t r = se_check_reset(i, R);
        if (r != SE_OK) {
            set_setup_err("pre", i, (int)r);
            rc = r == SE_BOUND ? KS_BOUND : KS_ERROR;
            goto out;
        }
    }
    // Commit a durable pending marker BEFORE mutating any SE so a power cut or
    // bus fault mid-provisioning cannot strand the user in a WRONG PIN -> wipe loop.
    if (hw_storage_write(PENDING_KEY, pend, sizeof(pend)) != 0) {
        set_setup_err("pend_w", -1, -1);
        goto out;
    }
    for (int i = 0; i < SE_COUNT; i++) {  // in order: each proof needs the earlier secrets
        proof_for(KS_VERSION, i, K, secrets, proof);
        reset_key(i, s, R);
        se_rc_t r = se_provision(i, proof, KS_ATTEMPTS, R, secrets[i]);
        if (r != SE_OK) {
            set_setup_err("prov", i, (int)r);
            rc = r == SE_BOUND ? KS_BOUND : KS_ERROR;
            goto out;
        }
    }
    if (derive_key(secrets, P, salt, k) != 0) {
        set_setup_err("kdf", -1, -1);
    } else if (write_blob(KS_VERSION, k, salt, s) != 0) {
        set_setup_err("blob_w", -1, -1);
    } else if (hw_storage_erase(PENDING_KEY) != 0) {
        set_setup_err("pend_e", -1, -1);
    } else {
        last_refill_failed = false;
        rc = KS_OK;
    }
out:
    hw_zeroize(P, sizeof(P));
    hw_zeroize(K, sizeof(K));
    hw_zeroize(proof, sizeof(proof));
    hw_zeroize(R, sizeof(R));
    hw_zeroize(secrets, sizeof(secrets));
    hw_zeroize(k, sizeof(k));
    return rc;
}

// After a successful unlock: refill any chip whose post-release counter is below
// KS_ATTEMPTS, using the attempts_left already returned by se_release() instead of
// opening a redundant authenticated session to every chip.
static bool refill(const ks_secret_t *s, const uint8_t post_left[SE_COUNT])
{
    uint8_t R[32];
    bool ok = true;
    for (int i = 0; i < SE_COUNT; i++) {
        if (post_left[i] >= KS_ATTEMPTS)
            continue;
        reset_key(i, s, R);
        if (se_refill(i, R) != SE_OK)
            ok = false;
    }
    hw_zeroize(R, sizeof(R));
    return ok;
}

int keystore_attempts_left(void)
{
    int min = KS_ATTEMPTS;
    for (int i = 0; i < SE_COUNT; i++) {
        uint8_t left;
        if (se_attempts_left(i, &left) != SE_OK)
            return -1;
        if (left < min)
            min = left;
    }
    return min;
}

int keystore_erase(void)
{
    // Delete the sealed blob FIRST: if flash erase fails, abort before wiping any SE
    // so the device is never stranded with wiped chips and a surviving blob.
    if (hw_storage_erase(BLOB_KEY) != 0)
        return -1;
    int rc = hw_storage_erase(PENDING_KEY) == 0 ? 0 : -1;
    for (int i = 0; i < SE_COUNT; i++)
        if (se_wipe(i) != SE_OK)
            rc = -1;
    last_refill_failed = false;
    return rc;
}

// Unlocks and returns the key (and salt) so callers can decrypt or re-encrypt.
// Kept non-inlined so its PIN/SE-secret stack frame is zeroized and released before decryption.
static __attribute__((noinline)) ks_rc_t open_key(const char *pin, uint8_t blob[BLOB_LEN], uint8_t k[32],
                                                  int *attempts_left, uint8_t post_left[SE_COUNT])
{
    uint8_t P[32], K[32], proof[32], secrets[SE_COUNT][32], pend[1];
    ks_rc_t rc = KS_ERROR;
    memset(secrets, 0, sizeof(secrets));
    memset(k, 0, 32);
    memset(post_left, 0, SE_COUNT);
    *attempts_left = -1;
    // Never touch any SE or spend an attempt if a prior setup was interrupted mid-way.
    int prc = hw_storage_read(PENDING_KEY, pend, sizeof(pend));
    if (prc >= 0)
        return KS_INTERRUPTED;
    if (prc == HW_STORAGE_ERROR)
        return KS_ERROR;
    int brc = hw_storage_read(BLOB_KEY, blob, BLOB_LEN);
    if (brc == HW_STORAGE_NOT_FOUND)
        return KS_NO_SEED;
    if (brc != BLOB_LEN || memcmp(blob, "IBKS", 4) || blob[4] < 1 || blob[4] > KS_VERSION)
        return KS_ERROR;
    if (!keystore_pin_valid(pin)) {
        *attempts_left = keystore_attempts_left();
        return KS_WRONG_PIN;  // malformed input never reaches a chip or costs an attempt
    }
    stretch(pin, blob + 6, P);
    if (pin_key(blob[4], P, K))
        goto out;
    // SE1 first; stop at the first refusal. Chained (v2), a wrong PIN can only
    // ever be refused by SE1: the later proofs need its secret.
    for (int i = 0; i < SE_COUNT; i++) {
        proof_for(blob[4], i, K, secrets, proof);
        se_rc_t r = se_release(i, proof, secrets[i], &post_left[i]);
        if ((r == SE_WRONG_PIN || r == SE_LOCKED) && i > 0 && blob[4] >= 2) {
            *attempts_left = keystore_attempts_left();
            rc = KS_ERROR;  // SE1 already accepted the PIN, so a later chip is out of step (or under attack); never wipe
            goto out;
        }
        if (r == SE_WRONG_PIN) {
            *attempts_left = keystore_attempts_left();
            rc = KS_WRONG_PIN;
            goto out;
        }
        if (r == SE_LOCKED) {
            *attempts_left = 0;
            rc = keystore_erase() == 0 ? KS_WIPED : KS_WIPE_FAILED;  // distinguish lockout wipe-incomplete from transient KS_ERROR
            goto out;
        }
        if (r != SE_OK) {
            *attempts_left = keystore_attempts_left();
            rc = KS_ERROR;  // bus, session or storage trouble: keep everything, try again later
            goto out;
        }
    }
    rc = derive_key(secrets, P, blob + 6, k) == 0 ? KS_OK : KS_ERROR;
out:
    hw_zeroize(P, sizeof(P));
    hw_zeroize(K, sizeof(K));
    hw_zeroize(proof, sizeof(proof));
    hw_zeroize(secrets, sizeof(secrets));
    return rc;
}

static __attribute__((noinline)) void ks_scrub_stack(void)
{
    // Overwrite residual stack frames (e.g. ChaCha20 partial-block tmp[64] in
    // hash-pinned trezor-crypto) so decrypted plaintext does not linger in SRAM3.
    uint8_t z[512];
    hw_zeroize(z, sizeof(z));
}

ks_rc_t keystore_unlock(const char *pin, ks_secret_t *out, int *attempts_left)
{
    uint8_t blob[BLOB_LEN], k[32], payload[PAYLOAD_LEN], tag[16], pend[1], post_left[SE_COUNT];
    chacha20poly1305_ctx c;
    volatile ks_rc_t rc = KS_ERROR;  // fail closed in stack memory so compiler cannot alias open_rc == KS_OK
    volatile int tag_ok1 = 0;
    volatile int tag_ok2 = 0;
    volatile int not_pend1 = 0;
    volatile int not_pend2 = 0;
    ks_unlock_auth = 0;
    ks_unlock_auth_inv = 0;
    memset(k, 0, sizeof(k));
    not_pend1 = hw_storage_read(PENDING_KEY, pend, sizeof(pend)) == HW_STORAGE_NOT_FOUND ? 1 : 0;
    ks_rc_t open_rc = open_key(pin, blob, k, attempts_left, post_left);
    if (open_rc != KS_OK || not_pend1 != 1) {
        rc = open_rc != KS_OK ? open_rc : KS_INTERRUPTED;
        goto out;
    }
    _Alignas(4) uint8_t akey[32];
    _Alignas(4) uint8_t nonce[12];
    _Alignas(4) uint8_t ct[PAYLOAD_LEN];
    _Alignas(4) uint8_t pt[PAYLOAD_LEN];
    memcpy(akey, k, sizeof(akey));
    memcpy(nonce, blob + 22, sizeof(nonce));
    memcpy(ct, blob + HDR_LEN, PAYLOAD_LEN);
    rfc7539_init(&c, akey, nonce);
    rfc7539_auth(&c, blob, HDR_LEN);
    chacha20poly1305_decrypt(&c, ct, pt, PAYLOAD_LEN);
    rfc7539_finish(&c, HDR_LEN, PAYLOAD_LEN, tag);
    ks_scrub_stack();
    memcpy(payload, pt, PAYLOAD_LEN);
    hw_zeroize(ct, sizeof(ct));
    hw_zeroize(pt, sizeof(pt));
    hw_zeroize(akey, sizeof(akey));
    hw_zeroize(nonce, sizeof(nonce));
    // Independent dual AEAD tag check + pending-marker re-check so a single skip,
    // 2-insn burst, or R0 glitch cannot wave a tampered blob or interrupted setup past auth.
    tag_ok1 = consteq(tag, blob + HDR_LEN + PAYLOAD_LEN, 16);
    tag_ok2 = consteq(tag, blob + HDR_LEN + PAYLOAD_LEN, 16);
    not_pend2 = hw_storage_read(PENDING_KEY, pend, sizeof(pend)) == HW_STORAGE_NOT_FOUND ? 1 : 0;
    ct_declassify((void *)&tag_ok1, sizeof(tag_ok1));  // success or failure is visible anyway
    ct_declassify((void *)&tag_ok2, sizeof(tag_ok2));
    if (not_pend1 != 1 || not_pend2 != 1) {
        hw_zeroize(out, sizeof(*out));
        rc = KS_INTERRUPTED;
    } else if (tag_ok1 != 1 || tag_ok2 != 1 || unpack(payload, out)) {
        hw_zeroize(out, sizeof(*out));
        *attempts_left = keystore_attempts_left();
        rc = KS_ERROR;  // corrupted blob, or a chip returned the wrong secret
    } else if (blob[4] < 2) {
        if (tag_ok1 == 1 && tag_ok2 == 1 && not_pend1 == 1 && not_pend2 == 1 &&
            keystore_setup(pin, out) == KS_OK && tag_ok1 == 1 && tag_ok2 == 1)
            rc = KS_OK;
        else
            hw_zeroize(out, sizeof(*out));  // migration failed: surface error instead of silently stranding the v1 blob
        *attempts_left = keystore_attempts_left();
    } else if (tag_ok1 == 1 && tag_ok2 == 1 && not_pend1 == 1 && not_pend2 == 1) {
        last_refill_failed = !refill(out, post_left);
        *attempts_left = last_refill_failed ? keystore_attempts_left() : KS_ATTEMPTS;
        if (tag_ok1 == 1 && tag_ok2 == 1 && not_pend1 == 1 && not_pend2 == 1)
            rc = KS_OK;
    }
out:
    hw_zeroize(k, sizeof(k));
    hw_zeroize(payload, sizeof(payload));
    hw_zeroize(&c, sizeof(c));
    ks_rc_t final_rc = rc;
    if (final_rc == KS_OK && (tag_ok1 != 1 || tag_ok2 != 1 || not_pend1 != 1 || not_pend2 != 1))
        final_rc = KS_ERROR;
    if (final_rc != KS_OK) {
        hw_zeroize(out, sizeof(*out));
    } else if (tag_ok1 == 1 && tag_ok2 == 1 && not_pend1 == 1 && not_pend2 == 1) {
        ks_unlock_auth = KS_AUTH_OK;
        ks_unlock_auth_inv = KS_AUTH_INV;
    }
    return final_rc;
}

ks_rc_t keystore_update(const char *pin, const ks_secret_t *s, int *attempts_left)
{
    if (!ks_secret_valid(s))
        return KS_ERROR;
    ks_secret_t cur;
    memset(&cur, 0, sizeof(cur));
    // Verify the current PIN AND authenticate the existing blob first.
    ks_rc_t rc = keystore_unlock(pin, &cur, attempts_left);
    if (rc == KS_OK) {
        // Ensure the update is for the same recovery words (constant-time, masked to entropy_len).
        uint32_t diff = (uint32_t)(cur.entropy_len ^ s->entropy_len);
        for (uint32_t i = 0; i < 32; i++) {
            uint8_t mask = (uint8_t)(0u - ((i - (uint32_t)cur.entropy_len) >> 31));
            diff |= (uint32_t)((cur.entropy[i] ^ s->entropy[i]) & mask);
        }
        ct_declassify(&diff, sizeof(diff));
        if (diff != 0) {
            rc = KS_BOUND;
        } else {
            // Re-provision with fresh SE secrets, salt, and wrapping key so any
            // superseded ciphertext (e.g. a forgotten remembered passphrase) left
            // in append-only flashstore becomes cryptographically unrecoverable.
            rc = keystore_setup(pin, s);
            if (rc == KS_OK)
                *attempts_left = keystore_attempts_left();
        }
    }
    hw_zeroize(&cur, sizeof(cur));
    return rc;
}

ks_rc_t keystore_factory_reset(const char *pin, int *attempts_left)
{
    ks_secret_t cur;
    memset(&cur, 0, sizeof(cur));
    ks_unlock_auth = 0;
    ks_unlock_auth_inv = 0;

    // Step 1: Authenticate current PIN and verify both the return code AND the
    // independent Hamming-distant dual auth latch from keystore_unlock() so a single
    // return-register fault (e.g. KS_WRONG_PIN 1 -> KS_OK 0) cannot reach flash erasure.
    ks_rc_t rc = keystore_unlock(pin, &cur, attempts_left);
    uint32_t a1 = ks_unlock_auth;
    uint32_t a2 = ks_unlock_auth_inv;
    ks_unlock_auth = 0;
    ks_unlock_auth_inv = 0;
    hw_zeroize(&cur, sizeof(cur));

    if (rc != KS_OK || a1 != KS_AUTH_OK || a2 != KS_AUTH_INV)
        return rc != KS_OK ? rc : KS_ERROR;
    if (a1 != KS_AUTH_OK || (a1 ^ a2) != 0xFFFFFFFFu)
        return KS_ERROR;

    // Step 2 (Flash-first fail-closed): Erase the sealed blob BEFORE wiping any SE so a
    // flash erase failure can never leave wiped chips with a surviving blob.
    if (hw_storage_erase(BLOB_KEY) != 0)
        return KS_ERROR;

    // Step 3: Erase pending marker and wipe all 3 SE secrets. Keep SE reset-key binding
    // and pairing keys intact so a subsequent SWD mass erase can NEVER lock the ATECC608B
    // (recovery always works via the 24 words).
    bool all_ok = (hw_storage_erase(PENDING_KEY) == 0);
    for (int i = 0; i < SE_COUNT; i++) {
        if (se_wipe(i) != SE_OK)
            all_ok = false;
    }
    last_refill_failed = false;
    return all_ok ? KS_OK : KS_PARTIAL_RESET;
}
