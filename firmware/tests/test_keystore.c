// Keystore + software SE model: PIN, counters, wipe, tamper. Also the RFC test
// vectors for the primitives it relies on (HKDF-SHA256, ChaCha20-Poly1305).
#include <stdio.h>
#include <string.h>

#include "chacha20poly1305/rfc7539.h"
#include "hkdf.h"
#include "hmac.h"
#include "pbkdf2.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "eth.h"
#include "keystore.h"
#include "policy.h"
#include "sha2.h"
#include "wallet.h"
#include "se.h"

static int failures, checks;
#define CHECK(c, ...)                                         \
    do {                                                      \
        checks++;                                             \
        if (!(c)) {                                           \
            failures++;                                       \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);       \
            printf(__VA_ARGS__);                              \
            printf("\n");                                     \
        }                                                     \
    } while (0)

// ---- fake hardware: RNG, flash records, device binding ----
static uint32_t x = 0x9e3779b9;
void hw_rng_fill(void *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13, x ^= x >> 17, x ^= x << 5;
        ((uint8_t *)buf)[i] = (uint8_t)x;
    }
}
bool hw_rng_is_hardware(void) { return false; }

static struct { char name[16]; uint8_t data[2048]; int len; } rec[16];
static int find(const char *n)
{
    for (int i = 0; i < 16; i++)
        if (rec[i].len >= 0 && rec[i].name[0] && !strcmp(rec[i].name, n))
            return i;
    return -1;
}
static int storage_fails;        // simulate a flash/bus fault: writes fail
static int storage_erase_fails;  // simulate a flash erase failure
static int storage_read_fails;   // simulate flashstore corruption / ECC error
int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    if (storage_read_fails)
        return HW_STORAGE_ERROR;
    int i = find(name);
    if (i < 0)
        return HW_STORAGE_NOT_FOUND;
    if ((size_t)rec[i].len > cap)
        return HW_STORAGE_ERROR;
    memcpy(buf, rec[i].data, rec[i].len);
    return rec[i].len;
}
int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
    if (storage_fails)
        return -1;
    int i = find(name);
    for (int j = 0; i < 0 && j < 16; j++)
        if (!rec[j].name[0])
            i = j;
    if (i < 0 || len > sizeof(rec[i].data))
        return -1;
    snprintf(rec[i].name, sizeof(rec[i].name), "%s", name);
    memcpy(rec[i].data, buf, len);
    rec[i].len = (int)len;
    return 0;
}
int hw_storage_erase(const char *name)
{
    if (storage_erase_fails)
        return -1;
    int i = find(name);
    if (i >= 0)
        rec[i].name[0] = 0;
    return 0;
}
int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    for (int i = 0; i < 32; i++)
        out[i] = in[i] ^ 0xA5;
    return 0;
}
bool hw_device_bind_is_hardware(void) { return false; }

static void unhex(const char *s, uint8_t *out)
{
    for (size_t i = 0; s[2 * i]; i++) {
        unsigned v;
        sscanf(s + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void test_primitives(void)
{
    // RFC 5869, test case 1
    uint8_t ikm[22], salt[13], info[10], okm[42], want[42];
    memset(ikm, 0x0b, sizeof(ikm));
    for (int i = 0; i < 13; i++)
        salt[i] = (uint8_t)i;
    for (int i = 0; i < 10; i++)
        info[i] = (uint8_t)(0xf0 + i);
    hkdf_sha256(salt, 13, ikm, 22, info, 10, okm, 42);
    unhex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", want);
    CHECK(!memcmp(okm, want, 42), "HKDF RFC 5869 case 1");

    // RFC 8439 section 2.8.2 AEAD example
    uint8_t key[32], nonce[12], aad[12], ct[114], tag[16];
    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
                     "sunscreen would be it.";
    for (int i = 0; i < 32; i++)
        key[i] = (uint8_t)(0x80 + i);
    unhex("070000004041424344454647", nonce);
    unhex("50515253c0c1c2c3c4c5c6c7", aad);
    chacha20poly1305_ctx c;
    rfc7539_init(&c, key, nonce);
    rfc7539_auth(&c, aad, 12);
    chacha20poly1305_encrypt(&c, (const uint8_t *)pt, ct, 114);
    rfc7539_finish(&c, 12, 114, tag);
    unhex("d31a8d34648e60db7b86afbc53ef7ec2", want);
    CHECK(!memcmp(ct, want, 16), "ChaCha20 ciphertext RFC 8439");
    unhex("1ae10b594f09e26a7e902ecbd0600691", want);
    CHECK(!memcmp(tag, want, 16), "Poly1305 tag RFC 8439");
}

static ks_secret_t sample(const char *pass)
{
    ks_secret_t s = {.entropy_len = 32};
    for (int i = 0; i < 32; i++)
        s.entropy[i] = (uint8_t)(i * 7 + 1);
    snprintf(s.passphrase, sizeof(s.passphrase), "%s", pass);
    return s;
}

static void test_keystore(void)
{
    ks_secret_t in = sample("TREZOR"), out;
    int left = -1;
    CHECK(!keystore_exists(), "empty at start");
    CHECK(keystore_setup("12345", &in) == KS_ERROR, "5-digit PIN accepted");
    CHECK(keystore_setup("12345a", &in) == KS_ERROR, "non-digit PIN accepted");
    CHECK(keystore_setup("246810", &in) == KS_OK, "setup");
    CHECK(keystore_exists() && keystore_attempts_left() == KS_ATTEMPTS, "stored, 10 attempts");

    CHECK(keystore_unlock("246810", &out, &left) == KS_OK && !memcmp(out.entropy, in.entropy, 32) &&
              !strcmp(out.passphrase, "TREZOR") && out.entropy_len == 32,
          "correct PIN opens the seed and remembered passphrase");

    CHECK(keystore_unlock("000000", &out, &left) == KS_WRONG_PIN && left == 9, "wrong PIN: 9 left (%d)", left);
    CHECK(keystore_unlock("abc", &out, &left) == KS_WRONG_PIN && keystore_attempts_left() == 9,
          "malformed PIN costs no attempt");
    for (int i = 0; i < 7; i++)
        keystore_unlock("000000", &out, &left);
    CHECK(left == 2, "after 8 wrong: 2 left (%d)", left);
    CHECK(keystore_unlock("246810", &out, &left) == KS_OK && keystore_attempts_left() == KS_ATTEMPTS,
          "correct PIN resets the counter");

    // Forget the remembered passphrase: keystore_update() must rotate salt + SE secrets
    // so superseded flashstore ciphertexts become cryptographically unrecoverable, and
    // must refuse mismatched seed entropy (KS_BOUND) or tampered blobs (KS_ERROR).
    uint8_t old_blob[256], new_blob[256];
    int old_n = hw_storage_read("seed", old_blob, sizeof(old_blob));
    ks_secret_t wrong_seed = sample("");
    wrong_seed.entropy[0] ^= 0xFF;
    CHECK(keystore_update("246810", &wrong_seed, &left) == KS_BOUND,
          "update refuses different seed entropy (KS_BOUND)");
    ks_secret_t forget = sample("");
    CHECK(keystore_update("246810", &forget, &left) == KS_OK, "update");
    int new_n = hw_storage_read("seed", new_blob, sizeof(new_blob));
    CHECK(old_n > 22 && new_n == old_n && memcmp(old_blob + 6, new_blob + 6, 16) != 0,
          "update rotates salt & SE secrets (retires old flashstore ciphertext)");
    CHECK(keystore_unlock("246810", &out, &left) == KS_OK && out.passphrase[0] == 0, "passphrase forgotten");

    // Tampering with the stored blob is detected by BOTH unlock and update.
    uint8_t blob[256];
    int n = hw_storage_read("seed", blob, sizeof(blob));
    blob[n - 20] ^= 1;
    hw_storage_write("seed", blob, (size_t)n);
    CHECK(keystore_unlock("246810", &out, &left) == KS_ERROR, "tampered blob rejected by unlock");
    CHECK(keystore_update("246810", &forget, &left) == KS_ERROR, "tampered blob rejected by update");
    blob[n - 20] ^= 1;
    hw_storage_write("seed", blob, (size_t)n);
    CHECK(keystore_unlock("246810", &out, &left) == KS_OK, "restored blob opens again");

    // A chip that errors (here: its counter can't be saved) is not a lockout: nothing is wiped.
    storage_fails = 1;
    CHECK(keystore_unlock("246810", &out, &left) == KS_ERROR && keystore_exists(), "SE error: unlock fails, nothing wiped");
    storage_fails = 0;
    CHECK(keystore_unlock("246810", &out, &left) == KS_OK, "and the right PIN works once the fault is gone");

    // Ten wrong PINs wipe everything.
    ks_rc_t rc = KS_OK;
    for (int i = 0; i < KS_ATTEMPTS; i++)
        rc = keystore_unlock("999999", &out, &left);
    CHECK(rc == KS_WIPED && left == 0, "10th wrong PIN wipes (rc %d, left %d)", rc, left);
    CHECK(!keystore_exists() && keystore_unlock("246810", &out, &left) == KS_NO_SEED, "nothing left after wipe");

    // An attacker going straight at one chip (skipping the MCU) hits that chip's
    // own counter, and the seed is lost even with the right PIN afterwards.
    CHECK(keystore_setup("13572468", &in) == KS_OK, "setup again");
    uint8_t wrong[32] = {0}, secret[32];
    uint8_t chip_left = 0;
    se_rc_t r = SE_OK;
    for (int i = 0; i < KS_ATTEMPTS; i++)
        r = se_release(1, wrong, secret, &chip_left);
    CHECK(r == SE_LOCKED && chip_left == 0, "direct attack locks SE2");
    CHECK(keystore_attempts_left() == 0, "attempts shown as 0 after the chip attack");
    CHECK(keystore_unlock("13572468", &out, &left) == KS_ERROR && keystore_exists(),
          "right PIN fails closed (KS_ERROR, no wipe) when a non-SE1 chip is locked");
}

// The keystore's PIN stretch, written out here so a test can act as an attacker.
static void stretch(const char *pin, const uint8_t salt[16], uint8_t P[32])
{
    uint8_t s[32];
    memcpy(s, "ironbond/pin/v1.................", 16);
    memcpy(s + 16, salt, 16);
    pbkdf2_hmac_sha256((const uint8_t *)pin, (uint32_t)strlen(pin), s, 32, 10000, P, 32);
}

static uint8_t chip_left(int i)
{
    uint8_t l = 0xff;
    se_attempts_left(i, &l);
    return l;
}

// Chained PIN proofs and reset keys from the recovery words (docs/key-storage.md).
static void test_chained(void)
{
    ks_secret_t in = sample(""), out, other = sample("");
    other.entropy[0] ^= 1;  // different recovery words
    int left;
    keystore_erase();
    for (int i = 0; i < SE_COUNT; i++)  // fresh chips: no reset key yet
        hw_storage_erase(i == 0 ? "se1" : i == 1 ? "se2" : "se3");
    CHECK(se_bind_state() == SE_BIND_FRESH, "fresh chips report SE_BIND_FRESH");
    storage_read_fails = 1;
    CHECK(se_bind_state() == SE_BIND_UNKNOWN, "storage read error fails closed (SE_BIND_UNKNOWN)");
    storage_read_fails = 0;
    CHECK(keystore_setup("2468024680", &in) == KS_OK, "setup (chained)");
    CHECK(se_bind_state() == SE_BIND_BOUND, "bound chips report SE_BIND_BOUND");
    uint8_t blob[256];
    hw_storage_read("seed", blob, sizeof(blob));
    CHECK(blob[4] == 3, "blob version 3 (chained proofs, keyed through the MCU's device key)");

    CHECK(keystore_unlock("1111111111", &out, &left) == KS_WRONG_PIN && chip_left(0) == 9 && chip_left(1) == 10 &&
              chip_left(2) == 10,
          "a wrong PIN costs an attempt on TROPIC01 only (left %u/%u/%u)", chip_left(0), chip_left(1), chip_left(2));
    CHECK(keystore_unlock("2468024680", &out, &left) == KS_OK && chip_left(0) == 10 && chip_left(1) == 10 && chip_left(2) == 10,
          "right PIN: all three full again, incl. the ATECC608 refilled with the reset key (left %u/%u/%u)", chip_left(0),
          chip_left(1), chip_left(2));

    // An attacker who skips TROPIC01 can't test PIN guesses on SE2: even the right
    // PIN gives the wrong proof without s1.
    uint8_t P[32], K[32], proof[32], secret[32], l;
    stretch("2468024680", blob + 6, P);
    hw_device_bind(P, K);
    hmac_sha256(K, 32, (const uint8_t *)"ironbond/se-pin/v3/2", 20, proof);
    CHECK(se_release(1, proof, secret, &l) == SE_WRONG_PIN, "SE2 refuses the right PIN without TROPIC01's secret");
    // TROPIC01's input needs the MCU's device key: the PIN and salt alone don't make it.
    hmac_sha256(P, 32, (const uint8_t *)"ironbond/se-pin/v3/1", 20, proof);
    CHECK(se_release(0, proof, secret, &l) == SE_WRONG_PIN, "SE1 refuses the right PIN without the MCU's device key");
    hmac_sha256(K, 32, (const uint8_t *)"ironbond/se-pin/v3/1", 20, proof);
    CHECK(se_release(0, proof, secret, &l) == SE_OK, "...and accepts it through the device key");
    hmac_sha256(P, 32, (const uint8_t *)"ironbond/se-pin/2", 17, proof);
    CHECK(se_release(1, proof, secret, &l) == SE_WRONG_PIN, "...and the old unchained proof");
    CHECK(keystore_unlock("2468024680", &out, &left) == KS_OK, "still opens (SE2 refilled itself)");

    // Refused different-seed setup while active must NOT clobber SE1 (TROPIC01):
    // original PIN must still unlock the existing seed.
    CHECK(keystore_setup("1357913579", &other) == KS_BOUND,
          "different-seed setup while active returns KS_BOUND");
    CHECK(keystore_unlock("2468024680", &out, &left) == KS_OK && !memcmp(out.entropy, in.entropy, 32),
          "after KS_BOUND refusal, original PIN still unlocks existing seed");

    // If SE3 (ATECC608) is locked out while SE1 (TROPIC01) still accepts the right PIN,
    // unlock must return KS_ERROR and NEVER wipe the vault or SE1.
    uint8_t saved_se3[128];
    int saved_se3_len = hw_storage_read("se3", saved_se3, sizeof(saved_se3));
    CHECK(saved_se3_len > 0 && se_wipe(2) == SE_OK, "prepared SE3 locked state for non-wipe check");
    CHECK(keystore_unlock("2468024680", &out, &left) == KS_ERROR && keystore_exists() && chip_left(0) == 10,
          "SE3 SE_LOCKED after SE1 accepts right PIN returns KS_ERROR without wiping vault");
    CHECK(hw_storage_write("se3", saved_se3, (size_t)saved_se3_len) == 0 &&
              keystore_unlock("2468024680", &out, &left) == KS_OK && !memcmp(out.entropy, in.entropy, 32),
          "restored SE3 opens cleanly because vault was preserved");

    // Forgotten PIN: 10 wrong ones wipe everything...
    ks_rc_t rc = KS_OK;
    for (int i = 0; i < KS_ATTEMPTS; i++)
        rc = keystore_unlock("1111111111", &out, &left);
    CHECK(rc == KS_WIPED && !keystore_exists(), "forgotten PIN: wiped after 10");
    // ...other words can't take the chips over (they keep the old words' reset key)...
    CHECK(keystore_setup("1357913579", &other) == KS_BOUND, "restoring other words: refused (chips bound to the old words)");
    // ...but the same words set everything up again: nothing bricked.
    CHECK(keystore_setup("1357913579", &in) == KS_OK, "restoring the same words: chips set up again with a new PIN");
    CHECK(keystore_unlock("1357913579", &out, &left) == KS_OK && !memcmp(out.entropy, in.entropy, 32), "new PIN opens the seed");
    // Same for an explicit wipe (destroys secrets, keeps the binding).
    keystore_erase();
    CHECK(se_bind_state() == SE_BIND_BOUND, "after erase: chips remain bound (SE_BIND_BOUND)");
    CHECK(keystore_setup("1357913579", &other) == KS_BOUND && keystore_setup("1357913579", &in) == KS_OK,
          "after erase: other words refused, same words fine");

    // Round 7 vault hardening checks:
    // 1. Invalid entropy_len (not multiple of 4) and bad passphrase rejected by setup & update.
    ks_secret_t bad_len = in;
    bad_len.entropy_len = 17;
    CHECK(keystore_setup("1357913579", &bad_len) == KS_ERROR, "entropy_len=17 refused by setup");
    CHECK(keystore_update("1357913579", &bad_len, &left) == KS_ERROR, "entropy_len=17 refused by update");
    ks_secret_t bad_pass = in;
    bad_pass.passphrase[0] = 0x01;
    bad_pass.passphrase[1] = 0;
    CHECK(keystore_setup("1357913579", &bad_pass) == KS_ERROR, "non-printable passphrase refused by setup");
    CHECK(keystore_update("1357913579", &bad_pass, &left) == KS_ERROR, "non-printable passphrase refused by update");

    // 2. Interrupted setup ("ks_pend" marker survives power cut) returns KS_INTERRUPTED
    //    WITHOUT touching any SE or spending any PIN attempts.
    uint8_t pend = 1;
    CHECK(hw_storage_write("ks_pend", &pend, 1) == 0 && keystore_setup_interrupted(),
          "simulated interrupted setup sets ks_pend");
    uint8_t se1_before = chip_left(0);
    CHECK(keystore_unlock("1357913579", &out, &left) == KS_INTERRUPTED && chip_left(0) == se1_before,
          "interrupted setup returns KS_INTERRUPTED with zero attempts spent");
    CHECK(keystore_unlock("0000000000", &out, &left) == KS_INTERRUPTED && chip_left(0) == se1_before,
          "interrupted setup never spends attempts even on wrong PIN");
    // Recovery: re-running keystore_setup with the same words clears ks_pend cleanly.
    CHECK(keystore_setup("1357913579", &in) == KS_OK && !keystore_setup_interrupted() &&
              keystore_unlock("1357913579", &out, &left) == KS_OK,
          "fresh setup after interruption clears ks_pend and restores unlock");

    // 3. Failed flash erase in keystore_erase() aborts BEFORE wiping any SE.
    storage_erase_fails = 1;
    CHECK(keystore_erase() == -1 && keystore_exists(), "failed blob erase aborts keystore_erase");
    storage_erase_fails = 0;
    CHECK(keystore_unlock("1357913579", &out, &left) == KS_OK && !memcmp(out.entropy, in.entropy, 32),
          "SEs were NOT wiped when blob erase failed");

    // 4. Storage read error is surfaced distinctly by keystore_storage_error() and
    //    keystore_attempts_left() returns -1 (not 0) on SE read error.
    storage_read_fails = 1;
    CHECK(keystore_storage_error() && keystore_attempts_left() == -1,
          "storage/SE read fault reports keystore_storage_error() and attempts == -1");
    storage_read_fails = 0;
    CHECK(!keystore_storage_error() && keystore_attempts_left() == KS_ATTEMPTS,
          "storage/SE read returns to normal once fault clears");

    // 5. Round 10: incomplete lockout wipe returns KS_WIPE_FAILED (never generic KS_ERROR)
    //    with attempts_left == 0 so callers always scrub RAM on lockout.
    for (int i = 0; i < KS_ATTEMPTS - 1; i++)
        (void)keystore_unlock("0000000000", &out, &left);
    storage_erase_fails = 1;
    CHECK(keystore_unlock("0000000000", &out, &left) == KS_WIPE_FAILED && left == 0,
          "10th wrong PIN with erase failure returns KS_WIPE_FAILED and left == 0");
    storage_erase_fails = 0;
    CHECK(keystore_erase() == 0 && keystore_setup("1357913579", &in) == KS_OK,
          "recovery after KS_WIPE_FAILED succeeds with original words");
}

// A seed stored before 2026-10-15 (blob v1, unchained proofs, v1 chip records)
// still opens, and is moved to the chained scheme on that unlock.
static void test_migration(void)
{
    ks_secret_t in = sample("kept"), out;
    const char *pin = "86420864";
    uint8_t salt[16], P[32], secrets[3][32], ikm[3 * 32 + 32], k[32];
    keystore_erase();
    for (int i = 0; i < 3; i++)
        hw_storage_erase(i == 0 ? "se1" : i == 1 ? "se2" : "se3");
    hw_rng_fill(salt, 16);
    stretch(pin, salt, P);
    for (int i = 0; i < 3; i++) {  // v1 records: magic, version 1, max, left, pad, proof, secret (72 bytes)
        uint8_t r[72] = {'C', 'S', 'S', 'E', 1, KS_ATTEMPTS, KS_ATTEMPTS, 0};
        char label[24];
        int n = snprintf(label, sizeof(label), "ironbond/se-pin/%d", i + 1);
        hmac_sha256(P, 32, (const uint8_t *)label, (uint32_t)n, r + 8);
        hw_rng_fill(secrets[i], 32);
        memcpy(r + 40, secrets[i], 32);
        hw_storage_write(i == 0 ? "se1" : i == 1 ? "se2" : "se3", r, sizeof(r));
        memcpy(ikm + 32 * i, secrets[i], 32);
    }
    hw_device_bind(P, ikm + 96);
    hkdf_sha256(salt, 16, ikm, sizeof(ikm), (const uint8_t *)"ironbond/seed-key/v1", 20, k, 32);
    uint8_t blob[34 + 98 + 16] = {'I', 'B', 'K', 'S', 1, 1}, payload[98] = {32};
    memcpy(blob + 6, salt, 16);
    hw_rng_fill(blob + 22, 12);
    memcpy(payload + 1, in.entropy, 32);
    payload[33] = 4;
    memcpy(payload + 34, "kept", 4);
    chacha20poly1305_ctx c;
    rfc7539_init(&c, k, blob + 22);
    rfc7539_auth(&c, blob, 34);
    chacha20poly1305_encrypt(&c, payload, blob + 34, 98);
    rfc7539_finish(&c, 34, 98, blob + 34 + 98);
    hw_storage_write("seed", blob, sizeof(blob));

    int left;
    CHECK(keystore_unlock(pin, &out, &left) == KS_OK && !memcmp(out.entropy, in.entropy, 32) && !strcmp(out.passphrase, "kept"),
          "v1 seed opens with its PIN");
    uint8_t now[256];
    hw_storage_read("seed", now, sizeof(now));
    CHECK(now[4] == 3, "...and was moved to blob v3 (chained, device-keyed)");
    CHECK(keystore_unlock(pin, &out, &left) == KS_OK && !memcmp(out.entropy, in.entropy, 32), "opens again after the move");
    CHECK(keystore_unlock("11111111", &out, &left) == KS_WRONG_PIN && chip_left(1) == 10 && chip_left(2) == 10,
          "after the move a wrong PIN only reaches TROPIC01");
}

// A seed stored as blob v2 (chained proofs keyed with P, before 2026-10-17) keeps
// opening as v2: it isn't re-provisioned at unlock.
static void test_v2(void)
{
    ks_secret_t in = sample("v2"), out;
    const char *pin = "97531975";
    uint8_t salt[16], P[32], secrets[3][32], ikm[3 * 32 + 32], k[32];
    keystore_erase();
    for (int i = 0; i < 3; i++)
        hw_storage_erase(i == 0 ? "se1" : i == 1 ? "se2" : "se3");
    hw_rng_fill(salt, 16);
    stretch(pin, salt, P);
    for (int i = 0; i < 3; i++) {
        uint8_t proof[32], R[32], rk_ikm[33] = {in.entropy_len};
        char label[32], info[8];
        int n = snprintf(label, sizeof(label), "ironbond/se-pin/v2/%d", i + 1);
        HMAC_SHA256_CTX h;
        hmac_sha256_Init(&h, P, 32);
        hmac_sha256_Update(&h, (const uint8_t *)label, (uint32_t)n);
        for (int j = 0; j < i; j++)
            hmac_sha256_Update(&h, secrets[j], 32);
        hmac_sha256_Final(&h, proof);
        memcpy(rk_ikm + 1, in.entropy, in.entropy_len);
        n = snprintf(info, sizeof(info), "se%d", i + 1);
        hkdf_sha256((const uint8_t *)"ironbond/se-reset/v1", 20, rk_ikm, sizeof(rk_ikm), (const uint8_t *)info, (size_t)n, R, 32);
        se_provision(i, proof, KS_ATTEMPTS, R, secrets[i]);
        memcpy(ikm + 32 * i, secrets[i], 32);
    }
    hw_device_bind(P, ikm + 96);
    hkdf_sha256(salt, 16, ikm, sizeof(ikm), (const uint8_t *)"ironbond/seed-key/v1", 20, k, 32);
    uint8_t blob[34 + 98 + 16] = {'I', 'B', 'K', 'S', 2, 1}, payload[98] = {32};
    memcpy(blob + 6, salt, 16);
    hw_rng_fill(blob + 22, 12);
    memcpy(payload + 1, in.entropy, 32);
    payload[33] = 2;
    memcpy(payload + 34, "v2", 2);
    chacha20poly1305_ctx c;
    rfc7539_init(&c, k, blob + 22);
    rfc7539_auth(&c, blob, 34);
    chacha20poly1305_encrypt(&c, payload, blob + 34, 98);
    rfc7539_finish(&c, 34, 98, blob + 34 + 98);
    hw_storage_write("seed", blob, sizeof(blob));

    int left;
    uint8_t now[256];
    CHECK(keystore_unlock(pin, &out, &left) == KS_OK && !memcmp(out.entropy, in.entropy, 32) && !strcmp(out.passphrase, "v2"),
          "v2 seed opens with its PIN");
    hw_storage_read("seed", now, sizeof(now));
    CHECK(now[4] == 2 && keystore_unlock(pin, &out, &left) == KS_OK, "...stays v2 and opens again");
    CHECK(keystore_unlock("11111111", &out, &left) == KS_WRONG_PIN && keystore_unlock(pin, &out, &left) == KS_OK,
          "v2: wrong PIN refused, right one still works");
}

static void addr(const char *s, uint8_t out[20])
{
    eth_parse_address(s, out);
}

static void test_policy(void)
{
    intent_t in;
    const char *why;
    uint8_t friend[20], poison[20], other[20], agent[20], similar[20];
    int uses;
    wallet_use_test_seed();
    addr("0x7a16ff8270133f063aab6c9977183d9e72835428", friend);
    addr("0x7a1600000000000000000000000000000000b428", poison);  // same first 3 / last 3 hex
    addr("0xd8da6bf26964af9d7eed9e03e53415d37aa96045", other);
    addr("0x1111111111111111111111111111111111111111", agent);

    intent_init(&in, "ETHEREUM", 0, "Send");
    in.has_recipient = 1, memcpy(in.recipient, friend, 20);
    CHECK(policy_apply(&in, &why) == 0 && in.risk == RISK_WARN, "first send is WARN");
    policy_record(&in);

    intent_init(&in, "ETHEREUM", 0, "Send");
    in.has_recipient = 1, memcpy(in.recipient, friend, 20);
    CHECK(policy_apply(&in, &why) == 0 && in.risk == RISK_NONE, "known recipient: no warning");
    CHECK(policy_recipient(friend, &uses, similar) == RECIPIENT_KNOWN && uses == 1, "known, 1 use (%d)", uses);

    intent_init(&in, "ETHEREUM", 0, "Send");
    in.has_recipient = 1, memcpy(in.recipient, poison, 20);
    CHECK(policy_apply(&in, &why) == 0 && in.risk == RISK_DANGER && strstr(in.warning, "LOOKS LIKE"),
          "lookalike is DANGER");
    CHECK(policy_recipient(other, &uses, similar) == RECIPIENT_NEW, "unrelated address is NEW");

    intent_init(&in, "HYPERLIQUID", 0, "Approve agent");
    in.has_agent = 1, memcpy(in.agent, agent, 20);
    CHECK(policy_apply(&in, &why) == 0, "first agent approval allowed");
    policy_record(&in);
    CHECK(policy_apply(&in, &why) != 0 && why, "re-approving the same agent refused");
    // 100 more agents push the first out of the 64-entry list; it must stay refused.
    for (int k = 0; k < 100; k++) {
        intent_t more = in;
        uint8_t h[32];
        sha256_Raw((const uint8_t *)&k, sizeof(k), h);  // agent addresses look like hashes
        memcpy(more.agent, h, 20);
        policy_record(&more);
    }
    CHECK(policy_apply(&in, &why) != 0, "an agent dropped from the full list is still refused");
    int fresh_ok = 0;
    for (int k = 1000; k < 1100; k++) {
        intent_t more = in;
        uint8_t h[32];
        sha256_Raw((const uint8_t *)&k, sizeof(k), h);
        memcpy(more.agent, h, 20);
        fresh_ok += policy_apply(&more, &why) == 0;
    }
    CHECK(fresh_ok >= 98, "fresh agents still allowed (%d/100; false positives are rare)", fresh_ok);

    // A different wallet (passphrase) has its own in-RAM session lists and writes ZERO flashstore records
    // (preserving plausible deniability of hidden 25th-word wallets).
    wallet_set_passphrase("TREZOR");
    uint32_t pass_fp = 0;
    wallet_fingerprint(&pass_fp);
    CHECK(policy_recipient(friend, &uses, similar) == RECIPIENT_NEW, "lists are per wallet");
    intent_t pass_in;
    intent_init(&pass_in, "T", 0, "Send");
    memcpy(pass_in.recipient, friend, 20);
    pass_in.has_recipient = true;
    CHECK(policy_record(&pass_in) == 0 && policy_recipient(friend, &uses, similar) == RECIPIENT_KNOWN,
          "passphrase wallet records recipients in RAM for the active session");
    char pass_name[16];
    uint8_t dummy[16];
    snprintf(pass_name, sizeof(pass_name), "kn%08lx", (unsigned long)pass_fp);
    CHECK(hw_storage_read(pass_name, dummy, sizeof(dummy)) == HW_STORAGE_NOT_FOUND,
          "passphrase wallet writes ZERO policy record to flash (deniability)");
    wallet_set_passphrase("");
    CHECK(policy_recipient(friend, &uses, similar) == RECIPIENT_KNOWN, "back to the base wallet's list");

    // Base wallet policy book is AEAD-encrypted on flash (never plaintext recipient addresses),
    // and tampering fails closed (never degrades to ordinary first-use warning).
    char name[16];
    uint32_t fp;
    wallet_fingerprint(&fp);
    snprintf(name, sizeof(name), "kn%08lx", (unsigned long)fp);
    uint8_t buf[2048];
    int n = hw_storage_read(name, buf, sizeof(buf));
    bool found_plain = false;
    for (int i = 0; i + 20 <= n; i++)
        if (memcmp(buf + i, friend, 20) == 0)
            found_plain = true;
    CHECK(n > 0 && !found_plain, "base policy book on flash is AEAD-encrypted (recipient address not in plaintext)");
    buf[8] ^= 1;  // flip a bit of the nonce/ciphertext
    hw_storage_write(name, buf, (size_t)n);
    CHECK(policy_recipient(friend, &uses, similar) == RECIPIENT_ERROR, "tampered recipient list fails closed");
    intent_init(&in, "T", 0, "Send");
    memcpy(in.recipient, friend, 20);
    in.has_recipient = true;
    CHECK(policy_apply(&in, &why) != 0 && why, "policy_apply refuses when recipient history is corrupted");

    // Legacy unauthenticated plaintext v2 CSAB books MUST fail closed on base wallet
    // (never silently trusted or promoted to AEAD); passphrase wallet still scrubs any leftover.
    typedef struct {
        uint8_t magic[4];
        uint8_t version, kind, count, pad;
        struct { uint8_t addr[20]; uint16_t uses; } e[64];
        uint8_t bloom[512];
    } legacy_book_t;
    static legacy_book_t v2;
    memset(&v2, 0, sizeof(v2));
    memcpy(v2.magic, "CSAB", 4);
    v2.version = 2;
    v2.kind = 1;
    v2.count = 1;
    memcpy(v2.e[0].addr, friend, 20);
    v2.e[0].uses = 3;
    hw_storage_write(name, (const uint8_t *)&v2, sizeof(v2));
    CHECK(policy_recipient(friend, &uses, similar) == RECIPIENT_ERROR,
          "unauthenticated plaintext v2 policy book fails closed on base wallet");

    wallet_set_passphrase("TREZOR");
    policy_clear_ram();
    hw_storage_write(pass_name, (const uint8_t *)&v2, sizeof(v2));
    CHECK(policy_recipient(friend, &uses, similar) == RECIPIENT_NEW,
          "passphrase wallet ignores legacy plaintext v2 book");
    CHECK(hw_storage_read(pass_name, buf, sizeof(buf)) == (int)sizeof(v2),
          "passphrase wallet performs ZERO flash writes/erases (plausible deniability)");
    hw_storage_erase(pass_name);
    wallet_set_passphrase("");
}

static void test_factory_reset(void)
{
    memset(rec, 0, sizeof(rec));
    ks_secret_t s1, s2, out;
    memset(&s1, 0, sizeof(s1));
    memset(&s2, 0, sizeof(s2));
    s1.entropy_len = 16;
    s2.entropy_len = 16;
    for (int i = 0; i < 16; i++) {
        s1.entropy[i] = (uint8_t)(0x10 + i);
        s2.entropy[i] = (uint8_t)(0x90 + i);
    }
    CHECK(keystore_setup("123456", &s1) == KS_OK, "factory reset setup Seed 1");
    CHECK(se_bind_state() == SE_BIND_BOUND, "chips bound after setup Seed 1");
    CHECK(keystore_setup("654321", &s2) == KS_BOUND, "other seed refused before factory reset");

    // Wrong PIN must NOT reset or unbind.
    int left = -1;
    CHECK(keystore_factory_reset("000000", &left) == KS_WRONG_PIN && left == 9,
          "factory reset with wrong PIN refused (9 attempts left)");
    CHECK(keystore_exists() && se_bind_state() == SE_BIND_BOUND,
          "wrong-PIN factory reset leaves blob and SE binding intact");

    // Correct PIN erases blob and wipes SE secrets while keeping SWD-safe binding to Seed 1.
    CHECK(keystore_factory_reset("123456", &left) == KS_OK, "factory reset with correct PIN succeeds");
    CHECK(!keystore_exists(), "factory reset erases sealed blob");
    CHECK(se_bind_state() == SE_BIND_BOUND, "factory reset keeps SWD-safe SE binding intact");
    CHECK(keystore_setup("654321", &s2) == KS_BOUND, "different seed still refused until atomic rebind");
    CHECK(keystore_setup("654321", &s1) == KS_OK, "original 24 words re-provision cleanly after erase");
    CHECK(keystore_unlock("654321", &out, &left) == KS_OK && !memcmp(out.entropy, s1.entropy, 16),
          "Seed 1 unlocks cleanly with new PIN");

    // policy_erase_fingerprint clears base wallet policy books even when a passphrase session is active!
    wallet_set_entropy(s1.entropy, s1.entropy_len, "");
    uint32_t base_fp = 0;
    CHECK(wallet_fingerprint(&base_fp) == 0, "base wallet fingerprint");
    uint8_t friend[20] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    intent_t in;
    memset(&in, 0, sizeof(in));
    in.has_recipient = 1;
    memcpy(in.recipient, friend, 20);
    CHECK(policy_record(&in) == 0, "recorded base wallet recipient");
    int uses = 0;
    uint8_t sim[20];
    CHECK(policy_recipient(friend, &uses, sim) == RECIPIENT_KNOWN, "recipient known before erase");
    wallet_set_passphrase("hidden-25th");
    CHECK(policy_erase_fingerprint(base_fp) == 0, "policy_erase_fingerprint succeeds from passphrase session");
    wallet_set_passphrase("");
    CHECK(policy_recipient(friend, &uses, sim) == RECIPIENT_NEW, "base wallet book was scrubbed even from passphrase session");
}

int main(void)
{
    test_primitives();
    test_keystore();
    test_chained();
    test_migration();
    test_v2();
    test_policy();
    test_factory_reset();
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
