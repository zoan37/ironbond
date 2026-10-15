// Keystore + software SE model: PIN, counters, wipe, tamper. Also the RFC test
// vectors for the primitives it relies on (HKDF-SHA256, ChaCha20-Poly1305).
#include <stdio.h>
#include <string.h>

#include "chacha20poly1305/rfc7539.h"
#include "hkdf.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "eth.h"
#include "keystore.h"
#include "policy.h"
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
int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    int i = find(name);
    if (i < 0 || (size_t)rec[i].len > cap)
        return -1;
    memcpy(buf, rec[i].data, rec[i].len);
    return rec[i].len;
}
int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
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

    // Forget the remembered passphrase (re-encrypt, same secrets).
    ks_secret_t forget = sample("");
    CHECK(keystore_update("246810", &forget, &left) == KS_OK, "update");
    CHECK(keystore_unlock("246810", &out, &left) == KS_OK && out.passphrase[0] == 0, "passphrase forgotten");

    // Tampering with the stored blob is detected.
    uint8_t blob[256];
    int n = hw_storage_read("seed", blob, sizeof(blob));
    blob[n - 20] ^= 1;
    hw_storage_write("seed", blob, (size_t)n);
    CHECK(keystore_unlock("246810", &out, &left) == KS_ERROR, "tampered blob accepted");
    blob[n - 20] ^= 1;
    hw_storage_write("seed", blob, (size_t)n);
    CHECK(keystore_unlock("246810", &out, &left) == KS_OK, "restored blob opens again");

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
    CHECK(keystore_unlock("13572468", &out, &left) == KS_WIPED, "right PIN can't open after a chip is destroyed");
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

    // A different wallet (passphrase) has its own lists.
    wallet_set_passphrase("TREZOR");
    CHECK(policy_recipient(friend, &uses, similar) == RECIPIENT_NEW, "lists are per wallet");
    wallet_set_passphrase("");
    CHECK(policy_recipient(friend, &uses, similar) == RECIPIENT_KNOWN, "back to the base wallet's list");

    // Tampering with the stored list removes trust instead of adding it.
    char name[16];
    uint32_t fp;
    wallet_fingerprint(&fp);
    snprintf(name, sizeof(name), "kn%08lx", (unsigned long)fp);
    uint8_t buf[2048];
    int n = hw_storage_read(name, buf, sizeof(buf));
    buf[8] ^= 1;  // flip a bit of the first stored address
    hw_storage_write(name, buf, (size_t)n);
    CHECK(policy_recipient(friend, &uses, similar) == RECIPIENT_NEW, "tampered list treated as empty");
}

int main(void)
{
    test_primitives();
    test_keystore();
    test_policy();
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
