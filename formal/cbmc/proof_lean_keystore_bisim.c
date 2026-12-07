// CBMC Single-Step Bisimulation Proof: firmware/wallet/keystore.c <-> Lean 4 vaultUnlock & vaultErase
//
// Proves directly on the real shipping keystore_unlock() & keystore_erase() over ALL symbolic
// VaultState = (ksPend, blobExists, se1Attempts ∈ 0..10, seWiped) and symbolic (pinCorrect, flashEraseOk):
//   1. Exact return-code equivalence: keystore_unlock() == lean_spec_vault_unlock_rc(...)
//   2. Exact next-state equivalence: next (se1Attempts, seWiped, blobExists) == Lean vaultUnlock(...)
//   3. Interrupted-setup safety: ksPend == true => ZERO se_release() bus calls!
//   4. Final-attempt wipe: wrong PIN at se1Attempts == 1 ALWAYS wipes blob + all 3 SEs -> KS_WIPED.
//   5. Flash-first erase safety: keystore_erase() matches Lean vaultErase(...), and when flash
//      erase fails (!flashEraseOk), ZERO se_wipe() calls occur (never strands the device!).
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "chacha20poly1305/rfc7539.h"
#include "consteq.h"
#include "ct.h"
#include "hkdf.h"
#include "hmac.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/zeroize.h"
#include "keystore.h"
#include "lean_spec_gen.h"
#include "pbkdf2.h"
#include "se.h"

bool nondet_bool(void);
uint8_t nondet_u8(void);

// ---- Fast deterministic stubs for crypto & hardware primitives ----
int cbmc_snprintf(char *buf, size_t cap, const char *fmt, ...)
{
    (void)fmt;
    if (cap == 0)
        return 0;
    buf[0] = 'x';
    if (cap > 1)
        buf[1] = 0;
    return 1;
}

void hw_zeroize(void *p, size_t n) { memset(p, 0, n); }
void hw_rng_fill(void *buf, size_t len) { memset(buf, 0x33, len); }
int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    memcpy(out, in, 32);
    return 0;
}

void pbkdf2_hmac_sha256(const uint8_t *pass, size_t passlen, const uint8_t *salt, size_t saltlen,
                        uint32_t iterations, uint8_t *key, size_t keylen)
{
    (void)salt; (void)saltlen; (void)iterations;
    memset(key, 0, keylen);
    if (passlen > 0 && keylen > 0)
        key[0] = pass[0];  // '1' for correct PIN "123456", '0' for wrong PIN "000000"
}

void hmac_sha256_Init(HMAC_SHA256_CTX *hctx, const uint8_t *key, const uint32_t keylen)
{
    memset(hctx, 0, sizeof(*hctx));
    if (keylen > 0)
        hctx->o_key_pad[0] = key[0];
}
void hmac_sha256_Update(HMAC_SHA256_CTX *hctx, const uint8_t *msg, const uint32_t msglen)
{
    (void)hctx; (void)msg; (void)msglen;
}
void hmac_sha256_Final(HMAC_SHA256_CTX *hctx, uint8_t *hmac)
{
    memset(hmac, 0, 32);
    hmac[0] = hctx->o_key_pad[0];
}

void hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                 const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len)
{
    (void)salt; (void)salt_len; (void)ikm; (void)ikm_len; (void)info; (void)info_len;
    memset(okm, 0x42, okm_len);
}

void rfc7539_init(chacha20poly1305_ctx *ctx, const uint8_t key[32], const uint8_t iv[12])
{
    (void)key; (void)iv;
    memset(ctx, 0, sizeof(*ctx));
}
void rfc7539_auth(chacha20poly1305_ctx *ctx, const uint8_t *in, size_t n) { (void)ctx; (void)in; (void)n; }
void chacha20poly1305_encrypt(chacha20poly1305_ctx *ctx, const uint8_t *in, uint8_t *out, size_t n)
{
    (void)ctx;
    memcpy(out, in, n);
}
void chacha20poly1305_decrypt(chacha20poly1305_ctx *ctx, const uint8_t *in, uint8_t *out, size_t n)
{
    (void)ctx; (void)in;
    memset(out, 0, n);
    if (n >= 34) {
        out[0] = 32;  // valid 256-bit entropy_len
        out[33] = 0;  // empty passphrase
    }
}
void rfc7539_finish(chacha20poly1305_ctx *ctx, int64_t alen, int64_t plen, uint8_t mac[16])
{
    (void)ctx; (void)alen; (void)plen;
    memset(mac, 0x55, 16);
}
bool consteq(const void *va, const void *vb, size_t len)
{
    const uint8_t *a = (const uint8_t *)va;
    const uint8_t *b = (const uint8_t *)vb;
    uint8_t d = 0;
    for (size_t i = 0; i < len; i++)
        d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

// ---- Symbolic Flash Storage + Triple-SE State ----
static bool g_ks_pend;
static bool g_blob_exists;
static uint8_t g_se1_attempts;
static bool g_se_wiped;
static bool g_se_bound;
static bool g_se_paired;
static bool g_flash_erase_ok;
static int g_se_release_calls;
static int g_se_wipe_calls;
static int g_se_unbind_calls;

static bool str_eq(const char *a, const char *b)
{
    for (int i = 0; i < 16; i++) {
        if (a[i] != b[i])
            return false;
        if (a[i] == 0)
            return true;
    }
    return true;
}

int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    if (str_eq(name, "ks_pend")) {
        if (!g_ks_pend)
            return HW_STORAGE_NOT_FOUND;
        if (cap >= 1)
            buf[0] = 1;
        return 1;
    }
    if (str_eq(name, "seed")) {
        if (!g_blob_exists)
            return HW_STORAGE_NOT_FOUND;
        // Valid v3 IBKS blob header (34B) + payload (98B) + tag (16B) = 148B
        size_t need = 34u + 98u + 16u;
        if (cap < need)
            return HW_STORAGE_ERROR;
        memset(buf, 0, need);
        buf[0] = 'I'; buf[1] = 'B'; buf[2] = 'K'; buf[3] = 'S';
        buf[4] = 3;   // KS_VERSION = 3
        memset(buf + 34u + 98u, 0x55, 16);  // matching AEAD tag
        return (int)need;
    }
    return HW_STORAGE_NOT_FOUND;
}

int hw_storage_write(const char *name, const uint8_t *data, size_t len)
{
    (void)data; (void)len;
    if (str_eq(name, "ks_pend"))
        g_ks_pend = true;
    else if (str_eq(name, "seed"))
        g_blob_exists = true;
    return 0;
}

int hw_storage_erase(const char *name)
{
    if (str_eq(name, "seed")) {
        if (!g_flash_erase_ok)
            return -1;
        g_blob_exists = false;
        return 0;
    }
    if (str_eq(name, "ks_pend")) {
        g_ks_pend = false;
        return 0;
    }
    if (str_eq(name, "atecc_pair") || str_eq(name, "optiga_pbs") || str_eq(name, "tr01_stpub")) {
        g_se_paired = false;  // factory reset MUST NEVER erase SE pairing records
        return 0;
    }
    return 0;
}

se_rc_t se_attempts_left(int i, uint8_t *left)
{
    (void)i;
    *left = g_se_wiped ? 0u : g_se1_attempts;
    return SE_OK;
}

se_rc_t se_release(int i, const uint8_t proof[32], uint8_t secret[32], uint8_t *left)
{
    g_se_release_calls++;
    if (g_se_wiped || g_se1_attempts == 0u) {
        *left = 0u;
        return SE_ERROR;
    }
    if (i == 0) {
        if (proof[0] == (uint8_t)'1') {
            memset(secret, 0xA1, 32);
            *left = g_se1_attempts;
            return SE_OK;
        }
        g_se1_attempts--;
        if (g_se1_attempts == 0u) {
            g_se_wiped = true;
            *left = 0u;
            return SE_LOCKED;
        }
        *left = g_se1_attempts;
        return SE_WRONG_PIN;
    }
    memset(secret, (uint8_t)(0xA1 + i), 32);
    *left = g_se1_attempts;
    return SE_OK;
}

se_rc_t se_refill(int i, const uint8_t reset_key[32])
{
    (void)reset_key;
    if (i == 0 && !g_se_wiped)
        g_se1_attempts = KS_ATTEMPTS;
    return SE_OK;
}

se_rc_t se_wipe(int i)
{
    (void)i;
    g_se_wipe_calls++;
    g_se_wiped = true;
    g_se1_attempts = 0u;
    return SE_OK;
}

se_rc_t se_unbind(int i, const uint8_t reset_key[32])
{
    (void)i;
    (void)reset_key;
    g_se_unbind_calls++;
    g_se_bound = false;
    return SE_OK;
}

se_rc_t se_check_reset(int i, const uint8_t reset_key[32]) { (void)i; (void)reset_key; return SE_OK; }
se_rc_t se_provision(int i, const uint8_t proof[32], uint8_t attempts, const uint8_t reset_key[32], uint8_t secret[32])
{
    (void)i; (void)proof; (void)attempts; (void)reset_key;
    memset(secret, 0xB1, 32);
    return SE_OK;
}

static uint64_t encode_ks_rc(ks_rc_t rc)
{
    switch (rc) {
    case KS_OK:          return 0ULL;
    case KS_WRONG_PIN:   return 1ULL;
    case KS_WIPED:       return 2ULL;
    case KS_INTERRUPTED: return 3ULL;
    default:             return 4ULL;
    }
}

static void prove_vault_unlock_bisim(void)
{
    bool ks_pend0 = nondet_bool();
    bool blob0 = nondet_bool();
    uint8_t att0 = nondet_u8();
    __CPROVER_assume(att0 <= KS_ATTEMPTS);
    bool wiped0 = nondet_bool();
    bool pin_ok = nondet_bool();

    g_ks_pend = ks_pend0;
    g_blob_exists = blob0;
    g_se1_attempts = att0;
    g_se_wiped = wiped0;
    g_flash_erase_ok = true;
    g_se_release_calls = 0;
    g_se_wipe_calls = 0;

    ks_secret_t out;
    int left = -1;
    ks_rc_t rc = keystore_unlock(pin_ok ? "123456" : "000000", &out, &left);

    uint64_t lean_rc = lean_spec_vault_unlock_rc(ks_pend0, blob0, (uint64_t)att0, wiped0, pin_ok);
    uint64_t lean_att = lean_spec_vault_unlock_attempts(ks_pend0, blob0, (uint64_t)att0, wiped0, pin_ok);
    bool lean_wiped = lean_spec_vault_unlock_wiped(ks_pend0, blob0, (uint64_t)att0, wiped0, pin_ok);
    bool lean_blob = lean_spec_vault_unlock_blob(ks_pend0, blob0, (uint64_t)att0, wiped0, pin_ok);

    assert(encode_ks_rc(rc) == lean_rc);
    assert((uint64_t)g_se1_attempts == lean_att);
    assert(g_se_wiped == lean_wiped);
    assert(g_blob_exists == lean_blob);

    // Extra hardware guarantee: interrupted setup NEVER touches any SE over SPI/I2C!
    if (ks_pend0)
        assert(g_se_release_calls == 0);
}

static void prove_vault_erase_bisim(void)
{
    bool ks_pend0 = nondet_bool();
    bool blob0 = nondet_bool();
    bool wiped0 = nondet_bool();
    bool flash_ok = nondet_bool();

    g_ks_pend = ks_pend0;
    g_blob_exists = blob0;
    g_se1_attempts = wiped0 ? 0u : 5u;
    g_se_wiped = wiped0;
    g_flash_erase_ok = flash_ok;
    g_se_wipe_calls = 0;

    int rc = keystore_erase();

    assert((rc == 0) == lean_spec_vault_erase_ok(flash_ok));
    assert(g_se_wiped == lean_spec_vault_erase_wiped(wiped0, flash_ok));
    if (!flash_ok)
        assert(g_se_wipe_calls == 0 && g_blob_exists == blob0);
}

static void prove_vault_factory_reset_bisim(void)
{
    bool ks_pend0 = nondet_bool();
    bool blob0 = nondet_bool();
    uint8_t att0 = nondet_u8();
    __CPROVER_assume(att0 <= KS_ATTEMPTS);
    bool wiped0 = nondet_bool();
    bool bound0 = nondet_bool();
    bool pin_ok = nondet_bool();
    bool flash_ok = nondet_bool();

    g_ks_pend = ks_pend0;
    g_blob_exists = blob0;
    g_se1_attempts = att0;
    g_se_wiped = wiped0;
    g_se_bound = bound0;
    g_se_paired = true;
    g_flash_erase_ok = flash_ok;
    g_se_release_calls = 0;
    g_se_wipe_calls = 0;
    g_se_unbind_calls = 0;

    int left = -1;
    ks_rc_t rc = keystore_factory_reset(pin_ok ? "123456" : "000000", &left);

    uint64_t lean_rc = lean_spec_vault_factory_reset_rc(ks_pend0, blob0, (uint64_t)att0, wiped0, bound0, pin_ok, flash_ok);
    bool lean_wiped = lean_spec_vault_factory_reset_wiped(ks_pend0, blob0, (uint64_t)att0, wiped0, bound0, pin_ok, flash_ok);
    bool lean_blob = lean_spec_vault_factory_reset_blob(ks_pend0, blob0, (uint64_t)att0, wiped0, bound0, pin_ok, flash_ok);
    bool lean_bound = lean_spec_vault_factory_reset_bound(ks_pend0, blob0, (uint64_t)att0, wiped0, bound0, pin_ok, flash_ok);

    assert(encode_ks_rc(rc) == lean_rc);
    assert(g_se_wiped == lean_wiped);
    assert(g_blob_exists == lean_blob);
    assert(g_se_bound == lean_bound);
    // Hardware pairing records MUST NEVER be erased during factory reset!
    assert(g_se_paired);
    // Without valid PIN, under interrupted setup, or when flash erase fails: ZERO unbind calls!
    if (!pin_ok || ks_pend0 || !flash_ok)
        assert(g_se_unbind_calls == 0);
    // On clean success: all 3 chips wiped + unbound + blob & pending marker gone!
    if (rc == KS_OK) {
        assert(g_se_wipe_calls == SE_COUNT);
        assert(g_se_unbind_calls == SE_COUNT);
        assert(!g_blob_exists && !g_ks_pend && g_se_wiped && !g_se_bound);
    }
}

int main(void)
{
    prove_vault_unlock_bisim();
    prove_vault_erase_bisim();
    prove_vault_factory_reset_bisim();
    return 0;
}
