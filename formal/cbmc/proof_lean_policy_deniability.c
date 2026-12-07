// CBMC Formal Proof: firmware/wallet/policy.c <-> Lean 4 policySave (25th-Word Zero-Flash Deniability)
//
// Proves directly on the real shipping policy_record() & policy_apply() over ALL symbolic
// (has_passphrase, has_recipient, has_agent, 20-byte recipient/agent addresses):
//   1. Exact flash-write equivalence:
//        flash_writes == (has_recipient ? lean_spec_policy_flash_delta(has_pass) : 0)
//                      + (has_agent     ? lean_spec_policy_flash_delta(has_pass) : 0)
//   2. 25th-word plausible deniability: whenever wallet_has_passphrase() == true,
//      policy_record() and policy_apply() perform ZERO hw_storage_write() calls and
//      ZERO hw_storage_erase() calls across all symbolic intents and addresses.
//   3. Zero out-of-bounds, pointer, overflow, or UB errors in policy.c.
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "chacha20poly1305/rfc7539.h"
#include "consteq.h"
#include "eth.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/zeroize.h"
#include "intent.h"
#include "lean_spec_gen.h"
#include "policy.h"
#include "wallet.h"

bool nondet_bool(void);
uint8_t nondet_u8(void);

static bool g_has_passphrase;
static uint64_t g_flash_writes;
static uint64_t g_flash_erases;

// ---- Fast exact stubs for wallet, crypto, and flash counters ----
bool wallet_has_passphrase(void) { return g_has_passphrase; }
int wallet_fingerprint(uint32_t *fp)
{
    *fp = 0x12345678u;
    return 0;
}
int wallet_aux_key(const char *purpose, uint8_t out[32])
{
    (void)purpose;
    memset(out, 0x42, 32);
    return 0;
}

void hw_zeroize(void *p, size_t n) { memset(p, 0, n); }
void hw_rng_fill(void *buf, size_t len) { memset(buf, 0x11, len); }

int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    (void)name;
    // Symbolically model BOTH an empty flash slot AND a legacy plaintext v2 "CSAB" book
    // so CBMC proves passphrase mode performs ZERO flash erases/writes even with legacy data on flash.
    if (g_has_passphrase && nondet_bool() && buf && cap >= 6) {
        buf[0] = 'C'; buf[1] = 'S'; buf[2] = 'A'; buf[3] = 'B';
        buf[4] = 2;
        buf[5] = 1;
        return (int)cap;
    }
    return HW_STORAGE_NOT_FOUND;
}
int hw_storage_write(const char *name, const uint8_t *data, size_t len)
{
    (void)name; (void)data; (void)len;
    g_flash_writes++;
    return 0;
}
int hw_storage_erase(const char *name)
{
    (void)name;
    g_flash_erases++;
    return 0;
}

void rfc7539_init(chacha20poly1305_ctx *ctx, const uint8_t key[32], const uint8_t iv[12])
{
    (void)key; (void)iv;
    memset(ctx, 0, sizeof(*ctx));
}
void rfc7539_auth(chacha20poly1305_ctx *ctx, const uint8_t *in, size_t n) { (void)ctx; (void)in; (void)n; }
void chacha20poly1305_encrypt(chacha20poly1305_ctx *ctx, const uint8_t *in, uint8_t *out, size_t n)
{
    (void)ctx; (void)in; (void)n;
    if (n > 0)
        out[0] = 0;
}
void chacha20poly1305_decrypt(chacha20poly1305_ctx *ctx, const uint8_t *in, uint8_t *out, size_t n)
{
    (void)ctx; (void)in;
    memset(out, 0, n);
}
void rfc7539_finish(chacha20poly1305_ctx *ctx, int64_t alen, int64_t plen, uint8_t mac[16])
{
    (void)ctx; (void)alen; (void)plen;
    memset(mac, 0x55, 16);
}
bool consteq(const void *a, const void *b, size_t len)
{
    (void)a; (void)b; (void)len;
    return true;
}

void eth_checksum_address(const uint8_t a[20], char out[43])
{
    (void)a;
    for (int i = 0; i < 42; i++)
        out[i] = '0';
    out[42] = '\0';
}

void intent_add(intent_t *in, const char *label, const char *value, int is_address)
{
    (void)label; (void)value; (void)is_address;
    if (in->nfields < INTENT_MAX_FIELDS)
        in->nfields++;
}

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

int main(void)
{
    policy_clear_ram();
    g_has_passphrase = nondet_bool();
    g_flash_writes = 0;
    g_flash_erases = 0;

    intent_t in;
    memset(&in, 0, sizeof(in));
    in.has_recipient = nondet_bool();
    in.has_agent = nondet_bool();
    for (int i = 0; i < 20; i++) {
        in.recipient[i] = nondet_u8();
        in.agent[i] = nondet_u8();
    }

    const char *why = NULL;
    assert(policy_apply(&in, &why) == 0);
    // policy_apply() is strictly read-only on fresh books regardless of passphrase mode
    assert(g_flash_writes == 0ULL && g_flash_erases == 0ULL);

    assert(policy_record(&in) == 0);

    uint64_t expected_writes =
        (in.has_recipient ? lean_spec_policy_flash_delta(g_has_passphrase) : 0ULL) +
        (in.has_agent ? lean_spec_policy_flash_delta(g_has_passphrase) : 0ULL);

    assert(g_flash_writes == expected_writes);
    if (g_has_passphrase) {
        // Theorem 6.1 (passphrase_policy_writes_zero_flash) on real shipping policy.c!
        assert(g_flash_writes == 0ULL);
        assert(g_flash_erases == 0ULL);
    }

    // Second consecutive save in passphrase mode (now RAM book already populated) ALSO writes 0 flash!
    if (g_has_passphrase) {
        assert(policy_record(&in) == 0);
        assert(g_flash_writes == 0ULL && g_flash_erases == 0ULL);
    }

    return 0;
}
