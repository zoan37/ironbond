// CBMC Bounded Model Checking proof for firmware/wallet/permit.c
//
// Proves Ironbond's off-chain approval (EIP-2612 Permit & Uniswap Permit2 PermitSingle)
// anti-drainer invariants directly on the real shipping C code over ALL symbolic permits:
//   1. Unknown permit kinds (kind != PERMIT_EIP2612 && kind != PERMIT2_SINGLE) are ALWAYS refused.
//   2. Unknown chain IDs and unknown ERC-20 tokens are ALWAYS refused (zero blind-signing).
//   3. EIP-2612 permits for a different owner (owner != signer) are ALWAYS refused.
//   4. Permit2 out-of-range fields (value >= 2^160, nonce >= 2^48, expiration > 2^48 - 1)
//      are ALWAYS refused.
//   5. Every accepted permit ALWAYS sets in.risk >= RISK_WARN (never RISK_NONE).
//   6. Unlimited allowances or long-lived approvals (> 1 year past sigDeadline, > year 2100,
//      or deadline + YEAR_SECONDS overflow) ALWAYS escalate to in.risk == RISK_DANGER.
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "eip712.h"
#include "eth.h"
#include "evm.h"
#include "hyperliquid.h"
#include "intent.h"
#include "lean_spec_gen.h"
#include "permit.h"
#include "u256.h"

extern uint8_t nondet_uchar(void);
extern uint32_t nondet_uint(void);
extern uint64_t nondet_uint64(void);

#define YEAR_SECONDS (365ULL * 24ULL * 3600ULL)

// Minimal exact EVM chain/token table matching evm.c (USDC on Ethereum mainnet)
static const evm_chain_t C_CHAIN_ETH = {1, "ETHEREUM", 0x8C96FF, "ETH", {0, 0, 0}};
static const uint8_t C_USDC[20] = {0xA0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b, 0x36, 0xc1, 0xd1,
                                   0x9D, 0x4a, 0x2e, 0x9E, 0xb0, 0xcE, 0x36, 0x06, 0xeB, 0x48};
const evm_token_t evm_tokens[] = {
    {1, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USDC", 6},
};
const size_t evm_token_count = 1;

const evm_chain_t *evm_chain(uint64_t chain_id)
{
    return chain_id == 1 ? &C_CHAIN_ETH : NULL;
}

int eth_parse_address(const char *s, uint8_t out[20])
{
    if (s && s[0] == '0' && s[1] == 'x' && s[2] == 'A' && s[3] == '0') {
        memcpy(out, C_USDC, 20);
        return 0;
    }
    return -1;
}

void eth_checksum_address(const uint8_t a[20], char out[43])
{
    (void)a;
    out[0] = '0';
    out[1] = 'x';
    out[2] = '0';
    out[3] = 0;
}

void intent_init(intent_t *in, const char *chain, uint32_t rgb, const char *action)
{
    memset(in, 0, sizeof(*in));
    (void)chain;
    (void)rgb;
    (void)action;
}

void intent_add(intent_t *in, const char *label, const char *value, int is_address)
{
    (void)label;
    (void)value;
    (void)is_address;
    if (in->nfields < INTENT_MAX_FIELDS)
        in->nfields++;
    else
        in->overflow = 1;
}

int u256_from_be(u256_t *out, const uint8_t *be, size_t len)
{
    if (len > 32)
        return -1;
    memset(out->b, 0, 32 - len);
    memcpy(out->b + (32 - len), be, len);
    return 0;
}

bool u256_gte_u64(const u256_t *v, uint64_t n)
{
    for (int i = 0; i < 24; i++)
        if (v->b[i] != 0)
            return true;
    uint64_t lo = 0;
    for (int i = 24; i < 32; i++)
        lo = (lo << 8) | v->b[i];
    return lo >= n;
}

bool u256_is_effectively_unlimited_dec(const u256_t *a, unsigned decimals)
{
    if (decimals > 24)
        return true;
    for (int i = 0; i < 16; i++)
        if (a->b[i] != 0)
            return true;
    if (decimals == 6)
        return u256_gte_u64(a, 1000000000000000000ULL);
    return false;
}

int u256_to_decimal(const u256_t *v, unsigned decimals, char *out, size_t cap)
{
    (void)v;
    (void)decimals;
    if (cap < 2)
        return -1;
    out[0] = '1';
    out[1] = 0;
    return 0;
}

void format_utc(uint64_t secs, char *out, int cap)
{
    (void)secs;
    if (cap > 1) {
        out[0] = 't';
        out[1] = 0;
    }
}

void eip712_hash_struct(const char *t, const eip712_field_t *f, size_t n, uint8_t out[32])
{
    (void)t; (void)f; (void)n; memset(out, 0, 32);
}
void eip712_hash_struct_ex(const char *t, const eip712_field_t *f, size_t n, const char *r, uint8_t out[32])
{
    (void)t; (void)f; (void)n; (void)r; memset(out, 0, 32);
}
void eip712_digest(const uint8_t dom[32], const uint8_t sh[32], uint8_t out[32])
{
    (void)dom; (void)sh; memset(out, 0, 32);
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

int cbmc_fast_memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *x = (const uint8_t *)a;
    const uint8_t *y = (const uint8_t *)b;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++)
        diff |= (uint8_t)(x[i] ^ y[i]);
    return diff != 0;
}

static bool eq20(const uint8_t a[20], const uint8_t b[20])
{
    uint8_t d = 0;
    for (int i = 0; i < 20; i++)
        d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

int main(void)
{
    permit_t p;
    uint8_t signer[20];
    p.kind = (permit_kind_t)nondet_uint();
    p.chain_id = nondet_uint64();
    p.deadline = nondet_uint64();
    p.expiration = nondet_uint64();
    p.domain_name[0] = 'U'; p.domain_name[1] = 0;
    p.domain_version[0] = '2'; p.domain_version[1] = 0;

    intent_t in;
    const char *why = NULL;
    int rc = permit_intent(&p, signer, &in, &why);

    if (rc == 0) {
        // 1. Valid kind, allowlisted chain, allowlisted token
        assert(p.kind == PERMIT_EIP2612 || p.kind == PERMIT2_SINGLE);
        assert(p.chain_id == 1);
        assert(eq20(p.token, C_USDC));

        // 2. Kind-specific binding & bounds
        if (p.kind == PERMIT_EIP2612) {
            assert(eq20(p.owner, signer));
        } else {
            for (int i = 0; i < 12; i++)
                assert(p.value[i] == 0);
            for (int i = 0; i < 26; i++)
                assert(p.nonce[i] == 0);
            assert(p.expiration <= 0xffffffffffffULL);
        }

        // 3. Off-chain approvals NEVER pass as RISK_NONE
        assert(in.risk >= RISK_WARN);
        assert(in.nfields > 0 && !in.overflow);

        // 4. Unlimited allowance OR long-lived approval OR deadline overflow MUST set RISK_DANGER
        u256_t amt;
        u256_from_be(&amt, p.value, 32);
        bool unlim = u256_is_effectively_unlimited_dec(&amt, 6);
        uint64_t until = (p.kind == PERMIT2_SINGLE) ? p.expiration : p.deadline;
        bool long_lived = (p.deadline > UINT64_MAX - YEAR_SECONDS) ||
                          (until > p.deadline + YEAR_SECONDS) ||
                          (until > 4102444800ULL) ||
                          (p.deadline > 4102444800ULL);
        if (unlim || long_lived)
            assert(in.risk == RISK_DANGER);
    } else {
        assert(rc == -1);
        assert(why != NULL);
    }

    // Machine-checked Lean 4 <-> Real C symbolic equivalence:
    // proves ∀ symbolic permit_t p & signer, shipping permit_intent() is identically
    // equal to Lean-proved lean_spec_permit_accept().
    uint64_t lean_kind = (p.kind == PERMIT_EIP2612) ? 0ULL : (p.kind == PERMIT2_SINGLE ? 1ULL : 2ULL);
    bool known_chain = (p.chain_id == 1ULL);
    bool known_token = eq20(p.token, C_USDC);
    bool owner_matches = eq20(p.owner, signer);
    bool p2_bounds_ok = (p.expiration <= 0xffffffffffffULL);
    for (int i = 0; i < 12; i++)
        if (p.value[i] != 0)
            p2_bounds_ok = false;
    for (int i = 0; i < 26; i++)
        if (p.nonce[i] != 0)
            p2_bounds_ok = false;
    u256_t sym_amt;
    u256_from_be(&sym_amt, p.value, 32);
    bool sym_unlim = u256_is_effectively_unlimited_dec(&sym_amt, 6);
    uint64_t sym_until = (p.kind == PERMIT2_SINGLE) ? p.expiration : p.deadline;
    bool sym_long = (p.deadline > UINT64_MAX - YEAR_SECONDS) ||
                    (sym_until > p.deadline + YEAR_SECONDS) ||
                    (sym_until > 4102444800ULL) ||
                    (p.deadline > 4102444800ULL);
    uint64_t c_res = (rc != 0) ? 0ULL : ((uint64_t)in.risk + 1ULL);
    uint64_t lean_res = lean_spec_permit_accept(lean_kind, known_chain, known_token,
                                                owner_matches, p2_bounds_ok, sym_unlim, sym_long);
    assert(c_res == lean_res);
    return 0;
}
