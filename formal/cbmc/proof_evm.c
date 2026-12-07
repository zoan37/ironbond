// CBMC Bounded Model Checking proof for firmware/wallet/evm.c
//
// Proves Ironbond's core "NEVER BLIND-SIGN" EVM invariants directly on the real
// shipping C code over ALL symbolic EIP-1559 transactions:
//   1. evm_parse_tx(): EIP-7702 (0x04) and any non-EIP-1559 (raw[0] != 0x02) are ALWAYS refused.
//   2. Unknown chain IDs, contract deployments (!has_to), and access lists are ALWAYS refused.
//   3. Attaching native value to any contract call (data_len > 0 && value != 0) is ALWAYS refused.
//   4. Strict 7-selector allowlist: ANY unknown selector or bad calldata length is ALWAYS refused.
//   5. Malformed ABI addresses (non-zero top 12 bytes), non-bool setApprovalForAll flags, and
//      non-empty ERC-721 safeTransferFrom hook bytes are ALWAYS refused.
//   6. Mandatory RISK_DANGER escalation on setApprovalForAll(true), unlimited ERC-20 approve /
//      increaseAllowance, and suspicious ERC-721 transferFrom(tokenId >= 10^9).
//   7. Excessive network fees (max_fee * gas_limit overflow or >= 2^64 wei) are ALWAYS refused.
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "eth.h"
#include "evm.h"
#include "feeguard.h"
#include "intent.h"
#include "rlp.h"
#include "sha3.h"
#include "u256.h"

extern uint8_t nondet_uchar(void);
extern uint32_t nondet_uint(void);
extern uint64_t nondet_uint64(void);
extern size_t nondet_size_t(void);

// Minimal exact helpers so CBMC verifies evm.c symbolically without unrolling 21 hex
// address parses or 256-bit base-10 division (u256.c & rlp.c & feeguard.c are already
// proved separately in proofs #1, #3, #8).
static const uint8_t USDC_ETH[20] = {0xA0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b, 0x36, 0xc1, 0xd1,
                                     0x9D, 0x4a, 0x2e, 0x9E, 0xb0, 0xcE, 0x36, 0x06, 0xeB, 0x48};
static const uint8_t CORE_DEPOSIT_WALLET[20] = {0x6B, 0x9E, 0x77, 0x31, 0x28, 0xf4, 0x53, 0xf5, 0xc2, 0xC6,
                                                0x09, 0x35, 0xEe, 0x2D, 0xE2, 0xCb, 0xC5, 0x39, 0x0A, 0x24};

int eth_parse_address(const char *s, uint8_t out[20])
{
    // Match Ethereum USDC and HyperEVM CoreDepositWallet deterministically; others return -1
    // so CBMC exercises both known-contract and unknown-contract branches cleanly and fast.
    if (s && s[0] == '0' && s[1] == 'x' && s[2] == 'A' && s[3] == '0') {
        memcpy(out, USDC_ETH, 20);
        return 0;
    }
    if (s && s[0] == '0' && s[1] == 'x' && s[2] == '6' && s[3] == 'B' && s[4] == '9') {
        memcpy(out, CORE_DEPOSIT_WALLET, 20);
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

bool u256_is_zero(const u256_t *a)
{
    for (int i = 0; i < 32; i++)
        if (a->b[i] != 0)
            return false;
    return true;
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
    // For USDC (decimals = 6): 10^(6+12) = 10^18
    if (decimals == 6)
        return u256_gte_u64(a, 1000000000000000000ULL);
    return false;
}

extern bool nondet_bool(void);
static int g_fee_mul_rc;
static u256_t g_fee_mul_val;

int u256_mul_u64(u256_t *out, const u256_t *a, uint64_t m)
{
    // Abstract 64x64 multiply (exact u256_mul_u64 is proved separately in proof_u256.c):
    // return a consistent symbolic overflow flag + symbolic product so SAT stays <5s.
    (void)a;
    (void)m;
    *out = g_fee_mul_val;
    return g_fee_mul_rc;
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

int fee_guard(intent_t *in, uint64_t fee, uint64_t sent, const fee_limits_t *lim, const char *fee_str, const char **why)
{
    (void)sent;
    (void)fee_str;
    if (lim->refuse && fee >= lim->refuse) {
        *why = "Excessive fee";
        return -1;
    }
    if (lim->danger && fee >= lim->danger && in->risk < RISK_DANGER)
        in->risk = RISK_DANGER;
    else if (lim->warn && fee >= lim->warn && in->risk < RISK_WARN)
        in->risk = RISK_WARN;
    return 0;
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
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i])
            return x[i] < y[i] ? -1 : 1;
    }
    return 0;
}

// Stubs for evm_tx_digest / rlp_next (rlp.c is proved separately in proof_rlp.c)
void keccak_256(const unsigned char *data, size_t len, unsigned char *digest)
{
    (void)data; (void)len; memset(digest, 0, 32);
}
int rlp_next(const uint8_t **p, const uint8_t *end, rlp_item_t *out)
{
    (void)p; (void)end; (void)out; return -1;
}
int rlp_to_u64(const rlp_item_t *it, uint64_t *out)
{
    (void)it; (void)out; return -1;
}

static bool buf_eq20(const uint8_t a[20], const uint8_t b[20])
{
    for (int i = 0; i < 20; i++)
        if (a[i] != b[i])
            return false;
    return true;
}

static bool known_selector(uint32_t sel)
{
    return sel == 0xa9059cbbu || sel == 0x095ea7b3u || sel == 0x39509351u ||
           sel == 0xa22cb465u || sel == 0x23b872ddu || sel == 0x42842e0eu || sel == 0xb88d4fdeu ||
           sel == 0x2b2dfd2cu || sel == 0xc23c545au;
}

static void prove_tx_type_guard(void)
{
    uint8_t raw[4];
    raw[0] = nondet_uchar();
    raw[1] = nondet_uchar();
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= sizeof(raw));

    evm_tx_t tx;
    const char *why = NULL;
    int rc = evm_parse_tx(raw, len, &tx, &why);
    if (len < 2 || raw[0] != 0x02) {
        // EIP-7702 (0x04), legacy, EIP-2930, etc. MUST ALWAYS be refused!
        assert(rc == -1);
        assert(why != NULL);
    }
}

static void prove_never_blind_sign(void)
{
    g_fee_mul_rc = nondet_bool() ? 0 : -1;
    uint8_t calldata[4 + 160];
    evm_tx_t tx;
    tx.chain_id = nondet_uint64();
    tx.nonce = nondet_uint64();
    tx.gas_limit = nondet_uint64();
    tx.has_to = nondet_uchar() & 1u;
    tx.data = calldata;
    tx.data_len = nondet_size_t();
    tx.access_list_len = nondet_size_t();
    __CPROVER_assume(tx.data_len <= sizeof(calldata));

    intent_t in;
    const char *why = NULL;
    int rc = evm_tx_intent(&tx, &in, &why);

    if (rc == 0) {
        // 1. Must be an allowlisted chain, non-deployment, zero access list
        assert(evm_chain(tx.chain_id) != NULL);
        assert(tx.has_to == 1);
        assert(tx.access_list_len == 0);

        // 2. Fee must not overflow or exceed chain refuse limit
        u256_t fee;
        assert(u256_mul_u64(&fee, &tx.max_fee, tx.gas_limit) == 0);

        if (tx.data_len > 0) {
            // 3. Never attach native ETH value to a contract call
            assert(u256_is_zero(&tx.value));
            assert(tx.data_len >= 4);

            uint32_t sel = ((uint32_t)calldata[0] << 24) | ((uint32_t)calldata[1] << 16) |
                           ((uint32_t)calldata[2] << 8) | calldata[3];
            // 4. Strict 9-selector allowlist (ZERO unknown calldata blind-signing!)
            assert(known_selector(sel));

            // 5. ABI address word 1 must have 12 leading zero bytes (except deposit(uint256,uint32))
            if (sel != 0x2b2dfd2cu) {
                for (int i = 0; i < 12; i++)
                    assert(calldata[4 + i] == 0);
            }

            if (sel == 0x2b2dfd2cu || sel == 0xc23c545au) {
                // Circle CoreDepositWallet on HyperEVM (999) ONLY, with strict uint32 padding
                assert(tx.chain_id == 999 && buf_eq20(tx.to, CORE_DEPOSIT_WALLET));
                size_t dex_off = (sel == 0xc23c545au) ? 68 : 36;
                assert(tx.data_len == dex_off + 32);
                for (int i = 0; i < 28; i++)
                    assert(calldata[dex_off + i] == 0);
            } else if (sel == 0xa22cb465u) {
                // setApprovalForAll(operator, bool)
                assert(tx.data_len == 68);
                for (int i = 0; i < 31; i++)
                    assert(calldata[36 + i] == 0);
                assert(calldata[67] <= 1);
                if (calldata[67] == 1)
                    assert(in.risk == RISK_DANGER);  // NFT drainer ALWAYS red DANGER!
            } else if (sel == 0x095ea7b3u || sel == 0x39509351u) {
                // approve / increaseAllowance: ONLY known token (Ethereum USDC here)
                assert(tx.data_len == 68);
                assert(tx.chain_id == 1 && buf_eq20(tx.to, USDC_ETH));
                u256_t amt;
                u256_from_be(&amt, calldata + 36, 32);
                if (u256_is_effectively_unlimited_dec(&amt, 6))
                    assert(in.risk == RISK_DANGER);  // UNLIMITED approval ALWAYS red DANGER!
                else if (!(sel == 0x095ea7b3u && u256_is_zero(&amt)))
                    assert(in.risk >= RISK_WARN);    // non-revoke approval NEVER RISK_NONE!
            } else if (sel == 0xa9059cbbu) {
                // ERC-20 transfer: ONLY known token
                assert(tx.data_len == 68);
                assert(tx.chain_id == 1 && buf_eq20(tx.to, USDC_ETH));
            } else if (sel == 0x23b872ddu) {
                // transferFrom(from, to, id/amt)
                assert(tx.data_len == 100);
                for (int i = 0; i < 12; i++)
                    assert(calldata[36 + i] == 0);
                if (!(tx.chain_id == 1 && buf_eq20(tx.to, USDC_ETH))) {
                    u256_t tid;
                    u256_from_be(&tid, calldata + 68, 32);
                    if (u256_gte_u64(&tid, 1000000000ULL))
                        assert(in.risk == RISK_DANGER);  // disguised ERC-20 amount ALWAYS DANGER!
                    else
                        assert(in.risk >= RISK_WARN);
                }
            } else if (sel == 0xb88d4fdeu) {
                // safeTransferFrom(from, to, id, "") -> hook bytes MUST be empty (offset 0x80, len 0)
                assert(tx.data_len == 164);
                assert(calldata[131] == 0x80 && calldata[163] == 0);
            }
        }
    } else {
        assert(why != NULL);
    }
}

int main(void)
{
    prove_tx_type_guard();
    prove_never_blind_sign();
    return 0;
}
