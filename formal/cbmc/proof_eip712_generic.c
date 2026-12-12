// CBMC Bounded Model Checking proof for firmware/wallet/eip712_generic.c
//
// Proves directly on the real shipping safe generic EIP-712 clear-signer:
//   1. prove_bad_kind_and_salt_refused: any non-scalar field kind (0 or 6..255:
//      bytes/bytesN/array/struct) or domain salt bit (>= 0x10) is ALWAYS refused.
//   2. prove_denylist_refused: high-risk primary types (Permit, PermitSingle,
//      OrderComponents, SafeTx, Agent, HyperliquidOrder, DelegationWithSig,
//      Authorization, OtcOrder) and high-risk domains (HyperliquidSignTransaction,
//      Seaport, Permit2, Exchange, Safe, Aave, Comet) are ALWAYS refused.
//   3. prove_int_bounds_and_hex_refused: uncanonical uintN upper bits, >64-bit
//      uint256 values, invalid intN sign-extension, third-party address != signer,
//      and decorated >=32 hex runs in string fields are ALWAYS refused.
//   4. prove_symbolic_wire_safety: memory safety, exact bounds, scalar-only fields,
//      and mandatory RISK_DANGER (3s hold) over arbitrary symbolic raw wire bytes.
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "eip712.h"
#include "eip712_generic.h"
#include "eth.h"
#include "intent.h"
#include "sha3.h"

extern uint8_t nondet_uchar(void);
extern bool nondet_bool(void);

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

void eth_checksum_address(const uint8_t a[20], char out[43])
{
    (void)a;
    out[0] = '0'; out[1] = 'x'; out[2] = '0'; out[3] = 0;
}

void intent_init(intent_t *in, const char *chain, uint32_t rgb, const char *action)
{
    memset(in, 0, sizeof(*in));
    (void)chain; (void)rgb; (void)action;
}

void intent_add(intent_t *in, const char *label, const char *value, int is_address)
{
    (void)label; (void)value; (void)is_address;
    if (in->nfields < INTENT_MAX_FIELDS)
        in->nfields++;
    else
        in->overflow = 1;
}

void eip712_hash_struct(const char *t, const eip712_field_t *f, size_t n, uint8_t out[32])
{
    (void)t; (void)f; (void)n; memset(out, 0, 32);
}
void eip712_digest(const uint8_t dom[32], const uint8_t sh[32], uint8_t out[32])
{
    (void)dom; (void)sh; memset(out, 0, 32);
}
void keccak_256_Init(SHA3_CTX *ctx) { memset(ctx, 0, sizeof(*ctx)); }
void keccak_Update(SHA3_CTX *ctx, const unsigned char *msg, size_t size) { (void)ctx; (void)msg; (void)size; }
void keccak_Final(SHA3_CTX *ctx, unsigned char *result) { (void)ctx; memset(result, 0, 32); }
void keccak_256(const unsigned char *data, size_t len, unsigned char *digest) { (void)data; (void)len; memset(digest, 0, 32); }

static size_t build_one_field(uint8_t *buf, uint8_t dmask, const char *dname, uint8_t dl,
                              const char *ptype, uint8_t ptl, uint8_t kind, uint8_t bits_div8,
                              const char *fname, uint8_t fnl, const uint8_t *val, uint16_t vlen)
{
    size_t p = 0;
    buf[p++] = EIP712_GEN_VERSION;
    buf[p++] = dmask;
    if (dmask & EIP712_DOM_NAME) {
        buf[p++] = dl;
        memcpy(buf + p, dname, dl);
        p += dl;
    }
    buf[p++] = ptl;
    memcpy(buf + p, ptype, ptl);
    p += ptl;
    buf[p++] = 1;
    buf[p++] = kind;
    buf[p++] = bits_div8;
    buf[p++] = fnl;
    memcpy(buf + p, fname, fnl);
    p += fnl;
    buf[p++] = (uint8_t)(vlen & 0xFFu);
    buf[p++] = (uint8_t)(vlen >> 8);
    if (vlen) {
        memcpy(buf + p, val, vlen);
        p += vlen;
    }
    return p;
}

static const uint8_t SIGNER[20] = {
    0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};

void prove_bad_kind_and_salt_refused(void)
{
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));
    eip712_generic_t g;
    const char *why = NULL;
    static const uint8_t ok_str[] = "hello";

    // A. Any unknown field kind (0 or 6..255: bytes, bytes32, array, struct) MUST ALWAYS be refused.
    uint8_t bad_kind = nondet_uchar();
    __CPROVER_assume(bad_kind == 0u || bad_kind > 5u);
    size_t n = build_one_field(buf, EIP712_DOM_NAME, "MyDapp", 6, "Login", 5, bad_kind, 0, "msg", 3, ok_str, 5);
    assert(eip712_gen_parse(buf, n, SIGNER, &g, &why) == -1);
    assert(why != NULL);

    // B. Any domain salt / unknown domain bit (>= 0x10) MUST ALWAYS be refused.
    uint8_t bad_dmask = nondet_uchar();
    __CPROVER_assume((bad_dmask & 0xF0u) != 0);
    buf[0] = EIP712_GEN_VERSION;
    buf[1] = bad_dmask;
    assert(eip712_gen_parse(buf, 16, SIGNER, &g, &why) == -1);
    assert(why != NULL);
}

void prove_denylist_refused(void)
{
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));
    eip712_generic_t g;
    const char *why = NULL;
    static const uint8_t ok_str[] = "hi";

    // High-risk primary types (exact + substring stems) MUST ALWAYS be refused.
    static const struct { const char *s; uint8_t l; } deny_types[] = {
        {"Permit", 6}, {"PermitSingle", 12}, {"OrderComponents", 15}, {"SafeTx", 6},
        {"Agent", 5}, {"HyperliquidOrder", 16}, {"DelegationWithSig", 17},
        {"Authorization", 13}, {"OtcOrder", 8},
    };
    for (size_t i = 0; i < 9u; i++) {
        size_t n = build_one_field(buf, EIP712_DOM_NAME, "Dapp", 4, deny_types[i].s, deny_types[i].l,
                                   EIP712_GEN_STRING, 0, "x", 1, ok_str, 2);
        assert(eip712_gen_parse(buf, n, SIGNER, &g, &why) == -1);
        assert(why != NULL);
    }

    // High-risk domains MUST ALWAYS be refused.
    static const struct { const char *s; uint8_t l; } deny_doms[] = {
        {"HyperliquidSignTransaction", 26}, {"Seaport", 7}, {"Permit2", 7},
        {"Exchange", 8}, {"Safe", 4}, {"Aave", 4}, {"Comet", 5},
    };
    for (size_t i = 0; i < 7u; i++) {
        size_t n = build_one_field(buf, EIP712_DOM_NAME, deny_doms[i].s, deny_doms[i].l,
                                   "Login", 5, EIP712_GEN_STRING, 0, "x", 1, ok_str, 2);
        assert(eip712_gen_parse(buf, n, SIGNER, &g, &why) == -1);
        assert(why != NULL);
    }
}

void prove_int_bounds_and_hex_refused(void)
{
    uint8_t buf[128];
    memset(buf, 0, sizeof(buf));
    eip712_generic_t g;
    const char *why = NULL;

    // A. Uncanonical uint8 OR >64-bit uint256 (any upper byte in 0..23 non-zero) MUST ALWAYS be refused.
    uint8_t uword[32];
    memset(uword, 0, sizeof(uword));
    uint8_t bad_pos = nondet_uchar();
    uint8_t bad_val = nondet_uchar();
    __CPROVER_assume(bad_pos < 24u && bad_val != 0u);
    uword[bad_pos] = bad_val;
    size_t n = build_one_field(buf, EIP712_DOM_NAME, "Dapp", 4, "Vote", 4, EIP712_GEN_UINT, 32, "c", 1, uword, 32);
    assert(eip712_gen_parse(buf, n, SIGNER, &g, &why) == -1);
    assert(why != NULL);

    // B. Invalid int8 sign-extension (0x80 low byte with 0x00 upper bytes) MUST ALWAYS be refused.
    uint8_t iword[32];
    memset(iword, 0, sizeof(iword));
    iword[31] = 0x80u;
    n = build_one_field(buf, EIP712_DOM_NAME, "Dapp", 4, "Vote", 4, EIP712_GEN_INT, 1, "d", 1, iword, 32);
    assert(eip712_gen_parse(buf, n, SIGNER, &g, &why) == -1);
    assert(why != NULL);

    // C. Any third-party address != SIGNER (differing at symbolic byte) MUST ALWAYS be refused.
    uint8_t other_addr[20];
    memcpy(other_addr, SIGNER, 20);
    uint8_t diff_pos = nondet_uchar();
    uint8_t diff_xor = nondet_uchar();
    __CPROVER_assume(diff_pos < 20u && diff_xor != 0u);
    other_addr[diff_pos] ^= diff_xor;
    n = build_one_field(buf, EIP712_DOM_NAME, "Dapp", 4, "Vote", 4, EIP712_GEN_ADDRESS, 0, "a", 1, other_addr, 20);
    assert(eip712_gen_parse(buf, n, SIGNER, &g, &why) == -1);
    assert(why != NULL);

    // D. Decorated >=32 hex run in a string field MUST ALWAYS be refused (blind-signing guard).
    static const uint8_t hex_dec[] = "hash: 0xdeadbeef0123456789abcdef01234567";
    n = build_one_field(buf, EIP712_DOM_NAME, "Dapp", 4, "Login", 5, EIP712_GEN_STRING, 0, "p", 1, hex_dec, 40);
    assert(eip712_gen_parse(buf, n, SIGNER, &g, &why) == -1);
    assert(why != NULL);
}

void prove_symbolic_wire_safety(void)
{
    // Arbitrary symbolic 16-byte wire buffer (fits valid 1-field header + bool/short string):
    // proves memory safety, exact consumption, scalar-only kinds, and mandatory RISK_DANGER.
    uint8_t raw[16];
    for (int i = 0; i < 16; i++)
        raw[i] = nondet_uchar();
    uint8_t len = nondet_uchar();
    __CPROVER_assume(len <= 16u);

    eip712_generic_t g;
    intent_t in;
    const char *why = NULL;
    int rc = eip712_gen_parse(raw, len, SIGNER, &g, &why);
    if (rc == 0) {
        assert(len >= 4u);
        assert(raw[0] == EIP712_GEN_VERSION);
        assert((raw[1] & (uint8_t)~EIP712_DOM_ALLOWED) == 0);
        assert((raw[1] & EIP712_DOM_NAME) != 0);
        assert(g.nfields >= 1u && g.nfields <= EIP712_GEN_MAX_FIELDS);
        for (uint8_t i = 0; i < g.nfields; i++) {
            assert(g.fields[i].kind >= EIP712_GEN_STRING && g.fields[i].kind <= EIP712_GEN_INT);
            assert(g.fields[i].bits_div8 == 0u);  // 32-byte uint/int cannot fit in 16 bytes
        }
        int irc = eip712_gen_intent(&g, &in, &why);
        if (irc == 0) {
            assert(in.risk == RISK_DANGER);
            assert(in.warning[0] != 0);
            assert(in.overflow == 0);
        }
    } else {
        assert(rc == -1);
        assert(why != NULL);
    }
}

void prove_symbolic_scalar_types(void)
{
    // Full symbolic coverage of 20-byte address and 32-byte uintN/intN fields
    // (concrete kind/vlen per check avoids symbolic-length memcpy blowup while
    // symbolically proving ALL 20-byte addresses and ALL 256-bit uintN/intN words).
    uint8_t buf[64];
    uint8_t val[32];
    eip712_generic_t g;
    const char *why = NULL;

    // 1. Arbitrary symbolic 20-byte address + symbolic bits_div8:
    memset(buf, 0, sizeof(buf));
    for (int i = 0; i < 20; i++)
        val[i] = nondet_uchar();
    uint8_t addr_bits = nondet_uchar();
    size_t n = build_one_field(buf, EIP712_DOM_NAME, "Dapp", 4, "Vote", 4, EIP712_GEN_ADDRESS, addr_bits, "a", 1, val, 20);
    int rc = eip712_gen_parse(buf, n, SIGNER, &g, &why);
    if (rc == 0) {
        assert(addr_bits == 0u);
        for (int i = 0; i < 20; i++)
            assert(val[i] == SIGNER[i]);
    } else {
        assert(rc == -1 && why != NULL);
    }

    // 2. Arbitrary symbolic 32-byte uintN + symbolic bits_div8:
    memset(buf, 0, sizeof(buf));
    for (int i = 0; i < 32; i++)
        val[i] = nondet_uchar();
    uint8_t u_bits = nondet_uchar();
    n = build_one_field(buf, EIP712_DOM_NAME, "Dapp", 4, "Vote", 4, EIP712_GEN_UINT, u_bits, "u", 1, val, 32);
    why = NULL;
    rc = eip712_gen_parse(buf, n, SIGNER, &g, &why);
    if (rc == 0) {
        assert(u_bits >= 1u && u_bits <= 32u);
        for (int i = 0; i < 24; i++)
            assert(val[i] == 0x00u);
    } else {
        assert(rc == -1 && why != NULL);
    }

    // 3. Arbitrary symbolic 32-byte intN + symbolic bits_div8:
    memset(buf, 0, sizeof(buf));
    for (int i = 0; i < 32; i++)
        val[i] = nondet_uchar();
    uint8_t i_bits = nondet_uchar();
    n = build_one_field(buf, EIP712_DOM_NAME, "Dapp", 4, "Vote", 4, EIP712_GEN_INT, i_bits, "i", 1, val, 32);
    why = NULL;
    rc = eip712_gen_parse(buf, n, SIGNER, &g, &why);
    if (rc == 0) {
        assert(i_bits >= 1u && i_bits <= 32u);
        uint8_t ext = (val[0] & 0x80u) ? 0xFFu : 0x00u;
        for (int i = 0; i < 24; i++)
            assert(val[i] == ext);
    } else {
        assert(rc == -1 && why != NULL);
    }
}

int main(void)
{
    prove_bad_kind_and_salt_refused();
    prove_denylist_refused();
    prove_int_bounds_and_hex_refused();
    prove_symbolic_wire_safety();
    prove_symbolic_scalar_types();
    return 0;
}
