#include "permit.h"

#include <stdio.h>
#include <string.h>

#include "eip712.h"
#include "eth.h"
#include "evm.h"
#include "hyperliquid.h"
#include "u256.h"

const uint8_t PERMIT2_ADDRESS[20] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0xd4, 0x73, 0x03, 0x0f,
                                     0x11, 0x6d, 0xde, 0xe9, 0xf6, 0xb4, 0x3a, 0xc7, 0x8b, 0xa3};

#define YEAR_SECONDS (365ull * 24 * 3600)

static const evm_token_t *token_info(uint64_t chain, const uint8_t addr[20])
{
    for (size_t i = 0; i < evm_token_count; i++) {
        uint8_t a[20];
        if (evm_tokens[i].chain_id == chain && eth_parse_address(evm_tokens[i].address, a) == 0 &&
            !memcmp(a, addr, 20))
            return &evm_tokens[i];
    }
    return NULL;
}

void permit_digest(const permit_t *p, uint8_t digest[32])
{
    uint8_t dom[32], sh[32];
    if (p->kind == PERMIT_EIP2612) {
        eip712_field_t d[] = {
            {.name = "name", .type = EIP712_STRING, .str = p->domain_name},
            {.name = "version", .type = EIP712_STRING, .str = p->domain_version},
            {.name = "chainId", .type = EIP712_UINT256, .u64 = p->chain_id},
            {.name = "verifyingContract", .type = EIP712_ADDRESS, .addr = p->token},
        };
        eip712_hash_struct("EIP712Domain", d, 4, dom);
        eip712_field_t m[] = {
            {.name = "owner", .type = EIP712_ADDRESS, .addr = p->owner},
            {.name = "spender", .type = EIP712_ADDRESS, .addr = p->spender},
            {.name = "value", .type = EIP712_UINT256, .u256 = p->value},
            {.name = "nonce", .type = EIP712_UINT256, .u256 = p->nonce},
            {.name = "deadline", .type = EIP712_UINT256, .u64 = p->deadline},
        };
        eip712_hash_struct("Permit", m, 5, sh);
    } else {
        eip712_field_t d[] = {
            {.name = "name", .type = EIP712_STRING, .str = "Permit2"},
            {.name = "chainId", .type = EIP712_UINT256, .u64 = p->chain_id},
            {.name = "verifyingContract", .type = EIP712_ADDRESS, .addr = PERMIT2_ADDRESS},
        };
        eip712_hash_struct("EIP712Domain", d, 3, dom);
        static const char details_type[] = "PermitDetails(address token,uint160 amount,uint48 expiration,uint48 nonce)";
        uint64_t nonce48 = 0;
        for (int i = 26; i < 32; i++)
            nonce48 = (nonce48 << 8) | p->nonce[i];
        eip712_field_t det[] = {
            {.name = "token", .type = EIP712_ADDRESS, .addr = p->token},
            {.name = "amount", .type = EIP712_UINT160, .u256 = p->value},
            {.name = "expiration", .type = EIP712_UINT48, .u64 = p->expiration},
            {.name = "nonce", .type = EIP712_UINT48, .u64 = nonce48},
        };
        uint8_t det_hash[32];
        eip712_hash_struct("PermitDetails", det, 4, det_hash);
        eip712_field_t m[] = {
            {.name = "details", .type = EIP712_STRUCT, .u256 = det_hash, .struct_type = "PermitDetails"},
            {.name = "spender", .type = EIP712_ADDRESS, .addr = p->spender},
            {.name = "sigDeadline", .type = EIP712_UINT256, .u64 = p->deadline},
        };
        eip712_hash_struct_ex("PermitSingle", m, 3, details_type, sh);
    }
    eip712_digest(dom, sh, digest);
}

int permit_intent(const permit_t *p, const uint8_t signer[20], intent_t *in, const char **why)
{
    char s[100], t[40];
    const evm_chain_t *ch = evm_chain(p->chain_id);
    const evm_token_t *tok = token_info(p->chain_id, p->token);
    *why = NULL;
    if (p->kind != PERMIT_EIP2612 && p->kind != PERMIT2_SINGLE)
        *why = "Unknown permit kind: refusing to sign";
    else if (!ch)
        *why = "Unknown chain ID: refusing to sign";
    else if (!tok)
        *why = "Permit for an unknown token: refusing to blind-sign";
    else if (p->kind == PERMIT_EIP2612 && memcmp(p->owner, signer, 20))
        *why = "This permit is for a different account";
    else if (p->kind == PERMIT2_SINGLE) {
        for (int i = 0; i < 12; i++)  // amount is uint160
            if (p->value[i])
                *why = "Malformed Permit2 amount";
        for (int i = 0; i < 26; i++)  // nonce is uint48
            if (p->nonce[i])
                *why = "Malformed Permit2 nonce";
        if (p->expiration > 0xffffffffffffull)  // expiration is uint48
            *why = "Malformed Permit2 expiration";
    }
    if (*why)
        return -1;

    u256_t amount;
    u256_from_be(&amount, p->value, 32);
    // >= 2^128 or >= 10^(decimals+12) counts as unlimited (covers uint256/uint160 max and 2^128-1).
    bool unlimited = u256_is_effectively_unlimited_dec(&amount, tok->decimals);
    snprintf(s, sizeof(s), "%s %s", p->kind == PERMIT2_SINGLE ? "Permit2" : "Permit", tok->symbol);
    intent_init(in, ch->name, ch->rgb, s);
    if (unlimited)
        snprintf(s, sizeof(s), "UNLIMITED %s", tok->symbol);
    else if (u256_to_decimal(&amount, tok->decimals, s, sizeof(s) - 8) == 0) {
        size_t slen = strlen(s);
        snprintf(s + slen, sizeof(s) - slen, " %s", tok->symbol);
    }
    intent_add(in, "Allowance", s, 0);
    char a[ETH_ADDR_STR];
    eth_checksum_address(p->spender, a);
    intent_add(in, "Spender", a, 1);

    uint64_t until = p->kind == PERMIT2_SINGLE ? p->expiration : p->deadline;
    if (p->kind == PERMIT2_SINGLE && until == 0)
        snprintf(t, sizeof(t), "Block when submitted");
    else
        format_utc(until, t, sizeof(t));
    intent_add(in, p->kind == PERMIT2_SINGLE ? "Allowance expires" : "Permit valid until", t, 0);
    if (p->kind == PERMIT2_SINGLE) {
        format_utc(p->deadline, t, sizeof(t));
        intent_add(in, "Signature valid until", t, 0);
    }

    // No clock on the device: "long-lived" checks both allowance expiry and sigDeadline.
    bool long_lived = (p->deadline > UINT64_MAX - YEAR_SECONDS) || (until > p->deadline + YEAR_SECONDS) ||
                      (until > 4102444800ull) || (p->deadline > 4102444800ull);  // > 1 year, or past 2100
    in->risk = (unlimited || long_lived) ? RISK_DANGER : RISK_WARN;
    snprintf(in->warning, sizeof(in->warning),
             "%s signature, no transaction: the spender can take %s %s later, with no further prompt.",
             unlimited ? "UNLIMITED off-chain approval" : "Off-chain approval", unlimited ? "ALL your" : "this much",
             tok->symbol);
    return 0;
}
