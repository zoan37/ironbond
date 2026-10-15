// Off-chain token approvals: EIP-2612 permit and Uniswap Permit2 PermitSingle.
// A signature here moves no tokens by itself but lets the spender take them
// later, without gas or a visible transaction: the favourite drainer trick of
// 2024-2025. The device rebuilds the EIP-712 hash from decoded fields and
// shows who may spend what, how much, until when.
#pragma once

#include <stdint.h>

#include "intent.h"

typedef enum { PERMIT_EIP2612 = 0, PERMIT2_SINGLE = 1 } permit_kind_t;

typedef struct {
    permit_kind_t kind;
    uint64_t chain_id;
    uint8_t token[20];         // EIP-2612: the token (verifyingContract); Permit2: details.token
    char domain_name[40];      // EIP-2612 only, e.g. "USD Coin"
    char domain_version[8];    // EIP-2612 only, e.g. "2"
    uint8_t owner[20];         // EIP-2612: must be the signing account
    uint8_t spender[20];
    uint8_t value[32];         // EIP-2612 value / Permit2 amount (uint160)
    uint8_t nonce[32];         // EIP-2612 nonce (uint256) / Permit2 nonce (uint48, right-aligned)
    uint64_t deadline;         // EIP-2612 deadline / Permit2 sigDeadline (seconds)
    uint64_t expiration;       // Permit2 allowance expiration (seconds)
} permit_t;

extern const uint8_t PERMIT2_ADDRESS[20];

// signer: the account that will sign (EIP-2612 owner must match).
int permit_intent(const permit_t *p, const uint8_t signer[20], intent_t *out, const char **why);
void permit_digest(const permit_t *p, uint8_t digest[32]);
