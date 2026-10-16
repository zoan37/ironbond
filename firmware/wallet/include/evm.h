// EVM transactions: strict EIP-1559 decoding and clear-signing.
//
// Policy (first principles: refuse what you can't explain):
//   - only type-2 (EIP-1559) transactions; type 4 (EIP-7702 delegation) is refused;
//   - only known chains; contract calls only for decoders below, against a
//     compiled-in token list. Everything else is refused, never blind-signed;
//   - approvals and operator grants are decoded with a risk level so the UI
//     can put a warning screen and hold-to-confirm in front of them.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "feeguard.h"
#include "intent.h"
#include "u256.h"

typedef struct {
    uint64_t chain_id, nonce, gas_limit;
    u256_t max_priority_fee, max_fee, value;
    bool has_to;
    uint8_t to[20];
    const uint8_t *data;
    size_t data_len;
    size_t access_list_len;
} evm_tx_t;

typedef struct {
    uint64_t chain_id;
    const char *name;
    uint32_t rgb;
    const char *native;  // fee and value symbol
    fee_limits_t fee;    // in wei, on the max fee (gas limit x max fee per gas)
} evm_chain_t;

typedef struct {
    uint64_t chain_id;
    const char *address;  // EIP-55
    const char *symbol;
    uint8_t decimals;
} evm_token_t;

extern const evm_chain_t evm_chains[];
extern const size_t evm_chain_count;
extern const evm_token_t evm_tokens[];
extern const size_t evm_token_count;

const evm_chain_t *evm_chain(uint64_t chain_id);

// raw = 0x02 || rlp([...]) without signature. On error *why says why (for the user).
int evm_parse_tx(const uint8_t *raw, size_t len, evm_tx_t *tx, const char **why);

// Decode to an intent, or refuse (-1, *why set).
int evm_tx_intent(const evm_tx_t *tx, intent_t *out, const char **why);

// Signing digest of an unsigned typed transaction: keccak256(raw).
void evm_tx_digest(const uint8_t *raw, size_t len, uint8_t digest[32]);
