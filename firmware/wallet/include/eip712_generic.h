// Safe Generic EIP-712 Clear-Signer (Scalar-Only Fallback).
//
// Only handles flat EIP-712 typed-data schemas composed strictly of human-readable
// scalar fields (string, address, bool, uint8..uint256, int8..int256).
// Hard-refuses:
//   - opaque byte blobs (bytes, bytes1..bytes32, domain salt)
//   - arrays and nested structs
//   - bare hex hashes disguised as strings (blocks blind signing)
//   - all high-risk / dedicated-decoder schemas (Permit, Permit2, Seaport,
//     Hyperliquid*, SafeTx, ForwardRequest, UserOperation, etc.)
// Always renders domain + every field on-device under RISK_WARN (warning screen
// + hold-to-confirm) and computes the EIP-712 digest directly on the device.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "intent.h"

#define EIP712_GEN_VERSION 1u
#define EIP712_GEN_MAX_FIELDS 10u
#define EIP712_GEN_MAX_IDENT 27u
#define EIP712_GEN_MAX_STR 96u
#define EIP712_GEN_MAX_DOMAIN_NAME 64u
#define EIP712_GEN_MAX_DOMAIN_VER 32u

// Domain presence bitmask (canonical EIP-712 order; salt/bytes32 is strictly refused).
#define EIP712_DOM_NAME 0x01u
#define EIP712_DOM_VERSION 0x02u
#define EIP712_DOM_CHAIN_ID 0x04u
#define EIP712_DOM_CONTRACT 0x08u
#define EIP712_DOM_ALLOWED (EIP712_DOM_NAME | EIP712_DOM_VERSION | EIP712_DOM_CHAIN_ID | EIP712_DOM_CONTRACT)

typedef enum {
    EIP712_GEN_STRING = 1,
    EIP712_GEN_ADDRESS = 2,
    EIP712_GEN_BOOL = 3,
    EIP712_GEN_UINT = 4,
    EIP712_GEN_INT = 5,
} eip712_gen_kind_t;

typedef struct {
    eip712_gen_kind_t kind;
    uint8_t bits_div8;                     // 0 for string/address/bool; 1..32 (8..256 bits) for uint/int
    char name[EIP712_GEN_MAX_IDENT + 1];   // Solidity identifier
    char str[EIP712_GEN_MAX_STR + 1];      // STRING value (NUL-terminated)
    uint8_t word[32];                      // ADDRESS (in [0..19]), BOOL (in [0]), UINT/INT (32B BE two's comp)
} eip712_gen_field_t;

typedef struct {
    uint8_t domain_mask;
    char domain_name[EIP712_GEN_MAX_DOMAIN_NAME + 1];
    char domain_version[EIP712_GEN_MAX_DOMAIN_VER + 1];
    uint64_t chain_id;
    uint8_t verifying_contract[20];
    char primary_type[EIP712_GEN_MAX_IDENT + 1];
    uint8_t nfields;
    eip712_gen_field_t fields[EIP712_GEN_MAX_FIELDS];
} eip712_generic_t;

// Parse and strictly validate canonical binary generic EIP-712 payload.
// `signer_addr` is this wallet's 20-byte Ethereum address: any `address` field
// that does not match `signer_addr` is hard-refused (blocks delegatee/manager/
// spender/taker drain schemas). Integer values are capped to signed/unsigned 64-bit
// range (blocks opaque 256-bit call hashes & unlimited approvals).
// Returns 0 on success, -1 on refusal (*why set to a human-readable reason).
int eip712_gen_parse(const uint8_t *raw, size_t len, const uint8_t signer_addr[20], eip712_generic_t *out,
                     const char **why);

// Populate on-device review intent (always RISK_DANGER 3s hold, unspoofable
// "Domain ..." labels, canonical field type prefixes, and exact lay_exact strings).
int eip712_gen_intent(const eip712_generic_t *g, intent_t *in, const char **why);

// Compute exact EIP-712 digest keccak256(0x19 0x01 || domainSeparator || structHash).
void eip712_gen_digest(const eip712_generic_t *g, uint8_t out[32]);
