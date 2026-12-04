// EIP-712 hashing for flat structs (no nested types), which covers Hyperliquid
// user actions and EIP-2612 permits. Nested or unknown schemas are refused
// upstream rather than hashed generically.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    EIP712_STRING,
    EIP712_ADDRESS,
    EIP712_UINT8,    // u64 (0..255)
    EIP712_UINT64,
    EIP712_UINT256,
    EIP712_BOOL,
    EIP712_UINT160,  // u256 (32-byte big-endian; must fit 160 bits)
    EIP712_UINT48,   // u64
    EIP712_BYTES32,  // u256 (32 raw bytes)
    EIP712_STRUCT,   // u256 = hash of the nested struct (or array of structs); struct_type = its type name
} eip712_type_t;

typedef struct {
    const char *name;
    eip712_type_t type;
    const char *str;      // STRING
    const uint8_t *addr;  // ADDRESS (20 bytes)
    uint64_t u64;         // UINT64, and UINT256 when u256 is NULL
    const uint8_t *u256;  // UINT256 (32 bytes big-endian), optional
    bool b;               // BOOL
    const char *struct_type;  // STRUCT: e.g. "PermitDetails"
} eip712_field_t;

void eip712_hash_struct(const char *type_name, const eip712_field_t *fields, size_t n, uint8_t out[32]);
// Same, with the referenced struct types' encodings appended to the type string
// (EIP-712 encodeType), e.g. "PermitDetails(address token,uint160 amount,...)".
void eip712_hash_struct_ex(const char *type_name, const eip712_field_t *fields, size_t n, const char *referenced,
                           uint8_t out[32]);
// keccak256(0x19 0x01 || domain_separator || struct_hash)
void eip712_digest(const uint8_t domain_separator[32], const uint8_t struct_hash[32], uint8_t out[32]);
