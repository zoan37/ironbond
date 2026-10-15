// EIP-712 hashing for flat structs (no nested types), which covers Hyperliquid
// user actions and EIP-2612 permits. Nested or unknown schemas are refused
// upstream rather than hashed generically.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum { EIP712_STRING, EIP712_ADDRESS, EIP712_UINT64, EIP712_UINT256, EIP712_BOOL } eip712_type_t;

typedef struct {
    const char *name;
    eip712_type_t type;
    const char *str;      // STRING
    const uint8_t *addr;  // ADDRESS (20 bytes)
    uint64_t u64;         // UINT64, and UINT256 when u256 is NULL
    const uint8_t *u256;  // UINT256 (32 bytes big-endian), optional
    bool b;               // BOOL
} eip712_field_t;

void eip712_hash_struct(const char *type_name, const eip712_field_t *fields, size_t n, uint8_t out[32]);
// keccak256(0x19 0x01 || domain_separator || struct_hash)
void eip712_digest(const uint8_t domain_separator[32], const uint8_t struct_hash[32], uint8_t out[32]);
