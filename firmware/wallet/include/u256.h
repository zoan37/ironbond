// 256-bit unsigned integers as 32 big-endian bytes, just enough for amounts.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t b[32];
} u256_t;

// len <= 32 bytes, big-endian, right-aligned. Returns -1 if len > 32.
int u256_from_be(u256_t *out, const uint8_t *be, size_t len);
void u256_from_u64(u256_t *out, uint64_t v);
bool u256_is_zero(const u256_t *a);
// True for amounts no real balance reaches (>= 2^128), e.g. type(uint256).max.
bool u256_is_effectively_unlimited(const u256_t *a);
// True if a >= 2^128 OR a >= 10^(decimals + 12) (1 trillion whole tokens).
bool u256_is_effectively_unlimited_dec(const u256_t *a, unsigned decimals);
// True if a >= v.
bool u256_gte_u64(const u256_t *a, uint64_t v);
// out = a * m. Returns -1 on overflow.
int u256_mul_u64(u256_t *out, const u256_t *a, uint64_t m);
// Decimal with `decimals` fractional digits, trailing zeros trimmed, thousands
// separators in the integer part: 1234500000 with 6 decimals -> "1,234.5".
int u256_to_decimal(const u256_t *a, unsigned decimals, char *out, size_t cap);
