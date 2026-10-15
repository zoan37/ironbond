// Base58Check (legacy addresses, extended keys).
#pragma once

#include <stddef.h>
#include <stdint.h>

// Plain Base58 (Solana addresses). 0 on success.
int base58_encode(const uint8_t *data, size_t len, char *out, size_t cap);

// Appends the 4-byte double-SHA256 checksum and encodes. 0 on success.
int base58check_encode(const uint8_t *data, size_t len, char *out, size_t cap);
