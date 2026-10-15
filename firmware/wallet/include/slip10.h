// SLIP-10 key derivation for Ed25519 (Solana; hardened children only).
#pragma once

#include <stddef.h>
#include <stdint.h>

int slip10_ed25519_derive(const uint8_t *seed, size_t seed_len, const uint32_t *path, size_t n, uint8_t key[32],
                          uint8_t chain[32]);
