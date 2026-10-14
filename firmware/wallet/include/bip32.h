// BIP32 private derivation on secp256k1. Written here, on vendored
// libsecp256k1 (key math) and HMAC-SHA512.
#pragma once

#include <stddef.h>
#include <stdint.h>

#define BIP32_HARDENED 0x80000000u
#define BIP32_MAX_DEPTH 10

typedef struct {
    uint8_t key[32];
    uint8_t chain[32];
} bip32_node_t;

int bip32_master(const uint8_t *seed, size_t len, bip32_node_t *out);
int bip32_child(const bip32_node_t *parent, uint32_t index, bip32_node_t *child);

// "m/44'/60'/0'/0/0" (h or H also mean hardened). Returns 0 on success.
int bip32_parse_path(const char *s, uint32_t *path, size_t max, size_t *n);

// Master + path in one step. Wipes intermediates.
int bip32_derive(const uint8_t *seed, size_t seed_len, const uint32_t *path, size_t n, bip32_node_t *out);
