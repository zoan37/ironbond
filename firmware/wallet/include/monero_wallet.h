// Monero keys and addresses, Trezor-compatible: SLIP-10 Ed25519 at
// m/44'/128'/account', then Monero's own scheme on that key k:
//   spend = sc_reduce32(k), view = sc_reduce32(keccak(spend)),
//   address  = base58(0x12 || spend*G || view*G || checksum)
//   subaddress (major, minor) != (0, 0): m = Hs("SubAddr\0" || view || major || minor),
//   D = spend*G + m*G, C = view*D, address = base58(0x2a || D || C || checksum).
// Curve and scalar math: trezor-crypto's ed25519-donna (vendored).
// Signing (CLSAG, the host/device protocol) is designed in docs/monero.md, not built yet.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define XMR_ADDRESS_LEN 95

bool wallet_xmr_path_ok(const uint32_t *path, size_t n);
// Primary address (major = minor = 0) or a subaddress. out needs 96 bytes.
int xmr_address(const uint32_t *path, size_t n, uint32_t major, uint32_t minor, char *out, size_t cap);
// The private view key (lets a watch-only wallet see incoming funds; can't spend).
int xmr_view_key(const uint32_t *path, size_t n, uint8_t view[32]);
// Monero's base58: 8-byte blocks -> 11 characters (address checksum is the caller's).
int xmr_base58_encode(const uint8_t *data, size_t len, char *out, size_t cap);
