// Monero keys and addresses, Trezor-compatible: SLIP-10 Ed25519 at
// m/44'/128'/account', then Monero's own scheme on that key k:
//   spend = sc_reduce32(k), view = sc_reduce32(keccak(spend)),
//   address  = base58(0x12 || spend*G || view*G || checksum)
//   subaddress (major, minor) != (0, 0): m = Hs("SubAddr\0" || view || major || minor),
//   D = spend*G + m*G, C = view*D, address = base58(0x2a || D || C || checksum).
// Curve and scalar math: trezor-crypto's ed25519-donna (vendored).
// Key images (stage 2a) are built; signing (CLSAG) is designed in docs/monero.md, not built yet.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define XMR_ADDRESS_LEN 95

bool wallet_xmr_path_ok(const uint32_t *path, size_t n);
// Primary address (major = minor = 0) or a subaddress. out needs 96 bytes.
int xmr_address(const uint32_t *path, size_t n, uint32_t major, uint32_t minor, char *out, size_t cap);
// The address's public keys: (spend, view) for the primary address, (D, C) for a subaddress.
int xmr_public_keys(const uint32_t *path, size_t n, uint32_t major, uint32_t minor, uint8_t spend_pub[32],
                    uint8_t view_pub[32]);
// The private view key (lets a watch-only wallet see incoming funds; can't spend).
int xmr_view_key(const uint32_t *path, size_t n, uint8_t view[32]);
// Monero's base58: 8-byte blocks -> 11 characters (address checksum is the caller's).
int xmr_base58_encode(const uint8_t *data, size_t len, char *out, size_t cap);

// ---- key images (docs/monero.md, stage 2a) ------------------------------------------------

// The key image of one output the account received, with Monero's proof for it (a
// ring signature of size 1 over the key image, as wallet2's export_key_images makes;
// a view-only wallet checks it on import). The host supplies only public data:
//   tx_pub  R, the transaction public key the output was paid with (the main one,
//           or the output's additional key for subaddress payments)
//   index   the output's index in the transaction
//   major, minor  the subaddress it was paid to (0, 0 = primary address)
//   out_key P, the output's one-time public key
// The device derives the one-time secret x = Hs(8aR || index) + b (+ subaddress m)
// itself and refuses unless x*G == P, so a host can't get a key image (or a proof)
// for any scalar it likes. ki = x * Hp(P); sig = c || r. Returns 0, or -1 if the
// output isn't this account's.
int xmr_key_image(const uint32_t *path, size_t n, const uint8_t tx_pub[32], uint32_t index, uint32_t major,
                  uint32_t minor, const uint8_t out_key[32], uint8_t ki[32], uint8_t sig[64]);

// Primitives, exposed for tests against Monero's tests/crypto/tests.txt.
void xmr_hash_to_scalar(const uint8_t *data, size_t len, uint8_t out[32]);
int xmr_hash_to_point(const uint8_t hash[32], uint8_t out[32]);  // ge_fromfe_frombytes_vartime, no cofactor
void xmr_hash_to_ec(const uint8_t key[32], uint8_t out[32]);      // Hp: the above on keccak(key), times 8
int xmr_key_derivation(const uint8_t pub[32], const uint8_t sec[32], uint8_t out[32]);  // 8 * sec * pub
void xmr_derive_secret_key(const uint8_t derivation[32], uint32_t index, const uint8_t base[32], uint8_t out[32]);
int xmr_generate_key_image(const uint8_t pub[32], const uint8_t sec[32], uint8_t out[32]);
// check_ring_signature for a ring of one key.
bool xmr_ring1_check(const uint8_t prefix[32], const uint8_t image[32], const uint8_t pub[32], const uint8_t sig[64]);
