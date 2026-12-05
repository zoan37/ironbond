#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Self-contained, zero-heap NIST P-256 (secp256r1) primitives for OPTIGA Trust M
// V1/V3 ECDH-OPRF and ECDSA Protected Update manifests.

// Derive a valid P-256 private scalar (1 <= sk < n) deterministically from seed.
void p256_derive_key(const uint8_t seed[32], uint8_t sk[32]);

// Compute uncompressed public key 0x04 || x || y from private scalar sk.
bool p256_public_key(const uint8_t sk[32], uint8_t pub65[65]);

// Hash a 32-byte input onto a valid P-256 curve point 0x04 || x || y (try-and-increment).
bool p256_hash_to_point(const uint8_t msg[32], uint8_t pt65[65]);

// Deterministic RFC 6979 ECDSA-SHA256 sign over a 32-byte digest.
// Outputs raw 64-byte r || s (big-endian), suitable for COSE_Sign1 ES256.
bool p256_ecdsa_sign_digest(const uint8_t sk[32], const uint8_t digest[32], uint8_t sig64[64]);

// Encode raw 64-byte r || s signature as ASN.1 DER SEQUENCE { INTEGER r, INTEGER s }.
// Returns DER byte length (max 72).
size_t p256_sig_to_der(const uint8_t sig64[64], uint8_t der[72]);

// Compute P-256 scalar multiplication x-coordinate (for host tests / verification).
bool p256_ecdh(const uint8_t sk[32], const uint8_t peer_pub65[65], uint8_t shared32[32]);
