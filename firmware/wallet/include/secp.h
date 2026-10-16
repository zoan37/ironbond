#pragma once

#include <stdint.h>

#include "secp256k1.h"

// Shared signing context, created on first use and blinded with hardware
// randomness (side-channel protection; signatures stay RFC 6979 deterministic).
const secp256k1_context *secp_ctx(void);

// ECDSA over a 32-byte digest with RFC 6979 nonces, low-S. recid is the
// recovery id (0/1): EIP-1559 y_parity, or v - 27 for EIP-712/personal_sign.
int secp_sign_recoverable(const uint8_t digest[32], const uint8_t priv[32], uint8_t r[32], uint8_t s[32], int *recid);

// Bitcoin Core's signer: RFC 6979, retried with extra entropy (counter 1, 2, ...)
// until r < 2^255 ("low R", one byte shorter in DER). Deterministic.
int secp_sign_low_r(const uint8_t digest[32], const uint8_t priv[32], uint8_t r[32], uint8_t s[32]);

// Compressed public key (33 bytes) for priv.
int secp_pubkey33(const uint8_t priv[32], uint8_t out[33]);

// Anti-exfil signing (ECDSA sign-to-contract), so a malicious device can't hide
// key bits in its nonces. Same construction as secp256k1-zkp's anti-exfil
// module, built here on libsecp256k1's public API (zkp is a test oracle only):
//   host:   picks random host_data, sends commit = TaggedHash("s2c/ecdsa/data", host_data)
//   device: k0 = RFC6979(digest, priv, extra = commit), sends R0 = k0*G (33 bytes)
//   host:   reveals host_data
//   device: k = k0 + TaggedHash("s2c/ecdsa/point", R0 || host_data); signs with k
//   host:   checks r == x(R0 + tweak*G) and that the signature verifies
// The final nonce is random from the device's point of view, so it can't carry data.
void secp_ae_host_commit(const uint8_t host_data[32], uint8_t commit[32]);
int secp_ae_signer_commit(const uint8_t digest[32], const uint8_t priv[32], const uint8_t commit[32], uint8_t r0[33]);
int secp_ae_sign(const uint8_t digest[32], const uint8_t priv[32], const uint8_t host_data[32], uint8_t r[32], uint8_t s[32],
                 int *recid);

// Taproot (BIP86 key path, no script tree). internal = x-only P of priv;
// output = x-only Q = P + TaggedHash("TapTweak", P)*G, what the address encodes.
int secp_taproot_keys(const uint8_t priv[32], uint8_t internal[32], uint8_t output[32]);
// BIP340 signature by the tweaked key over msg (a BIP341 sighash). aux: fresh
// randomness (BIP340 recommends it against side channels).
int secp_taproot_sign(const uint8_t priv[32], const uint8_t msg[32], const uint8_t aux[32], uint8_t sig[64]);
