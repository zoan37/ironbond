// Signed firmware images (Hybrid Post-Quantum Format 2): what the bootloader checks
// before it runs anything.
//
//   [ header (16 KB) | payload (the application binary, vector table first) ]
//
// 16 KB keeps the payload's vector table cleanly aligned for VTOR on the STM32U585.
//
// Each signer slot holds BOTH a classical BIP340 Schnorr signature (64 B) AND a
// post-quantum NIST FIPS 204 ML-DSA-65 signature (3309 B) over
// TaggedHash("ironbond/fw/v2", header without sig_mask/sigs/pq_sigs).
//
// A valid image requires 2 of 3 distinct signers where BOTH signatures verify.
// Breaking either secp256k1 OR ML-DSA-65 alone is insufficient to forge firmware.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "mldsa_native.h"

#define FW_MAGIC "IBFW"
#define FW_FORMAT 2
#define FW_HEADER_SIZE 16384
#define FW_KEYS 3
#define FW_THRESHOLD 2
#define FW_PQ_SIG_SIZE MLDSA65_BYTES            // 3309
#define FW_PQ_PK_SIZE MLDSA65_PUBLICKEYBYTES    // 1952

typedef struct {
    uint8_t schnorr[32];               // BIP340 x-only public key
    uint8_t mldsa65[FW_PQ_PK_SIZE];    // NIST FIPS 204 ML-DSA-65 public key
} fw_key_t;

typedef struct {
    char magic[4];                           // "IBFW"
    uint8_t format;                          // 2 (hybrid BIP340 + ML-DSA-65)
    uint8_t sig_mask;                        // bit i: both sigs[i] and pq_sigs[i] present
    uint8_t reserved[2];                     // 0
    uint32_t version;                        // monotonic, e.g. 0x00010203 for 1.2.3 (LE)
    uint32_t payload_size;                   // LE
    uint8_t payload_hash[32];                // SHA-256 of the payload
    uint8_t build_id[20];                    // git commit of the source (informational)
    uint8_t sigs[FW_KEYS][64];               // BIP340 Schnorr signatures
    uint8_t pq_sigs[FW_KEYS][FW_PQ_SIG_SIZE]; // ML-DSA-65 signatures (ctx = "ironbond/fw/v2")
    uint8_t pad[6197];                       // reserved, must be 0
} fw_header_t;

_Static_assert(sizeof(fw_header_t) == FW_HEADER_SIZE, "header layout");

// The 32-byte message every key signs (covers everything except sig_mask, sigs, pq_sigs).
void fw_signing_hash(const fw_header_t *h, uint8_t out[32]);

// Checks an image against the 3 hybrid (BIP340 + ML-DSA-65) public keys.
// Returns FW_VALID (and *version) only for a good image; anything else (with *why) means refuse.
// Callers must compare against FW_VALID, never test for zero / non-zero.
#define FW_VALID 0x6A95C33Cu
uint32_t fw_verify(const uint8_t *image, size_t len, const fw_key_t keys[FW_KEYS], uint32_t min_version,
                   uint32_t *version, const char **why);
