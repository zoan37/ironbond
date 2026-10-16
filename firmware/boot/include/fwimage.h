// Signed firmware images: what the bootloader checks before it runs anything.
//
//   [ header (1 KB) | payload (the application binary, vector table first) ]
//
// 1 KB keeps the payload's vector table aligned for VTOR on the U585.
//
// The header holds the version, the payload's SHA-256 and up to three BIP340
// Schnorr signatures over TaggedHash("clearsign/fw/v1", header without sigs).
// A valid image needs 2 signatures from distinct keys of the bootloader's
// 3-key set, and a version >= the anti-rollback minimum. Verification uses
// libsecp256k1's schnorrsig module (already vendored; no new dependency).
#pragma once

#include <stddef.h>
#include <stdint.h>

#define FW_MAGIC "CSFW"
#define FW_HEADER_SIZE 1024
#define FW_KEYS 3
#define FW_THRESHOLD 2

typedef struct {
    char magic[4];             // "CSFW"
    uint8_t format;            // 1
    uint8_t sig_mask;          // bit i: sigs[i] is present (by key i)
    uint8_t reserved[2];       // 0
    uint32_t version;          // monotonic, e.g. 0x00010203 for 1.2.3 (LE)
    uint32_t payload_size;     // LE
    uint8_t payload_hash[32];  // SHA-256 of the payload
    uint8_t build_id[20];      // git commit of the source (informational)
    uint8_t sigs[FW_KEYS][64]; // BIP340 signatures
    uint8_t pad[764];          // reserved, must be 0
} fw_header_t;

_Static_assert(sizeof(fw_header_t) == FW_HEADER_SIZE, "header layout");

// The 32-byte message every key signs (covers everything but sig_mask and sigs).
void fw_signing_hash(const fw_header_t *h, uint8_t out[32]);

// Checks an image. keys: the bootloader's x-only public keys. Returns FW_VALID
// (and *version) only for a good image; anything else (with *why) means refuse.
// Callers must compare against FW_VALID, never test for zero / non-zero.
#define FW_VALID 0x6A95C33Cu
uint32_t fw_verify(const uint8_t *image, size_t len, const uint8_t keys[FW_KEYS][32], uint32_t min_version,
              uint32_t *version, const char **why);
