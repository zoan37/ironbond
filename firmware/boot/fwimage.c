#include "fwimage.h"

#include <string.h>

#include "mldsa_native.h"
#include "secp256k1.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_schnorrsig.h"
#include "sha2.h"

static const char FW_TAG[] = "ironbond/fw/v2";

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint8_t nonzero_bytes(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++)
        acc |= p[i];
    return acc;
}

// Compute TaggedHash("ironbond/fw/v2", header with sig_mask/sigs/pq_sigs zeroed)
// without copying a 16 KB struct onto the stack.
void fw_signing_hash(const fw_header_t *h, uint8_t out[32])
{
    uint8_t th[32], zeros[64];
    memset(zeros, 0, sizeof(zeros));
    sha256_Raw((const uint8_t *)FW_TAG, sizeof(FW_TAG) - 1, th);

    SHA256_CTX c;
    sha256_Init(&c);
    sha256_Update(&c, th, 32);
    sha256_Update(&c, th, 32);

    // First 68 bytes of header, with sig_mask zeroed.
    uint8_t prefix[68];
    memcpy(prefix, h, sizeof(prefix));
    prefix[5] = 0;  // sig_mask
    sha256_Update(&c, prefix, sizeof(prefix));

    // Zeroed sigs + pq_sigs (192 + 9927 = 10119 bytes), streamed in 64-byte chunks.
    size_t sig_bytes = sizeof(h->sigs) + sizeof(h->pq_sigs);
    while (sig_bytes > 0) {
        size_t chunk = sig_bytes < sizeof(zeros) ? sig_bytes : sizeof(zeros);
        sha256_Update(&c, zeros, chunk);
        sig_bytes -= chunk;
    }

    // Trailing pad (6197 bytes)
    sha256_Update(&c, h->pad, sizeof(h->pad));
    sha256_Final(&c, out);
}

static uint32_t fh(uint32_t x)
{
    volatile uint32_t v = x;
    return v;
}

// One full check. Returns FW_VALID, or 0 with *why set.
static uint32_t fw_check(const uint8_t *image, size_t len, const fw_key_t keys[FW_KEYS], uint32_t min_version,
                         uint32_t *version, const char **why)
{
    uint8_t digest[32];
    if (len < sizeof(fw_header_t)) {
        *why = "Image too short";
        return 0;
    }
    // Read header fields directly from image (aligned copy via static struct avoided to keep reentrancy clean;
    // unaligned-safe field access via memcpy for u32s).
    const fw_header_t *h = (const fw_header_t *)image;
    uint32_t ver = le32((const uint8_t *)&h->version), size = le32((const uint8_t *)&h->payload_size);
    uint8_t nz = h->reserved[0] | h->reserved[1] | nonzero_bytes(h->pad, sizeof(h->pad));
    if (memcmp(h->magic, FW_MAGIC, 4) || h->format != FW_FORMAT || nz || (h->sig_mask & ~((1u << FW_KEYS) - 1)) ||
        ver == 0u || (ver >> 24) != 0u) {
        *why = "Not an ironbond firmware image";
        return 0;
    }
    if (size != len - sizeof(fw_header_t)) {
        *why = "Image size doesn't match its header";
        return 0;
    }
    sha256_Raw(image + sizeof(fw_header_t), size, digest);
    if (memcmp(digest, h->payload_hash, 32)) {
        *why = "Image is corrupted (hash mismatch)";
        return 0;
    }

    // Ensure all FW_KEYS slots hold distinct classical and PQ public keys so 2-of-3 never degrades to 1-of-2.
    for (int i = 0; i < FW_KEYS; i++) {
        for (int j = i + 1; j < FW_KEYS; j++) {
            if (memcmp(keys[i].schnorr, keys[j].schnorr, sizeof(keys[i].schnorr)) == 0 ||
                memcmp(keys[i].mldsa65, keys[j].mldsa65, sizeof(keys[i].mldsa65)) == 0) {
                *why = "Duplicate firmware signing keys configured";
                return 0;
            }
        }
    }

    secp256k1_selftest();
    const secp256k1_context *ctx = secp256k1_context_static;
    int good = 0;
    fw_signing_hash(h, digest);
    for (int i = 0; i < FW_KEYS; i++) {
        if ((h->sig_mask >> i) & 1) {
            secp256k1_xonly_pubkey pk;
            int schnorr_ok = secp256k1_xonly_pubkey_parse(ctx, &pk, keys[i].schnorr) &&
                             secp256k1_schnorrsig_verify(ctx, h->sigs[i], digest, 32, &pk);
            int pq_ok = ironbond_mldsa65_verify(h->pq_sigs[i], digest, 32, (const uint8_t *)FW_TAG,
                                                sizeof(FW_TAG) - 1, keys[i].mldsa65) == 0;
            if (schnorr_ok && pq_ok) {
                good++;
            } else {
                good = -100;  // any present-but-invalid classical OR PQ signature taints the image
            }
        } else {
            // Unused signature slots must be all zero (no smuggling unverified bytes).
            if (nonzero_bytes(h->sigs[i], 64) || nonzero_bytes(h->pq_sigs[i], FW_PQ_SIG_SIZE))
                good = -100;
        }
    }
    if (good < FW_THRESHOLD) {
        *why = good < 0 ? "Image has an invalid signature" : "Image is not signed by 2 of the 3 firmware keys";
        return 0;
    }
    if (ver < min_version) {
        *why = "Image is older than the installed firmware (downgrade blocked)";
        return 0;
    }
    *version = ver;
    return FW_VALID;
}

// Glitch hardening: the whole check runs twice and both runs must independently
// return FW_VALID. Each comparison loads its own constant from memory (one of
// them inverted), so the compiler can't keep a single register that one skipped
// instruction would corrupt for both. The result is FW_VALID only when both runs
// agreed: it is computed from both, not set by a branch. tools/faultsim.py tests
// this one skipped instruction at a time.
static volatile const uint32_t k_valid = FW_VALID, k_valid_inv = ~FW_VALID;

uint32_t fw_verify(const uint8_t *image, size_t len, const fw_key_t keys[FW_KEYS], uint32_t min_version,
                   uint32_t *version, const char **why)
{
    uint32_t v1 = 0, v2 = 0;
    *version = 0;
    volatile uint32_t r1 = fw_check(image, len, keys, min_version, &v1, why);
    volatile uint32_t r2 = fw_check(image, len, keys, min_version, &v2, why);
    if (r1 != k_valid)
        return 0;
    if (~r2 != k_valid_inv)
        return 0;
    if (fh(v1) != fh(v2) || fh(v1) < min_version)
        return 0;
    *version = v1;
    return ((r1 ^ k_valid) | (~r2 ^ k_valid_inv)) ? 0u : (r1 & r2);  // FW_VALID iff r1 == r2 == FW_VALID
}
