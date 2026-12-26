/*
 * ============================================================================
 * IronStealth-256: Zero-ECC Post-Quantum Silent Payments / Stealth Addresses!
 *                  (`IronKEM-768` + `IronPerm-640 v2` + `IronSign-256`)
 * ============================================================================
 * First-principles quantum-safe replacement for ECDH Bitcoin BIP-352 Silent
 * Payments & Monero Stealth Addresses (ZERO elliptic curves!):
 *   - Static Meta-Address (`1,216 B`):
 *       `PK_scan` (`1,184 B` IronKEM-768 ML-KEM-768 PK) + `PK_spend` (`32 B` root)
 *   - Payment Send (Sender needs ONLY Receiver's static Meta-Address!):
 *       1. `(ct, ss) <- IronKEM-768.Encaps(PK_scan)`  (IND-CCA2 PQ shared secret!)
 *       2. `ct_hash   = IronHash512(DOM_STEALTH_ADDR || ct)[0..31]`
 *       3. `view_tag  = IronHash512(DOM_STEALTH_VTAG || ss || ct_hash)[0..1]` (16b)
 *       4. `addr_1x   = IronHash512(DOM_STEALTH_ADDR || PK_spend || ss || ct_hash || out_idx)[0..31]`
 *   - Watch-Only Scanning (Scanner holds `SK_scan` ONLY — NEVER `SK_spend`!):
 *       1. `ss <- IronKEM-768.Decaps(SK_scan, ct)`
 *       2. Check 16-bit `view_tag` (skips 65,535/65,536 = 99.9985% instantly!)
 *       3. Recompute `addr_1x` and match against on-chain output!
 *   - Cold Hardware-Wallet Spend (`IronSE-04` holds `SK_spend`):
 *       Signs `spend_msg = IronHash512(DOM_STEALTH_SPEND || addr_1x || ss || ct_hash || tx_hash)`
 *       with `IronSign-256` under `PK_spend`, revealing `(PK_spend, ss)` at spend time
 *       so any verifier checks BOTH stealth-address ownership AND PQ signature!
 * ============================================================================
 */
#ifndef IRONSTEALTH256_H
#define IRONSTEALTH256_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "ironperm640.h"
#include "ironkem768.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ISTEALTH_DOM_ADDR  0x24u
#define ISTEALTH_DOM_VTAG  0x25u
#define ISTEALTH_DOM_SPEND 0x26u
#define ISTEALTH_DOM_MEMO  0x27u

typedef struct {
    uint8_t pk_scan[IRONKEM_PK_BYTES]; /* 1,184 B IronKEM-768 public scan key */
    uint8_t pk_spend[32];           /*    32 B IronSign-256 cold spend root */
} ironstealth_meta_addr_t;

typedef struct {
    uint8_t sk_scan[IRONKEM_SK_BYTES]; /* 2,400 B watch-only scan secret key (NO spend power!) */
    uint8_t pk_spend[32];           /*    32 B public spend root */
} ironstealth_scan_key_t;

typedef struct {
    uint8_t  ct[IRONKEM_CT_BYTES];     /* 1,088 B ephemeral PQ KEM ciphertext */
    uint8_t  view_tag[2];           /*     2 B fast-skip view tag (skips 99.9985%!) */
    uint8_t  stealth_addr[32];      /*    32 B unlinkable one-time PQ address */
    uint32_t out_idx;               /*     4 B output index */
} ironstealth_output_t;

typedef struct {
    uint8_t pk_spend[32];           /* Revealed at spend time to bind stealth_addr */
    uint8_t ss[32];                 /* Revealed KEM shared secret (binds addr_1x to ct) */
    uint8_t spend_digest[32];       /* Exact 32 B digest to be signed by cold IronSign-256! */
} ironstealth_spend_witness_t;

static inline void is_u32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFu); dst[1] = (uint8_t)((v >> 8) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16) & 0xFFu); dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void is_hash_ct(const uint8_t ct[IRONKEM_CT_BYTES], uint8_t ct_hash[32]) {
    uint8_t buf[1u + IRONKEM_CT_BYTES];
    buf[0] = ISTEALTH_DOM_ADDR;
    memcpy(buf + 1u, ct, IRONKEM_CT_BYTES);
    uint8_t h64[64];
    ironhash512(h64, buf, sizeof(buf));
    memcpy(ct_hash, h64, 32u);
}

static inline void is_derive_vtag(const uint8_t ss[32], const uint8_t ct_hash[32], uint8_t vtag[2]) {
    uint8_t buf[1u + 32u + 32u];
    buf[0] = ISTEALTH_DOM_VTAG;
    memcpy(buf + 1u, ss, 32u);
    memcpy(buf + 33u, ct_hash, 32u);
    uint8_t h64[64];
    ironhash512(h64, buf, sizeof(buf));
    vtag[0] = h64[0]; vtag[1] = h64[1];
}

static inline void is_derive_addr(const uint8_t pk_spend[32], const uint8_t ss[32],
                                  const uint8_t ct_hash[32], uint32_t out_idx,
                                  uint8_t addr_out[32]) {
    uint8_t buf[1u + 32u + 32u + 32u + 4u];
    buf[0] = ISTEALTH_DOM_ADDR;
    memcpy(buf +  1u, pk_spend, 32u);
    memcpy(buf + 33u, ss, 32u);
    memcpy(buf + 65u, ct_hash, 32u);
    is_u32_le(buf + 97u, out_idx);
    uint8_t h64[64];
    ironhash512(h64, buf, sizeof(buf));
    memcpy(addr_out, h64, 32u);
}

static inline void is_spend_digest(const uint8_t stealth_addr[32], const uint8_t ss[32],
                                   const uint8_t ct_hash[32], const uint8_t tx_hash[32],
                                   uint8_t digest_out[32]) {
    uint8_t buf[1u + 32u * 4u];
    buf[0] = ISTEALTH_DOM_SPEND;
    memcpy(buf +  1u, stealth_addr, 32u);
    memcpy(buf + 33u, ss, 32u);
    memcpy(buf + 65u, ct_hash, 32u);
    memcpy(buf + 97u, tx_hash, 32u);
    uint8_t h64[64];
    ironhash512(h64, buf, sizeof(buf));
    memcpy(digest_out, h64, 32u);
}

/* 1. Receiver generates Meta-Address + Watch-Only Scan Key (cold PK_spend stays separate!) */
static inline void ironstealth_keygen(const uint8_t scan_seed64[64],
                                      const uint8_t pk_spend[32],
                                      ironstealth_meta_addr_t *meta_out,
                                      ironstealth_scan_key_t *scan_out) {
    ironkem768_keygen(meta_out->pk_scan, scan_out->sk_scan, scan_seed64);
    memcpy(meta_out->pk_spend, pk_spend, 32u);
    memcpy(scan_out->pk_spend, pk_spend, 32u);
}

/* 2. Sender creates an unlinkable one-time PQ stealth output using ONLY meta_addr! */
static inline void ironstealth_send(const ironstealth_meta_addr_t *meta,
                                    const uint8_t ephem_coins32[32],
                                    uint32_t out_idx,
                                    ironstealth_output_t *out) {
    uint8_t ss[32], ct_hash[32];
    ironkem768_encaps(out->ct, ss, meta->pk_scan, ephem_coins32);
    is_hash_ct(out->ct, ct_hash);
    is_derive_vtag(ss, ct_hash, out->view_tag);
    is_derive_addr(meta->pk_spend, ss, ct_hash, out_idx, out->stealth_addr);
    out->out_idx = out_idx;
    ip640_zeroize(ss, sizeof(ss));
}

/* 3. Watch-Only Scanner checks whether an on-chain output belongs to us (NO spend key needed!) */
static inline int ironstealth_scan(const ironstealth_scan_key_t *scan_key,
                                   const ironstealth_output_t *out,
                                   uint8_t recovered_ss[32]) {
    uint8_t ss[32], ct_hash[32], vtag[2], exp_addr[32];
    ironkem768_decaps(ss, out->ct, scan_key->sk_scan);
    is_hash_ct(out->ct, ct_hash);
    is_derive_vtag(ss, ct_hash, vtag);
    /* Fast 16-bit view-tag check (skips 99.9985% of non-matching outputs!) */
    if (((vtag[0] ^ out->view_tag[0]) | (vtag[1] ^ out->view_tag[1])) != 0u) {
        ip640_zeroize(ss, sizeof(ss));
        return 0;
    }
    is_derive_addr(scan_key->pk_spend, ss, ct_hash, out->out_idx, exp_addr);
    if (!ip640_ct_memeq(exp_addr, out->stealth_addr, 32u)) {
        ip640_zeroize(ss, sizeof(ss));
        return 0;
    }
    if (recovered_ss) memcpy(recovered_ss, ss, 32u);
    ip640_zeroize(ss, sizeof(ss));
    return 1;
}

/* 4. Prepare spend witness & verify spend binding against on-chain stealth output! */
static inline void ironstealth_prepare_spend(const ironstealth_output_t *out,
                                             const uint8_t pk_spend[32],
                                             const uint8_t ss[32],
                                             const uint8_t tx_hash[32],
                                             ironstealth_spend_witness_t *wit) {
    uint8_t ct_hash[32];
    is_hash_ct(out->ct, ct_hash);
    memcpy(wit->pk_spend, pk_spend, 32u);
    memcpy(wit->ss, ss, 32u);
    is_spend_digest(out->stealth_addr, ss, ct_hash, tx_hash, wit->spend_digest);
}

static inline int ironstealth_verify_spend_binding(const ironstealth_output_t *out,
                                                   const uint8_t tx_hash[32],
                                                   const ironstealth_spend_witness_t *wit) {
    uint8_t ct_hash[32], exp_addr[32], exp_dig[32];
    is_hash_ct(out->ct, ct_hash);
    is_derive_addr(wit->pk_spend, wit->ss, ct_hash, out->out_idx, exp_addr);
    if (!ip640_ct_memeq(exp_addr, out->stealth_addr, 32u)) return 0;
    is_spend_digest(out->stealth_addr, wit->ss, ct_hash, tx_hash, exp_dig);
    return ip640_ct_memeq(exp_dig, wit->spend_digest, 32u);
}

#ifdef __cplusplus
}
#endif
#endif /* IRONSTEALTH256_H */
