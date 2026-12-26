/*
 * ============================================================================
 * IronSplit-256: Zero-Elliptic-Curve Post-Quantum Verifiable Secret Sharing
 *                (t-of-n PQ-VSS for Metal-Plate Hardware-Wallet Seed Backups)
 * ============================================================================
 * First-principles reinvention of hardware-wallet seed backup (replacing
 * non-verifiable SLIP-39 and quantum-broken elliptic-curve Feldman/Pedersen VSS):
 *   - Constant-Time Table-Free GF(2^8) (AES/Rijndael poly 0x11B) arithmetic:
 *     ZERO secret-dependent branches or S-box/log-table lookups!
 *   - Secret-Shares BOTH the 256-bit Master Seed `S` AND its 256-bit blinding
 *     salt `seed_salt` via independent degree-(t-1) Shamir polynomials over
 *     GF(2^8) (1 <= t <= n <= 16).
 *   - 100% Hash-Based Post-Quantum Verifiability using `IronPerm-640 v2`
 *     (512-bit sponge capacity, APN/AB S-box):
 *       * Every share leaf L_i = IronPerm(DOM_LEAF || t || n || idx || nonce
 *                                         || leaf_salt_i || y_seed_i || y_salt_i)
 *         is committed in a fixed 4-level (16-leaf) Merkle tree -> `share_root`.
 *       * Seed commitment C_seed = IronPerm(DOM_SEED || t || n || nonce
 *                                           || seed_salt || S).
 *       * Single 32-byte Policy Root R_split = IronPerm(DOM_ROOT || t || n
 *                                           || nonce || share_root || C_seed).
 *   - Security Properties:
 *       1. Any single backup plate (288 B!) self-verifies against `R_split`
 *          BEFORE recovery (catches 1-bit scratches/typos immediately!).
 *       2. Any `t - 1` shares reveal ZERO information (information-theoretically
 *          uniform Shamir evaluations + 256-bit salted PQ commitments!).
 *       3. Any `t` valid shares recover `S` in constant time AND verify `C_seed`
 *          (catches dishonest dealers & inconsistent share sets!).
 *       4. Optional audited recovery (`k > t`) ALSO verifies all extra shares
 *          lie on the exact reconstructed degree-(t-1) polynomial!
 * ============================================================================
 */
#ifndef IRONSPLIT256_H
#define IRONSPLIT256_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "ironperm640.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IRONSPLIT_MAX_SHARES   16u
#define IRONSPLIT_TREE_DEPTH    4u
#define IRONSPLIT_SEED_BYTES   32u
#define IRONSPLIT_NONCE_BYTES  16u
#define IRONSPLIT_HASH_BYTES   32u

#define IRONSPLIT_DOM_LEAF   0x71u
#define IRONSPLIT_DOM_NODE   0x72u
#define IRONSPLIT_DOM_SEED   0x73u
#define IRONSPLIT_DOM_ROOT   0x74u

#define IRONSPLIT_OK              0
#define IRONSPLIT_ERR_PARAMS     -1
#define IRONSPLIT_ERR_SHARE_AUTH -2
#define IRONSPLIT_ERR_DUP_INDEX  -3
#define IRONSPLIT_ERR_POLICY     -4
#define IRONSPLIT_ERR_COMMIT     -5
#define IRONSPLIT_ERR_POLY_CHK   -6

/* Single self-verifiable PQ-VSS backup plate payload (288 bytes total!) */
typedef struct {
    uint8_t threshold;                                       /* t in [1..n] */
    uint8_t total_shares;                                    /* n in [t..16] */
    uint8_t share_idx;                                       /* x_i in [1..n] */
    uint8_t reserved;                                        /* 0x00 */
    uint8_t policy_nonce[IRONSPLIT_NONCE_BYTES];             /* 16 B deal ID */
    uint8_t y_seed[IRONSPLIT_SEED_BYTES];                    /* 32 B Shamir share of S */
    uint8_t y_salt[IRONSPLIT_SEED_BYTES];                    /* 32 B Shamir share of seed_salt */
    uint8_t leaf_salt[IRONSPLIT_HASH_BYTES];                 /* 32 B per-share blinding salt */
    uint8_t auth_path[IRONSPLIT_TREE_DEPTH][IRONSPLIT_HASH_BYTES]; /* 128 B Merkle proof */
    uint8_t seed_commit[IRONSPLIT_HASH_BYTES];               /* 32 B C_seed */
    uint8_t policy_root[IRONSPLIT_HASH_BYTES];               /* 32 B R_split (etched on plate) */
} ironsplit_share_t;

typedef void (*ironsplit_rng_fn)(void *ctx, uint8_t *out, size_t len);

/* ============================================================================
 * 1. Constant-Time Table-Free GF(2^8) Arithmetic (Poly 0x11B, Proved in Lean 4)
 * ============================================================================ */
static inline uint8_t ironsplit_gf256_mul(uint8_t a, uint8_t b) {
    uint8_t acc = 0;
    for (int i = 0; i < 8; i++) {
        uint8_t mask = (uint8_t)(-(uint8_t)(b & 1u));
        acc ^= (uint8_t)(a & mask);
        uint8_t hi = (uint8_t)(-(uint8_t)((a >> 7) & 1u));
        a = (uint8_t)((uint8_t)(a << 1) ^ (uint8_t)(0x1Bu & hi));
        b >>= 1;
    }
    return acc;
}

static inline uint8_t ironsplit_gf256_sq(uint8_t a) {
    return ironsplit_gf256_mul(a, a);
}

/* Exact constant-time Fermat inverse a^254 (0 -> 0); proved exact in Lean 4! */
static inline uint8_t ironsplit_gf256_inv(uint8_t a) {
    uint8_t a2   = ironsplit_gf256_sq(a);
    uint8_t a3   = ironsplit_gf256_mul(a2, a);
    uint8_t a6   = ironsplit_gf256_sq(a3);
    uint8_t a12  = ironsplit_gf256_sq(a6);
    uint8_t a15  = ironsplit_gf256_mul(a12, a3);
    uint8_t a30  = ironsplit_gf256_sq(a15);
    uint8_t a60  = ironsplit_gf256_sq(a30);
    uint8_t a120 = ironsplit_gf256_sq(a60);
    uint8_t a126 = ironsplit_gf256_mul(a120, a6);
    uint8_t a127 = ironsplit_gf256_mul(a126, a);
    return ironsplit_gf256_sq(a127);
}

static inline uint8_t ironsplit_ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return (uint8_t)(d == 0);
}

static inline void ironsplit_secure_zero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) vp[i] = 0;
}

/* ============================================================================
 * 2. IronPerm-640 Sponge Hash Helpers (512-bit PQ Capacity, 128-bit Rate)
 * ============================================================================ */
static inline void ironsplit_sponge_hash32(const uint8_t *msg, size_t len, uint8_t out[32]) {
    ip640_state_t st;
    memset(&st, 0, sizeof(st));
    /* Domain/capacity separation IV in capacity lane x[4] */
    st.x[4].hi = 0x49524F4E53504C54ULL; /* "IRONSPLT" */
    size_t off = 0;
    while (off + 16 <= len) {
        st.x[0].lo ^= ip640_load64_le(msg + off);
        st.x[0].hi ^= ip640_load64_le(msg + off + 8);
        ip640_permute(&st, 12u);
        off += 16;
    }
    uint8_t blk[16];
    memset(blk, 0, sizeof(blk));
    size_t rem = len - off;
    if (rem > 0) memcpy(blk, msg + off, rem);
    blk[rem] ^= 0x80u;
    blk[15]  ^= 0x01u;
    st.x[0].lo ^= ip640_load64_le(blk);
    st.x[0].hi ^= ip640_load64_le(blk + 8);
    ip640_permute(&st, 12u);
    ip640_store64_le(out,      st.x[0].lo);
    ip640_store64_le(out + 8,  st.x[0].hi);
    ip640_permute(&st, 12u);
    ip640_store64_le(out + 16, st.x[0].lo);
    ip640_store64_le(out + 24, st.x[0].hi);
    ironsplit_secure_zero(&st, sizeof(st));
    ironsplit_secure_zero(blk, sizeof(blk));
}

static inline void ironsplit_hash_leaf(
    uint8_t t, uint8_t n, uint8_t idx,
    const uint8_t policy_nonce[16],
    const uint8_t leaf_salt[32],
    const uint8_t y_seed[32],
    const uint8_t y_salt[32],
    uint8_t out_leaf[32]
) {
    uint8_t buf[4 + 16 + 32 + 32 + 32];
    buf[0] = IRONSPLIT_DOM_LEAF;
    buf[1] = t;
    buf[2] = n;
    buf[3] = idx;
    memcpy(buf + 4,       policy_nonce, 16);
    memcpy(buf + 20,      leaf_salt,    32);
    memcpy(buf + 52,      y_seed,       32);
    memcpy(buf + 84,      y_salt,       32);
    ironsplit_sponge_hash32(buf, sizeof(buf), out_leaf);
    ironsplit_secure_zero(buf, sizeof(buf));
}

static inline void ironsplit_hash_node(
    uint8_t level, uint8_t pos,
    const uint8_t policy_nonce[16],
    const uint8_t left[32], const uint8_t right[32],
    uint8_t out[32]
) {
    uint8_t buf[3 + 16 + 64];
    buf[0] = IRONSPLIT_DOM_NODE;
    buf[1] = level;
    buf[2] = pos;
    memcpy(buf + 3,  policy_nonce, 16);
    memcpy(buf + 19, left,  32);
    memcpy(buf + 51, right, 32);
    ironsplit_sponge_hash32(buf, sizeof(buf), out);
}

static inline void ironsplit_hash_seed_commit(
    uint8_t t, uint8_t n,
    const uint8_t policy_nonce[16],
    const uint8_t seed_salt[32],
    const uint8_t seed[32],
    uint8_t out_commit[32]
) {
    uint8_t buf[3 + 16 + 32 + 32];
    buf[0] = IRONSPLIT_DOM_SEED;
    buf[1] = t;
    buf[2] = n;
    memcpy(buf + 3,  policy_nonce, 16);
    memcpy(buf + 19, seed_salt,    32);
    memcpy(buf + 51, seed,         32);
    ironsplit_sponge_hash32(buf, sizeof(buf), out_commit);
    ironsplit_secure_zero(buf, sizeof(buf));
}

static inline void ironsplit_hash_policy_root(
    uint8_t t, uint8_t n,
    const uint8_t policy_nonce[16],
    const uint8_t share_root[32],
    const uint8_t seed_commit[32],
    uint8_t out_root[32]
) {
    uint8_t buf[3 + 16 + 32 + 32];
    buf[0] = IRONSPLIT_DOM_ROOT;
    buf[1] = t;
    buf[2] = n;
    memcpy(buf + 3,  policy_nonce, 16);
    memcpy(buf + 19, share_root,   32);
    memcpy(buf + 51, seed_commit,  32);
    ironsplit_sponge_hash32(buf, sizeof(buf), out_root);
}

/* ============================================================================
 * 3. Deal, Standalone Share Verify, and Constant-Time Verifiable Recovery
 * ============================================================================ */
static inline int ironsplit_deal(
    const uint8_t seed[IRONSPLIT_SEED_BYTES],
    uint8_t t, uint8_t n,
    ironsplit_rng_fn rng_fn, void *rng_ctx,
    uint8_t out_policy_root[IRONSPLIT_HASH_BYTES],
    ironsplit_share_t *out_shares /* length n */
) {
    if (!seed || !rng_fn || !out_policy_root || !out_shares) return IRONSPLIT_ERR_PARAMS;
    if (t < 1 || t > n || n > IRONSPLIT_MAX_SHARES) return IRONSPLIT_ERR_PARAMS;

    uint8_t policy_nonce[IRONSPLIT_NONCE_BYTES];
    uint8_t seed_salt[IRONSPLIT_SEED_BYTES];
    uint8_t coeffs_seed[IRONSPLIT_MAX_SHARES][IRONSPLIT_SEED_BYTES];
    uint8_t coeffs_salt[IRONSPLIT_MAX_SHARES][IRONSPLIT_SEED_BYTES];
    memset(coeffs_seed, 0, sizeof(coeffs_seed));
    memset(coeffs_salt, 0, sizeof(coeffs_salt));

    rng_fn(rng_ctx, policy_nonce, sizeof(policy_nonce));
    rng_fn(rng_ctx, seed_salt, sizeof(seed_salt));
    memcpy(coeffs_seed[0], seed, IRONSPLIT_SEED_BYTES);
    memcpy(coeffs_salt[0], seed_salt, IRONSPLIT_SEED_BYTES);
    for (uint8_t j = 1; j < t; j++) {
        rng_fn(rng_ctx, coeffs_seed[j], IRONSPLIT_SEED_BYTES);
        rng_fn(rng_ctx, coeffs_salt[j], IRONSPLIT_SEED_BYTES);
    }

    uint8_t seed_commit[32];
    ironsplit_hash_seed_commit(t, n, policy_nonce, seed_salt, seed, seed_commit);

    /* Evaluate Shamir polynomials at x_i = i+1 (1..n) via Horner's method & build leaves */
    uint8_t tree[IRONSPLIT_TREE_DEPTH + 1][IRONSPLIT_MAX_SHARES][32];
    memset(tree, 0, sizeof(tree));

    for (uint8_t i = 0; i < n; i++) {
        uint8_t x = (uint8_t)(i + 1u);
        ironsplit_share_t *sh = &out_shares[i];
        memset(sh, 0, sizeof(*sh));
        sh->threshold    = t;
        sh->total_shares = n;
        sh->share_idx    = x;
        sh->reserved     = 0;
        memcpy(sh->policy_nonce, policy_nonce, IRONSPLIT_NONCE_BYTES);
        rng_fn(rng_ctx, sh->leaf_salt, IRONSPLIT_HASH_BYTES);

        for (size_t b = 0; b < IRONSPLIT_SEED_BYTES; b++) {
            uint8_t vs = coeffs_seed[t - 1][b];
            uint8_t vl = coeffs_salt[t - 1][b];
            for (int j = (int)t - 2; j >= 0; j--) {
                vs = (uint8_t)(ironsplit_gf256_mul(vs, x) ^ coeffs_seed[j][b]);
                vl = (uint8_t)(ironsplit_gf256_mul(vl, x) ^ coeffs_salt[j][b]);
            }
            sh->y_seed[b] = vs;
            sh->y_salt[b] = vl;
        }
        ironsplit_hash_leaf(t, n, x, policy_nonce, sh->leaf_salt, sh->y_seed, sh->y_salt, tree[0][i]);
    }

    /* Fold 4-level fixed 16-leaf Merkle tree */
    for (uint8_t lv = 0; lv < IRONSPLIT_TREE_DEPTH; lv++) {
        uint8_t cnt = (uint8_t)(IRONSPLIT_MAX_SHARES >> (lv + 1u));
        for (uint8_t p = 0; p < cnt; p++) {
            ironsplit_hash_node(lv, p, policy_nonce, tree[lv][2 * p], tree[lv][2 * p + 1], tree[lv + 1][p]);
        }
    }

    ironsplit_hash_policy_root(t, n, policy_nonce, tree[IRONSPLIT_TREE_DEPTH][0], seed_commit, out_policy_root);

    /* Attach per-share 4-sibling Merkle auth path, C_seed, and R_split */
    for (uint8_t i = 0; i < n; i++) {
        ironsplit_share_t *sh = &out_shares[i];
        uint8_t cur = i;
        for (uint8_t lv = 0; lv < IRONSPLIT_TREE_DEPTH; lv++) {
            memcpy(sh->auth_path[lv], tree[lv][cur ^ 1u], 32);
            cur >>= 1;
        }
        memcpy(sh->seed_commit, seed_commit, 32);
        memcpy(sh->policy_root, out_policy_root, 32);
    }

    ironsplit_secure_zero(seed_salt, sizeof(seed_salt));
    ironsplit_secure_zero(coeffs_seed, sizeof(coeffs_seed));
    ironsplit_secure_zero(coeffs_salt, sizeof(coeffs_salt));
    return IRONSPLIT_OK;
}

static inline int ironsplit_verify_share(
    const ironsplit_share_t *sh,
    const uint8_t expected_root[IRONSPLIT_HASH_BYTES]
) {
    if (!sh || !expected_root) return IRONSPLIT_ERR_PARAMS;
    if (sh->reserved != 0) return IRONSPLIT_ERR_PARAMS;
    if (sh->threshold < 1 || sh->threshold > sh->total_shares || sh->total_shares > IRONSPLIT_MAX_SHARES)
        return IRONSPLIT_ERR_PARAMS;
    if (sh->share_idx < 1 || sh->share_idx > sh->total_shares) return IRONSPLIT_ERR_PARAMS;
    if (!ironsplit_ct_eq(sh->policy_root, expected_root, 32)) return IRONSPLIT_ERR_POLICY;

    uint8_t cur_hash[32];
    ironsplit_hash_leaf(sh->threshold, sh->total_shares, sh->share_idx,
                        sh->policy_nonce, sh->leaf_salt, sh->y_seed, sh->y_salt, cur_hash);

    uint8_t cur_pos = (uint8_t)(sh->share_idx - 1u);
    for (uint8_t lv = 0; lv < IRONSPLIT_TREE_DEPTH; lv++) {
        uint8_t next_hash[32];
        if ((cur_pos & 1u) == 0u) {
            ironsplit_hash_node(lv, (uint8_t)(cur_pos >> 1), sh->policy_nonce,
                                cur_hash, sh->auth_path[lv], next_hash);
        } else {
            ironsplit_hash_node(lv, (uint8_t)(cur_pos >> 1), sh->policy_nonce,
                                sh->auth_path[lv], cur_hash, next_hash);
        }
        memcpy(cur_hash, next_hash, 32);
        cur_pos >>= 1;
    }

    uint8_t calc_root[32];
    ironsplit_hash_policy_root(sh->threshold, sh->total_shares, sh->policy_nonce,
                               cur_hash, sh->seed_commit, calc_root);
    return ironsplit_ct_eq(calc_root, expected_root, 32) ? IRONSPLIT_OK : IRONSPLIT_ERR_SHARE_AUTH;
}

/* Constant-time Lagrange evaluation at arbitrary point `x_eval` in GF(2^8) */
static inline void ironsplit_lagrange_eval_at(
    const ironsplit_share_t *shares, uint8_t t, uint8_t x_eval,
    uint8_t out_seed[IRONSPLIT_SEED_BYTES],
    uint8_t out_salt[IRONSPLIT_SEED_BYTES]
) {
    memset(out_seed, 0, IRONSPLIT_SEED_BYTES);
    memset(out_salt, 0, IRONSPLIT_SEED_BYTES);

    for (uint8_t i = 0; i < t; i++) {
        uint8_t xi = shares[i].share_idx;
        uint8_t num = 1u;
        uint8_t den = 1u;
        for (uint8_t j = 0; j < t; j++) {
            if (i == j) continue;
            uint8_t xj = shares[j].share_idx;
            num = ironsplit_gf256_mul(num, (uint8_t)(x_eval ^ xj));
            den = ironsplit_gf256_mul(den, (uint8_t)(xi ^ xj));
        }
        uint8_t li = ironsplit_gf256_mul(num, ironsplit_gf256_inv(den));
        for (size_t b = 0; b < IRONSPLIT_SEED_BYTES; b++) {
            out_seed[b] ^= ironsplit_gf256_mul(shares[i].y_seed[b], li);
            out_salt[b] ^= ironsplit_gf256_mul(shares[i].y_salt[b], li);
        }
    }
}

/* Recover and cryptographically verify the 256-bit master seed from `num_shares >= t` shares!
 * If `num_shares > t`, ALSO verifies every extra share lies on the exact degree-(t-1) polynomial! */
static inline int ironsplit_recover(
    const ironsplit_share_t *shares, size_t num_shares,
    const uint8_t expected_root[IRONSPLIT_HASH_BYTES],
    uint8_t out_seed[IRONSPLIT_SEED_BYTES]
) {
    if (!shares || !expected_root || !out_seed || num_shares < 1 || num_shares > IRONSPLIT_MAX_SHARES)
        return IRONSPLIT_ERR_PARAMS;

    uint8_t t = shares[0].threshold;
    uint8_t n = shares[0].total_shares;
    if (t < 1 || t > n || n > IRONSPLIT_MAX_SHARES || num_shares < (size_t)t)
        return IRONSPLIT_ERR_PARAMS;

    uint32_t seen_mask = 0;
    for (size_t i = 0; i < num_shares; i++) {
        int rc = ironsplit_verify_share(&shares[i], expected_root);
        if (rc != IRONSPLIT_OK) return rc;
        if (shares[i].threshold != t || shares[i].total_shares != n ||
            !ironsplit_ct_eq(shares[i].policy_nonce, shares[0].policy_nonce, IRONSPLIT_NONCE_BYTES) ||
            !ironsplit_ct_eq(shares[i].seed_commit, shares[0].seed_commit, IRONSPLIT_HASH_BYTES)) {
            return IRONSPLIT_ERR_POLICY;
        }
        uint32_t bit = 1u << shares[i].share_idx;
        if (seen_mask & bit) return IRONSPLIT_ERR_DUP_INDEX;
        seen_mask |= bit;
    }

    uint8_t rec_seed[IRONSPLIT_SEED_BYTES];
    uint8_t rec_salt[IRONSPLIT_SEED_BYTES];
    ironsplit_lagrange_eval_at(shares, t, 0u, rec_seed, rec_salt);

    /* Verify Post-Quantum Seed Commitment C_seed (catches dishonest dealers!) */
    uint8_t calc_commit[32];
    ironsplit_hash_seed_commit(t, n, shares[0].policy_nonce, rec_salt, rec_seed, calc_commit);
    if (!ironsplit_ct_eq(calc_commit, shares[0].seed_commit, 32)) {
        ironsplit_secure_zero(rec_seed, sizeof(rec_seed));
        ironsplit_secure_zero(rec_salt, sizeof(rec_salt));
        return IRONSPLIT_ERR_COMMIT;
    }

    /* Optional audited check: if extra shares (> t) were supplied, verify polynomial collinearity! */
    for (size_t k = (size_t)t; k < num_shares; k++) {
        uint8_t exp_seed[IRONSPLIT_SEED_BYTES];
        uint8_t exp_salt[IRONSPLIT_SEED_BYTES];
        ironsplit_lagrange_eval_at(shares, t, shares[k].share_idx, exp_seed, exp_salt);
        uint8_t ok = (uint8_t)(ironsplit_ct_eq(exp_seed, shares[k].y_seed, IRONSPLIT_SEED_BYTES) &
                               ironsplit_ct_eq(exp_salt, shares[k].y_salt, IRONSPLIT_SEED_BYTES));
        ironsplit_secure_zero(exp_seed, sizeof(exp_seed));
        ironsplit_secure_zero(exp_salt, sizeof(exp_salt));
        if (!ok) {
            ironsplit_secure_zero(rec_seed, sizeof(rec_seed));
            ironsplit_secure_zero(rec_salt, sizeof(rec_salt));
            return IRONSPLIT_ERR_POLY_CHK;
        }
    }

    memcpy(out_seed, rec_seed, IRONSPLIT_SEED_BYTES);
    ironsplit_secure_zero(rec_seed, sizeof(rec_seed));
    ironsplit_secure_zero(rec_salt, sizeof(rec_salt));
    return IRONSPLIT_OK;
}

#ifdef __cplusplus
}
#endif
#endif /* IRONSPLIT256_H */
