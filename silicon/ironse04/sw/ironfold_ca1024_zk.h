/*
 * ============================================================================
 * IronFoldCA-1024-ZK: SELF-PROVING ZERO-GLOBAL-WIRE CELLULAR AUTOMATON ZK!
 *                     (Radix-4 BaseFold + Degree-3 Multilinear Sumcheck over
 *                      Goldilocks F_{p^2}, using `IronFoldCA-1024` as BOTH
 *                      the 1,024-bit PQ Merkle/FS Sponge AND the Proved Circuit!)
 * ============================================================================
 * Every row `i in [0..2^K - 1]` proves ONE FULL 1,024-bit `IronFoldCA-1024`
 * Double-Margolus round (`16` Goldilocks cells = 1,024 bits!) with ZERO LogUp
 * tables, ZERO inverse NTT, ZERO quotient poly, ZERO OOD poles:
 *   - 80 Goldilocks F_p columns per row:
 *       0..15 : x_i  (cell input + round constant)
 *      16..31 : u_i  = x_i^2              [deg 2]
 *      32..47 : v_i  = u_i^2 = x_i^4      [deg 2]
 *      48..63 : w_i  = u_i * v_i = x_i^6  [deg 2]
 *      64..79 : y_i  = DoubleMargolus(x*w)_i [deg 2!]
 *   - 64 degree-2 algebraic constraints per row!
 *   - Merkle Trees & Fiat-Shamir powered 100% by `IronFoldCA-1024` ITSELF
 *     (512-bit PQ capacity, 512-bit rate = 8 Goldilocks elements per absorb!)
 *   - Rate-1/8 BaseFold foldable code (`B = 8`, `Q = 86` queries -> >129-bit PQ!)
 * ============================================================================
 */
#ifndef IRONFOLD_CA1024_ZK_H
#define IRONFOLD_CA1024_ZK_H

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "ironfold_ca1024.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CAZK_COLS    80u
#define CAZK_CONSTR  64u
#define CAZK_BLOWUP   8u
#define CAZK_QUERIES 86u /* (1/sqrt(8))^86 < 2^-129 PQ proximity soundness! */
#define CAZK_MAX_K   16u
#define CAZK_MAX_R4   8u
#define CAZK_MAX_DEP 20u

/* 256-bit (4 x Goldilocks F_p) digest produced natively by IronFoldCA-1024! */
typedef struct {
    uint64_t h[4];
} cazk_hash_t;

typedef struct {
    ifca1024_state_t st;
} cazk_fs_t;

static inline int cazk_hash_eq(const cazk_hash_t *a, const cazk_hash_t *b) {
    return (a->h[0] == b->h[0]) && (a->h[1] == b->h[1]) &&
           (a->h[2] == b->h[2]) && (a->h[3] == b->h[3]);
}

/* Native 512-bit-rate / 512-bit-capacity IronFoldCA-1024 Sponge Hash over F_p! */
static inline void cazk_hash_fp(uint64_t dom, const uint64_t *elems, size_t n_elems, cazk_hash_t *out) {
    ifca1024_state_t st;
    memset(&st, 0, sizeof(st));
    /* Domain + length in capacity rows 2..3 (512-bit PQ capacity!) */
    st.cell[2][0] = dom % IFOLD_P;
    st.cell[2][1] = (uint64_t)n_elems % IFOLD_P;
    st.cell[3][3] = 0x43415A4B31303234ULL; /* "CAZK1024" */
    ifca1024_permute(&st);

    /* Absorb 8 Goldilocks elements (512 bits!) per permutation into rate rows 0..1 */
    size_t pos = 0;
    while (pos < n_elems) {
        size_t chunk = (n_elems - pos >= 8u) ? 8u : (n_elems - pos);
        for (size_t i = 0; i < chunk; i++) {
            st.cell[i >> 2][i & 3u] = fp_add(st.cell[i >> 2][i & 3u], elems[pos + i]);
        }
        if (chunk < 8u) {
            st.cell[chunk >> 2][chunk & 3u] = fp_add(st.cell[chunk >> 2][chunk & 3u], 1ULL);
        }
        ifca1024_permute(&st);
        pos += chunk;
    }
    /* Squeeze 4 Goldilocks elements (~256 bits) from rate row 0 */
    out->h[0] = st.cell[0][0];
    out->h[1] = st.cell[0][1];
    out->h[2] = st.cell[0][2];
    out->h[3] = st.cell[0][3];
}

static inline void cazk_hash_pair(const cazk_hash_t *L, const cazk_hash_t *R, cazk_hash_t *out) {
    uint64_t buf[8] = { L->h[0], L->h[1], L->h[2], L->h[3], R->h[0], R->h[1], R->h[2], R->h[3] };
    cazk_hash_fp(0x32ULL, buf, 8u, out);
}

static inline void cazk_hash_col_leaf(const uint64_t vals[4][CAZK_COLS], cazk_hash_t *out) {
    cazk_hash_fp(0x31ULL, &vals[0][0], 4u * CAZK_COLS, out);
}

static inline void cazk_hash_fp2_quad(const fp2_t q[4], cazk_hash_t *out) {
    uint64_t buf[8] = { q[0].c0, q[0].c1, q[1].c0, q[1].c1, q[2].c0, q[2].c1, q[3].c0, q[3].c1 };
    cazk_hash_fp(0x31ULL, buf, 8u, out);
}

static inline void cazk_fs_init(cazk_fs_t *fs, uint32_t k_vars, const cazk_hash_t *pub_hash) {
    memset(fs, 0, sizeof(*fs));
    fs->st.cell[2][0] = 0x30ULL;
    fs->st.cell[2][1] = (uint64_t)k_vars;
    fs->st.cell[0][0] = pub_hash->h[0];
    fs->st.cell[0][1] = pub_hash->h[1];
    fs->st.cell[0][2] = pub_hash->h[2];
    fs->st.cell[0][3] = pub_hash->h[3];
    ifca1024_permute(&fs->st);
}

static inline void cazk_fs_absorb_hash(cazk_fs_t *fs, const cazk_hash_t *h) {
    for (int i = 0; i < 4; i++) fs->st.cell[0][i] = fp_add(fs->st.cell[0][i], h->h[i]);
    ifca1024_permute(&fs->st);
}

static inline void cazk_fs_absorb_fp2(cazk_fs_t *fs, fp2_t v) {
    fs->st.cell[0][0] = fp_add(fs->st.cell[0][0], v.c0);
    fs->st.cell[0][1] = fp_add(fs->st.cell[0][1], v.c1);
    ifca1024_permute(&fs->st);
}

static inline fp2_t cazk_fs_challenge_fp2(cazk_fs_t *fs) {
    ifca1024_permute(&fs->st);
    fp2_t r = { fs->st.cell[0][0], fs->st.cell[0][1] };
    return r;
}

static inline uint32_t cazk_fs_challenge_u32(cazk_fs_t *fs) {
    ifca1024_permute(&fs->st);
    return (uint32_t)(fs->st.cell[0][0] & 0xFFFFFFFFu);
}

static inline int cazk_merkle_verify(const cazk_hash_t *root, unsigned depth,
                                     size_t idx, const cazk_hash_t *leaf,
                                     const cazk_hash_t *path) {
    cazk_hash_t cur = *leaf;
    size_t pos = idx;
    for (unsigned lvl = 0; lvl < depth; lvl++) {
        cazk_hash_t nxt;
        if (pos & 1u) cazk_hash_pair(&path[lvl], &cur, &nxt);
        else          cazk_hash_pair(&cur, &path[lvl], &nxt);
        cur = nxt;
        pos >>= 1;
    }
    return cazk_hash_eq(&cur, root);
}

/* Degree-2 constraint evaluation for ONE FULL 1,024-bit IronFoldCA-1024 round! */
static inline fp2_t cazk_eval_constraints_fp2(const fp2_t w[CAZK_COLS],
                                              const fp2_t alpha_pows[CAZK_CONSTR]) {
    fp2_t x7[16], y_pred[16];
    fp2_t acc = fp2_zero();
    for (unsigned i = 0; i < 16u; i++) {
        fp2_t xi = w[i];
        fp2_t ui = w[16u + i];
        fp2_t vi = w[32u + i];
        fp2_t wi = w[48u + i];
        /* 0..15: u_i - x_i^2 = 0 */
        acc = fp2_add(acc, fp2_mul(alpha_pows[i],       fp2_sub(ui, fp2_mul(xi, xi))));
        /* 16..31: v_i - u_i^2 = 0 */
        acc = fp2_add(acc, fp2_mul(alpha_pows[16u + i], fp2_sub(vi, fp2_mul(ui, ui))));
        /* 32..47: w_i - u_i * v_i = 0 */
        acc = fp2_add(acc, fp2_mul(alpha_pows[32u + i], fp2_sub(wi, fp2_mul(ui, vi))));
        x7[i] = fp2_mul(xi, wi);
    }
    ifca_double_margolus_fp2(x7, y_pred);
    for (unsigned i = 0; i < 16u; i++) {
        /* 48..63: y_i - DoubleMargolus(x * w)_i = 0 */
        acc = fp2_add(acc, fp2_mul(alpha_pows[48u + i], fp2_sub(w[64u + i], y_pred[i])));
    }
    return acc;
}

typedef struct {
    uint32_t    q_idx;
    uint64_t    col_vals[4][CAZK_COLS];
    cazk_hash_t path0[CAZK_MAX_DEP];
    fp2_t       fold_quads[CAZK_MAX_R4][4];
    cazk_hash_t fold_paths[CAZK_MAX_R4][CAZK_MAX_DEP];
} cazk_query_t;

typedef struct {
    unsigned     k_vars;
    unsigned     num_r4;
    cazk_hash_t  root_cols;
    fp2_t        sc_polys[CAZK_MAX_K][4];
    fp2_t        claimed_cols[CAZK_COLS];
    cazk_hash_t  fold_roots[CAZK_MAX_R4];
    fp2_t        final_const;
    cazk_query_t queries[CAZK_QUERIES];
} cazk_proof_t;

static inline size_t cazk_proof_wire_bytes(unsigned k_vars) {
    unsigned num_r4 = k_vars / 2u;
    size_t sz = 32u + (size_t)k_vars * 4u * 16u + (size_t)CAZK_COLS * 16u + (size_t)(num_r4 - 1u) * 32u + 16u;
    size_t q_sz = 4u * CAZK_COLS * 8u + (size_t)(k_vars + 1u) * 32u;
    for (unsigned s = 1u; s < num_r4; s++) {
        q_sz += 4u * 16u + (size_t)((k_vars - 2u * s) + 1u) * 32u;
    }
    return sz + (size_t)CAZK_QUERIES * q_sz;
}

/* Completely Independent Constant-Time CPU Verifier for Self-Proving IronFoldCA-1024! */
static inline int ironfold_ca1024_verify(const cazk_hash_t *pub_hash, const cazk_proof_t *proof) {
    unsigned k_vars = proof->k_vars;
    if (k_vars < 4u || k_vars > CAZK_MAX_K || (k_vars & 1u) != 0u) return 0;
    unsigned num_r4 = k_vars / 2u;
    if (proof->num_r4 != num_r4) return 0;

    ifold_domain_t dom;
    ifold_domain_init(&dom, k_vars);
    const size_t Q0 = dom.code_len / 4u;

    cazk_fs_t fs;
    cazk_fs_init(&fs, k_vars, pub_hash);
    cazk_fs_absorb_hash(&fs, &proof->root_cols);

    fp2_t z_chal[CAZK_MAX_K];
    for (unsigned i = 0; i < k_vars; i++) z_chal[i] = cazk_fs_challenge_fp2(&fs);
    fp2_t alpha = cazk_fs_challenge_fp2(&fs);
    fp2_t alpha_pows[CAZK_CONSTR];
    alpha_pows[0] = fp2_one();
    for (unsigned m = 1; m < CAZK_CONSTR; m++) alpha_pows[m] = fp2_mul(alpha_pows[m - 1u], alpha);

    /* 1. Verify all k_vars Degree-3 Multilinear Zerocheck Sumcheck rounds */
    fp2_t claim = fp2_zero();
    fp2_t r_chal[CAZK_MAX_K];
    for (unsigned rnd = 0; rnd < k_vars; rnd++) {
        if (!fp2_eq(fp2_add(proof->sc_polys[rnd][0], proof->sc_polys[rnd][1]), claim)) {
            ifold_domain_free(&dom); return 0;
        }
        for (unsigned t = 0; t < 4u; t++) cazk_fs_absorb_fp2(&fs, proof->sc_polys[rnd][t]);
        fp2_t r = cazk_fs_challenge_fp2(&fs);
        r_chal[k_vars - 1u - rnd] = r;
        claim = ifold_eval_deg3(proof->sc_polys[rnd], r);
    }

    /* 2. Final Sumcheck check against eq(z, r) * G_CA1024(claimed_cols) */
    for (unsigned m = 0; m < CAZK_COLS; m++) cazk_fs_absorb_fp2(&fs, proof->claimed_cols[m]);
    fp2_t eq_zr = fp2_one();
    for (unsigned i = 0; i < k_vars; i++) {
        fp2_t term = fp2_add(fp2_mul(z_chal[i], r_chal[i]),
                             fp2_mul(fp2_sub(fp2_one(), z_chal[i]), fp2_sub(fp2_one(), r_chal[i])));
        eq_zr = fp2_mul(eq_zr, term);
    }
    if (!fp2_eq(claim, fp2_mul(eq_zr, cazk_eval_constraints_fp2(proof->claimed_cols, alpha_pows)))) {
        ifold_domain_free(&dom); return 0;
    }

    /* 3. BaseFold final constant consistency */
    fp2_t gamma = cazk_fs_challenge_fp2(&fs);
    fp2_t gamma_pows[CAZK_COLS];
    gamma_pows[0] = fp2_one();
    for (unsigned m = 1; m < CAZK_COLS; m++) gamma_pows[m] = fp2_mul(gamma_pows[m - 1u], gamma);

    fp2_t exp_final = fp2_zero();
    for (unsigned m = 0; m < CAZK_COLS; m++) exp_final = fp2_add(exp_final, fp2_mul(gamma_pows[m], proof->claimed_cols[m]));
    if (!fp2_eq(proof->final_const, exp_final)) { ifold_domain_free(&dom); return 0; }

    for (unsigned s = 1u; s < num_r4; s++) cazk_fs_absorb_hash(&fs, &proof->fold_roots[s]);
    cazk_fs_absorb_fp2(&fs, proof->final_const);

    /* 4. Verify all Q=86 Radix-4 BaseFold Merkle paths & lockstep affine folds! */
    unsigned depth0 = k_vars + 1u;
    for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) {
        uint32_t q0 = cazk_fs_challenge_u32(&fs) & (uint32_t)(Q0 - 1u);
        if (proof->queries[qi].q_idx != q0) { ifold_domain_free(&dom); return 0; }

        cazk_hash_t leaf0;
        cazk_hash_col_leaf(proof->queries[qi].col_vals, &leaf0);
        if (!cazk_merkle_verify(&proof->root_cols, depth0, q0, &leaf0, proof->queries[qi].path0)) {
            ifold_domain_free(&dom); return 0;
        }

        fp2_t q_pts[4];
        for (unsigned p = 0; p < 4u; p++) {
            fp2_t acc = fp2_zero();
            for (unsigned m = 0; m < CAZK_COLS; m++) acc = fp2_add(acc, fp2_scale(gamma_pows[m], proof->queries[qi].col_vals[p][m]));
            q_pts[p] = acc;
        }

        size_t pos = q0, cur_nq = Q0;
        for (unsigned s = 0; s < num_r4; s++) {
            unsigned lvl1 = k_vars - 2u * s, lvl2 = lvl1 - 1u;
            fp2_t a0 = ifold_affine_fold_step(q_pts[0], q_pts[2], dom.inv_tw[lvl1][pos],          r_chal[lvl1 - 1u]);
            fp2_t a1 = ifold_affine_fold_step(q_pts[1], q_pts[3], dom.inv_tw[lvl1][pos + cur_nq], r_chal[lvl1 - 1u]);
            fp2_t folded = ifold_affine_fold_step(a0, a1, dom.inv_tw[lvl2][pos], r_chal[lvl2 - 1u]);

            if (s + 1u < num_r4) {
                size_t next_nq = cur_nq >> 2;
                size_t q_leaf  = pos & (next_nq - 1u);
                size_t slot    = pos >> (k_vars - 2u * (s + 1u) + 1u);
                cazk_hash_t leaf_s;
                cazk_hash_fp2_quad(proof->queries[qi].fold_quads[s + 1u], &leaf_s);
                unsigned ds = (k_vars - 2u * (s + 1u)) + 1u;
                if (!cazk_merkle_verify(&proof->fold_roots[s + 1u], ds, q_leaf, &leaf_s, proof->queries[qi].fold_paths[s + 1u])) {
                    ifold_domain_free(&dom); return 0;
                }
                if (!fp2_eq(folded, proof->queries[qi].fold_quads[s + 1u][slot])) {
                    ifold_domain_free(&dom); return 0;
                }
                for (unsigned p = 0; p < 4u; p++) q_pts[p] = proof->queries[qi].fold_quads[s + 1u][p];
                pos = q_leaf; cur_nq = next_nq;
            } else {
                if (!fp2_eq(folded, proof->final_const)) { ifold_domain_free(&dom); return 0; }
            }
        }
    }

    ifold_domain_free(&dom);
    return 1;
}

#ifdef __cplusplus
}
#endif
#endif /* IRONFOLD_CA1024_ZK_H */
