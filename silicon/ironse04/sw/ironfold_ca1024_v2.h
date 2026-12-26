/*
 * ============================================================================
 * IronFoldCA-1024 v2: 14-Round 100% Uniform Open-Flystel (`x^{1/7}`) +
 *                     Zero-Global-Wire Double-Margolus `4x4` Goldilocks CA!
 * ============================================================================
 * Resolves the prime-field algebraic degree critique of v1 (8R x^7 = deg 2^{22.5})
 * WITHOUT breaking uniform cellular-automaton symmetry or adding partial rounds:
 *   - Nonlinear Layer: Uniform Anemoi-style Open-Flystel on all 8 cell pairs
 *     inside the 4 `2x2` plaquettes using `x^{1/7} = x^{10540996611094048183} mod P`
 *     -> FULL `> 2^{63}` algebraic degree in BOTH forward & backward directions
 *     from Round 1!
 *   - Linear Layer: Zero-global-wire, zero-mul Double-Margolus `Even 2x2 MDS ->
 *     Odd 2x2 MDS` (`circ(2, 3, 1, 1)` -> 100% 16-cell diffusion in 1 round!).
 *   - 14 Full Uniform Rounds: ONLY `14 * 8 = 112` power maps (25% FEWER than
 *     Poseidon2's 150!), ONLY `40` degree-2 ZK constraints per 1,024-bit round
 *     (`560` total vs Poseidon2's `450` — ~1.24x parity while 100% uniform CA!).
 * ============================================================================
 */
#ifndef IRONFOLD_CA1024_V2_H
#define IRONFOLD_CA1024_V2_H

#include "ironfold_ca1024.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IFCA2_ROUNDS 14u

static inline void ifca2_flystel_fwd(uint64_t *a, uint64_t *b) {
    uint64_t va = *a, vb = *b;
    uint64_t t  = fp_sub(va, fp_mul(7ULL, fp_mul(vb, vb)));
    uint64_t s  = fp_pow(t, IFCA_D_INV7);
    uint64_t nb = fp_sub(vb, s);
    uint64_t na = fp_add(fp_add(t, fp_mul(7ULL, fp_mul(nb, nb))), 1ULL);
    *a = na;
    *b = nb;
}

static inline void ifca2_flystel_inv(uint64_t *a, uint64_t *b) {
    uint64_t na = *a, nb = *b;
    uint64_t t  = fp_sub(fp_sub(na, fp_mul(7ULL, fp_mul(nb, nb))), 1ULL);
    uint64_t s  = fp_pow(t, IFCA_D_INV7);
    uint64_t vb = fp_add(nb, s);
    uint64_t va = fp_add(t, fp_mul(7ULL, fp_mul(vb, vb)));
    *a = va;
    *b = vb;
}

static inline void ifca1024_v2_round(ifca1024_state_t *st, unsigned rnd) {
    /* 1. Cell-unique Goldilocks round constants */
    for (unsigned r = 0; r < 4u; r++)
        for (unsigned c = 0; c < 4u; c++)
            st->cell[r][c] = fp_add(st->cell[r][c], ifca_rc(rnd, r, c));
    /* 2. Uniform Open-Flystel (x^{1/7}) on all 8 adjacent horizontal pairs inside 2x2 plaquettes */
    for (unsigned r = 0; r < 4u; r++) {
        ifca2_flystel_fwd(&st->cell[r][0], &st->cell[r][1]);
        ifca2_flystel_fwd(&st->cell[r][2], &st->cell[r][3]);
    }
    /* 3. Zero-global-wire Double-Margolus 4x4 MDS (Even 2x2 -> Odd 2x2) */
    ifca_margolus(st, 0u, 0);
    ifca_margolus(st, 1u, 0);
}

static inline void ifca1024_v2_inv_round(ifca1024_state_t *st, unsigned rnd) {
    ifca_margolus(st, 1u, 1);
    ifca_margolus(st, 0u, 1);
    for (unsigned r = 0; r < 4u; r++) {
        ifca2_flystel_inv(&st->cell[r][0], &st->cell[r][1]);
        ifca2_flystel_inv(&st->cell[r][2], &st->cell[r][3]);
    }
    for (unsigned r = 0; r < 4u; r++)
        for (unsigned c = 0; c < 4u; c++)
            st->cell[r][c] = fp_sub(st->cell[r][c], ifca_rc(rnd, r, c));
}

static inline void ifca1024_v2_permute(ifca1024_state_t *st) {
    for (unsigned r = 0; r < IFCA2_ROUNDS; r++) ifca1024_v2_round(st, r);
}

static inline void ifca1024_v2_inv_permute(ifca1024_state_t *st) {
    for (int r = (int)IFCA2_ROUNDS - 1; r >= 0; r--) ifca1024_v2_inv_round(st, (unsigned)r);
}

/*
 * Degree-2 Zero-LogUp ZK Constraint Evaluator for ONE FULL 1,024-bit v2 Round!
 * ONLY 56 witness columns & 40 degree-2 constraints (vs 80 cols & 64 constr in v1!):
 *   col[ 0..15] : x_in (cell + rc) as 8 pairs (a_p, b_p) = (col[2p], col[2p+1])
 *   col[16..31] : z_post_flystel as 8 pairs (a'_p, b'_p)
 *   col[32..39] : u_p = (b_p - b'_p)^2
 *   col[40..47] : v_p = u_p^2
 *   col[48..55] : w_p = u_p * v_p  (so s_p * w_p = (b_p - b'_p)^7!)
 *   Note: Round output y = DoubleMargolus(z_post_flystel) is 100% LINEAR -> 0 extra cols!
 */
#define IFCA2_ZK_COLS   56u
#define IFCA2_ZK_CONSTR 40u

static inline fp2_t ifca2_eval_zk_constraints(const fp2_t w[IFCA2_ZK_COLS],
                                              const fp2_t alpha_pows[IFCA2_ZK_CONSTR]) {
    fp2_t acc = fp2_zero();
    fp2_t one = fp2_one();
    for (unsigned p = 0; p < 8u; p++) {
        fp2_t a  = w[2u * p];
        fp2_t b  = w[2u * p + 1u];
        fp2_t a1 = w[16u + 2u * p];
        fp2_t b1 = w[16u + 2u * p + 1u];
        fp2_t up = w[32u + p];
        fp2_t vp = w[40u + p];
        fp2_t wp = w[48u + p];

        fp2_t s   = fp2_sub(b, b1);
        fp2_t b2  = fp2_mul(b, b);
        fp2_t b12 = fp2_mul(b1, b1);
        fp2_t t   = fp2_sub(a, fp2_scale(b2, 7ULL));

        /* 5 degree-2 constraints per Flystel pair (2 cells!): */
        fp2_t g0 = fp2_sub(up, fp2_mul(s, s));                                    /* u = s^2 */
        fp2_t g1 = fp2_sub(vp, fp2_mul(up, up));                                  /* v = u^2 */
        fp2_t g2 = fp2_sub(wp, fp2_mul(up, vp));                                  /* w = u*v */
        fp2_t g3 = fp2_sub(fp2_mul(s, wp), t);                                    /* s^7 = a - 7b^2 */
        fp2_t g4 = fp2_sub(a1, fp2_add(fp2_add(t, fp2_scale(b12, 7ULL)), one));   /* a' = t + 7b'^2 + 1 */

        acc = fp2_add(acc, fp2_mul(alpha_pows[5u * p + 0u], g0));
        acc = fp2_add(acc, fp2_mul(alpha_pows[5u * p + 1u], g1));
        acc = fp2_add(acc, fp2_mul(alpha_pows[5u * p + 2u], g2));
        acc = fp2_add(acc, fp2_mul(alpha_pows[5u * p + 3u], g3));
        acc = fp2_add(acc, fp2_mul(alpha_pows[5u * p + 4u], g4));
    }
    return acc;
}

#ifdef __cplusplus
}
#endif
#endif /* IRONFOLD_CA1024_V2_H */
