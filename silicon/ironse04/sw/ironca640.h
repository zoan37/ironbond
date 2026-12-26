/*
 * ============================================================================
 * IronCA-640: Zero-Global-Wire Strictly Local 2D Torus Cellular Automaton
 *             Cryptographic Permutation (Inspired by `collatz-lean` #203-205!)
 * ============================================================================
 * Eliminates ALL long-range global silicon wires (`Theta` broadcast & wide
 * `Rho`/`Sigma` buses) by arranging 640 bits as an `8 x 16` 2D Manhattan torus
 * of 128 local 5-bit Gold APN/AB S-box cells where EVERY wire has distance <= 1!
 *
 * Each Round (100% Invertible, Strictly Radius-1 Local!):
 *   1. Local Gold APN/AB S-box + cell-unique round constant (0 cross-cell wires)
 *   2. Horizontal Checkerboard Feistel Shear: even cols XOR rot5(east, 1),
 *      then odd cols XOR rot5(east, 2) (radius-1 East wire ONLY!)
 *   3. Vertical Checkerboard Feistel Shear: even rows XOR rot5(south, 3),
 *      then odd rows XOR rot5(south, 4) (radius-1 South wire ONLY!)
 *   4. Radius-1 4-Direction Manhattan Lane Hop (bit 0 stay, bit 1 East,
 *      bit 2 South, bit 3 West, bit 4 North — distance <= 1 wire ONLY!)
 * ============================================================================
 */
#ifndef IRONCA640_H
#define IRONCA640_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IRONCA_ROWS   8u
#define IRONCA_COLS  16u
#define IRONCA_CELLS 128u /* 128 cells x 5 bits = 640 bits! */

typedef struct {
    uint8_t cell[IRONCA_ROWS][IRONCA_COLS]; /* each entry in [0..31] (5 bits) */
} ironca640_state_t;

static inline uint8_t ica_rot5(uint8_t v, unsigned r) {
    v &= 31u;
    r %= 5u;
    return (uint8_t)(((v << r) | (v >> (5u - r))) & 31u);
}

/* Exact 7-AND Gold APN/AB S-box matching IronPerm-640 v2 & IronCATheorems.lean! */
static inline uint8_t ica_sbox5(uint8_t x) {
    uint8_t c0 = (x >> 0) & 1u, c1 = (x >> 1) & 1u, c2 = (x >> 2) & 1u, c3 = (x >> 3) & 1u, c4 = (x >> 4) & 1u;
    uint8_t c02 = c0 ^ c2, c01 = c0 ^ c1, c13 = c1 ^ c3;
    uint8_t a0 = c0 & c1;
    uint8_t a1 = c0 & c4;
    uint8_t a2 = c02 & (c01 ^ c3);
    uint8_t a3 = (c1 ^ c2) & c13;
    uint8_t a4 = (c01 ^ c2) & (c01 ^ c3 ^ c4);
    uint8_t a5 = c3 & (c0 ^ c4);
    uint8_t a6 = (c02 ^ c3) & (c02 ^ c4);
    uint8_t s0 = (uint8_t)((c01 ^ a3 ^ a1) ^ 1u);
    uint8_t s1 = (uint8_t)(c2 ^ c3 ^ c4 ^ a0 ^ a5);
    uint8_t s2 = (uint8_t)((c4 ^ c2 ^ a2 ^ a6) ^ 1u);
    uint8_t s3 = (uint8_t)(c13 ^ c4 ^ c0 ^ a6 ^ a5);
    uint8_t s4 = (uint8_t)((c3 ^ c01 ^ a4 ^ a5) ^ 1u);
    return (uint8_t)(s0 | (s1 << 1) | (s2 << 2) | (s3 << 3) | (s4 << 4));
}

static inline uint8_t ica_sbox5_inv(uint8_t y) {
    for (uint8_t x = 0; x < 32u; x++) {
        if (ica_sbox5(x) == (y & 31u)) return x;
    }
    return 0u;
}

static inline uint8_t ica_cell_rc(unsigned rnd, unsigned r, unsigned c) {
    uint32_t v = (rnd + 1u) * 29u + r * 11u + c * 7u + 13u;
    return (uint8_t)((v ^ (v >> 5)) & 31u);
}

static inline void ironca640_round(ironca640_state_t *st, unsigned rnd) {
    /* 1. Local Gold APN S-box + cell-unique round constant */
    for (unsigned r = 0; r < IRONCA_ROWS; r++) {
        for (unsigned c = 0; c < IRONCA_COLS; c++) {
            st->cell[r][c] = ica_sbox5((uint8_t)(st->cell[r][c] ^ ica_cell_rc(rnd, r, c)));
        }
    }
    /* 2. Horizontal Checkerboard Feistel Shear (radius-1 East wire ONLY!) */
    for (unsigned r = 0; r < IRONCA_ROWS; r++) {
        for (unsigned c = 0; c < IRONCA_COLS; c += 2u) {
            st->cell[r][c] ^= ica_rot5(st->cell[r][(c + 1u) & 15u], 1u);
        }
        for (unsigned c = 1; c < IRONCA_COLS; c += 2u) {
            st->cell[r][c] ^= ica_rot5(st->cell[r][(c + 1u) & 15u], 2u);
        }
    }
    /* 3. Vertical Checkerboard Feistel Shear (radius-1 South wire ONLY!) */
    for (unsigned c = 0; c < IRONCA_COLS; c++) {
        for (unsigned r = 0; r < IRONCA_ROWS; r += 2u) {
            st->cell[r][c] ^= ica_rot5(st->cell[(r + 1u) & 7u][c], 3u);
        }
        for (unsigned r = 1; r < IRONCA_ROWS; r += 2u) {
            st->cell[r][c] ^= ica_rot5(st->cell[(r + 1u) & 7u][c], 4u);
        }
    }
    /* 4. Radius-1 4-Direction Manhattan Lane Hop */
    uint8_t nxt[IRONCA_ROWS][IRONCA_COLS];
    for (unsigned r = 0; r < IRONCA_ROWS; r++) {
        for (unsigned c = 0; c < IRONCA_COLS; c++) {
            uint8_t b0 = (st->cell[r][c] >> 0) & 1u;
            uint8_t b1 = (st->cell[r][(c + 15u) & 15u] >> 1) & 1u; /* came from West -> hops East */
            uint8_t b2 = (st->cell[(r + 7u) & 7u][c] >> 2) & 1u;   /* came from North -> hops South */
            uint8_t b3 = (st->cell[r][(c + 1u) & 15u] >> 3) & 1u;  /* came from East -> hops West */
            uint8_t b4 = (st->cell[(r + 1u) & 7u][c] >> 4) & 1u;   /* came from South -> hops North */
            nxt[r][c] = (uint8_t)(b0 | (b1 << 1) | (b2 << 2) | (b3 << 3) | (b4 << 4));
        }
    }
    for (unsigned r = 0; r < IRONCA_ROWS; r++)
        for (unsigned c = 0; c < IRONCA_COLS; c++)
            st->cell[r][c] = nxt[r][c];
}

static inline void ironca640_inv_round(ironca640_state_t *st, unsigned rnd) {
    /* Exact inverse of Step 4 */
    uint8_t prev[IRONCA_ROWS][IRONCA_COLS];
    for (unsigned r = 0; r < IRONCA_ROWS; r++) {
        for (unsigned c = 0; c < IRONCA_COLS; c++) {
            uint8_t b0 = (st->cell[r][c] >> 0) & 1u;
            uint8_t b1 = (st->cell[r][(c + 1u) & 15u] >> 1) & 1u;
            uint8_t b2 = (st->cell[(r + 1u) & 7u][c] >> 2) & 1u;
            uint8_t b3 = (st->cell[r][(c + 15u) & 15u] >> 3) & 1u;
            uint8_t b4 = (st->cell[(r + 7u) & 7u][c] >> 4) & 1u;
            prev[r][c] = (uint8_t)(b0 | (b1 << 1) | (b2 << 2) | (b3 << 3) | (b4 << 4));
        }
    }
    for (unsigned r = 0; r < IRONCA_ROWS; r++)
        for (unsigned c = 0; c < IRONCA_COLS; c++)
            st->cell[r][c] = prev[r][c];

    /* Exact inverse of Step 3 (reverse odd then even!) */
    for (unsigned c = 0; c < IRONCA_COLS; c++) {
        for (unsigned r = 1; r < IRONCA_ROWS; r += 2u)
            st->cell[r][c] ^= ica_rot5(st->cell[(r + 1u) & 7u][c], 4u);
        for (unsigned r = 0; r < IRONCA_ROWS; r += 2u)
            st->cell[r][c] ^= ica_rot5(st->cell[(r + 1u) & 7u][c], 3u);
    }
    /* Exact inverse of Step 2 (reverse odd then even!) */
    for (unsigned r = 0; r < IRONCA_ROWS; r++) {
        for (unsigned c = 1; c < IRONCA_COLS; c += 2u)
            st->cell[r][c] ^= ica_rot5(st->cell[r][(c + 1u) & 15u], 2u);
        for (unsigned c = 0; c < IRONCA_COLS; c += 2u)
            st->cell[r][c] ^= ica_rot5(st->cell[r][(c + 1u) & 15u], 1u);
    }
    /* Exact inverse of Step 1 */
    for (unsigned r = 0; r < IRONCA_ROWS; r++) {
        for (unsigned c = 0; c < IRONCA_COLS; c++) {
            st->cell[r][c] = (uint8_t)(ica_sbox5_inv(st->cell[r][c]) ^ ica_cell_rc(rnd, r, c));
        }
    }
}

static inline void ironca640_permute(ironca640_state_t *st, unsigned num_rounds) {
    for (unsigned r = 0; r < num_rounds; r++) ironca640_round(st, r);
}

static inline void ironca640_inv_permute(ironca640_state_t *st, unsigned num_rounds) {
    for (int r = (int)num_rounds - 1; r >= 0; r--) ironca640_inv_round(st, (unsigned)r);
}

#ifdef __cplusplus
}
#endif
#endif /* IRONCA640_H */
