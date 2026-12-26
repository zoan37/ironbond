/*
 * ============================================================================
 * IronGPU-IronFold256: AMD Radeon AI PRO R9700 (gfx1201) GPU Prover for
 *                      `IronFold-256` (Zero-LogUp Goldilocks F_{p^2}
 *                      Multilinear Sumcheck + Radix-4 BaseFold PCS)
 * ============================================================================
 * Accelerates ALL heavy prover kernels on the GPU:
 *   1. GPU 36-column Gold APN witness generation (`N = 2^14` & `2^16` S-boxes)
 *   2. GPU Forward-Only BaseFold Coset Butterfly Encoder (36 cols x 8*N!)
 *   3. GPU `IronPerm-640 v2` Radix-4 Merkle Leaf Hashing + Binary Tree Build
 *   4. GPU Degree-3 Multilinear Zerocheck Sumcheck (parallel reduction!)
 *   5. GPU Column Batching + Radix-4 Affine BaseFold Codeword Folding!
 *
 * Cross-checks the resulting GPU-generated proof using the completely
 * INDEPENDENT CPU C99 `ironfold256_verify()` from `ironfold256.h`!
 * ============================================================================
 */
#include <hip/hip_runtime.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "ironfold256.h"

#define HIP_CHECK(call) do { \
    hipError_t err = (call); \
    if (err != hipSuccess) { \
        fprintf(stderr, "HIP error %s:%d: %s\n", __FILE__, __LINE__, hipGetErrorString(err)); \
        exit(1); \
    } \
} while (0)

static double wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

/* ========================================================================= */
/* Device Goldilocks F_p, F_{p^2}, and Exact `IronPerm-640 v2` Sponge        */
/* ========================================================================= */

__device__ static __forceinline__ uint64_t d_fp_add(uint64_t a, uint64_t b) {
    unsigned __int128 s = (unsigned __int128)a + (unsigned __int128)b;
    if (s >= IFOLD_P) s -= IFOLD_P;
    return (uint64_t)s;
}

__device__ static __forceinline__ uint64_t d_fp_sub(uint64_t a, uint64_t b) {
    return (a >= b) ? (a - b) : (uint64_t)((unsigned __int128)a + IFOLD_P - b);
}

__device__ static __forceinline__ uint64_t d_fp_mul(uint64_t a, uint64_t b) {
    /* Fast exact Goldilocks reduction: 2^64 ≡ 2^32 - 1, 2^96 ≡ -1 (mod P) */
    unsigned __int128 prod = (unsigned __int128)a * (unsigned __int128)b;
    uint64_t lo = (uint64_t)prod;
    uint64_t hi = (uint64_t)(prod >> 64);
    uint64_t hi_lo = hi & 0xFFFFFFFFULL;
    uint64_t hi_hi = hi >> 32;
    /* lo - hi_hi (mod P) */
    uint64_t t1 = (lo >= hi_hi) ? (lo - hi_hi) : (uint64_t)((unsigned __int128)lo + IFOLD_P - hi_hi);
    if (t1 >= IFOLD_P) t1 -= IFOLD_P;
    /* hi_lo * (2^32 - 1) = (hi_lo << 32) - hi_lo < 2^64 - 2^32 < P! */
    uint64_t t2 = (hi_lo << 32) - hi_lo;
    return d_fp_add(t1, t2);
}

__device__ static __forceinline__ fp2_t d_fp2_add(fp2_t a, fp2_t b) {
    fp2_t r = { d_fp_add(a.c0, b.c0), d_fp_add(a.c1, b.c1) };
    return r;
}

__device__ static __forceinline__ fp2_t d_fp2_sub(fp2_t a, fp2_t b) {
    fp2_t r = { d_fp_sub(a.c0, b.c0), d_fp_sub(a.c1, b.c1) };
    return r;
}

__device__ static __forceinline__ fp2_t d_fp2_scale(fp2_t a, uint64_t s) {
    fp2_t r = { d_fp_mul(a.c0, s), d_fp_mul(a.c1, s) };
    return r;
}

__device__ static __forceinline__ fp2_t d_fp2_mul(fp2_t a, fp2_t b) {
    uint64_t a0b0 = d_fp_mul(a.c0, b.c0);
    uint64_t a1b1 = d_fp_mul(a.c1, b.c1);
    uint64_t cross = d_fp_add(d_fp_mul(a.c0, b.c1), d_fp_mul(a.c1, b.c0));
    fp2_t r = { d_fp_add(a0b0, d_fp_mul(7ULL, a1b1)), cross };
    return r;
}

__device__ static __forceinline__ fp2_t d_fp2_bool_xor(fp2_t a, fp2_t b) {
    fp2_t ab = d_fp2_mul(a, b);
    return d_fp2_sub(d_fp2_add(a, b), d_fp2_add(ab, ab));
}

__device__ static __forceinline__ fp2_t d_fp2_bool_xnor(fp2_t a, fp2_t b) {
    fp2_t one = {1ULL, 0ULL};
    return d_fp2_sub(one, d_fp2_bool_xor(a, b));
}

/* Exact device IronPerm-640 v2 matching ironperm640.h! */
struct d_u128 { uint64_t lo, hi; };

__device__ static __forceinline__ d_u128 d_xor(d_u128 a, d_u128 b) { return {a.lo ^ b.lo, a.hi ^ b.hi}; }
__device__ static __forceinline__ d_u128 d_and(d_u128 a, d_u128 b) { return {a.lo & b.lo, a.hi & b.hi}; }
__device__ static __forceinline__ d_u128 d_not(d_u128 a)           { return {~a.lo, ~a.hi}; }
__device__ static __forceinline__ d_u128 d_rotr(d_u128 a, unsigned r) {
    r &= 127u;
    if (r == 0u)  return a;
    if (r == 64u) return {a.hi, a.lo};
    if (r < 64u)  return {(a.lo >> r) | (a.hi << (64u - r)), (a.hi >> r) | (a.lo << (64u - r))};
    unsigned s = r - 64u;
    return {(a.hi >> s) | (a.lo << (64u - s)), (a.lo >> s) | (a.hi << (64u - s))};
}

__device__ static __forceinline__ void d_ip640_permute(d_u128 x[5]) {
    const uint64_t c_lo = 0xC3C3969687654321ULL;
    const uint64_t c_hi = 0x517CC1B727220A95ULL;
    for (unsigned r = 0; r < 12u; r++) {
        uint64_t m = (uint64_t)(r + 1u);
        uint64_t lo_a = c_lo & 0xFFFFFFFFULL;
        uint64_t lo_b = c_lo >> 32;
        uint64_t p0 = lo_a * m;
        uint64_t p1 = lo_b * m + (p0 >> 32);
        uint64_t res_lo = (p0 & 0xFFFFFFFFULL) | (p1 << 32);
        uint64_t res_hi = c_hi * m + (p1 >> 32);
        x[2].lo ^= (res_lo ^ 0xA5A5F0F012345678ULL);
        x[2].hi ^= (res_hi ^ 0x9E3779B97F4A7C15ULL);

        d_u128 c0 = x[0], c1 = x[1], c2 = x[2], c3 = x[3], c4 = x[4];
        d_u128 c02 = d_xor(c0, c2), c01 = d_xor(c0, c1), c13 = d_xor(c1, c3);
        d_u128 a0 = d_and(c0, c1);
        d_u128 a1 = d_and(c0, c4);
        d_u128 a2 = d_and(c02, d_xor(c01, c3));
        d_u128 a3 = d_and(d_xor(c1, c2), c13);
        d_u128 a4 = d_and(d_xor(c01, c2), d_xor(d_xor(c01, c3), c4));
        d_u128 a5 = d_and(c3, d_xor(c0, c4));
        d_u128 a6 = d_and(d_xor(c02, c3), d_xor(c02, c4));

        d_u128 s0 = d_not(d_xor(d_xor(c01, a3), a1));
        d_u128 s1 = d_xor(d_xor(d_xor(c2, c3), c4), d_xor(a0, a5));
        d_u128 s2 = d_not(d_xor(d_xor(c4, c2), d_xor(a2, a6)));
        d_u128 s3 = d_xor(d_xor(d_xor(c13, c4), c0), d_xor(a6, a5));
        d_u128 s4 = d_not(d_xor(d_xor(c3, c01), d_xor(a4, a5)));

        d_u128 t0 = s0;
        d_u128 t1 = d_rotr(s1, 7u);
        d_u128 t2 = d_rotr(s2, 29u);
        d_u128 t3 = d_rotr(s3, 61u);
        d_u128 t4 = d_rotr(s4, 103u);

        d_u128 P = d_xor(d_xor(d_xor(t0, t1), d_xor(t2, t3)), t4);
        d_u128 D = d_xor(d_rotr(P, 1u), d_rotr(P, 37u));
        d_u128 u0 = d_xor(t0, D), u1 = d_xor(t1, D), u2 = d_xor(t2, D), u3 = d_xor(t3, D), u4 = d_xor(t4, D);

        x[0] = d_xor(u0, d_xor(d_rotr(u0, 19u), d_rotr(u0,  73u)));
        x[1] = d_xor(u1, d_xor(d_rotr(u1, 39u), d_rotr(u1, 113u)));
        x[2] = d_xor(u2, d_xor(d_rotr(u2,  6u), d_rotr(u2,  53u)));
        x[3] = d_xor(u3, d_xor(d_rotr(u3, 17u), d_rotr(u3,  67u)));
        x[4] = d_xor(u4, d_xor(d_rotr(u4, 41u), d_rotr(u4,  83u)));
    }
}

/* Exact device sponge hash of `n_u64` uint64s (even count, 8*n_u64 bytes!) matching ifold_hash_bytes */
__device__ static __forceinline__ void d_hash_u64s_even(uint8_t dom, const uint64_t *vals,
                                                        size_t n_u64, ifold_hash_t *out) {
    d_u128 st[5] = {{0,0},{0,0},{0,0},{0,0},{0,0}};
    st[4].hi = ((uint64_t)dom << 56) ^ 0x49464F4C443235ULL;
    st[4].lo = (uint64_t)(n_u64 * 8u);
    d_ip640_permute(st);

    for (size_t i = 0; i < n_u64; i += 2u) {
        st[0].lo ^= vals[i];
        st[0].hi ^= vals[i + 1u];
        d_ip640_permute(st);
    }
    /* Exact 0x80 padding block (len is multiple of 16 bytes -> rem=0!) */
    st[0].lo ^= 0x80ULL;
    st[4].lo ^= 0x01ULL;
    d_ip640_permute(st);

    uint64_t *out64 = (uint64_t *)out->h;
    out64[0] = st[0].lo;
    out64[1] = st[0].hi;
    d_ip640_permute(st);
    out64[2] = st[0].lo;
    out64[3] = st[0].hi;
}

/* ========================================================================= */
/* GPU Prover Kernels                                                        */
/* ========================================================================= */

/* Kernel 1: Build 36-column witness & initialize BaseFold level-0 encoded array */
__global__ void k_witness_and_init_enc(const uint8_t *inputs, size_t N,
                                       uint64_t *d_cols, /* [36 * N] */
                                       uint64_t *d_enc)  /* [36 * 8 * N] */ {
    size_t i = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= N) return;

    uint8_t x5 = inputs[i] & 31u;
    uint8_t c0 = (x5 >> 0) & 1u, c1 = (x5 >> 1) & 1u, c2 = (x5 >> 2) & 1u, c3 = (x5 >> 3) & 1u, c4 = (x5 >> 4) & 1u;
    uint8_t t0 = c0 ^ c1, t1 = c0 ^ c2, t2 = c1 ^ c3, t3 = c1 ^ c2, t4 = c0 ^ c4;
    uint8_t t5 = t0 ^ c3, t6 = t0 ^ c2, t7 = t5 ^ c4, t8 = t1 ^ c3, t9 = t1 ^ c4;
    uint8_t a0 = c0 & c1, a1 = c0 & c4, a2 = t1 & t5, a3 = t3 & t2;
    uint8_t a4 = t6 & t7, a5 = c3 & t4, a6 = t8 & t9;
    uint8_t u0 = t0 ^ a3, u1 = c2 ^ c3, u2 = u1 ^ c4, u3 = a0 ^ a5;
    uint8_t u4 = c4 ^ c2, u5 = a2 ^ a6, u6 = t2 ^ t4, u7 = a6 ^ a5, u8 = a4 ^ a5;
    uint8_t s0 = (uint8_t)((u0 ^ a1) ^ 1u);
    uint8_t s1 = (uint8_t)(u2 ^ u3);
    uint8_t s2 = (uint8_t)((u4 ^ u5) ^ 1u);
    uint8_t s3 = (uint8_t)(u6 ^ u7);
    uint8_t s4 = (uint8_t)((t5 ^ u8) ^ 1u);

    uint8_t vals[IFOLD_NUM_COLS] = {
        c0, c1, c2, c3, c4,
        t0, t1, t2, t3, t4, t5, t6, t7, t8, t9,
        a0, a1, a2, a3, a4, a5, a6,
        u0, u1, u2, u3, u4, u5, u6, u7, u8,
        s0, s1, s2, s3, s4
    };
    size_t D = (size_t)IFOLD_BLOWUP * N;
    for (unsigned m = 0; m < IFOLD_NUM_COLS; m++) {
        uint64_t v = (uint64_t)vals[m];
        d_cols[(size_t)m * N + i] = v;
        size_t base = (size_t)m * D + i * IFOLD_BLOWUP;
        #pragma unroll
        for (unsigned b = 0; b < IFOLD_BLOWUP; b++) d_enc[base + b] = v;
    }
}

/* Kernel 2: Batched Forward-Only BaseFold Butterfly across ALL 36 columns! */
__global__ void k_basefold_butterfly(uint64_t *d_enc, const uint64_t *tw,
                                     size_t D, size_t half) {
    size_t half_total = D >> 1;
    size_t gid = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    size_t total = (size_t)IFOLD_NUM_COLS * half_total;
    if (gid >= total) return;

    size_t m = gid / half_total;
    size_t idx = gid % half_total;
    size_t blk = idx / half;
    size_t j   = idx % half;
    size_t pos = m * D + blk * (half << 1) + j;

    uint64_t L = d_enc[pos];
    uint64_t R = d_fp_mul(tw[j], d_enc[pos + half]);
    d_enc[pos]        = d_fp_add(L, R);
    d_enc[pos + half] = d_fp_sub(L, R);
}

/* Kernel 3: Hash Radix-4 base column leaves (4 points x 36 cols) with IronPerm-640! */
__global__ void k_hash_col_leaves(const uint64_t *d_enc, size_t D, size_t Q0,
                                  ifold_hash_t *d_nodes) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= Q0) return;

    uint64_t buf[4u * IFOLD_NUM_COLS];
    for (unsigned p = 0; p < 4u; p++) {
        size_t idx = j + (size_t)p * Q0;
        for (unsigned m = 0; m < IFOLD_NUM_COLS; m++) {
            buf[p * IFOLD_NUM_COLS + m] = d_enc[(size_t)m * D + idx];
        }
    }
    d_hash_u64s_even(IFOLD_DOM_LEAF, buf, 4u * IFOLD_NUM_COLS, &d_nodes[Q0 + j]);
}

/* Kernel 4: Hash Radix-4 folded F_{p^2} quad leaves with IronPerm-640! */
__global__ void k_hash_fp2_leaves(const fp2_t *d_cw, size_t nq, ifold_hash_t *d_nodes) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= nq) return;

    uint64_t buf[8];
    for (unsigned p = 0; p < 4u; p++) {
        fp2_t v = d_cw[j + (size_t)p * nq];
        buf[2u * p + 0u] = v.c0;
        buf[2u * p + 1u] = v.c1;
    }
    d_hash_u64s_even(IFOLD_DOM_LEAF, buf, 8u, &d_nodes[nq + j]);
}

/* Kernel 5: Parallel Merkle Tree Layer Reduction (nodes[i] = H(nodes[2i], nodes[2i+1])) */
__global__ void k_merkle_layer(ifold_hash_t *d_nodes, size_t start_idx, size_t count) {
    size_t tid = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= count) return;
    size_t i = start_idx + tid;
    uint64_t pair[8];
    const uint64_t *L = (const uint64_t *)d_nodes[2u * i].h;
    const uint64_t *R = (const uint64_t *)d_nodes[2u * i + 1u].h;
    #pragma unroll
    for (int k = 0; k < 4; k++) { pair[k] = L[k]; pair[4 + k] = R[k]; }
    d_hash_u64s_even(IFOLD_DOM_NODE, pair, 8u, &d_nodes[i]);
}

/* Kernel 6: Batch all 36 encoded F_p columns into ONE F_{p^2} codeword with gamma^m! */
__global__ void k_batch_columns(const uint64_t *d_enc, size_t D,
                                const fp2_t *d_gamma_pows, fp2_t *d_cw0) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= D) return;
    fp2_t acc = {0ULL, 0ULL};
    for (unsigned m = 0; m < IFOLD_NUM_COLS; m++) {
        acc = d_fp2_add(acc, d_fp2_scale(d_gamma_pows[m], d_enc[(size_t)m * D + j]));
    }
    d_cw0[j] = acc;
}

/* Kernel 7: Radix-4 Lockstep BaseFold Affine Fold (4 -> 1 per thread!) */
__device__ static __forceinline__ fp2_t d_affine_fold(fp2_t p_pos, fp2_t p_neg, uint64_t inv_x, fp2_t r) {
    fp2_t one = {1ULL, 0ULL};
    fp2_t f_even = d_fp2_scale(d_fp2_add(p_pos, p_neg), IFOLD_INV2);
    fp2_t f_odd  = d_fp2_scale(d_fp2_sub(p_pos, p_neg), d_fp_mul(IFOLD_INV2, inv_x));
    return d_fp2_add(d_fp2_mul(d_fp2_sub(one, r), f_even), d_fp2_mul(r, f_odd));
}

__global__ void k_basefold_r4(const fp2_t *in_cw, fp2_t *out_cw,
                              const uint64_t *inv_tw1, const uint64_t *inv_tw2,
                              size_t h1, size_t h2, fp2_t r1, fp2_t r2) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= h2) return;
    fp2_t a0 = d_affine_fold(in_cw[j],      in_cw[j + h1],      inv_tw1[j],      r1);
    fp2_t a1 = d_affine_fold(in_cw[j + h2], in_cw[j + h2 + h1], inv_tw1[j + h2], r1);
    out_cw[j] = d_affine_fold(a0, a1, inv_tw2[j], r2);
}

/* Kernel 8: Degree-3 Multilinear Sumcheck Round Evaluation (per-block reduction!) */
__device__ static __forceinline__ fp2_t d_eval_constraints(const fp2_t w[IFOLD_NUM_COLS],
                                                           const fp2_t alpha_pows[IFOLD_NUM_CONSTR]) {
    fp2_t g[IFOLD_NUM_CONSTR];
    fp2_t one = {1ULL, 0ULL};
    for (unsigned i = 0; i < 5u; i++) g[i] = d_fp2_mul(w[i], d_fp2_sub(one, w[i]));
    g[ 5] = d_fp2_sub(w[ 5], d_fp2_bool_xor(w[0], w[1]));
    g[ 6] = d_fp2_sub(w[ 6], d_fp2_bool_xor(w[0], w[2]));
    g[ 7] = d_fp2_sub(w[ 7], d_fp2_bool_xor(w[1], w[3]));
    g[ 8] = d_fp2_sub(w[ 8], d_fp2_bool_xor(w[1], w[2]));
    g[ 9] = d_fp2_sub(w[ 9], d_fp2_bool_xor(w[0], w[4]));
    g[10] = d_fp2_sub(w[10], d_fp2_bool_xor(w[5], w[3]));
    g[11] = d_fp2_sub(w[11], d_fp2_bool_xor(w[5], w[2]));
    g[12] = d_fp2_sub(w[12], d_fp2_bool_xor(w[10], w[4]));
    g[13] = d_fp2_sub(w[13], d_fp2_bool_xor(w[6], w[3]));
    g[14] = d_fp2_sub(w[14], d_fp2_bool_xor(w[6], w[4]));
    g[15] = d_fp2_sub(w[15], d_fp2_mul(w[ 0], w[ 1]));
    g[16] = d_fp2_sub(w[16], d_fp2_mul(w[ 0], w[ 4]));
    g[17] = d_fp2_sub(w[17], d_fp2_mul(w[ 6], w[10]));
    g[18] = d_fp2_sub(w[18], d_fp2_mul(w[ 8], w[ 7]));
    g[19] = d_fp2_sub(w[19], d_fp2_mul(w[11], w[12]));
    g[20] = d_fp2_sub(w[20], d_fp2_mul(w[ 3], w[ 9]));
    g[21] = d_fp2_sub(w[21], d_fp2_mul(w[13], w[14]));
    g[22] = d_fp2_sub(w[22], d_fp2_bool_xor(w[ 5], w[18]));
    g[23] = d_fp2_sub(w[23], d_fp2_bool_xor(w[ 2], w[ 3]));
    g[24] = d_fp2_sub(w[24], d_fp2_bool_xor(w[23], w[ 4]));
    g[25] = d_fp2_sub(w[25], d_fp2_bool_xor(w[15], w[20]));
    g[26] = d_fp2_sub(w[26], d_fp2_bool_xor(w[ 4], w[ 2]));
    g[27] = d_fp2_sub(w[27], d_fp2_bool_xor(w[17], w[21]));
    g[28] = d_fp2_sub(w[28], d_fp2_bool_xor(w[ 7], w[ 9]));
    g[29] = d_fp2_sub(w[29], d_fp2_bool_xor(w[21], w[20]));
    g[30] = d_fp2_sub(w[30], d_fp2_bool_xor(w[19], w[20]));
    g[31] = d_fp2_sub(w[31], d_fp2_bool_xnor(w[22], w[16]));
    g[32] = d_fp2_sub(w[32], d_fp2_bool_xor (w[24], w[25]));
    g[33] = d_fp2_sub(w[33], d_fp2_bool_xnor(w[26], w[27]));
    g[34] = d_fp2_sub(w[34], d_fp2_bool_xor (w[28], w[29]));
    g[35] = d_fp2_sub(w[35], d_fp2_bool_xnor(w[10], w[30]));

    fp2_t acc = {0ULL, 0ULL};
    for (unsigned m = 0; m < IFOLD_NUM_CONSTR; m++) {
        acc = d_fp2_add(acc, d_fp2_mul(alpha_pows[m], g[m]));
    }
    return acc;
}

__global__ void k_promote_cols(const uint64_t *d_cols, fp2_t *d_w, size_t total) {
    size_t i = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= total) return;
    d_w[i].c0 = d_cols[i];
    d_w[i].c1 = 0ULL;
}

__global__ void k_sumcheck_eval(const fp2_t *d_eq, const fp2_t *d_w, size_t stride, size_t half,
                                const fp2_t *d_alpha, fp2_t *d_partial /* [gridDim.x * 4] */) {
    __shared__ fp2_t s_e[4][256];
    unsigned tid = threadIdx.x;
    size_t i = (size_t)blockIdx.x * blockDim.x + tid;

    fp2_t e0 = {0ULL, 0ULL}, e1 = {0ULL, 0ULL}, e2 = {0ULL, 0ULL}, e3 = {0ULL, 0ULL};
    if (i < half) {
        fp2_t alpha_loc[IFOLD_NUM_CONSTR];
        for (unsigned m = 0; m < IFOLD_NUM_CONSTR; m++) alpha_loc[m] = d_alpha[m];

        fp2_t eq0 = d_eq[i];
        fp2_t eq1 = d_eq[i + half];
        fp2_t eqd = d_fp2_sub(eq1, eq0);

        fp2_t w0[IFOLD_NUM_COLS], wd[IFOLD_NUM_COLS], wt[IFOLD_NUM_COLS];
        for (unsigned m = 0; m < IFOLD_NUM_COLS; m++) {
            w0[m] = d_w[(size_t)m * stride + i];
            wd[m] = d_fp2_sub(d_w[(size_t)m * stride + i + half], w0[m]);
        }
        e0 = d_fp2_mul(eq0, d_eval_constraints(w0, alpha_loc));
        for (unsigned m = 0; m < IFOLD_NUM_COLS; m++) wt[m] = d_fp2_add(w0[m], wd[m]);
        e1 = d_fp2_mul(eq1, d_eval_constraints(wt, alpha_loc));
        fp2_t eq2 = d_fp2_add(eq1, eqd);
        for (unsigned m = 0; m < IFOLD_NUM_COLS; m++) wt[m] = d_fp2_add(wt[m], wd[m]);
        e2 = d_fp2_mul(eq2, d_eval_constraints(wt, alpha_loc));
        fp2_t eq3 = d_fp2_add(eq2, eqd);
        for (unsigned m = 0; m < IFOLD_NUM_COLS; m++) wt[m] = d_fp2_add(wt[m], wd[m]);
        e3 = d_fp2_mul(eq3, d_eval_constraints(wt, alpha_loc));
    }
    s_e[0][tid] = e0; s_e[1][tid] = e1; s_e[2][tid] = e2; s_e[3][tid] = e3;
    __syncthreads();

    for (unsigned off = 128u; off > 0u; off >>= 1) {
        if (tid < off) {
            s_e[0][tid] = d_fp2_add(s_e[0][tid], s_e[0][tid + off]);
            s_e[1][tid] = d_fp2_add(s_e[1][tid], s_e[1][tid + off]);
            s_e[2][tid] = d_fp2_add(s_e[2][tid], s_e[2][tid + off]);
            s_e[3][tid] = d_fp2_add(s_e[3][tid], s_e[3][tid + off]);
        }
        __syncthreads();
    }
    if (tid == 0u) {
        d_partial[blockIdx.x * 4u + 0u] = s_e[0][0];
        d_partial[blockIdx.x * 4u + 1u] = s_e[1][0];
        d_partial[blockIdx.x * 4u + 2u] = s_e[2][0];
        d_partial[blockIdx.x * 4u + 3u] = s_e[3][0];
    }
}

__global__ void k_sumcheck_fold(fp2_t *d_eq, fp2_t *d_w, size_t stride, size_t half, fp2_t r) {
    size_t i = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= half) return;
    fp2_t one = {1ULL, 0ULL};
    fp2_t omr = d_fp2_sub(one, r);
    d_eq[i] = d_fp2_add(d_fp2_mul(omr, d_eq[i]), d_fp2_mul(r, d_eq[i + half]));
    for (unsigned m = 0; m < IFOLD_NUM_COLS; m++) {
        size_t base = (size_t)m * stride;
        d_w[base + i] = d_fp2_add(d_fp2_mul(omr, d_w[base + i]), d_fp2_mul(r, d_w[base + i + half]));
    }
}

__global__ void k_gather_q0(const uint32_t *d_qidx, const uint64_t *d_enc, const ifold_hash_t *d_mt0,
                            size_t D, size_t Q0, unsigned depth0, ifold_query_t *d_queries) {
    unsigned qi = blockIdx.x * blockDim.x + threadIdx.x;
    if (qi >= IFOLD_QUERIES) return;
    uint32_t q0 = d_qidx[qi];
    d_queries[qi].q_idx = q0;
    for (unsigned p = 0; p < 4u; p++) {
        size_t idx = (size_t)q0 + (size_t)p * Q0;
        for (unsigned m = 0; m < IFOLD_NUM_COLS; m++) {
            d_queries[qi].col_vals[p][m] = d_enc[(size_t)m * D + idx];
        }
    }
    size_t pos_m = Q0 + q0;
    for (unsigned lvl = 0; lvl < depth0; lvl++) {
        d_queries[qi].path0[lvl] = d_mt0[pos_m ^ 1u];
        pos_m >>= 1;
    }
}

__global__ void k_gather_qs(const uint32_t *d_qidx, unsigned s, unsigned k_vars, size_t Q0,
                            const fp2_t *d_cw_s, const ifold_hash_t *d_mt_s, ifold_query_t *d_queries) {
    unsigned qi = blockIdx.x * blockDim.x + threadIdx.x;
    if (qi >= IFOLD_QUERIES) return;
    size_t next_nq = Q0 >> (2u * s);
    size_t q_leaf  = (size_t)d_qidx[qi] & (next_nq - 1u);
    for (unsigned p = 0; p < 4u; p++) {
        d_queries[qi].fold_quads[s][p] = d_cw_s[q_leaf + (size_t)p * next_nq];
    }
    size_t pm = next_nq + q_leaf;
    unsigned ds = (k_vars - 2u * s) + 1u;
    for (unsigned lvl = 0; lvl < ds; lvl++) {
        d_queries[qi].fold_paths[s][lvl] = d_mt_s[pm ^ 1u];
        pm >>= 1;
    }
}

static void gpu_build_merkle(ifold_hash_t *d_nodes, size_t n_leaves) {
    for (size_t cnt = n_leaves >> 1; cnt >= 1u; cnt >>= 1) {
        size_t blocks = (cnt + 255u) / 256u;
        hipLaunchKernelGGL(k_merkle_layer, dim3(blocks), dim3(256), 0, 0, d_nodes, cnt, cnt);
    }
}

/* ========================================================================= */
/* Full GPU Prover + Independent CPU Verification Benchmark                  */
/* ========================================================================= */

static int run_gpu_benchmark(unsigned k_vars) {
    const size_t N  = (size_t)1u << k_vars;
    const size_t D  = (size_t)IFOLD_BLOWUP * N;
    const size_t Q0 = D / 4u;
    const unsigned num_r4 = k_vars / 2u;

    ifold_domain_t dom;
    ifold_domain_init(&dom, k_vars);

    uint8_t *h_inputs = (uint8_t *)malloc(N);
    for (size_t i = 0; i < N; i++) h_inputs[i] = (uint8_t)((i * 23u + 11u) & 31u);
    ifold_hash_t pub_hash;
    ifold_hash_bytes(0x23u, h_inputs, N, &pub_hash);

    /* Upload precomputed domain twiddles & inputs */
    uint8_t *d_inputs = nullptr;
    uint64_t *d_cols = nullptr, *d_enc = nullptr;
    uint64_t *d_tw[24] = {nullptr}, *d_inv_tw[24] = {nullptr};
    HIP_CHECK(hipMalloc(&d_inputs, N));
    HIP_CHECK(hipMemcpy(d_inputs, h_inputs, N, hipMemcpyHostToDevice));
    HIP_CHECK(hipMalloc(&d_cols, (size_t)IFOLD_NUM_COLS * N * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_enc,  (size_t)IFOLD_NUM_COLS * D * sizeof(uint64_t)));
    for (unsigned lvl = 1; lvl <= k_vars; lvl++) {
        size_t half = (size_t)IFOLD_BLOWUP << (lvl - 1u);
        HIP_CHECK(hipMalloc(&d_tw[lvl],     half * sizeof(uint64_t)));
        HIP_CHECK(hipMalloc(&d_inv_tw[lvl], half * sizeof(uint64_t)));
        HIP_CHECK(hipMemcpy(d_tw[lvl],     dom.tw[lvl],     half * sizeof(uint64_t), hipMemcpyHostToDevice));
        HIP_CHECK(hipMemcpy(d_inv_tw[lvl], dom.inv_tw[lvl], half * sizeof(uint64_t), hipMemcpyHostToDevice));
    }

    ifold_hash_t *d_mt0 = nullptr;
    HIP_CHECK(hipMalloc(&d_mt0, 2u * Q0 * sizeof(ifold_hash_t)));

    fp2_t *d_w = nullptr, *d_eq = nullptr, *d_alpha = nullptr, *d_gamma = nullptr, *d_partial = nullptr;
    HIP_CHECK(hipMalloc(&d_w,       (size_t)IFOLD_NUM_COLS * N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_eq,      N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_alpha,   IFOLD_NUM_CONSTR * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_gamma,   IFOLD_NUM_COLS * sizeof(fp2_t)));
    size_t max_sc_blocks = ((N >> 1) + 255u) / 256u;
    HIP_CHECK(hipMalloc(&d_partial, max_sc_blocks * 4u * sizeof(fp2_t)));
    fp2_t *h_partial = (fp2_t *)malloc(max_sc_blocks * 4u * sizeof(fp2_t));

    fp2_t *d_fold_cw[IFOLD_MAX_R4 + 1u] = {nullptr};
    ifold_hash_t *d_fold_mt[IFOLD_MAX_R4] = {nullptr};
    size_t cur_len = D;
    for (unsigned s = 0; s <= num_r4; s++) {
        HIP_CHECK(hipMalloc(&d_fold_cw[s], cur_len * sizeof(fp2_t)));
        if (s >= 1u && s < num_r4) {
            HIP_CHECK(hipMalloc(&d_fold_mt[s], 2u * (cur_len / 4u) * sizeof(ifold_hash_t)));
        }
        cur_len >>= 2;
    }

    /* Warmup sync + timed GPU Prove! */
    HIP_CHECK(hipDeviceSynchronize());
    double t_start = wall_ms();

    ifold_proof_t *proof = (ifold_proof_t *)calloc(1, sizeof(ifold_proof_t));
    proof->k_vars = k_vars;
    proof->num_r4 = num_r4;

    /* Step 1: Witness generation & level-0 repeat */
    hipLaunchKernelGGL(k_witness_and_init_enc, dim3((N + 255u) / 256u), dim3(256), 0, 0,
                       d_inputs, N, d_cols, d_enc);

    /* Step 2: Forward-Only BaseFold Coset Butterfly across all 36 columns! */
    size_t half_total = (size_t)IFOLD_NUM_COLS * (D >> 1);
    for (unsigned lvl = 1; lvl <= k_vars; lvl++) {
        size_t half = (size_t)IFOLD_BLOWUP << (lvl - 1u);
        hipLaunchKernelGGL(k_basefold_butterfly, dim3((half_total + 255u) / 256u), dim3(256), 0, 0,
                           d_enc, d_tw[lvl], D, half);
    }

    /* Step 3: Radix-4 IronPerm-640 Merkle Tree for root_cols */
    hipLaunchKernelGGL(k_hash_col_leaves, dim3((Q0 + 255u) / 256u), dim3(256), 0, 0, d_enc, D, Q0, d_mt0);
    gpu_build_merkle(d_mt0, Q0);
    HIP_CHECK(hipMemcpy(&proof->root_cols, &d_mt0[1], sizeof(ifold_hash_t), hipMemcpyDeviceToHost));
    double t_commit = wall_ms();

    /* Step 4: Fiat-Shamir Zerocheck Challenges + eq table */
    ifold_fs_t fs;
    ifold_fs_init(&fs, k_vars, &pub_hash);
    ifold_fs_absorb_hash(&fs, &proof->root_cols);

    fp2_t z_chal[IFOLD_MAX_K];
    for (unsigned i = 0; i < k_vars; i++) z_chal[i] = ifold_fs_challenge_fp2(&fs);
    fp2_t alpha = ifold_fs_challenge_fp2(&fs);
    fp2_t alpha_pows[IFOLD_NUM_CONSTR];
    alpha_pows[0] = fp2_one();
    for (unsigned m = 1; m < IFOLD_NUM_CONSTR; m++) alpha_pows[m] = fp2_mul(alpha_pows[m - 1u], alpha);

    fp2_t *h_eq = (fp2_t *)malloc(N * sizeof(fp2_t));
    h_eq[0] = fp2_one();
    for (unsigned bit = 0; bit < k_vars; bit++) {
        size_t cur = (size_t)1u << bit;
        fp2_t zi = z_chal[bit], omz = fp2_sub(fp2_one(), zi);
        for (size_t j = cur; j > 0u; j--) {
            size_t idx = j - 1u;
            fp2_t prev = h_eq[idx];
            h_eq[idx + cur] = fp2_mul(prev, zi);
            h_eq[idx]       = fp2_mul(prev, omz);
        }
    }
    HIP_CHECK(hipMemcpy(d_eq, h_eq, N * sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_alpha, alpha_pows, IFOLD_NUM_CONSTR * sizeof(fp2_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_promote_cols, dim3(((size_t)IFOLD_NUM_COLS * N + 255u) / 256u), dim3(256), 0, 0,
                       d_cols, d_w, (size_t)IFOLD_NUM_COLS * N);

    /* Step 5: GPU Degree-3 Multilinear Zerocheck Sumcheck! */
    fp2_t r_chal[IFOLD_MAX_K];
    size_t half = N >> 1;
    for (unsigned rnd = 0; rnd < k_vars; rnd++) {
        size_t blocks = (half + 255u) / 256u;
        hipLaunchKernelGGL(k_sumcheck_eval, dim3(blocks), dim3(256), 0, 0,
                           d_eq, d_w, N, half, d_alpha, d_partial);
        HIP_CHECK(hipMemcpy(h_partial, d_partial, blocks * 4u * sizeof(fp2_t), hipMemcpyDeviceToHost));
        fp2_t evals[4] = {fp2_zero(), fp2_zero(), fp2_zero(), fp2_zero()};
        for (size_t b = 0; b < blocks; b++) {
            for (unsigned t = 0; t < 4u; t++) evals[t] = fp2_add(evals[t], h_partial[b * 4u + t]);
        }
        for (unsigned t = 0; t < 4u; t++) {
            proof->sc_polys[rnd][t] = evals[t];
            ifold_fs_absorb_fp2(&fs, evals[t]);
        }
        fp2_t r = ifold_fs_challenge_fp2(&fs);
        r_chal[k_vars - 1u - rnd] = r;
        hipLaunchKernelGGL(k_sumcheck_fold, dim3(blocks), dim3(256), 0, 0, d_eq, d_w, N, half, r);
        half >>= 1;
    }

    for (unsigned m = 0; m < IFOLD_NUM_COLS; m++) {
        HIP_CHECK(hipMemcpy(&proof->claimed_cols[m], &d_w[(size_t)m * N], sizeof(fp2_t), hipMemcpyDeviceToHost));
        ifold_fs_absorb_fp2(&fs, proof->claimed_cols[m]);
    }
    double t_sumcheck = wall_ms();

    /* Step 6: GPU Column Batching + Radix-4 BaseFold Folding & Merkle Commitments! */
    fp2_t gamma = ifold_fs_challenge_fp2(&fs);
    fp2_t gamma_pows[IFOLD_NUM_COLS];
    gamma_pows[0] = fp2_one();
    for (unsigned m = 1; m < IFOLD_NUM_COLS; m++) gamma_pows[m] = fp2_mul(gamma_pows[m - 1u], gamma);
    HIP_CHECK(hipMemcpy(d_gamma, gamma_pows, IFOLD_NUM_COLS * sizeof(fp2_t), hipMemcpyHostToDevice));

    hipLaunchKernelGGL(k_batch_columns, dim3((D + 255u) / 256u), dim3(256), 0, 0,
                       d_enc, D, d_gamma, d_fold_cw[0]);

    cur_len = D;
    for (unsigned s = 0; s < num_r4; s++) {
        unsigned lvl1 = k_vars - 2u * s;
        unsigned lvl2 = lvl1 - 1u;
        size_t h1 = cur_len >> 1;
        size_t h2 = cur_len >> 2;
        hipLaunchKernelGGL(k_basefold_r4, dim3((h2 + 255u) / 256u), dim3(256), 0, 0,
                           d_fold_cw[s], d_fold_cw[s + 1u], d_inv_tw[lvl1], d_inv_tw[lvl2],
                           h1, h2, r_chal[lvl1 - 1u], r_chal[lvl2 - 1u]);
        cur_len = h2;
        if (s + 1u < num_r4) {
            size_t nq = cur_len / 4u;
            hipLaunchKernelGGL(k_hash_fp2_leaves, dim3((nq + 255u) / 256u), dim3(256), 0, 0,
                               d_fold_cw[s + 1u], nq, d_fold_mt[s + 1u]);
            gpu_build_merkle(d_fold_mt[s + 1u], nq);
            HIP_CHECK(hipMemcpy(&proof->fold_roots[s + 1u], &d_fold_mt[s + 1u][1],
                                sizeof(ifold_hash_t), hipMemcpyDeviceToHost));
            ifold_fs_absorb_hash(&fs, &proof->fold_roots[s + 1u]);
        }
    }
    HIP_CHECK(hipMemcpy(&proof->final_const, &d_fold_cw[num_r4][0], sizeof(fp2_t), hipMemcpyDeviceToHost));
    ifold_fs_absorb_fp2(&fs, proof->final_const);
    double t_fold = wall_ms();

    /* Step 7: Single-shot GPU gather for ALL Q=86 queries -> ONE hipMemcpy! */
    uint32_t h_qidx[IFOLD_QUERIES];
    for (unsigned qi = 0; qi < IFOLD_QUERIES; qi++) {
        h_qidx[qi] = ifold_fs_challenge_u32(&fs) & (uint32_t)(Q0 - 1u);
    }
    uint32_t *d_qidx = nullptr;
    ifold_query_t *d_queries = nullptr;
    HIP_CHECK(hipMalloc(&d_qidx, IFOLD_QUERIES * sizeof(uint32_t)));
    HIP_CHECK(hipMalloc(&d_queries, IFOLD_QUERIES * sizeof(ifold_query_t)));
    HIP_CHECK(hipMemcpy(d_qidx, h_qidx, IFOLD_QUERIES * sizeof(uint32_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_gather_q0, dim3(1), dim3(IFOLD_QUERIES), 0, 0,
                       d_qidx, d_enc, d_mt0, D, Q0, k_vars + 1u, d_queries);
    for (unsigned s = 1u; s < num_r4; s++) {
        hipLaunchKernelGGL(k_gather_qs, dim3(1), dim3(IFOLD_QUERIES), 0, 0,
                           d_qidx, s, k_vars, Q0, d_fold_cw[s], d_fold_mt[s], d_queries);
    }
    HIP_CHECK(hipMemcpy(proof->queries, d_queries, IFOLD_QUERIES * sizeof(ifold_query_t), hipMemcpyDeviceToHost));
    HIP_CHECK(hipFree(d_qidx));
    HIP_CHECK(hipFree(d_queries));
    double t_gpu_total = wall_ms() - t_start;

    /* Step 8: INDEPENDENT CPU C99 Verification + 1-Bit Tamper Rejection! */
    double tv0 = wall_ms();
    int valid = ironfold256_verify(&pub_hash, proof);
    double t_cpu_verify = wall_ms() - tv0;

    proof->queries[0].col_vals[0][0] ^= 1ULL;
    int tamper_caught = (ironfold256_verify(&pub_hash, proof) == 0);

    size_t wire_b = ifold_proof_wire_bytes(k_vars);
    printf("[K=%2u | N=%6zu Gold APN S-Boxes = %3zu IronPerm-640 states!]\n", k_vars, N, N / 128u);
    printf("  GPU Commit (36x BaseFold + IronPerm Merkle) : %7.2f ms\n", t_commit - t_start);
    printf("  GPU Degree-3 Multilinear Sumcheck           : %7.2f ms\n", t_sumcheck - t_commit);
    printf("  GPU Radix-4 BaseFold Folding + Roots        : %7.2f ms\n", t_fold - t_sumcheck);
    printf("  GPU Total E2E Prove (incl. 86 query opens)  : %7.2f ms  (%.2fM S-boxes/sec!)\n",
           t_gpu_total, ((double)N / 1e6) / (t_gpu_total / 1000.0));
    printf("  INDEPENDENT CPU C99 Verify                  : %7.2f ms  -> %s (1-bit tamper: %s)\n",
           t_cpu_verify, valid ? "VALID (100% EXACT!)" : "FAIL", tamper_caught ? "CAUGHT!" : "MISSED");
    printf("  Wire Proof Size (B=8, Q=86, >129-bit PQ)    : %.1f KB (%zu B)\n\n",
           (double)wire_b / 1024.0, wire_b);

    /* Free resources */
    free(h_inputs); free(h_eq); free(h_partial); free(proof);
    HIP_CHECK(hipFree(d_inputs)); HIP_CHECK(hipFree(d_cols)); HIP_CHECK(hipFree(d_enc));
    HIP_CHECK(hipFree(d_mt0)); HIP_CHECK(hipFree(d_w)); HIP_CHECK(hipFree(d_eq));
    HIP_CHECK(hipFree(d_alpha)); HIP_CHECK(hipFree(d_gamma)); HIP_CHECK(hipFree(d_partial));
    for (unsigned lvl = 1; lvl <= k_vars; lvl++) { HIP_CHECK(hipFree(d_tw[lvl])); HIP_CHECK(hipFree(d_inv_tw[lvl])); }
    for (unsigned s = 0; s <= num_r4; s++) HIP_CHECK(hipFree(d_fold_cw[s]));
    for (unsigned s = 1u; s < num_r4; s++) HIP_CHECK(hipFree(d_fold_mt[s]));
    ifold_domain_free(&dom);

    return (valid && tamper_caught) ? 0 : 1;
}

int main(void) {
    hipDeviceProp_t prop;
    HIP_CHECK(hipGetDeviceProperties(&prop, 0));
    printf("===========================================================================\n");
    printf(" IronGPU-IronFold256 on %s (%s)\n", prop.name, prop.gcnArchName);
    printf("===========================================================================\n\n");

    int fail = 0;
    fail |= run_gpu_benchmark(12u); /*  4,096 Gold APN S-boxes */
    fail |= run_gpu_benchmark(14u); /* 16,384 Gold APN S-boxes */
    fail |= run_gpu_benchmark(16u); /* 65,536 Gold APN S-boxes = 512 FULL IronPerm-640 states! */

    printf("===========================================================================\n");
    printf(" IRONGPU-IRONFOLD256 STATUS: %s\n", fail ? "FAILED" : "ALL 3 SCALES 100% VERIFIED!");
    printf("===========================================================================\n");
    return fail;
}
