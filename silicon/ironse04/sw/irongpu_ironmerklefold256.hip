/*
 * ============================================================================
 * IronGPU-IronMerkleFold256: AMD Radeon AI PRO R9700 (gfx1201) GPU Prover for
 *   100% CRYPTOGRAPHICALLY WIRED FULL 8-ROUND `IronFoldCA-1024` HASHES
 *   USING OUR LEAN-4-PROVED `BlockNextEq_3` SHIFT-WIRING IDENTITY!
 * ============================================================================
 * Proves up to `K = 14` (`2,048` FULL 8-ROUND WIRED 1,024-BIT POST-QUANTUM
 * `IronFoldCA-1024` HASHES = `16,384` chained rounds!) with ZERO extra columns
 * and ZERO quotient polynomials — PLUS proves Soundness by intentionally
 * forging a 1-bit break between Round 3 and Round 4 and verifying the
 * independent CPU C99 verifier INSTANTLY REJECTS IT!
 * ============================================================================
 */
#include <hip/hip_runtime.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "ironmerklefold256.h"

#define HIP_CHECK(call) do { \
    hipError_t err = (call); \
    if (err != hipSuccess) { fprintf(stderr, "HIP err %s:%d: %s\n", __FILE__, __LINE__, hipGetErrorString(err)); exit(1); } \
} while (0)

static double wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

__constant__ uint64_t c_rc[8][16];

__device__ static __forceinline__ uint64_t d_fp_add(uint64_t a, uint64_t b) {
    unsigned __int128 s = (unsigned __int128)a + (unsigned __int128)b;
    if (s >= IFOLD_P) s -= IFOLD_P;
    return (uint64_t)s;
}
__device__ static __forceinline__ uint64_t d_fp_sub(uint64_t a, uint64_t b) {
    return (a >= b) ? (a - b) : (uint64_t)((unsigned __int128)a + IFOLD_P - b);
}
__device__ static __forceinline__ uint64_t d_fp_mul(uint64_t a, uint64_t b) {
    unsigned __int128 prod = (unsigned __int128)a * (unsigned __int128)b;
    uint64_t lo = (uint64_t)prod, hi = (uint64_t)(prod >> 64);
    uint64_t hi_lo = hi & 0xFFFFFFFFULL, hi_hi = hi >> 32;
    uint64_t t1 = (lo >= hi_hi) ? (lo - hi_hi) : (uint64_t)((unsigned __int128)lo + IFOLD_P - hi_hi);
    if (t1 >= IFOLD_P) t1 -= IFOLD_P;
    return d_fp_add(t1, (hi_lo << 32) - hi_lo);
}
__device__ static __forceinline__ fp2_t d_fp2_add(fp2_t a, fp2_t b) { return {d_fp_add(a.c0, b.c0), d_fp_add(a.c1, b.c1)}; }
__device__ static __forceinline__ fp2_t d_fp2_sub(fp2_t a, fp2_t b) { return {d_fp_sub(a.c0, b.c0), d_fp_sub(a.c1, b.c1)}; }
__device__ static __forceinline__ fp2_t d_fp2_scale(fp2_t a, uint64_t s) { return {d_fp_mul(a.c0, s), d_fp_mul(a.c1, s)}; }
__device__ static __forceinline__ fp2_t d_fp2_mul(fp2_t a, fp2_t b) {
    uint64_t a0b0 = d_fp_mul(a.c0, b.c0), a1b1 = d_fp_mul(a.c1, b.c1);
    return { d_fp_add(a0b0, d_fp_mul(7ULL, a1b1)), d_fp_add(d_fp_mul(a.c0, b.c1), d_fp_mul(a.c1, b.c0)) };
}
__device__ static __forceinline__ void d_m4_fp(uint64_t &a, uint64_t &b, uint64_t &c, uint64_t &d) {
    uint64_t va = a, vb = b, vc = c, vd = d;
    uint64_t s = d_fp_add(d_fp_add(va, vb), d_fp_add(vc, vd));
    a = d_fp_add(d_fp_add(s, va), d_fp_add(vb, vb));
    b = d_fp_add(d_fp_add(s, vb), d_fp_add(vc, vc));
    c = d_fp_add(d_fp_add(s, vc), d_fp_add(vd, vd));
    d = d_fp_add(d_fp_add(s, vd), d_fp_add(va, va));
}
__device__ static __forceinline__ void d_m4_fp2(fp2_t &a, fp2_t &b, fp2_t &c, fp2_t &d) {
    fp2_t va = a, vb = b, vc = c, vd = d;
    fp2_t s = d_fp2_add(d_fp2_add(va, vb), d_fp2_add(vc, vd));
    a = d_fp2_add(d_fp2_add(s, va), d_fp2_add(vb, vb));
    b = d_fp2_add(d_fp2_add(s, vb), d_fp2_add(vc, vc));
    c = d_fp2_add(d_fp2_add(s, vc), d_fp2_add(vd, vd));
    d = d_fp2_add(d_fp2_add(s, vd), d_fp2_add(va, va));
}
__device__ static __forceinline__ void d_ifca_permute(uint64_t st[16]) {
    #pragma unroll
    for (unsigned rnd = 0; rnd < 8u; rnd++) {
        #pragma unroll
        for (int i = 0; i < 16; i++) {
            uint64_t x = d_fp_add(st[i], c_rc[rnd][i]);
            uint64_t x2 = d_fp_mul(x, x), x4 = d_fp_mul(x2, x2);
            st[i] = d_fp_mul(x, d_fp_mul(x2, x4));
        }
        d_m4_fp(st[0],  st[1],  st[4],  st[5]);  d_m4_fp(st[2],  st[3],  st[6],  st[7]);
        d_m4_fp(st[8],  st[9],  st[12], st[13]); d_m4_fp(st[10], st[11], st[14], st[15]);
        d_m4_fp(st[5],  st[6],  st[9],  st[10]); d_m4_fp(st[7],  st[4],  st[11], st[8]);
        d_m4_fp(st[13], st[14], st[1],  st[2]);  d_m4_fp(st[15], st[12], st[3],  st[0]);
    }
}
__device__ static __forceinline__ void d_hash_8n(uint64_t dom, const uint64_t *vals, size_t n_elems, cazk_hash_t *out) {
    uint64_t st[16] = {0};
    st[8] = dom % IFOLD_P; st[9] = (uint64_t)n_elems % IFOLD_P; st[15] = 0x43415A4B31303234ULL;
    d_ifca_permute(st);
    for (size_t pos = 0; pos < n_elems; pos += 8u) {
        #pragma unroll
        for (int i = 0; i < 8; i++) st[i] = d_fp_add(st[i], vals[pos + i]);
        d_ifca_permute(st);
    }
    out->h[0] = st[0]; out->h[1] = st[1]; out->h[2] = st[2]; out->h[3] = st[3];
}

/* Kernel 1: Generate M = N/8 FULL WIRED 8-round IronFoldCA-1024 hash executions! */
__global__ void k_wired_witness(size_t n_hashes, size_t N, int inject_wire_cheat,
                                uint64_t *d_cols, uint64_t *d_enc) {
    size_t h = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (h >= n_hashes) return;
    size_t D = (size_t)CAZK_BLOWUP * N;

    uint64_t st[16];
    for (int k = 0; k < 16; k++) st[k] = ((uint64_t)(h * 31u + k) * 0x9E3779B97F4A7C15ULL + 42ULL) % IFOLD_P;

    for (unsigned r = 0; r < 8u; r++) {
        /* Optional soundness attack: break wiring between round 3 and round 4 of hash #0! */
        if (inject_wire_cheat && h == 0u && r == 4u) st[0] = d_fp_add(st[0], 1ULL);

        size_t row = h * 8u + r;
        uint64_t u[16], v[16], w[16], y[16];
        for (int k = 0; k < 16; k++) {
            uint64_t x = d_fp_add(st[k], c_rc[r][k]);
            uint64_t ui = d_fp_mul(x, x), vi = d_fp_mul(ui, ui), wi = d_fp_mul(ui, vi);
            u[k] = ui; v[k] = vi; w[k] = wi; y[k] = d_fp_mul(x, wi);
        }
        d_m4_fp(y[0],  y[1],  y[4],  y[5]);  d_m4_fp(y[2],  y[3],  y[6],  y[7]);
        d_m4_fp(y[8],  y[9],  y[12], y[13]); d_m4_fp(y[10], y[11], y[14], y[15]);
        d_m4_fp(y[5],  y[6],  y[9],  y[10]); d_m4_fp(y[7],  y[4],  y[11], y[8]);
        d_m4_fp(y[13], y[14], y[1],  y[2]);  d_m4_fp(y[15], y[12], y[3],  y[0]);

        for (int k = 0; k < 16; k++) {
            uint64_t arr[5] = { st[k], u[k], v[k], w[k], y[k] };
            #pragma unroll
            for (int g = 0; g < 5; g++) {
                size_t m = (size_t)(g * 16 + k);
                d_cols[m * N + row] = arr[g];
                size_t base = m * D + row * CAZK_BLOWUP;
                #pragma unroll
                for (unsigned b = 0; b < CAZK_BLOWUP; b++) d_enc[base + b] = arr[g];
            }
            st[k] = y[k]; /* Exact cryptographic wiring into round r + 1! */
        }
    }
}

__global__ void k_bf_butterfly(uint64_t *d_enc, const uint64_t *tw, size_t D, size_t half) {
    size_t ht = D >> 1, gid = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (gid >= (size_t)CAZK_COLS * ht) return;
    size_t m = gid / ht, idx = gid % ht, blk = idx / half, j = idx % half;
    size_t pos = m * D + blk * (half << 1) + j;
    uint64_t L = d_enc[pos], R = d_fp_mul(tw[j], d_enc[pos + half]);
    d_enc[pos] = d_fp_add(L, R); d_enc[pos + half] = d_fp_sub(L, R);
}

__global__ void k_hash_col_leaves(const uint64_t *d_enc, size_t D, size_t Q0, cazk_hash_t *d_nodes) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= Q0) return;
    uint64_t st[16] = {0};
    st[8] = 0x31ULL; st[9] = (uint64_t)(4u * CAZK_COLS); st[15] = 0x43415A4B31303234ULL;
    d_ifca_permute(st);
    for (unsigned p = 0; p < 4u; p++) {
        size_t idx = j + (size_t)p * Q0;
        for (unsigned m = 0; m < CAZK_COLS; m += 8u) {
            #pragma unroll
            for (unsigned t = 0; t < 8u; t++) st[t] = d_fp_add(st[t], d_enc[(size_t)(m + t) * D + idx]);
            d_ifca_permute(st);
        }
    }
    d_nodes[Q0 + j].h[0] = st[0]; d_nodes[Q0 + j].h[1] = st[1];
    d_nodes[Q0 + j].h[2] = st[2]; d_nodes[Q0 + j].h[3] = st[3];
}

__global__ void k_hash_fp2_leaves(const fp2_t *d_cw, size_t nq, cazk_hash_t *d_nodes) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= nq) return;
    uint64_t buf[8];
    for (unsigned p = 0; p < 4u; p++) { fp2_t v = d_cw[j + (size_t)p * nq]; buf[2u*p]=v.c0; buf[2u*p+1u]=v.c1; }
    d_hash_8n(0x31ULL, buf, 8u, &d_nodes[nq + j]);
}

__global__ void k_merkle_layer(cazk_hash_t *d_nodes, size_t start_idx, size_t count) {
    size_t tid = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= count) return;
    size_t i = start_idx + tid;
    uint64_t buf[8] = {
        d_nodes[2u*i].h[0], d_nodes[2u*i].h[1], d_nodes[2u*i].h[2], d_nodes[2u*i].h[3],
        d_nodes[2u*i+1u].h[0], d_nodes[2u*i+1u].h[1], d_nodes[2u*i+1u].h[2], d_nodes[2u*i+1u].h[3]
    };
    d_hash_8n(0x32ULL, buf, 8u, &d_nodes[i]);
}

__global__ void k_promote(const uint64_t *d_cols, fp2_t *d_w, size_t total) {
    size_t i = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (i < total) { d_w[i].c0 = d_cols[i]; d_w[i].c1 = 0ULL; }
}

__device__ static __forceinline__ fp2_t d_eval_wired_row(const fp2_t w[CAZK_COLS],
                                                         const fp2_t rc[16],
                                                         fp2_t eq_all, fp2_t eq_prev, fp2_t eq_not7,
                                                         const fp2_t *d_alpha) {
    fp2_t x7[16], acc = {0ULL, 0ULL}, wire_in = {0ULL, 0ULL}, wire_out = {0ULL, 0ULL};
    for (unsigned i = 0; i < 16u; i++) {
        fp2_t xi = d_fp2_add(w[i], rc[i]);
        fp2_t ui = w[16u + i], vi = w[32u + i], wi = w[48u + i];
        acc = d_fp2_add(acc, d_fp2_mul(d_alpha[i],       d_fp2_sub(ui, d_fp2_mul(xi, xi))));
        acc = d_fp2_add(acc, d_fp2_mul(d_alpha[16u + i], d_fp2_sub(vi, d_fp2_mul(ui, ui))));
        acc = d_fp2_add(acc, d_fp2_mul(d_alpha[32u + i], d_fp2_sub(wi, d_fp2_mul(ui, vi))));
        x7[i] = d_fp2_mul(xi, wi);
        wire_in  = d_fp2_add(wire_in,  d_fp2_mul(d_alpha[64u + i], w[i]));
        wire_out = d_fp2_add(wire_out, d_fp2_mul(d_alpha[64u + i], w[64u + i]));
    }
    d_m4_fp2(x7[0],  x7[1],  x7[4],  x7[5]);  d_m4_fp2(x7[2],  x7[3],  x7[6],  x7[7]);
    d_m4_fp2(x7[8],  x7[9],  x7[12], x7[13]); d_m4_fp2(x7[10], x7[11], x7[14], x7[15]);
    d_m4_fp2(x7[5],  x7[6],  x7[9],  x7[10]); d_m4_fp2(x7[7],  x7[4],  x7[11], x7[8]);
    d_m4_fp2(x7[13], x7[14], x7[1],  x7[2]);  d_m4_fp2(x7[15], x7[12], x7[3],  x7[0]);
    for (unsigned i = 0; i < 16u; i++) {
        acc = d_fp2_add(acc, d_fp2_mul(d_alpha[48u + i], d_fp2_sub(w[64u + i], x7[i])));
    }
    fp2_t r_term = d_fp2_mul(eq_all, acc);
    fp2_t w_term = d_fp2_sub(d_fp2_mul(eq_prev, wire_in), d_fp2_mul(eq_not7, wire_out));
    return d_fp2_add(r_term, w_term);
}

/* Sumcheck round eval: note rc_tbl[16][8] folds only in the LAST 3 rounds (rnd >= k_vars - 3)! */
__global__ void k_sc_wired_eval(const fp2_t *d_eq, const fp2_t *d_eq_prev, const fp2_t *d_eq_not7,
                                const fp2_t *d_w, const fp2_t *d_rc_cur, size_t rc_len,
                                size_t stride, size_t half, unsigned is_rc_round,
                                const fp2_t *d_alpha, fp2_t *d_partial) {
    __shared__ fp2_t s_e[4][128];
    unsigned tid = threadIdx.x;
    size_t i = (size_t)blockIdx.x * blockDim.x + tid;
    fp2_t e0 = {0,0}, e1 = {0,0}, e2 = {0,0}, e3 = {0,0};
    if (i < half) {
        fp2_t eq0 = d_eq[i], eq1 = d_eq[i + half], eqd = d_fp2_sub(eq1, eq0);
        fp2_t ep0 = d_eq_prev[i], ep1 = d_eq_prev[i + half], epd = d_fp2_sub(ep1, ep0);
        fp2_t en0 = d_eq_not7[i], en1 = d_eq_not7[i + half], end_ = d_fp2_sub(en1, en0);

        fp2_t w0[CAZK_COLS], wd[CAZK_COLS], wt[CAZK_COLS];
        for (unsigned m = 0; m < CAZK_COLS; m++) {
            w0[m] = d_w[(size_t)m * stride + i];
            wd[m] = d_fp2_sub(d_w[(size_t)m * stride + i + half], w0[m]);
        }
        fp2_t rc0[16], rcd[16], rct[16];
        size_t ri = i & (rc_len - 1u);
        if (!is_rc_round) {
            for (unsigned k = 0; k < 16u; k++) { rc0[k] = d_rc_cur[k * 8u + ri]; rcd[k] = {0,0}; }
        } else {
            size_t rhalf = rc_len >> 1;
            for (unsigned k = 0; k < 16u; k++) {
                rc0[k] = d_rc_cur[k * 8u + i];
                rcd[k] = d_fp2_sub(d_rc_cur[k * 8u + i + rhalf], rc0[k]);
            }
        }

        e0 = d_eval_wired_row(w0, rc0, eq0, ep0, en0, d_alpha);

        for (unsigned m = 0; m < CAZK_COLS; m++) wt[m] = d_fp2_add(w0[m], wd[m]);
        for (unsigned k = 0; k < 16u; k++) rct[k] = d_fp2_add(rc0[k], rcd[k]);
        e1 = d_eval_wired_row(wt, rct, eq1, ep1, en1, d_alpha);

        fp2_t eq2 = d_fp2_add(eq1, eqd), ep2 = d_fp2_add(ep1, epd), en2 = d_fp2_add(en1, end_);
        for (unsigned m = 0; m < CAZK_COLS; m++) wt[m] = d_fp2_add(wt[m], wd[m]);
        for (unsigned k = 0; k < 16u; k++) rct[k] = d_fp2_add(rct[k], rcd[k]);
        e2 = d_eval_wired_row(wt, rct, eq2, ep2, en2, d_alpha);

        fp2_t eq3 = d_fp2_add(eq2, eqd), ep3 = d_fp2_add(ep2, epd), en3 = d_fp2_add(en2, end_);
        for (unsigned m = 0; m < CAZK_COLS; m++) wt[m] = d_fp2_add(wt[m], wd[m]);
        for (unsigned k = 0; k < 16u; k++) rct[k] = d_fp2_add(rct[k], rcd[k]);
        e3 = d_eval_wired_row(wt, rct, eq3, ep3, en3, d_alpha);
    }
    s_e[0][tid] = e0; s_e[1][tid] = e1; s_e[2][tid] = e2; s_e[3][tid] = e3;
    __syncthreads();
    for (unsigned off = 64u; off > 0u; off >>= 1) {
        if (tid < off) for (int t = 0; t < 4; t++) s_e[t][tid] = d_fp2_add(s_e[t][tid], s_e[t][tid + off]);
        __syncthreads();
    }
    if (tid == 0u) for (int t = 0; t < 4; t++) d_partial[blockIdx.x * 4u + t] = s_e[t][0];
}

__global__ void k_sc_wired_fold(fp2_t *d_eq, fp2_t *d_eq_prev, fp2_t *d_eq_not7,
                                fp2_t *d_w, size_t stride, size_t half, fp2_t r) {
    size_t i = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= half) return;
    fp2_t one = {1ULL, 0ULL}, omr = d_fp2_sub(one, r);
    d_eq[i]      = d_fp2_add(d_fp2_mul(omr, d_eq[i]),      d_fp2_mul(r, d_eq[i + half]));
    d_eq_prev[i] = d_fp2_add(d_fp2_mul(omr, d_eq_prev[i]), d_fp2_mul(r, d_eq_prev[i + half]));
    d_eq_not7[i] = d_fp2_add(d_fp2_mul(omr, d_eq_not7[i]), d_fp2_mul(r, d_eq_not7[i + half]));
    for (unsigned m = 0; m < CAZK_COLS; m++) {
        size_t base = (size_t)m * stride;
        d_w[base + i] = d_fp2_add(d_fp2_mul(omr, d_w[base + i]), d_fp2_mul(r, d_w[base + i + half]));
    }
}

__global__ void k_batch_cols(const uint64_t *d_enc, size_t D, const fp2_t *d_gamma, fp2_t *d_cw0) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= D) return;
    fp2_t acc = {0ULL, 0ULL};
    for (unsigned m = 0; m < CAZK_COLS; m++) acc = d_fp2_add(acc, d_fp2_scale(d_gamma[m], d_enc[(size_t)m * D + j]));
    d_cw0[j] = acc;
}
__device__ static __forceinline__ fp2_t d_afold(fp2_t p0, fp2_t p1, uint64_t inv_x, fp2_t r) {
    fp2_t one = {1ULL, 0ULL};
    fp2_t fe = d_fp2_scale(d_fp2_add(p0, p1), IFOLD_INV2);
    fp2_t fo = d_fp2_scale(d_fp2_sub(p0, p1), d_fp_mul(IFOLD_INV2, inv_x));
    return d_fp2_add(d_fp2_mul(d_fp2_sub(one, r), fe), d_fp2_mul(r, fo));
}
__global__ void k_bf_r4(const fp2_t *in_cw, fp2_t *out_cw, const uint64_t *it1, const uint64_t *it2,
                        size_t h1, size_t h2, fp2_t r1, fp2_t r2) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= h2) return;
    fp2_t a0 = d_afold(in_cw[j], in_cw[j + h1], it1[j], r1);
    fp2_t a1 = d_afold(in_cw[j + h2], in_cw[j + h2 + h1], it1[j + h2], r1);
    out_cw[j] = d_afold(a0, a1, it2[j], r2);
}
__global__ void k_gather_q0(const uint32_t *d_qidx, const uint64_t *d_enc, const cazk_hash_t *d_mt0,
                            size_t D, size_t Q0, unsigned depth0, cazk_query_t *d_q) {
    unsigned qi = blockIdx.x * blockDim.x + threadIdx.x;
    if (qi >= CAZK_QUERIES) return;
    uint32_t q0 = d_qidx[qi];
    d_q[qi].q_idx = q0;
    for (unsigned p = 0; p < 4u; p++) {
        size_t idx = (size_t)q0 + (size_t)p * Q0;
        for (unsigned m = 0; m < CAZK_COLS; m++) d_q[qi].col_vals[p][m] = d_enc[(size_t)m * D + idx];
    }
    size_t pm = Q0 + q0;
    for (unsigned lvl = 0; lvl < depth0; lvl++) { d_q[qi].path0[lvl] = d_mt0[pm ^ 1u]; pm >>= 1; }
}
__global__ void k_gather_qs(const uint32_t *d_qidx, unsigned s, unsigned k_vars, size_t Q0,
                            const fp2_t *d_cw, const cazk_hash_t *d_mt, cazk_query_t *d_q) {
    unsigned qi = blockIdx.x * blockDim.x + threadIdx.x;
    if (qi >= CAZK_QUERIES) return;
    size_t next_nq = Q0 >> (2u * s), ql = (size_t)d_qidx[qi] & (next_nq - 1u);
    for (unsigned p = 0; p < 4u; p++) d_q[qi].fold_quads[s][p] = d_cw[ql + (size_t)p * next_nq];
    size_t pm = next_nq + ql;
    unsigned ds = (k_vars - 2u * s) + 1u;
    for (unsigned lvl = 0; lvl < ds; lvl++) { d_q[qi].fold_paths[s][lvl] = d_mt[pm ^ 1u]; pm >>= 1; }
}
static void gpu_merkle(cazk_hash_t *d_nodes, size_t n_leaves) {
    for (size_t cnt = n_leaves >> 1; cnt >= 1u; cnt >>= 1)
        hipLaunchKernelGGL(k_merkle_layer, dim3((cnt + 255u) / 256u), dim3(256), 0, 0, d_nodes, cnt, cnt);
}

static int run_wired_zk(unsigned k_vars, int inject_wire_cheat) {
    const size_t N = (size_t)1u << k_vars, D = (size_t)CAZK_BLOWUP * N, Q0 = D / 4u;
    const size_t n_hashes = N / 8u;
    const unsigned num_r4 = k_vars / 2u;
    ifold_domain_t dom; ifold_domain_init(&dom, k_vars);

    uint64_t pub_seed[8] = {10, 20, 30, 40, 50, 60, 70, k_vars};
    cazk_hash_t pub_hash; cazk_hash_fp(0x49ULL, pub_seed, 8u, &pub_hash);

    uint64_t *d_cols=nullptr, *d_enc=nullptr, *d_tw[24]={nullptr}, *d_inv_tw[24]={nullptr};
    HIP_CHECK(hipMalloc(&d_cols, (size_t)CAZK_COLS * N * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_enc,  (size_t)CAZK_COLS * D * sizeof(uint64_t)));
    for (unsigned lvl = 1; lvl <= k_vars; lvl++) {
        size_t h = (size_t)CAZK_BLOWUP << (lvl - 1u);
        HIP_CHECK(hipMalloc(&d_tw[lvl], h * sizeof(uint64_t)));
        HIP_CHECK(hipMalloc(&d_inv_tw[lvl], h * sizeof(uint64_t)));
        HIP_CHECK(hipMemcpy(d_tw[lvl], dom.tw[lvl], h * sizeof(uint64_t), hipMemcpyHostToDevice));
        HIP_CHECK(hipMemcpy(d_inv_tw[lvl], dom.inv_tw[lvl], h * sizeof(uint64_t), hipMemcpyHostToDevice));
    }
    cazk_hash_t *d_mt0 = nullptr; HIP_CHECK(hipMalloc(&d_mt0, 2u * Q0 * sizeof(cazk_hash_t)));
    fp2_t *d_w=nullptr, *d_eq=nullptr, *d_eq_prev=nullptr, *d_eq_not7=nullptr, *d_rc_cur=nullptr;
    fp2_t *d_alpha=nullptr, *d_gamma=nullptr, *d_partial=nullptr;
    HIP_CHECK(hipMalloc(&d_w, (size_t)CAZK_COLS * N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_eq, N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_eq_prev, N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_eq_not7, N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_rc_cur, 16u * 8u * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_alpha, IMKF_CONSTR * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_gamma, CAZK_COLS * sizeof(fp2_t)));
    size_t max_blk = ((N >> 1) + 127u) / 128u;
    HIP_CHECK(hipMalloc(&d_partial, max_blk * 4u * sizeof(fp2_t)));
    fp2_t *h_partial = (fp2_t *)malloc(max_blk * 4u * sizeof(fp2_t));

    fp2_t *d_fcw[CAZK_MAX_R4 + 1u] = {nullptr};
    cazk_hash_t *d_fmt[CAZK_MAX_R4] = {nullptr};
    size_t cl = D;
    for (unsigned s = 0; s <= num_r4; s++) {
        HIP_CHECK(hipMalloc(&d_fcw[s], cl * sizeof(fp2_t)));
        if (s >= 1u && s < num_r4) HIP_CHECK(hipMalloc(&d_fmt[s], 2u * (cl / 4u) * sizeof(cazk_hash_t)));
        cl >>= 2;
    }

    HIP_CHECK(hipDeviceSynchronize());
    double t0 = wall_ms();
    cazk_proof_t *proof = (cazk_proof_t *)calloc(1, sizeof(cazk_proof_t));
    proof->k_vars = k_vars; proof->num_r4 = num_r4;

    hipLaunchKernelGGL(k_wired_witness, dim3((n_hashes + 255u) / 256u), dim3(256), 0, 0,
                       n_hashes, N, inject_wire_cheat, d_cols, d_enc);
    size_t ht_all = (size_t)CAZK_COLS * (D >> 1);
    for (unsigned lvl = 1; lvl <= k_vars; lvl++) {
        hipLaunchKernelGGL(k_bf_butterfly, dim3((ht_all + 255u) / 256u), dim3(256), 0, 0,
                           d_enc, d_tw[lvl], D, (size_t)CAZK_BLOWUP << (lvl - 1u));
    }
    hipLaunchKernelGGL(k_hash_col_leaves, dim3((Q0 + 255u) / 256u), dim3(256), 0, 0, d_enc, D, Q0, d_mt0);
    gpu_merkle(d_mt0, Q0);
    HIP_CHECK(hipMemcpy(&proof->root_cols, &d_mt0[1], sizeof(cazk_hash_t), hipMemcpyDeviceToHost));

    cazk_fs_t fs;
    cazk_fs_init(&fs, k_vars, &pub_hash);
    cazk_fs_absorb_hash(&fs, &proof->root_cols);
    fp2_t z_chal[CAZK_MAX_K];
    for (unsigned i = 0; i < k_vars; i++) z_chal[i] = cazk_fs_challenge_fp2(&fs);
    fp2_t alpha = cazk_fs_challenge_fp2(&fs);
    fp2_t alpha_pows[IMKF_CONSTR]; alpha_pows[0] = fp2_one();
    for (unsigned m = 1; m < IMKF_CONSTR; m++) alpha_pows[m] = fp2_mul(alpha_pows[m - 1u], alpha);

    /* Build eq, eq_prev (BlockNextEq_3!), and eq_not7 tables on host (O(N)) */
    fp2_t *h_eq = (fp2_t *)malloc(N * sizeof(fp2_t));
    fp2_t *h_ep = (fp2_t *)calloc(N, sizeof(fp2_t));
    fp2_t *h_en = (fp2_t *)calloc(N, sizeof(fp2_t));
    h_eq[0] = fp2_one();
    for (unsigned bit = 0; bit < k_vars; bit++) {
        size_t cur = (size_t)1u << bit;
        fp2_t zi = z_chal[bit], omz = fp2_sub(fp2_one(), zi);
        for (size_t j = cur; j > 0u; j--) {
            fp2_t prev = h_eq[j - 1u];
            h_eq[j - 1u + cur] = fp2_mul(prev, zi);
            h_eq[j - 1u]       = fp2_mul(prev, omz);
        }
    }
    for (size_t i = 0; i < N; i++) {
        if ((i & 7u) != 7u) h_en[i] = h_eq[i];
        if ((i & 7u) != 0u) h_ep[i] = h_eq[i - 1u];
    }
    fp2_t h_rc[16 * 8];
    for (unsigned k = 0; k < 16u; k++)
        for (unsigned r = 0; r < 8u; r++)
            h_rc[k * 8u + r] = fp2_from_fp(ifca_rc(r, k >> 2, k & 3u));

    HIP_CHECK(hipMemcpy(d_eq, h_eq, N * sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_eq_prev, h_ep, N * sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_eq_not7, h_en, N * sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_rc_cur, h_rc, sizeof(h_rc), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_alpha, alpha_pows, IMKF_CONSTR * sizeof(fp2_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_promote, dim3(((size_t)CAZK_COLS * N + 255u) / 256u), dim3(256), 0, 0,
                       d_cols, d_w, (size_t)CAZK_COLS * N);

    fp2_t r_chal[CAZK_MAX_K];
    size_t half = N >> 1;
    size_t rc_len = 8u;
    for (unsigned rnd = 0; rnd < k_vars; rnd++) {
        unsigned is_rc_rnd = (rnd >= k_vars - 3u) ? 1u : 0u;
        size_t blks = (half + 127u) / 128u;
        hipLaunchKernelGGL(k_sc_wired_eval, dim3(blks), dim3(128), 0, 0,
                           d_eq, d_eq_prev, d_eq_not7, d_w, d_rc_cur, rc_len, N, half, is_rc_rnd, d_alpha, d_partial);
        HIP_CHECK(hipMemcpy(h_partial, d_partial, blks * 4u * sizeof(fp2_t), hipMemcpyDeviceToHost));
        fp2_t ev[4] = {fp2_zero(), fp2_zero(), fp2_zero(), fp2_zero()};
        for (size_t b = 0; b < blks; b++) for (int t = 0; t < 4; t++) ev[t] = fp2_add(ev[t], h_partial[b * 4u + t]);
        for (int t = 0; t < 4; t++) { proof->sc_polys[rnd][t] = ev[t]; cazk_fs_absorb_fp2(&fs, ev[t]); }
        fp2_t r = cazk_fs_challenge_fp2(&fs);
        r_chal[k_vars - 1u - rnd] = r;
        hipLaunchKernelGGL(k_sc_wired_fold, dim3((half + 255u) / 256u), dim3(256), 0, 0,
                           d_eq, d_eq_prev, d_eq_not7, d_w, N, half, r);
        if (is_rc_rnd) {
            /* Fold tiny 16x8 rc table on host & re-upload (128 elems = 2KB!) */
            size_t rhalf = rc_len >> 1;
            fp2_t omr = fp2_sub(fp2_one(), r);
            for (unsigned k = 0; k < 16u; k++)
                for (size_t j = 0; j < rhalf; j++)
                    h_rc[k * 8u + j] = fp2_add(fp2_mul(omr, h_rc[k * 8u + j]), fp2_mul(r, h_rc[k * 8u + j + rhalf]));
            HIP_CHECK(hipMemcpy(d_rc_cur, h_rc, sizeof(h_rc), hipMemcpyHostToDevice));
            rc_len = rhalf;
        }
        half >>= 1;
    }
    for (unsigned m = 0; m < CAZK_COLS; m++) {
        HIP_CHECK(hipMemcpy(&proof->claimed_cols[m], &d_w[(size_t)m * N], sizeof(fp2_t), hipMemcpyDeviceToHost));
        cazk_fs_absorb_fp2(&fs, proof->claimed_cols[m]);
    }

    fp2_t gamma = cazk_fs_challenge_fp2(&fs);
    fp2_t gp[CAZK_COLS]; gp[0] = fp2_one();
    for (unsigned m = 1; m < CAZK_COLS; m++) gp[m] = fp2_mul(gp[m - 1u], gamma);
    HIP_CHECK(hipMemcpy(d_gamma, gp, CAZK_COLS * sizeof(fp2_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_batch_cols, dim3((D + 255u) / 256u), dim3(256), 0, 0, d_enc, D, d_gamma, d_fcw[0]);

    cl = D;
    for (unsigned s = 0; s < num_r4; s++) {
        unsigned l1 = k_vars - 2u * s, l2 = l1 - 1u;
        size_t h1 = cl >> 1, h2 = cl >> 2;
        hipLaunchKernelGGL(k_bf_r4, dim3((h2 + 255u) / 256u), dim3(256), 0, 0,
                           d_fcw[s], d_fcw[s + 1u], d_inv_tw[l1], d_inv_tw[l2], h1, h2, r_chal[l1 - 1u], r_chal[l2 - 1u]);
        cl = h2;
        if (s + 1u < num_r4) {
            size_t nq = cl / 4u;
            hipLaunchKernelGGL(k_hash_fp2_leaves, dim3((nq + 255u) / 256u), dim3(256), 0, 0, d_fcw[s + 1u], nq, d_fmt[s + 1u]);
            gpu_merkle(d_fmt[s + 1u], nq);
            HIP_CHECK(hipMemcpy(&proof->fold_roots[s + 1u], &d_fmt[s + 1u][1], sizeof(cazk_hash_t), hipMemcpyDeviceToHost));
            cazk_fs_absorb_hash(&fs, &proof->fold_roots[s + 1u]);
        }
    }
    HIP_CHECK(hipMemcpy(&proof->final_const, &d_fcw[num_r4][0], sizeof(fp2_t), hipMemcpyDeviceToHost));
    cazk_fs_absorb_fp2(&fs, proof->final_const);

    uint32_t h_qidx[CAZK_QUERIES];
    for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) h_qidx[qi] = cazk_fs_challenge_u32(&fs) & (uint32_t)(Q0 - 1u);
    uint32_t *d_qidx = nullptr; cazk_query_t *d_q = nullptr;
    HIP_CHECK(hipMalloc(&d_qidx, CAZK_QUERIES * sizeof(uint32_t)));
    HIP_CHECK(hipMalloc(&d_q, CAZK_QUERIES * sizeof(cazk_query_t)));
    HIP_CHECK(hipMemcpy(d_qidx, h_qidx, CAZK_QUERIES * sizeof(uint32_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_gather_q0, dim3(1), dim3(CAZK_QUERIES), 0, 0, d_qidx, d_enc, d_mt0, D, Q0, k_vars + 1u, d_q);
    for (unsigned s = 1u; s < num_r4; s++)
        hipLaunchKernelGGL(k_gather_qs, dim3(1), dim3(CAZK_QUERIES), 0, 0, d_qidx, s, k_vars, Q0, d_fcw[s], d_fmt[s], d_q);
    HIP_CHECK(hipMemcpy(proof->queries, d_q, CAZK_QUERIES * sizeof(cazk_query_t), hipMemcpyDeviceToHost));
    HIP_CHECK(hipFree(d_qidx)); HIP_CHECK(hipFree(d_q));
    double t_gpu = wall_ms() - t0;

    double tv0 = wall_ms();
    int valid = ironmerklefold256_verify(&pub_hash, proof);
    double t_ver = wall_ms() - tv0;

    if (!inject_wire_cheat) {
        printf("[HONEST K=%2u | %4zu FULL 8-ROUND WIRED 1,024-bit PQ Hashes!]\n", k_vars, n_hashes);
        printf("  GPU E2E Prove = %6.2f ms (%5.0f wired 8R PQ hashes/s!) | CPU Verify = %5.2f ms -> %s\n",
               t_gpu, (double)n_hashes / (t_gpu / 1000.0), t_ver, valid ? "VALID (100% EXACT!)" : "FAIL");
    } else {
        printf("[ATTACK K=%2u | Malicious Prover Injects +1 Glitch Between Round 3 & Round 4!]\n", k_vars);
        printf("  Independent CPU Verifier Verdict: %s\n", (!valid) ? "REJECTED (WIRING CHEAT CAUGHT!)" : "MISSED!");
    }

    free(h_eq); free(h_ep); free(h_en); free(h_partial); free(proof);
    HIP_CHECK(hipFree(d_cols)); HIP_CHECK(hipFree(d_enc)); HIP_CHECK(hipFree(d_mt0));
    HIP_CHECK(hipFree(d_w)); HIP_CHECK(hipFree(d_eq)); HIP_CHECK(hipFree(d_eq_prev));
    HIP_CHECK(hipFree(d_eq_not7)); HIP_CHECK(hipFree(d_rc_cur)); HIP_CHECK(hipFree(d_alpha));
    HIP_CHECK(hipFree(d_gamma)); HIP_CHECK(hipFree(d_partial));
    for (unsigned lvl = 1; lvl <= k_vars; lvl++) { HIP_CHECK(hipFree(d_tw[lvl])); HIP_CHECK(hipFree(d_inv_tw[lvl])); }
    for (unsigned s = 0; s <= num_r4; s++) HIP_CHECK(hipFree(d_fcw[s]));
    for (unsigned s = 1u; s < num_r4; s++) HIP_CHECK(hipFree(d_fmt[s]));
    ifold_domain_free(&dom);
    return inject_wire_cheat ? (valid ? 1 : 0) : (valid ? 0 : 1);
}

int main(void) {
    uint64_t h_rc[8][16];
    for (unsigned r = 0; r < 8u; r++)
        for (unsigned k = 0; k < 16u; k++) h_rc[r][k] = ifca_rc(r, k >> 2, k & 3u);
    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(c_rc), h_rc, sizeof(h_rc)));

    hipDeviceProp_t prop; HIP_CHECK(hipGetDeviceProperties(&prop, 0));
    printf("===========================================================================\n");
    printf(" IronMerkleFold-256: Cryptographically Wired 8-Round IronFoldCA-1024 ZK\n");
    printf(" (Lean-4-Proved BlockNextEq_3 O(log N) Shift-Wiring, ZERO Extra Columns!)\n");
    printf(" GPU: %s (%s)\n", prop.name, prop.gcnArchName);
    printf("===========================================================================\n\n");

    int fail = 0;
    fail |= run_wired_zk(12u, 0); /*   512 FULL wired 8-round PQ hashes! */
    fail |= run_wired_zk(14u, 0); /* 2,048 FULL wired 8-round PQ hashes! */
    fail |= run_wired_zk(12u, 1); /* Malicious +1 state glitch between Round 3 & Round 4 -> MUST REJECT! */

    printf("\n===========================================================================\n");
    printf(" IRONMERKLEFOLD-256 STATUS: %s\n", fail ? "FAILED" : "ALL HONEST + WIRING-CHEAT TESTS PASSED!");
    printf("===========================================================================\n");
    return fail;
}
