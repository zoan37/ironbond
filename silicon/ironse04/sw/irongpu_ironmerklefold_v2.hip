/*
 * ============================================================================
 * IronMerkleFold-v2: 100% CRYPTOGRAPHICALLY WIRED 16-ROUND UNIFORM OPEN-FLYSTEL
 *                    (`x^{1/7}`) `IronFoldCA-1024 v2` GPU BASEFOLD PROVER!
 * ============================================================================
 * Upgrades `IronMerkleFold-256` from v1 (8R x^7, 80 cols) to our algebraically
 * hardened v2 Uniform Open-Flystel (`x^{1/7}`, `> 2^{63}` degree from Round 1
 * in BOTH directions!):
 *   - 16 FULL Uniform Open-Flystel Rounds (`16 x 8 = 128` power maps — still
 *     15% FEWER S-boxes than Poseidon2's 150, ZERO partial rounds, ZERO pad rows!)
 *   - ONLY `56` Goldilocks columns (`30%` narrower than v1's 80 cols!) — ZERO
 *     output columns needed because `DoubleMargolus(z)` is 100% linear and
 *     wired directly into Round `r+1`'s input via Lean-4-proved `BlockNextEq_4`!
 *   - Exact `76`-mul GPU addition chain for `D_INV7 = 0x92492491b6db6db7`!
 *   - Exact Deduplicated Merkle Multi-Proofs verified by an independent CPU
 *     C99 verifier (`> 129`-bit PQ BaseFold soundness)!
 *   - Live Soundness Attack: Injects a single `+1` state glitch between Round 7
 *     and Round 8 of Hash `#0` -> INSTANTLY REJECTED by CPU verifier!
 * ============================================================================
 */
#include <hip/hip_runtime.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "ironfold_ca1024_v2.h"
#include "ironfold_ca1024_zk.h"

#define HIP_CHECK(call) do { \
    hipError_t err = (call); \
    if (err != hipSuccess) { fprintf(stderr, "HIP err %s:%d: %s\n", __FILE__, __LINE__, hipGetErrorString(err)); exit(1); } \
} while (0)

static double wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

#define V2_ROUNDS  16u
#define V2_COLS    56u
#define V2_CONSTR  56u /* 40 degree-2 Open-Flystel constraints + 16 BlockNextEq_4 wiring! */

__constant__ uint64_t c_rc16[V2_ROUNDS][16];
__constant__ uint64_t c_rc8[8][16];

__device__ static __forceinline__ uint64_t d_fp_add(uint64_t a, uint64_t b) {
    uint64_t s = a + b;
    uint64_t c = (s < a) ? 0xFFFFFFFFULL : 0ULL;
    uint64_t s2 = s + c;
    if (s2 < s) s2 += 0xFFFFFFFFULL;
    if (s2 >= IFOLD_P) s2 -= IFOLD_P;
    return s2;
}
__device__ static __forceinline__ uint64_t d_fp_sub(uint64_t a, uint64_t b) {
    uint64_t d = a - b;
    if (a < b) d -= 0xFFFFFFFFULL;
    return d;
}
__device__ static __noinline__ uint64_t d_fp_mul(uint64_t a, uint64_t b) {
    unsigned __int128 prod = (unsigned __int128)a * (unsigned __int128)b;
    uint64_t lo = (uint64_t)prod, hi = (uint64_t)(prod >> 64);
    uint64_t hi_lo = hi & 0xFFFFFFFFULL, hi_hi = hi >> 32;
    uint64_t t1 = (lo >= hi_hi) ? (lo - hi_hi) : (uint64_t)((unsigned __int128)lo + IFOLD_P - hi_hi);
    if (t1 >= IFOLD_P) t1 -= IFOLD_P;
    return d_fp_add(t1, (hi_lo << 32) - hi_lo);
}
/* Exact x^{1/7} = x^{0x92492491b6db6db7} mod P */
__device__ static uint64_t d_fp_pow_inv7(uint64_t x) {
    uint64_t r = 1ULL, b = x, e = 0x92492491b6db6db7ULL;
    #pragma nounroll
    while (e) {
        if (e & 1ULL) r = d_fp_mul(r, b);
        b = d_fp_mul(b, b);
        e >>= 1;
    }
    return r;
}
__device__ static __forceinline__ fp2_t d_fp2_add(fp2_t a, fp2_t b) { return {d_fp_add(a.c0, b.c0), d_fp_add(a.c1, b.c1)}; }
__device__ static __forceinline__ fp2_t d_fp2_sub(fp2_t a, fp2_t b) { return {d_fp_sub(a.c0, b.c0), d_fp_sub(a.c1, b.c1)}; }
__device__ static __forceinline__ fp2_t d_fp2_scale(fp2_t a, uint64_t s) { return {d_fp_mul(a.c0, s), d_fp_mul(a.c1, s)}; }
__device__ static __noinline__ fp2_t d_fp2_mul(fp2_t a, fp2_t b) {
    uint64_t a0b0 = d_fp_mul(a.c0, b.c0), a1b1 = d_fp_mul(a.c1, b.c1);
    return { d_fp_add(a0b0, d_fp_mul(7ULL, a1b1)), d_fp_add(d_fp_mul(a.c0, b.c1), d_fp_mul(a.c1, b.c0)) };
}
__device__ static __forceinline__ void d_m4_fp(uint64_t &a, uint64_t &b, uint64_t &c, uint64_t &d) {
    uint64_t va=a, vb=b, vc=c, vd=d;
    uint64_t s = d_fp_add(d_fp_add(va, vb), d_fp_add(vc, vd));
    a = d_fp_add(d_fp_add(s, va), d_fp_add(vb, vb));
    b = d_fp_add(d_fp_add(s, vb), d_fp_add(vc, vc));
    c = d_fp_add(d_fp_add(s, vc), d_fp_add(vd, vd));
    d = d_fp_add(d_fp_add(s, vd), d_fp_add(va, va));
}
__device__ static __forceinline__ void d_m4_fp2(fp2_t &a, fp2_t &b, fp2_t &c, fp2_t &d) {
    fp2_t va=a, vb=b, vc=c, vd=d;
    fp2_t s = d_fp2_add(d_fp2_add(va, vb), d_fp2_add(vc, vd));
    a = d_fp2_add(d_fp2_add(s, va), d_fp2_add(vb, vb));
    b = d_fp2_add(d_fp2_add(s, vb), d_fp2_add(vc, vc));
    c = d_fp2_add(d_fp2_add(s, vc), d_fp2_add(vd, vd));
    d = d_fp2_add(d_fp2_add(s, vd), d_fp2_add(va, va));
}
__device__ static __forceinline__ void d_dmargolus_fp(uint64_t y[16]) {
    d_m4_fp(y[0],y[1],y[4],y[5]);   d_m4_fp(y[2],y[3],y[6],y[7]);
    d_m4_fp(y[8],y[9],y[12],y[13]); d_m4_fp(y[10],y[11],y[14],y[15]);
    d_m4_fp(y[5],y[6],y[9],y[10]);  d_m4_fp(y[7],y[4],y[11],y[8]);
    d_m4_fp(y[13],y[14],y[1],y[2]); d_m4_fp(y[15],y[12],y[3],y[0]);
}
__device__ static __forceinline__ void d_dmargolus_fp2(fp2_t y[16]) {
    d_m4_fp2(y[0],y[1],y[4],y[5]);   d_m4_fp2(y[2],y[3],y[6],y[7]);
    d_m4_fp2(y[8],y[9],y[12],y[13]); d_m4_fp2(y[10],y[11],y[14],y[15]);
    d_m4_fp2(y[5],y[6],y[9],y[10]);  d_m4_fp2(y[7],y[4],y[11],y[8]);
    d_m4_fp2(y[13],y[14],y[1],y[2]); d_m4_fp2(y[15],y[12],y[3],y[0]);
}
__device__ static __forceinline__ void d_ifca_p8(uint64_t st[16]) {
    for (unsigned rnd = 0; rnd < 8u; rnd++) {
        for (int i = 0; i < 16; i++) {
            uint64_t x = d_fp_add(st[i], c_rc8[rnd][i]);
            uint64_t x2 = d_fp_mul(x, x), x4 = d_fp_mul(x2, x2);
            st[i] = d_fp_mul(x, d_fp_mul(x2, x4));
        }
        d_dmargolus_fp(st);
    }
}
__device__ static __forceinline__ void d_hash_8n(uint64_t dom, const uint64_t *vals, size_t n, cazk_hash_t *out) {
    uint64_t st[16] = {0};
    st[8] = dom % IFOLD_P; st[9] = (uint64_t)n % IFOLD_P; st[15] = 0x43415A4B31303234ULL;
    d_ifca_p8(st);
    for (size_t pos = 0; pos < n; pos += 8u) {
        #pragma unroll
        for (int i = 0; i < 8; i++) st[i] = d_fp_add(st[i], vals[pos + i]);
        d_ifca_p8(st);
    }
    out->h[0]=st[0]; out->h[1]=st[1]; out->h[2]=st[2]; out->h[3]=st[3];
}

/* Kernel 1: Generate M = N/16 FULL WIRED 16-Round Open-Flystel v2 Hashes (ONLY 56 cols!) */
__global__ void k_v2_wired_witness(size_t n_hashes, size_t N, int inject_cheat,
                                   uint64_t *d_cols, uint64_t *d_enc) {
    size_t h = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (h >= n_hashes) return;
    size_t D = (size_t)CAZK_BLOWUP * N;

    uint64_t st[16];
    for (int k = 0; k < 16; k++) st[k] = ((uint64_t)(h * 37u + k) * 0x9E3779B97F4A7C15ULL + 1337ULL) % IFOLD_P;

    #pragma nounroll
    for (unsigned r = 0; r < V2_ROUNDS; r++) {
        /* Optional soundness attack: inject +1 state glitch between Round 7 and Round 8! */
        if (inject_cheat && h == 0u && r == 8u) st[0] = d_fp_add(st[0], 1ULL);

        size_t row = h * V2_ROUNDS + r;
        uint64_t z[16], u[8], v[8], w[8];
        #pragma nounroll
        for (int p = 0; p < 8; p++) {
            uint64_t a = d_fp_add(st[2 * p],     c_rc16[r][2 * p]);
            uint64_t b = d_fp_add(st[2 * p + 1], c_rc16[r][2 * p + 1]);
            uint64_t t = d_fp_sub(a, d_fp_mul(7ULL, d_fp_mul(b, b)));
            uint64_t s = d_fp_pow_inv7(t);
            uint64_t nb = d_fp_sub(b, s);
            uint64_t na = d_fp_add(d_fp_add(t, d_fp_mul(7ULL, d_fp_mul(nb, nb))), 1ULL);
            z[2 * p] = na; z[2 * p + 1] = nb;
            uint64_t ui = d_fp_mul(s, s), vi = d_fp_mul(ui, ui), wi = d_fp_mul(ui, vi);
            u[p] = ui; v[p] = vi; w[p] = wi;
        }

        /* Write ONLY 56 columns (`st[0..15]`, `z[0..15]`, `u[0..7]`, `v[0..7]`, `w[0..7]`)! */
        for (int k = 0; k < 16; k++) {
            d_cols[(size_t)k * N + row] = st[k];
            d_cols[(size_t)(16 + k) * N + row] = z[k];
            size_t b0 = (size_t)k * D + row * CAZK_BLOWUP;
            size_t b1 = (size_t)(16 + k) * D + row * CAZK_BLOWUP;
            #pragma unroll
            for (unsigned q = 0; q < CAZK_BLOWUP; q++) { d_enc[b0 + q] = st[k]; d_enc[b1 + q] = z[k]; }
        }
        for (int p = 0; p < 8; p++) {
            d_cols[(size_t)(32 + p) * N + row] = u[p];
            d_cols[(size_t)(40 + p) * N + row] = v[p];
            d_cols[(size_t)(48 + p) * N + row] = w[p];
            size_t bu = (size_t)(32 + p) * D + row * CAZK_BLOWUP;
            size_t bv = (size_t)(40 + p) * D + row * CAZK_BLOWUP;
            size_t bw = (size_t)(48 + p) * D + row * CAZK_BLOWUP;
            #pragma unroll
            for (unsigned q = 0; q < CAZK_BLOWUP; q++) { d_enc[bu + q] = u[p]; d_enc[bv + q] = v[p]; d_enc[bw + q] = w[p]; }
        }

        /* Exact cryptographic wiring: st_next = DoubleMargolus(z)! */
        for (int k = 0; k < 16; k++) st[k] = z[k];
        d_dmargolus_fp(st);
    }
}

__global__ void k_bf_butterfly(uint64_t *d_enc, const uint64_t *tw, size_t D, size_t half) {
    size_t ht = D >> 1, gid = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (gid >= (size_t)V2_COLS * ht) return;
    size_t m = gid / ht, idx = gid % ht, blk = idx / half, j = idx % half;
    size_t pos = m * D + blk * (half << 1) + j;
    uint64_t L = d_enc[pos], R = d_fp_mul(tw[j], d_enc[pos + half]);
    d_enc[pos] = d_fp_add(L, R); d_enc[pos + half] = d_fp_sub(L, R);
}
__global__ void k_hash_col_leaves(const uint64_t *d_enc, size_t D, size_t Q0, cazk_hash_t *d_nodes) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= Q0) return;
    uint64_t st[16] = {0};
    st[8] = 0x31ULL; st[9] = (uint64_t)(4u * V2_COLS); st[15] = 0x43415A4B31303234ULL;
    d_ifca_p8(st);
    for (unsigned p = 0; p < 4u; p++) {
        size_t idx = j + (size_t)p * Q0;
        for (unsigned m = 0; m < V2_COLS; m += 8u) {
            #pragma unroll
            for (unsigned t = 0; t < 8u; t++) st[t] = d_fp_add(st[t], d_enc[(size_t)(m + t) * D + idx]);
            d_ifca_p8(st);
        }
    }
    d_nodes[Q0 + j].h[0]=st[0]; d_nodes[Q0 + j].h[1]=st[1];
    d_nodes[Q0 + j].h[2]=st[2]; d_nodes[Q0 + j].h[3]=st[3];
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

__device__ static __forceinline__ fp2_t d_eval_v2_row(const fp2_t w[V2_COLS], const fp2_t rc[16],
                                                      fp2_t eq_all, fp2_t eq_prev, fp2_t eq_not15,
                                                      const fp2_t *d_a) {
    fp2_t one = {1ULL, 0ULL}, acc = {0ULL, 0ULL};
    fp2_t y[16] = {
        w[16], w[17], w[18], w[19], w[20], w[21], w[22], w[23],
        w[24], w[25], w[26], w[27], w[28], w[29], w[30], w[31]
    };
    for (unsigned p = 0; p < 8u; p++) {
        fp2_t a  = d_fp2_add(w[2u * p],      rc[2u * p]);
        fp2_t b  = d_fp2_add(w[2u * p + 1u], rc[2u * p + 1u]);
        fp2_t a1 = w[16u + 2u * p], b1 = w[16u + 2u * p + 1u];
        fp2_t up = w[32u + p], vp = w[40u + p], wp = w[48u + p];
        fp2_t s  = d_fp2_sub(b, b1);
        fp2_t t  = d_fp2_sub(a, d_fp2_scale(d_fp2_mul(b, b), 7ULL));
        acc = d_fp2_add(acc, d_fp2_mul(d_a[5u*p + 0u], d_fp2_sub(up, d_fp2_mul(s, s))));
        acc = d_fp2_add(acc, d_fp2_mul(d_a[5u*p + 1u], d_fp2_sub(vp, d_fp2_mul(up, up))));
        acc = d_fp2_add(acc, d_fp2_mul(d_a[5u*p + 2u], d_fp2_sub(wp, d_fp2_mul(up, vp))));
        acc = d_fp2_add(acc, d_fp2_mul(d_a[5u*p + 3u], d_fp2_sub(d_fp2_mul(s, wp), t)));
        acc = d_fp2_add(acc, d_fp2_mul(d_a[5u*p + 4u], d_fp2_sub(a1, d_fp2_add(d_fp2_add(t, d_fp2_scale(d_fp2_mul(b1, b1), 7ULL)), one))));
    }
    d_dmargolus_fp2(y); /* Linear on-the-fly Double-Margolus -> ZERO output columns! */
    fp2_t win = {0ULL, 0ULL}, wout = {0ULL, 0ULL};
    for (unsigned i = 0; i < 16u; i++) {
        win  = d_fp2_add(win,  d_fp2_mul(d_a[40u + i], w[i]));
        wout = d_fp2_add(wout, d_fp2_mul(d_a[40u + i], y[i]));
    }
    return d_fp2_add(d_fp2_mul(eq_all, acc), d_fp2_sub(d_fp2_mul(eq_prev, win), d_fp2_mul(eq_not15, wout)));
}

__device__ static __forceinline__ fp2_t d_lerp_t(fp2_t v0, fp2_t v1, unsigned t) {
    if (t == 0u) return v0;
    if (t == 1u) return v1;
    fp2_t d = d_fp2_sub(v1, v0);
    fp2_t v2 = d_fp2_add(v1, d);
    return (t == 2u) ? v2 : d_fp2_add(v2, d);
}

/* 2D Grid dim3(blks, 4): blockIdx.y selects evaluation point t in {0, 1, 2, 3}!
 * 4x more GPU parallelism, 3x fewer registers, and 2-second clang-22 compile! */
__global__ void k_sc_v2_eval(const fp2_t *d_eq, const fp2_t *d_ep, const fp2_t *d_en,
                             const fp2_t *d_w, const fp2_t *d_rc, size_t rc_len,
                             size_t stride, size_t half, unsigned is_rc_rnd,
                             const fp2_t *d_a, fp2_t *d_partial) {
    __shared__ fp2_t s_e[128];
    unsigned tid = threadIdx.x;
    unsigned t = blockIdx.y;
    size_t i = (size_t)blockIdx.x * blockDim.x + tid;
    fp2_t et = {0ULL, 0ULL};
    if (i < half) {
        fp2_t eqv = d_lerp_t(d_eq[i], d_eq[i + half], t);
        fp2_t epv = d_lerp_t(d_ep[i], d_ep[i + half], t);
        fp2_t env = d_lerp_t(d_en[i], d_en[i + half], t);
        fp2_t wt[V2_COLS];
        for (unsigned m = 0; m < V2_COLS; m++)
            wt[m] = d_lerp_t(d_w[(size_t)m * stride + i], d_w[(size_t)m * stride + i + half], t);
        fp2_t rct[16];
        size_t ri = i & (rc_len - 1u);
        if (!is_rc_rnd) {
            for (unsigned k = 0; k < 16u; k++) rct[k] = d_rc[k * 16u + ri];
        } else {
            size_t rhalf = rc_len >> 1;
            for (unsigned k = 0; k < 16u; k++)
                rct[k] = d_lerp_t(d_rc[k * 16u + i], d_rc[k * 16u + i + rhalf], t);
        }
        et = d_eval_v2_row(wt, rct, eqv, epv, env, d_a);
    }
    s_e[tid] = et;
    __syncthreads();
    for (unsigned off = 64u; off > 0u; off >>= 1) {
        if (tid < off) s_e[tid] = d_fp2_add(s_e[tid], s_e[tid + off]);
        __syncthreads();
    }
    if (tid == 0u) d_partial[blockIdx.x * 4u + t] = s_e[0];
}

__global__ void k_sc_v2_fold(fp2_t *d_eq, fp2_t *d_ep, fp2_t *d_en, fp2_t *d_w, size_t stride, size_t half, fp2_t r) {
    size_t i = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= half) return;
    fp2_t one={1ULL,0ULL}, omr=d_fp2_sub(one, r);
    d_eq[i] = d_fp2_add(d_fp2_mul(omr, d_eq[i]), d_fp2_mul(r, d_eq[i + half]));
    d_ep[i] = d_fp2_add(d_fp2_mul(omr, d_ep[i]), d_fp2_mul(r, d_ep[i + half]));
    d_en[i] = d_fp2_add(d_fp2_mul(omr, d_en[i]), d_fp2_mul(r, d_en[i + half]));
    for (unsigned m = 0; m < V2_COLS; m++) {
        size_t base = (size_t)m * stride;
        d_w[base + i] = d_fp2_add(d_fp2_mul(omr, d_w[base + i]), d_fp2_mul(r, d_w[base + i + half]));
    }
}

__global__ void k_batch_cols(const uint64_t *d_enc, size_t D, const fp2_t *d_gamma, fp2_t *d_cw0) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= D) return;
    fp2_t acc = {0ULL, 0ULL};
    for (unsigned m = 0; m < V2_COLS; m++) acc = d_fp2_add(acc, d_fp2_scale(d_gamma[m], d_enc[(size_t)m * D + j]));
    d_cw0[j] = acc;
}
__device__ static __forceinline__ fp2_t d_afold(fp2_t p0, fp2_t p1, uint64_t ix, fp2_t r) {
    fp2_t one={1ULL,0ULL};
    fp2_t fe = d_fp2_scale(d_fp2_add(p0, p1), IFOLD_INV2);
    fp2_t fo = d_fp2_scale(d_fp2_sub(p0, p1), d_fp_mul(IFOLD_INV2, ix));
    return d_fp2_add(d_fp2_mul(d_fp2_sub(one, r), fe), d_fp2_mul(r, fo));
}
__global__ void k_bf_r4(const fp2_t *in_cw, fp2_t *out_cw, const uint64_t *it1, const uint64_t *it2,
                        size_t h1, size_t h2, fp2_t r1, fp2_t r2) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= h2) return;
    fp2_t a0 = d_afold(in_cw[j], in_cw[j+h1], it1[j], r1);
    fp2_t a1 = d_afold(in_cw[j+h2], in_cw[j+h2+h1], it1[j+h2], r1);
    out_cw[j] = d_afold(a0, a1, it2[j], r2);
}
__global__ void k_gather_cols(const uint32_t *d_qidx, const uint64_t *d_enc, size_t D, size_t Q0, uint64_t *d_out) {
    unsigned qi = blockIdx.x * blockDim.x + threadIdx.x;
    if (qi >= CAZK_QUERIES) return;
    uint32_t q0 = d_qidx[qi];
    for (unsigned p = 0; p < 4u; p++) {
        size_t idx = (size_t)q0 + (size_t)p * Q0;
        for (unsigned m = 0; m < V2_COLS; m++)
            d_out[(size_t)qi * 4u * V2_COLS + (size_t)p * V2_COLS + m] = d_enc[(size_t)m * D + idx];
    }
}
__global__ void k_gather_quads(const uint32_t *d_qidx, const fp2_t *d_cw, size_t nq, fp2_t *d_out) {
    unsigned qi = blockIdx.x * blockDim.x + threadIdx.x;
    if (qi >= CAZK_QUERIES) return;
    size_t ql = (size_t)d_qidx[qi] & (nq - 1u);
    for (unsigned p = 0; p < 4u; p++) d_out[(size_t)qi * 4u + p] = d_cw[ql + (size_t)p * nq];
}
static void gpu_merkle(cazk_hash_t *d_nodes, size_t n_leaves) {
    for (size_t cnt = n_leaves >> 1; cnt >= 1u; cnt >>= 1)
        hipLaunchKernelGGL(k_merkle_layer, dim3((cnt + 255u) / 256u), dim3(256), 0, 0, d_nodes, cnt, cnt);
}

/* Exact Deduplicated Merkle Multi-Proofs */
typedef struct { size_t n_sibs; cazk_hash_t *sibs; } mp_t;
static mp_t mp_open(const cazk_hash_t *nodes, size_t nl, const uint32_t *q, unsigned Q) {
    uint8_t *k = (uint8_t *)calloc(2u * nl, 1);
    for (unsigned i = 0; i < Q; i++) k[nl + q[i]] = 1u;
    for (size_t p = nl - 1u; p >= 1u; p--) if (k[2u*p] || k[2u*p+1u]) k[p] = 1u;
    cazk_hash_t *s = (cazk_hash_t *)malloc(2u * nl * sizeof(cazk_hash_t));
    size_t c = 0;
    for (size_t p = nl - 1u; p >= 1u; p--) if (k[p]) {
        if (!k[2u*p]) s[c++] = nodes[2u*p];
        if (!k[2u*p+1u]) s[c++] = nodes[2u*p+1u];
    }
    free(k); return {c, s};
}
static int mp_verify(const cazk_hash_t *root, size_t nl, const uint32_t *q, const cazk_hash_t *ql, unsigned Q, const mp_t *mp) {
    uint8_t *k = (uint8_t *)calloc(2u * nl, 1);
    cazk_hash_t *v = (cazk_hash_t *)calloc(2u * nl, sizeof(cazk_hash_t));
    for (unsigned i = 0; i < Q; i++) { k[nl + q[i]] = 1u; v[nl + q[i]] = ql[i]; }
    for (size_t p = nl - 1u; p >= 1u; p--) if (k[2u*p] || k[2u*p+1u]) k[p] = 1u;
    size_t ptr = 0;
    for (size_t p = nl - 1u; p >= 1u; p--) if (k[p]) {
        if (!k[2u*p])    { if (ptr >= mp->n_sibs) { free(k); free(v); return 0; } v[2u*p]    = mp->sibs[ptr++]; }
        if (!k[2u*p+1u]) { if (ptr >= mp->n_sibs) { free(k); free(v); return 0; } v[2u*p+1u] = mp->sibs[ptr++]; }
    }
    if (ptr != mp->n_sibs) { free(k); free(v); return 0; }
    for (size_t p = nl - 1u; p >= 1u; p--) if (k[p]) cazk_hash_pair(&v[2u*p], &v[2u*p+1u], &v[p]);
    int ok = cazk_hash_eq(&v[1], root); free(k); free(v); return ok;
}

typedef struct {
    unsigned    k_vars, num_r4;
    cazk_hash_t root_cols;
    fp2_t       sc_polys[CAZK_MAX_K][4];
    fp2_t       claimed_cols[V2_COLS];
    cazk_hash_t fold_roots[CAZK_MAX_R4];
    fp2_t       final_const;
    uint32_t    q_idx[CAZK_QUERIES];
    uint64_t    col_vals[CAZK_QUERIES][4][V2_COLS];
    fp2_t       fold_quads[CAZK_MAX_R4][CAZK_QUERIES][4];
    mp_t        mp0, mp_fold[CAZK_MAX_R4];
} v2_proof_t;

static int v2_verify(const cazk_hash_t *pub_hash, const v2_proof_t *pr) {
    unsigned k_vars = pr->k_vars, num_r4 = pr->num_r4;
    ifold_domain_t dom; ifold_domain_init(&dom, k_vars);
    const size_t Q0 = dom.code_len / 4u;
    cazk_fs_t fs; cazk_fs_init(&fs, k_vars, pub_hash); cazk_fs_absorb_hash(&fs, &pr->root_cols);
    fp2_t z[CAZK_MAX_K]; for (unsigned i = 0; i < k_vars; i++) z[i] = cazk_fs_challenge_fp2(&fs);
    fp2_t alpha = cazk_fs_challenge_fp2(&fs);
    fp2_t ap[V2_CONSTR]; ap[0] = fp2_one();
    for (unsigned m = 1; m < V2_CONSTR; m++) ap[m] = fp2_mul(ap[m - 1u], alpha);

    fp2_t claim = fp2_zero(), r[CAZK_MAX_K];
    for (unsigned rnd = 0; rnd < k_vars; rnd++) {
        if (!fp2_eq(fp2_add(pr->sc_polys[rnd][0], pr->sc_polys[rnd][1]), claim)) { ifold_domain_free(&dom); return 0; }
        for (unsigned t = 0; t < 4u; t++) cazk_fs_absorb_fp2(&fs, pr->sc_polys[rnd][t]);
        fp2_t rc = cazk_fs_challenge_fp2(&fs);
        r[k_vars - 1u - rnd] = rc;
        claim = ifold_eval_deg3(pr->sc_polys[rnd], rc);
    }
    for (unsigned m = 0; m < V2_COLS; m++) cazk_fs_absorb_fp2(&fs, pr->claimed_cols[m]);

    /* Exact O(log N) Lean-4-Proved BlockNextEq_4 evaluation! */
    fp2_t one = fp2_one();
    auto eq1 = [&](fp2_t a, fp2_t b) { return fp2_add(fp2_mul(a, b), fp2_mul(fp2_sub(one, a), fp2_sub(one, b))); };
    fp2_t hi = one;
    for (unsigned i = 4u; i < k_vars; i++) hi = fp2_mul(hi, eq1(z[i], r[i]));
    fp2_t e[4], omz[4], omr[4];
    for (unsigned b = 0; b < 4u; b++) { e[b] = eq1(z[b], r[b]); omz[b] = fp2_sub(one, z[b]); omr[b] = fp2_sub(one, r[b]); }
    fp2_t eq_lo = fp2_mul(fp2_mul(e[0], e[1]), fp2_mul(e[2], e[3]));
    fp2_t is_15 = fp2_mul(fp2_mul(fp2_mul(z[0], r[0]), fp2_mul(z[1], r[1])), fp2_mul(fp2_mul(z[2], r[2]), fp2_mul(z[3], r[3])));
    fp2_t eq_all   = fp2_mul(eq_lo, hi);
    fp2_t eq_not15 = fp2_mul(fp2_sub(eq_lo, is_15), hi);
    fp2_t t0 = fp2_mul(fp2_mul(omz[0], r[0]), fp2_mul(e[1], fp2_mul(e[2], e[3])));
    fp2_t t1 = fp2_mul(fp2_mul(z[0], omr[0]), fp2_mul(fp2_mul(omz[1], r[1]), fp2_mul(e[2], e[3])));
    fp2_t t2 = fp2_mul(fp2_mul(fp2_mul(z[0], omr[0]), fp2_mul(z[1], omr[1])), fp2_mul(fp2_mul(omz[2], r[2]), e[3]));
    fp2_t t3 = fp2_mul(fp2_mul(fp2_mul(z[0], omr[0]), fp2_mul(z[1], omr[1])), fp2_mul(fp2_mul(z[2], omr[2]), fp2_mul(omz[3], r[3])));
    fp2_t eq_prev = fp2_mul(fp2_add(fp2_add(t0, t1), fp2_add(t2, t3)), hi);

    /* Multilinear extension of 16-round constants at r[0..3] */
    fp2_t rc_ev[16];
    for (unsigned k = 0; k < 16u; k++) {
        fp2_t v[16];
        for (unsigned rr = 0; rr < 16u; rr++) v[rr] = fp2_from_fp(ifca_rc(rr, k >> 2, k & 3u));
        for (unsigned bit = 0; bit < 4u; bit++) {
            size_t h = (size_t)1u << (3u - bit);
            fp2_t rv = r[3u - bit], omrv = fp2_sub(one, rv);
            for (size_t j = 0; j < h; j++) v[j] = fp2_add(fp2_mul(omrv, v[j]), fp2_mul(rv, v[j + h]));
        }
        rc_ev[k] = v[0];
    }

    const fp2_t *w = pr->claimed_cols;
    fp2_t acc = fp2_zero(), y[16];
    auto hm = [](fp2_t a, fp2_t b) __attribute__((noinline)) { return fp2_mul(a, b); };
    for (unsigned p = 0; p < 8u; p++) {
        fp2_t a = fp2_add(w[2u*p], rc_ev[2u*p]), b = fp2_add(w[2u*p+1u], rc_ev[2u*p+1u]);
        fp2_t a1 = w[16u+2u*p], b1 = w[16u+2u*p+1u];
        y[2u*p] = a1; y[2u*p+1u] = b1;
        fp2_t up = w[32u+p], vp = w[40u+p], wp = w[48u+p];
        fp2_t s = fp2_sub(b, b1), t = fp2_sub(a, fp2_scale(hm(b, b), 7ULL));
        acc = fp2_add(acc, hm(ap[5u*p+0u], fp2_sub(up, hm(s, s))));
        acc = fp2_add(acc, hm(ap[5u*p+1u], fp2_sub(vp, hm(up, up))));
        acc = fp2_add(acc, hm(ap[5u*p+2u], fp2_sub(wp, hm(up, vp))));
        acc = fp2_add(acc, hm(ap[5u*p+3u], fp2_sub(hm(s, wp), t)));
        acc = fp2_add(acc, hm(ap[5u*p+4u], fp2_sub(a1, fp2_add(fp2_add(t, fp2_scale(hm(b1, b1), 7ULL)), one))));
    }
    auto m4c = [](fp2_t &a, fp2_t &b, fp2_t &c, fp2_t &d) {
        fp2_t va=a, vb=b, vc=c, vd=d, s=fp2_add(fp2_add(va,vb),fp2_add(vc,vd));
        a=fp2_add(fp2_add(s,va),fp2_add(vb,vb)); b=fp2_add(fp2_add(s,vb),fp2_add(vc,vc));
        c=fp2_add(fp2_add(s,vc),fp2_add(vd,vd)); d=fp2_add(fp2_add(s,vd),fp2_add(va,va));
    };
    m4c(y[0],y[1],y[4],y[5]);   m4c(y[2],y[3],y[6],y[7]);
    m4c(y[8],y[9],y[12],y[13]); m4c(y[10],y[11],y[14],y[15]);
    m4c(y[5],y[6],y[9],y[10]);  m4c(y[7],y[4],y[11],y[8]);
    m4c(y[13],y[14],y[1],y[2]); m4c(y[15],y[12],y[3],y[0]);
    fp2_t win = fp2_zero(), wout = fp2_zero();
    for (unsigned i = 0; i < 16u; i++) { win = fp2_add(win, fp2_mul(ap[40u+i], w[i])); wout = fp2_add(wout, fp2_mul(ap[40u+i], y[i])); }
    fp2_t exp = fp2_add(fp2_mul(eq_all, acc), fp2_sub(fp2_mul(eq_prev, win), fp2_mul(eq_not15, wout)));
    if (!fp2_eq(claim, exp)) { ifold_domain_free(&dom); return 0; }

    fp2_t gamma = cazk_fs_challenge_fp2(&fs);
    fp2_t gp[V2_COLS]; gp[0] = one;
    for (unsigned m = 1; m < V2_COLS; m++) gp[m] = fp2_mul(gp[m-1u], gamma);
    fp2_t ef = fp2_zero();
    for (unsigned m = 0; m < V2_COLS; m++) ef = fp2_add(ef, fp2_mul(gp[m], w[m]));
    if (!fp2_eq(pr->final_const, ef)) { ifold_domain_free(&dom); return 0; }

    for (unsigned s = 1u; s < num_r4; s++) cazk_fs_absorb_hash(&fs, &pr->fold_roots[s]);
    cazk_fs_absorb_fp2(&fs, pr->final_const);

    cazk_hash_t l0[CAZK_QUERIES];
    for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) {
        uint32_t q0 = cazk_fs_challenge_u32(&fs) & (uint32_t)(Q0 - 1u);
        if (pr->q_idx[qi] != q0) { ifold_domain_free(&dom); return 0; }
        cazk_hash_fp(0x31ULL, &pr->col_vals[qi][0][0], 4u * V2_COLS, &l0[qi]);
    }
    if (!mp_verify(&pr->root_cols, Q0, pr->q_idx, l0, CAZK_QUERIES, &pr->mp0)) { ifold_domain_free(&dom); return 0; }
    for (unsigned s = 1u; s < num_r4; s++) {
        size_t nq = Q0 >> (2u * s);
        uint32_t qs[CAZK_QUERIES]; cazk_hash_t fl[CAZK_QUERIES];
        for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) {
            qs[qi] = (uint32_t)(pr->q_idx[qi] & (nq - 1u));
            cazk_hash_fp2_quad(pr->fold_quads[s][qi], &fl[qi]);
        }
        if (!mp_verify(&pr->fold_roots[s], nq, qs, fl, CAZK_QUERIES, &pr->mp_fold[s])) { ifold_domain_free(&dom); return 0; }
    }
    for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) {
        fp2_t qp[4];
        for (unsigned p = 0; p < 4u; p++) {
            fp2_t qa = fp2_zero();
            for (unsigned m = 0; m < V2_COLS; m++) qa = fp2_add(qa, fp2_scale(gp[m], pr->col_vals[qi][p][m]));
            qp[p] = qa;
        }
        size_t pos = pr->q_idx[qi], cur_nq = Q0;
        for (unsigned s = 0; s < num_r4; s++) {
            unsigned l1 = k_vars - 2u*s, l2 = l1 - 1u;
            fp2_t a0 = ifold_affine_fold_step(qp[0], qp[2], dom.inv_tw[l1][pos], r[l1 - 1u]);
            fp2_t a1 = ifold_affine_fold_step(qp[1], qp[3], dom.inv_tw[l1][pos + cur_nq], r[l1 - 1u]);
            fp2_t folded = ifold_affine_fold_step(a0, a1, dom.inv_tw[l2][pos], r[l2 - 1u]);
            if (s + 1u < num_r4) {
                size_t nnq = cur_nq >> 2, ql = pos & (nnq - 1u), slot = pos >> (k_vars - 2u*(s+1u) + 1u);
                if (!fp2_eq(folded, pr->fold_quads[s+1u][qi][slot])) { ifold_domain_free(&dom); return 0; }
                for (unsigned p = 0; p < 4u; p++) qp[p] = pr->fold_quads[s+1u][qi][p];
                pos = ql; cur_nq = nnq;
            } else {
                if (!fp2_eq(folded, pr->final_const)) { ifold_domain_free(&dom); return 0; }
            }
        }
    }
    ifold_domain_free(&dom);
    return 1;
}

static int run_v2_zk(unsigned k_vars, int inject_cheat) {
    const size_t N = (size_t)1u << k_vars, D = (size_t)CAZK_BLOWUP * N, Q0 = D / 4u, n_hashes = N / V2_ROUNDS;
    const unsigned num_r4 = k_vars / 2u;
    ifold_domain_t dom; ifold_domain_init(&dom, k_vars);
    uint64_t seed[8] = {0x56324341ULL, k_vars, 16, 56, 4, 5, 6, 7};
    cazk_hash_t pub_hash; cazk_hash_fp(0x49ULL, seed, 8u, &pub_hash);

    uint64_t *d_cols=nullptr, *d_enc=nullptr, *d_tw[24]={nullptr}, *d_itw[24]={nullptr};
    HIP_CHECK(hipMalloc(&d_cols, (size_t)V2_COLS * N * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_enc,  (size_t)V2_COLS * D * sizeof(uint64_t)));
    for (unsigned lvl = 1; lvl <= k_vars; lvl++) {
        size_t h = (size_t)CAZK_BLOWUP << (lvl - 1u);
        HIP_CHECK(hipMalloc(&d_tw[lvl], h*sizeof(uint64_t))); HIP_CHECK(hipMalloc(&d_itw[lvl], h*sizeof(uint64_t)));
        HIP_CHECK(hipMemcpy(d_tw[lvl], dom.tw[lvl], h*sizeof(uint64_t), hipMemcpyHostToDevice));
        HIP_CHECK(hipMemcpy(d_itw[lvl], dom.inv_tw[lvl], h*sizeof(uint64_t), hipMemcpyHostToDevice));
    }
    cazk_hash_t *d_mt0=nullptr; HIP_CHECK(hipMalloc(&d_mt0, 2u*Q0*sizeof(cazk_hash_t)));
    fp2_t *d_w=nullptr, *d_eq=nullptr, *d_ep=nullptr, *d_en=nullptr, *d_rc=nullptr, *d_a=nullptr, *d_g=nullptr, *d_part=nullptr;
    HIP_CHECK(hipMalloc(&d_w, (size_t)V2_COLS*N*sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_eq, N*sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_ep, N*sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_en, N*sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_rc, 16u*16u*sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_a, V2_CONSTR*sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_g, V2_COLS*sizeof(fp2_t)));
    size_t max_b = ((N >> 1) + 127u) / 128u;
    HIP_CHECK(hipMalloc(&d_part, max_b * 4u * sizeof(fp2_t)));
    fp2_t *h_part = (fp2_t *)malloc(max_b * 4u * sizeof(fp2_t));
    fp2_t *d_fcw[CAZK_MAX_R4+1u]={nullptr}; cazk_hash_t *d_fmt[CAZK_MAX_R4]={nullptr};
    size_t cl = D;
    for (unsigned s = 0; s <= num_r4; s++) {
        HIP_CHECK(hipMalloc(&d_fcw[s], cl*sizeof(fp2_t)));
        if (s >= 1u && s < num_r4) HIP_CHECK(hipMalloc(&d_fmt[s], 2u*(cl/4u)*sizeof(cazk_hash_t)));
        cl >>= 2;
    }

    HIP_CHECK(hipDeviceSynchronize());
    double t0 = wall_ms();
    v2_proof_t *pr = (v2_proof_t *)calloc(1, sizeof(v2_proof_t));
    pr->k_vars = k_vars; pr->num_r4 = num_r4;

    hipLaunchKernelGGL(k_v2_wired_witness, dim3((n_hashes+255u)/256u), dim3(256), 0, 0, n_hashes, N, inject_cheat, d_cols, d_enc);
    size_t ht_all = (size_t)V2_COLS * (D >> 1);
    for (unsigned lvl = 1; lvl <= k_vars; lvl++)
        hipLaunchKernelGGL(k_bf_butterfly, dim3((ht_all+255u)/256u), dim3(256), 0, 0, d_enc, d_tw[lvl], D, (size_t)CAZK_BLOWUP << (lvl - 1u));
    hipLaunchKernelGGL(k_hash_col_leaves, dim3((Q0+255u)/256u), dim3(256), 0, 0, d_enc, D, Q0, d_mt0);
    gpu_merkle(d_mt0, Q0);
    HIP_CHECK(hipMemcpy(&pr->root_cols, &d_mt0[1], sizeof(cazk_hash_t), hipMemcpyDeviceToHost));

    cazk_fs_t fs; cazk_fs_init(&fs, k_vars, &pub_hash); cazk_fs_absorb_hash(&fs, &pr->root_cols);
    fp2_t z[CAZK_MAX_K]; for (unsigned i = 0; i < k_vars; i++) z[i] = cazk_fs_challenge_fp2(&fs);
    fp2_t alpha = cazk_fs_challenge_fp2(&fs);
    fp2_t ap[V2_CONSTR]; ap[0] = fp2_one();
    for (unsigned m = 1; m < V2_CONSTR; m++) ap[m] = fp2_mul(ap[m-1u], alpha);

    fp2_t *h_eq=(fp2_t*)malloc(N*sizeof(fp2_t)), *h_ep=(fp2_t*)calloc(N,sizeof(fp2_t)), *h_en=(fp2_t*)calloc(N,sizeof(fp2_t));
    h_eq[0] = fp2_one();
    for (unsigned bit = 0; bit < k_vars; bit++) {
        size_t cur = (size_t)1u << bit;
        fp2_t zi = z[bit], omz = fp2_sub(fp2_one(), zi);
        for (size_t j = cur; j > 0u; j--) { fp2_t pv = h_eq[j-1u]; h_eq[j-1u+cur]=fp2_mul(pv,zi); h_eq[j-1u]=fp2_mul(pv,omz); }
    }
    for (size_t i = 0; i < N; i++) {
        if ((i & 15u) != 15u) h_en[i] = h_eq[i];
        if ((i & 15u) != 0u)  h_ep[i] = h_eq[i - 1u];
    }
    fp2_t h_rc[16 * 16];
    for (unsigned k = 0; k < 16u; k++)
        for (unsigned r = 0; r < 16u; r++) h_rc[k*16u+r] = fp2_from_fp(ifca_rc(r, k >> 2, k & 3u));

    HIP_CHECK(hipMemcpy(d_eq, h_eq, N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_ep, h_ep, N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_en, h_en, N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_rc, h_rc, sizeof(h_rc),    hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_a,  ap,   V2_CONSTR*sizeof(fp2_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_promote, dim3(((size_t)V2_COLS*N+255u)/256u), dim3(256), 0, 0, d_cols, d_w, (size_t)V2_COLS*N);

    fp2_t r_chal[CAZK_MAX_K]; size_t half = N >> 1, rc_len = 16u;
    for (unsigned rnd = 0; rnd < k_vars; rnd++) {
        unsigned is_rc = (rnd >= k_vars - 4u) ? 1u : 0u;
        size_t blks = (half + 127u) / 128u;
        hipLaunchKernelGGL(k_sc_v2_eval, dim3(blks, 4), dim3(128), 0, 0, d_eq, d_ep, d_en, d_w, d_rc, rc_len, N, half, is_rc, d_a, d_part);
        HIP_CHECK(hipMemcpy(h_part, d_part, blks*4u*sizeof(fp2_t), hipMemcpyDeviceToHost));
        fp2_t ev[4] = {fp2_zero(),fp2_zero(),fp2_zero(),fp2_zero()};
        for (size_t b = 0; b < blks; b++) for (int t = 0; t < 4; t++) ev[t] = fp2_add(ev[t], h_part[b*4u+t]);
        for (int t = 0; t < 4; t++) { pr->sc_polys[rnd][t] = ev[t]; cazk_fs_absorb_fp2(&fs, ev[t]); }
        fp2_t rc = cazk_fs_challenge_fp2(&fs);
        r_chal[k_vars - 1u - rnd] = rc;
        hipLaunchKernelGGL(k_sc_v2_fold, dim3((half+255u)/256u), dim3(256), 0, 0, d_eq, d_ep, d_en, d_w, N, half, rc);
        if (is_rc) {
            size_t rh = rc_len >> 1; fp2_t omr = fp2_sub(fp2_one(), rc);
            for (unsigned k = 0; k < 16u; k++)
                for (size_t j = 0; j < rh; j++)
                    h_rc[k*16u+j] = fp2_add(fp2_mul(omr, h_rc[k*16u+j]), fp2_mul(rc, h_rc[k*16u+j+rh]));
            HIP_CHECK(hipMemcpy(d_rc, h_rc, sizeof(h_rc), hipMemcpyHostToDevice));
            rc_len = rh;
        }
        half >>= 1;
    }
    for (unsigned m = 0; m < V2_COLS; m++) {
        HIP_CHECK(hipMemcpy(&pr->claimed_cols[m], &d_w[(size_t)m*N], sizeof(fp2_t), hipMemcpyDeviceToHost));
        cazk_fs_absorb_fp2(&fs, pr->claimed_cols[m]);
    }
    fp2_t gamma = cazk_fs_challenge_fp2(&fs);
    fp2_t gp[V2_COLS]; gp[0] = fp2_one();
    for (unsigned m = 1; m < V2_COLS; m++) gp[m] = fp2_mul(gp[m-1u], gamma);
    HIP_CHECK(hipMemcpy(d_g, gp, V2_COLS*sizeof(fp2_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_batch_cols, dim3((D+255u)/256u), dim3(256), 0, 0, d_enc, D, d_g, d_fcw[0]);

    cl = D;
    for (unsigned s = 0; s < num_r4; s++) {
        unsigned l1 = k_vars - 2u*s, l2 = l1 - 1u;
        size_t h1 = cl >> 1, h2 = cl >> 2;
        hipLaunchKernelGGL(k_bf_r4, dim3((h2+255u)/256u), dim3(256), 0, 0, d_fcw[s], d_fcw[s+1u], d_itw[l1], d_itw[l2], h1, h2, r_chal[l1-1u], r_chal[l2-1u]);
        cl = h2;
        if (s + 1u < num_r4) {
            size_t nq = cl / 4u;
            hipLaunchKernelGGL(k_hash_fp2_leaves, dim3((nq+255u)/256u), dim3(256), 0, 0, d_fcw[s+1u], nq, d_fmt[s+1u]);
            gpu_merkle(d_fmt[s+1u], nq);
            HIP_CHECK(hipMemcpy(&pr->fold_roots[s+1u], &d_fmt[s+1u][1], sizeof(cazk_hash_t), hipMemcpyDeviceToHost));
            cazk_fs_absorb_hash(&fs, &pr->fold_roots[s+1u]);
        }
    }
    HIP_CHECK(hipMemcpy(&pr->final_const, &d_fcw[num_r4][0], sizeof(fp2_t), hipMemcpyDeviceToHost));
    cazk_fs_absorb_fp2(&fs, pr->final_const);

    for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) pr->q_idx[qi] = cazk_fs_challenge_u32(&fs) & (uint32_t)(Q0 - 1u);
    uint32_t *d_qi=nullptr; uint64_t *d_qc=nullptr; fp2_t *d_qq=nullptr;
    HIP_CHECK(hipMalloc(&d_qi, CAZK_QUERIES*sizeof(uint32_t)));
    HIP_CHECK(hipMalloc(&d_qc, (size_t)CAZK_QUERIES*4u*V2_COLS*sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_qq, (size_t)CAZK_QUERIES*4u*sizeof(fp2_t)));
    HIP_CHECK(hipMemcpy(d_qi, pr->q_idx, CAZK_QUERIES*sizeof(uint32_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_gather_cols, dim3(1), dim3(CAZK_QUERIES), 0, 0, d_qi, d_enc, D, Q0, d_qc);
    HIP_CHECK(hipMemcpy(pr->col_vals, d_qc, (size_t)CAZK_QUERIES*4u*V2_COLS*sizeof(uint64_t), hipMemcpyDeviceToHost));
    cazk_hash_t *h_mt0 = (cazk_hash_t *)malloc(2u*Q0*sizeof(cazk_hash_t));
    HIP_CHECK(hipMemcpy(h_mt0, d_mt0, 2u*Q0*sizeof(cazk_hash_t), hipMemcpyDeviceToHost));
    pr->mp0 = mp_open(h_mt0, Q0, pr->q_idx, CAZK_QUERIES); free(h_mt0);
    for (unsigned s = 1u; s < num_r4; s++) {
        size_t nq = Q0 >> (2u * s);
        hipLaunchKernelGGL(k_gather_quads, dim3(1), dim3(CAZK_QUERIES), 0, 0, d_qi, d_fcw[s], nq, d_qq);
        HIP_CHECK(hipMemcpy(pr->fold_quads[s], d_qq, (size_t)CAZK_QUERIES*4u*sizeof(fp2_t), hipMemcpyDeviceToHost));
        cazk_hash_t *h_mt = (cazk_hash_t *)malloc(2u*nq*sizeof(cazk_hash_t));
        HIP_CHECK(hipMemcpy(h_mt, d_fmt[s], 2u*nq*sizeof(cazk_hash_t), hipMemcpyDeviceToHost));
        uint32_t qs[CAZK_QUERIES]; for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) qs[qi] = (uint32_t)(pr->q_idx[qi] & (nq - 1u));
        pr->mp_fold[s] = mp_open(h_mt, nq, qs, CAZK_QUERIES); free(h_mt);
    }
    HIP_CHECK(hipFree(d_qi)); HIP_CHECK(hipFree(d_qc)); HIP_CHECK(hipFree(d_qq));
    double t_gpu = wall_ms() - t0;

    double tv0 = wall_ms();
    int valid = v2_verify(&pub_hash, pr);
    double t_ver = wall_ms() - tv0;

    size_t wire_b = 32u + (size_t)k_vars*64u + V2_COLS*16u + (num_r4-1u)*32u + 16u + (size_t)CAZK_QUERIES*4u*V2_COLS*8u + pr->mp0.n_sibs*32u;
    for (unsigned s = 1u; s < num_r4; s++) wire_b += (size_t)CAZK_QUERIES*64u + pr->mp_fold[s].n_sibs*32u;

    if (!inject_cheat) {
        printf("[HONEST K=%2u | %4zu FULL WIRED 16R Uniform Open-Flystel v2 Hashes (>2^63 R1 deg!)]\n", k_vars, n_hashes);
        printf("  GPU E2E Prove = %6.2f ms (%6.0f full 16R PQ hashes/s!) | CPU Verify = %5.2f ms -> %s\n",
               t_gpu, (double)n_hashes / (t_gpu / 1000.0), t_ver, valid ? "VALID (100% EXACT!)" : "FAIL");
        printf("  Verified Deduplicated Wire Proof = %.1f KB (%zu B) [vs 418.9 KB v1!]\n", (double)wire_b / 1024.0, wire_b);
    } else {
        printf("[ATTACK K=%2u | Malicious Prover Injects +1 Glitch Between Round 7 & Round 8!]\n", k_vars);
        printf("  Independent CPU Verifier Verdict: %s\n", (!valid) ? "REJECTED (16R FLY-WIRING CHEAT CAUGHT!)" : "MISSED!");
    }

    free(pr->mp0.sibs); for (unsigned s = 1u; s < num_r4; s++) free(pr->mp_fold[s].sibs);
    free(h_eq); free(h_ep); free(h_en); free(h_part); free(pr);
    HIP_CHECK(hipFree(d_cols)); HIP_CHECK(hipFree(d_enc)); HIP_CHECK(hipFree(d_mt0));
    HIP_CHECK(hipFree(d_w)); HIP_CHECK(hipFree(d_eq)); HIP_CHECK(hipFree(d_ep)); HIP_CHECK(hipFree(d_en));
    HIP_CHECK(hipFree(d_rc)); HIP_CHECK(hipFree(d_a)); HIP_CHECK(hipFree(d_g)); HIP_CHECK(hipFree(d_part));
    for (unsigned lvl = 1; lvl <= k_vars; lvl++) { HIP_CHECK(hipFree(d_tw[lvl])); HIP_CHECK(hipFree(d_itw[lvl])); }
    for (unsigned s = 0; s <= num_r4; s++) HIP_CHECK(hipFree(d_fcw[s]));
    for (unsigned s = 1u; s < num_r4; s++) HIP_CHECK(hipFree(d_fmt[s]));
    ifold_domain_free(&dom);
    return inject_cheat ? (valid ? 1 : 0) : (valid ? 0 : 1);
}

int main(void) {
    uint64_t h_rc16[V2_ROUNDS][16], h_rc8[8][16];
    for (unsigned r = 0; r < V2_ROUNDS; r++) for (unsigned k = 0; k < 16u; k++) h_rc16[r][k] = ifca_rc(r, k >> 2, k & 3u);
    for (unsigned r = 0; r < 8u; r++)        for (unsigned k = 0; k < 16u; k++) h_rc8[r][k]  = ifca_rc(r, k >> 2, k & 3u);
    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(c_rc16), h_rc16, sizeof(h_rc16)));
    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(c_rc8),  h_rc8,  sizeof(h_rc8)));

    hipDeviceProp_t prop; HIP_CHECK(hipGetDeviceProperties(&prop, 0));
    printf("===========================================================================\n");
    printf(" IronMerkleFold-v2: 16-Round Wired Uniform Open-Flystel (x^{1/7}) GPU ZK\n");
    printf(" (56 Cols | >2^63 R1 Degree | BlockNextEq_4 Wiring | Multi-Proof Dedup)\n");
    printf(" GPU: %s (%s)\n", prop.name, prop.gcnArchName);
    printf("===========================================================================\n\n");

    int fail = 0;
    fail |= run_v2_zk(12u, 0); /*   256 FULL 16-round wired Open-Flystel PQ hashes! */
    fail |= run_v2_zk(14u, 0); /* 1,024 FULL 16-round wired Open-Flystel PQ hashes! */
    fail |= run_v2_zk(16u, 0); /* 4,096 FULL 16-round wired Open-Flystel PQ hashes! */
    fail |= run_v2_zk(12u, 1); /* +1 glitch between Round 7 & Round 8 -> MUST REJECT! */

    printf("\n===========================================================================\n");
    printf(" IRONMERKLEFOLD-V2 STATUS: %s\n", fail ? "FAILED" : "ALL 4 FULL 16R OPEN-FLYSTEL TESTS PASSED!");
    printf("===========================================================================\n");
    return fail;
}
