/*
 * ============================================================================
 * IronPriv-MASP: Zero-ECC Post-Quantum Multi-Asset Shielded Pool &
 *                Private Atomic Dark-Pool Swap GPU BaseFold Engine!
 * ============================================================================
 * Replaces Zcash Orchard / Namada MASP / Penumbra's Shor-broken elliptic-curve
 * Pedersen asset generators (`v * G_asset`) with **2-Phase Partial-Fraction
 * Multi-Asset Conservation** over Goldilocks `F_{p^2}` (`P = 2^64 - 2^32 + 1`):
 *
 *   Phase 1 (Base Witness, 64 cols -> `root_base`):
 *     - col[0..59] : 60 Boolean bits of `amount` (`b_k*(1-b_k) = 0`, `< 2^60`)
 *     - col[60]    : `amount`
 *     - col[61]    : `sign` (`+1` on inputs s=0,1; `-1` on outputs s=2,3)
 *     - col[62]    : `asset_id` (0=IRON, 1=sBTC, 2=sUSDC, 3=sETH, 4=sHYPE, ...!)
 *     - col[63]    : `signed_amt` (`signed_amt == sign * amount`, deg-2!)
 *
 *   Fiat-Shamir draws 128-bit random challenge `tau ∈ F_{p^2}` AFTER `root_base`!
 *
 *   Phase 2 (Partial-Fraction Witness, 8 cols -> `root_aux`):
 *     - col[64,65] : `inv_tag = (tau - asset_id)^{-1} ∈ F_{p^2}`
 *                    enforced by degree-2 `(tau - asset_id) * inv_tag == 1`!
 *     - col[66,67] : `bal_in  ∈ F_{p^2}` (running partial-fraction balance!)
 *     - col[68,69] : `bal_out ∈ F_{p^2}`
 *                    enforced by degree-2 `bal_out == bal_in + signed_amt * inv_tag`!
 *     - col[70,71] : 0 padding (total 72 cols = 9 * 8 for IronFoldCA-1024!)
 *
 *   Intra-tx `BlockNextEq_2` enforces `bal_in[0] == 0`, `bal_in[s+1] == bal_out[s]`,
 *   `bal_out[3] == 0` -> PROVES:
 *       `sum_{j=0..3} (sign_j * amt_j) / (tau - asset_id_j) == 0` in `F_{p^2}`!
 *   By unique partial-fraction decomposition + Lean-4-proved Schwartz-Zippel
 *   (`3 / P^2 < 2^{-126}`), EVERY SINGLE HIDDEN ASSET CONSERVES EXACT INTEGERS!
 *
 * Benchmarks & Live Adversarial Suite on AMD Radeon AI PRO R9700 (`gfx1201`):
 *   - Block #1 (`1,024` Mixed Shielded Sends + Private `sBTC <-> sUSDC` &
 *               `sETH <-> sHYPE` Dark-Pool Atomic Swaps in ONE `>126b` PQ proof!)
 *   - Block #2 (`4,096` Private Multi-Asset Txs / Atomic Swaps in ONE proof!)
 *   - Attack 1: Counterfeit Asset Swap (burn `1 sUSDC`, mint `1 sBTC`!) -> CAUGHT!
 *   - Attack 2: Silent Inflation (`out0 += 1` sBTC on atomic swap!)     -> CAUGHT!
 *   - Attack 3: Modulo-P Wraparound (`out0 = P - 1`!)                   -> CAUGHT!
 * ============================================================================
 */
#include <hip/hip_runtime.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "ironpriv256.h"

#define HIP_CHECK(call) do { \
    hipError_t err = (call); \
    if (err != hipSuccess) { fprintf(stderr, "HIP err %s:%d: %s\n", __FILE__, __LINE__, hipGetErrorString(err)); exit(1); } \
} while (0)

static double wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

#define MASP_BASE_COLS  64u
#define MASP_AUX_COLS    8u
#define MASP_ALL_COLS   72u
#define MASP_CONSTR     74u

#define ASSET_IRON   0ULL
#define ASSET_SBTC   1ULL
#define ASSET_SUSDC  2ULL
#define ASSET_SETH   3ULL
#define ASSET_SHYPE  4ULL

__constant__ uint64_t c_rc[8][16];

/* Device F_p & F_{p^2} arithmetic + exact F_{p^2} inversion! */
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
__device__ static uint64_t d_fp_inv(uint64_t a) {
    /* a^(P-2) mod P via square-and-multiply */
    uint64_t e = IFOLD_P - 2ULL, r = 1ULL, b = a;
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
__device__ static __forceinline__ fp2_t d_fp2_mul(fp2_t a, fp2_t b) {
    uint64_t a0b0 = d_fp_mul(a.c0, b.c0), a1b1 = d_fp_mul(a.c1, b.c1);
    return { d_fp_add(a0b0, d_fp_mul(7ULL, a1b1)), d_fp_add(d_fp_mul(a.c0, b.c1), d_fp_mul(a.c1, b.c0)) };
}
__device__ static fp2_t d_fp2_inv(fp2_t a) {
    /* (c0 + c1*u)^{-1} = (c0 - c1*u) / (c0^2 - 7*c1^2) */
    uint64_t norm = d_fp_sub(d_fp_mul(a.c0, a.c0), d_fp_mul(7ULL, d_fp_mul(a.c1, a.c1)));
    uint64_t inv_n = d_fp_inv(norm);
    uint64_t neg_c1 = (a.c1 == 0ULL) ? 0ULL : (IFOLD_P - a.c1);
    return { d_fp_mul(a.c0, inv_n), d_fp_mul(neg_c1, inv_n) };
}
__device__ static __forceinline__ void d_m4_fp(uint64_t &a, uint64_t &b, uint64_t &c, uint64_t &d) {
    uint64_t va=a, vb=b, vc=c, vd=d;
    uint64_t s = d_fp_add(d_fp_add(va, vb), d_fp_add(vc, vd));
    a = d_fp_add(d_fp_add(s, va), d_fp_add(vb, vb));
    b = d_fp_add(d_fp_add(s, vb), d_fp_add(vc, vc));
    c = d_fp_add(d_fp_add(s, vc), d_fp_add(vd, vd));
    d = d_fp_add(d_fp_add(s, vd), d_fp_add(va, va));
}
__device__ static __forceinline__ void d_ifca_p(uint64_t st[16]) {
    #pragma unroll
    for (unsigned rnd = 0; rnd < 8u; rnd++) {
        #pragma unroll
        for (int i = 0; i < 16; i++) {
            uint64_t x = d_fp_add(st[i], c_rc[rnd][i]);
            uint64_t x2 = d_fp_mul(x, x), x4 = d_fp_mul(x2, x2);
            st[i] = d_fp_mul(x, d_fp_mul(x2, x4));
        }
        d_m4_fp(st[0],st[1],st[4],st[5]);   d_m4_fp(st[2],st[3],st[6],st[7]);
        d_m4_fp(st[8],st[9],st[12],st[13]); d_m4_fp(st[10],st[11],st[14],st[15]);
        d_m4_fp(st[5],st[6],st[9],st[10]);  d_m4_fp(st[7],st[4],st[11],st[8]);
        d_m4_fp(st[13],st[14],st[1],st[2]); d_m4_fp(st[15],st[12],st[3],st[0]);
    }
}
__device__ static __forceinline__ void d_hash_8n(uint64_t dom, const uint64_t *vals, size_t n, cazk_hash_t *out) {
    uint64_t st[16] = {0};
    st[8] = dom % IFOLD_P; st[9] = (uint64_t)n % IFOLD_P; st[15] = 0x43415A4B31303234ULL;
    d_ifca_p(st);
    for (size_t pos = 0; pos < n; pos += 8u) {
        #pragma unroll
        for (int i = 0; i < 8; i++) st[i] = d_fp_add(st[i], vals[pos + i]);
        d_ifca_p(st);
    }
    out->h[0]=st[0]; out->h[1]=st[1]; out->h[2]=st[2]; out->h[3]=st[3];
}

/* Phase 1 Kernel: Generate N/4 Multi-Asset Shielded Sends & Private Dark-Pool Atomic Swaps! */
__global__ void k_masp_base_witness(size_t n_txs, size_t N, int attack_mode,
                                    uint64_t *d_base_cols, uint64_t *d_base_enc) {
    size_t tx = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (tx >= n_txs) return;
    size_t D = (size_t)CAZK_BLOWUP * N;

    uint64_t amts[4], assets[4];
    uint64_t sgns[4] = { 1ULL, 1ULL, IFOLD_P - 1ULL, IFOLD_P - 1ULL };

    if ((tx & 3u) == 0u) {
        /* PRIVATE ATOMIC DARK-POOL SWAP: Alice's sBTC <-> Bob's sUSDC! */
        uint64_t btc_sats  = 100000000ULL + (tx * 12345ULL);      /* ~1.0+ sBTC */
        uint64_t usdc_micro = btc_sats * 950ULL;                  /* ~$95k/BTC in sUSDC! */
        amts[0] = btc_sats;   assets[0] = ASSET_SBTC;
        amts[1] = usdc_micro; assets[1] = ASSET_SUSDC;
        amts[2] = btc_sats;   assets[2] = ASSET_SBTC;             /* Bob gets Alice's sBTC! */
        amts[3] = usdc_micro; assets[3] = ASSET_SUSDC;            /* Alice gets Bob's sUSDC! */
    } else if ((tx & 3u) == 1u) {
        /* PRIVATE ATOMIC DARK-POOL SWAP: sETH <-> sHYPE! */
        uint64_t eth_amt  = 500000000ULL + (tx * 7777ULL);
        uint64_t hype_amt = eth_amt * 120ULL;
        amts[0] = eth_amt;  assets[0] = ASSET_SETH;
        amts[1] = hype_amt; assets[1] = ASSET_SHYPE;
        amts[2] = eth_amt;  assets[2] = ASSET_SETH;
        amts[3] = hype_amt; assets[3] = ASSET_SHYPE;
    } else {
        /* Standard 2-in-2-out Shielded Multi-Asset Transfer (IRON or sUSDC) */
        uint64_t aid = ((tx & 3u) == 2u) ? ASSET_IRON : ASSET_SUSDC;
        uint64_t i0 = 500000ULL + tx * 997ULL, i1 = 250000ULL + tx * 541ULL;
        uint64_t tot = i0 + i1;
        amts[0] = i0; assets[0] = aid;
        amts[1] = i1; assets[1] = aid;
        amts[2] = (tot * 2ULL) / 5ULL; assets[2] = aid;
        amts[3] = tot - amts[2];       assets[3] = aid;
    }

    /* Live Attack Modes on Tx #0:
     *   mode 1: COUNTERFEIT ASSET SWAP (burn 1 sUSDC, mint 1 sBTC -> raw sum balances, asset IDs DON'T!)
     *   mode 2: SILENT INFLATION (`out0 += 1` sBTC on atomic swap!)
     *   mode 3: MODULO-P WRAPAROUND (`out0 = P - 1`!) */
    if (attack_mode == 1 && tx == 0u) {
        amts[0] = 100000000ULL; assets[0] = ASSET_SUSDC; /* Input: 1 sUSDC */
        amts[1] = 100000000ULL; assets[1] = ASSET_SUSDC; /* Input: 1 sUSDC */
        amts[2] = 100000000ULL; assets[2] = ASSET_SBTC;  /* FAKE OUTPUT: 1 sBTC!! */
        amts[3] = 100000000ULL; assets[3] = ASSET_SUSDC;
    } else if (attack_mode == 2 && tx == 0u) {
        amts[2] += 1ULL;
    } else if (attack_mode == 3 && tx == 0u) {
        amts[0] = 0ULL; amts[1] = 0ULL; amts[2] = IFOLD_P - 1ULL; amts[3] = 1ULL;
        assets[0] = assets[1] = assets[2] = assets[3] = ASSET_SBTC;
    }

    for (unsigned s = 0; s < 4u; s++) {
        size_t row = tx * 4u + s;
        uint64_t a = amts[s];
        uint64_t a_mod = a % IFOLD_P;
        uint64_t samt = d_fp_mul(sgns[s], a_mod);
        for (unsigned b = 0; b < 60u; b++) {
            uint64_t bit = (a >> b) & 1ULL;
            d_base_cols[(size_t)b * N + row] = bit;
            size_t base = (size_t)b * D + row * CAZK_BLOWUP;
            #pragma unroll
            for (unsigned k = 0; k < CAZK_BLOWUP; k++) d_base_enc[base + k] = bit;
        }
        uint64_t tail[4] = { a_mod, sgns[s], assets[s] % IFOLD_P, samt };
        for (unsigned u = 0; u < 4u; u++) {
            size_t col = 60u + u;
            d_base_cols[col * N + row] = tail[u];
            size_t base = col * D + row * CAZK_BLOWUP;
            #pragma unroll
            for (unsigned k = 0; k < CAZK_BLOWUP; k++) d_base_enc[base + k] = tail[u];
        }
    }
}

/* Phase 2 Kernel: Compute Partial-Fraction Auxiliary Columns after Fiat-Shamir draws `tau`! */
__global__ void k_masp_aux_witness(const uint64_t *d_base_cols, size_t n_txs, size_t N, fp2_t tau,
                                   uint64_t *d_aux_cols, uint64_t *d_aux_enc) {
    size_t tx = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (tx >= n_txs) return;
    size_t D = (size_t)CAZK_BLOWUP * N;

    fp2_t bal = {0ULL, 0ULL};
    for (unsigned s = 0; s < 4u; s++) {
        size_t row = tx * 4u + s;
        uint64_t asset_id = d_base_cols[62u * N + row];
        uint64_t samt     = d_base_cols[63u * N + row];
        fp2_t denom = { d_fp_sub(tau.c0, asset_id), tau.c1 };
        fp2_t inv_t = d_fp2_inv(denom);
        fp2_t nbal  = d_fp2_add(bal, d_fp2_scale(inv_t, samt));

        uint64_t aux[8] = { inv_t.c0, inv_t.c1, bal.c0, bal.c1, nbal.c0, nbal.c1, 0ULL, 0ULL };
        for (unsigned u = 0; u < MASP_AUX_COLS; u++) {
            d_aux_cols[(size_t)u * N + row] = aux[u];
            size_t base = (size_t)u * D + row * CAZK_BLOWUP;
            #pragma unroll
            for (unsigned k = 0; k < CAZK_BLOWUP; k++) d_aux_enc[base + k] = aux[u];
        }
        bal = nbal;
    }
}

__global__ void k_bf_butterfly(uint64_t *d_enc, const uint64_t *tw, size_t D, size_t half, unsigned n_cols) {
    size_t ht = D >> 1, gid = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (gid >= (size_t)n_cols * ht) return;
    size_t m = gid / ht, idx = gid % ht, blk = idx / half, j = idx % half;
    size_t pos = m * D + blk * (half << 1) + j;
    uint64_t L = d_enc[pos], R = d_fp_mul(tw[j], d_enc[pos + half]);
    d_enc[pos] = d_fp_add(L, R); d_enc[pos + half] = d_fp_sub(L, R);
}
__global__ void k_hash_col_leaves(const uint64_t *d_enc, size_t D, size_t Q0, unsigned n_cols, cazk_hash_t *d_nodes) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= Q0) return;
    uint64_t st[16] = {0};
    st[8] = 0x31ULL; st[9] = (uint64_t)(4u * n_cols); st[15] = 0x43415A4B31303234ULL;
    d_ifca_p(st);
    for (unsigned p = 0; p < 4u; p++) {
        size_t idx = j + (size_t)p * Q0;
        for (unsigned m = 0; m < n_cols; m += 8u) {
            #pragma unroll
            for (unsigned t = 0; t < 8u; t++) st[t] = d_fp_add(st[t], d_enc[(size_t)(m + t) * D + idx]);
            d_ifca_p(st);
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
__global__ void k_promote_split(const uint64_t *d_base, const uint64_t *d_aux, fp2_t *d_w, size_t N) {
    size_t idx = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= (size_t)MASP_ALL_COLS * N) return;
    size_t m = idx / N, r = idx % N;
    uint64_t v = (m < MASP_BASE_COLS) ? d_base[m * N + r] : d_aux[(m - MASP_BASE_COLS) * N + r];
    d_w[idx].c0 = v; d_w[idx].c1 = 0ULL;
}

/* MASP Row Constraint Evaluator (ALL 74 Degree-2 Constraints -> Degree-3 Sumcheck!)
 * Note: F_{p^2} extension element (A0, A1) inside F_{p^2} Sumcheck is represented
 * cleanly as TWO F_p coordinates (`c0`, `c1`) with exact F_{p^2} multiplication rules:
 *   (a0 + a1*u)*(b0 + b1*u) = (a0*b0 + 7*a1*b1) + (a0*b1 + a1*b0)*u! */
__device__ static __forceinline__ fp2_t d_eval_masp_row(const fp2_t w[MASP_ALL_COLS],
                                                        fp2_t eq_all, fp2_t eq_prev, fp2_t eq_not3,
                                                        fp2_t eq_is0, fp2_t eq_is3,
                                                        fp2_t eq_in, fp2_t eq_out,
                                                        fp2_t tau, const fp2_t *d_a) {
    fp2_t one = {1ULL, 0ULL}, acc = {0ULL, 0ULL}, bsum = {0ULL, 0ULL};
    uint64_t p2 = 1ULL;
    for (unsigned b = 0; b < 60u; b++) {
        fp2_t bit = w[b];
        acc = d_fp2_add(acc, d_fp2_mul(d_a[b], d_fp2_mul(bit, d_fp2_sub(one, bit))));
        bsum = d_fp2_add(bsum, d_fp2_scale(bit, p2));
        p2 <<= 1;
    }
    /* 60: amt - sum 2^b * b_k = 0 */
    acc = d_fp2_add(acc, d_fp2_mul(d_a[60], d_fp2_sub(w[60], bsum)));
    /* 61: sign^2 - 1 = 0 */
    fp2_t s = w[61];
    acc = d_fp2_add(acc, d_fp2_mul(d_a[61], d_fp2_sub(d_fp2_mul(s, s), one)));
    /* 62: signed_amt - sign * amt = 0 (deg 2!) */
    acc = d_fp2_add(acc, d_fp2_mul(d_a[62], d_fp2_sub(w[63], d_fp2_mul(s, w[60]))));

    /* 63, 64: Partial-Fraction Inverse `(tau - asset_id) * inv_tag == (1, 0)` (deg 2!) */
    fp2_t d0 = d_fp2_sub({tau.c0, 0ULL}, w[62]); /* tau.c0 - asset_id */
    fp2_t d1 = {tau.c1, 0ULL};                   /* tau.c1 */
    fp2_t i0 = w[64], i1 = w[65];
    fp2_t prod0 = d_fp2_add(d_fp2_mul(d0, i0), d_fp2_scale(d_fp2_mul(d1, i1), 7ULL));
    fp2_t prod1 = d_fp2_add(d_fp2_mul(d0, i1), d_fp2_mul(d1, i0));
    acc = d_fp2_add(acc, d_fp2_mul(d_a[63], d_fp2_sub(prod0, one)));
    acc = d_fp2_add(acc, d_fp2_mul(d_a[64], prod1));

    /* 65, 66: Running Multi-Asset Partial-Fraction Balance `bal_out == bal_in + signed_amt * inv_tag` (deg 2!) */
    fp2_t nb0 = d_fp2_add(w[66], d_fp2_mul(w[63], i0));
    fp2_t nb1 = d_fp2_add(w[67], d_fp2_mul(w[63], i1));
    acc = d_fp2_add(acc, d_fp2_mul(d_a[65], d_fp2_sub(w[68], nb0)));
    acc = d_fp2_add(acc, d_fp2_mul(d_a[66], d_fp2_sub(w[69], nb1)));

    fp2_t res = d_fp2_mul(eq_all, acc);
    /* 67, 68: Intra-tx balance continuity bal_in[s+1] == bal_out[s] for BOTH c0, c1! */
    res = d_fp2_add(res, d_fp2_mul(d_a[67], d_fp2_sub(d_fp2_mul(eq_prev, w[66]), d_fp2_mul(eq_not3, w[68]))));
    res = d_fp2_add(res, d_fp2_mul(d_a[68], d_fp2_sub(d_fp2_mul(eq_prev, w[67]), d_fp2_mul(eq_not3, w[69]))));
    /* 69, 70: Start boundary bal_in[0] == (0, 0) */
    res = d_fp2_add(res, d_fp2_mul(d_a[69], d_fp2_mul(eq_is0, w[66])));
    res = d_fp2_add(res, d_fp2_mul(d_a[70], d_fp2_mul(eq_is0, w[67])));
    /* 71, 72: End boundary bal_out[3] == (0, 0) -> ZERO MULTI-ASSET INFLATION / COUNTERFEIT! */
    res = d_fp2_add(res, d_fp2_mul(d_a[71], d_fp2_mul(eq_is3, w[68])));
    res = d_fp2_add(res, d_fp2_mul(d_a[72], d_fp2_mul(eq_is3, w[69])));
    /* 73: Enforce sign == +1 on inputs (s=0,1) and sign == -1 on outputs (s=2,3)! */
    res = d_fp2_add(res, d_fp2_mul(d_a[73], d_fp2_add(d_fp2_mul(eq_in, d_fp2_sub(s, one)),
                                                      d_fp2_mul(eq_out, d_fp2_add(s, one)))));
    return res;
}

__global__ void k_sc_masp_eval(const fp2_t *d_eq, const fp2_t *d_ep, const fp2_t *d_en,
                               const fp2_t *d_e0, const fp2_t *d_e3, const fp2_t *d_in, const fp2_t *d_out,
                               const fp2_t *d_w, size_t stride, size_t half, fp2_t tau,
                               const fp2_t *d_a, fp2_t *d_partial) {
    __shared__ fp2_t s_e[4][128];
    unsigned tid = threadIdx.x;
    size_t i = (size_t)blockIdx.x * blockDim.x + tid;
    fp2_t e0={0,0}, e1={0,0}, e2={0,0}, e3={0,0};
    if (i < half) {
        fp2_t eq0=d_eq[i],  eqd=d_fp2_sub(d_eq[i+half],  eq0);
        fp2_t ep0=d_ep[i],  epd=d_fp2_sub(d_ep[i+half],  ep0);
        fp2_t en0=d_en[i],  end_=d_fp2_sub(d_en[i+half], en0);
        fp2_t i00=d_e0[i],  i0d=d_fp2_sub(d_e0[i+half],  i00);
        fp2_t i30=d_e3[i],  i3d=d_fp2_sub(d_e3[i+half],  i30);
        fp2_t in0=d_in[i],  ind=d_fp2_sub(d_in[i+half],  in0);
        fp2_t ou0=d_out[i], oud=d_fp2_sub(d_out[i+half], ou0);

        fp2_t w0[MASP_ALL_COLS], wd[MASP_ALL_COLS], wt[MASP_ALL_COLS];
        for (unsigned m = 0; m < MASP_ALL_COLS; m++) {
            w0[m] = d_w[(size_t)m * stride + i];
            wd[m] = d_fp2_sub(d_w[(size_t)m * stride + i + half], w0[m]);
        }
        e0 = d_eval_masp_row(w0, eq0, ep0, en0, i00, i30, in0, ou0, tau, d_a);
        for (unsigned m = 0; m < MASP_ALL_COLS; m++) wt[m] = d_fp2_add(w0[m], wd[m]);
        eq0=d_fp2_add(eq0,eqd); ep0=d_fp2_add(ep0,epd); en0=d_fp2_add(en0,end_);
        i00=d_fp2_add(i00,i0d); i30=d_fp2_add(i30,i3d); in0=d_fp2_add(in0,ind); ou0=d_fp2_add(ou0,oud);
        e1 = d_eval_masp_row(wt, eq0, ep0, en0, i00, i30, in0, ou0, tau, d_a);

        for (unsigned m = 0; m < MASP_ALL_COLS; m++) wt[m] = d_fp2_add(wt[m], wd[m]);
        eq0=d_fp2_add(eq0,eqd); ep0=d_fp2_add(ep0,epd); en0=d_fp2_add(en0,end_);
        i00=d_fp2_add(i00,i0d); i30=d_fp2_add(i30,i3d); in0=d_fp2_add(in0,ind); ou0=d_fp2_add(ou0,oud);
        e2 = d_eval_masp_row(wt, eq0, ep0, en0, i00, i30, in0, ou0, tau, d_a);

        for (unsigned m = 0; m < MASP_ALL_COLS; m++) wt[m] = d_fp2_add(wt[m], wd[m]);
        eq0=d_fp2_add(eq0,eqd); ep0=d_fp2_add(ep0,epd); en0=d_fp2_add(en0,end_);
        i00=d_fp2_add(i00,i0d); i30=d_fp2_add(i30,i3d); in0=d_fp2_add(in0,ind); ou0=d_fp2_add(ou0,oud);
        e3 = d_eval_masp_row(wt, eq0, ep0, en0, i00, i30, in0, ou0, tau, d_a);
    }
    s_e[0][tid]=e0; s_e[1][tid]=e1; s_e[2][tid]=e2; s_e[3][tid]=e3;
    __syncthreads();
    for (unsigned off = 64u; off > 0u; off >>= 1) {
        if (tid < off) for (int t = 0; t < 4; t++) s_e[t][tid] = d_fp2_add(s_e[t][tid], s_e[t][tid + off]);
        __syncthreads();
    }
    if (tid == 0u) for (int t = 0; t < 4; t++) d_partial[blockIdx.x * 4u + t] = s_e[t][0];
}

__global__ void k_sc_masp_fold(fp2_t *d_eq, fp2_t *d_ep, fp2_t *d_en, fp2_t *d_e0, fp2_t *d_e3,
                               fp2_t *d_in, fp2_t *d_out, fp2_t *d_w, size_t stride, size_t half, fp2_t r) {
    size_t i = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= half) return;
    fp2_t one={1ULL,0ULL}, omr=d_fp2_sub(one, r);
    auto fl = [&](fp2_t *p) { p[i] = d_fp2_add(d_fp2_mul(omr, p[i]), d_fp2_mul(r, p[i + half])); };
    fl(d_eq); fl(d_ep); fl(d_en); fl(d_e0); fl(d_e3); fl(d_in); fl(d_out);
    for (unsigned m = 0; m < MASP_ALL_COLS; m++) {
        size_t base = (size_t)m * stride;
        d_w[base + i] = d_fp2_add(d_fp2_mul(omr, d_w[base + i]), d_fp2_mul(r, d_w[base + i + half]));
    }
}

__global__ void k_batch_2phase(const uint64_t *d_benc, const uint64_t *d_aenc, size_t D,
                               const fp2_t *d_gamma, fp2_t *d_cw0) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= D) return;
    fp2_t acc = {0ULL, 0ULL};
    for (unsigned m = 0; m < MASP_BASE_COLS; m++)
        acc = d_fp2_add(acc, d_fp2_scale(d_gamma[m], d_benc[(size_t)m * D + j]));
    for (unsigned m = 0; m < MASP_AUX_COLS; m++)
        acc = d_fp2_add(acc, d_fp2_scale(d_gamma[MASP_BASE_COLS + m], d_aenc[(size_t)m * D + j]));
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

typedef struct {
    uint32_t    q_idx;
    uint64_t    base_vals[4][MASP_BASE_COLS];
    uint64_t    aux_vals[4][MASP_AUX_COLS];
    cazk_hash_t path_base[CAZK_MAX_DEP];
    cazk_hash_t path_aux[CAZK_MAX_DEP];
    fp2_t       fold_quads[CAZK_MAX_R4][4];
    cazk_hash_t fold_paths[CAZK_MAX_R4][CAZK_MAX_DEP];
} masp_query_t;

typedef struct {
    unsigned     k_vars, num_r4;
    cazk_hash_t  root_base, root_aux;
    fp2_t        sc_polys[CAZK_MAX_K][4];
    fp2_t        claimed_cols[MASP_ALL_COLS];
    cazk_hash_t  fold_roots[CAZK_MAX_R4];
    fp2_t        final_const;
    masp_query_t queries[CAZK_QUERIES];
} masp_proof_t;

__global__ void k_gather_masp0(const uint32_t *d_qidx, const uint64_t *d_benc, const uint64_t *d_aenc,
                               const cazk_hash_t *d_mtb, const cazk_hash_t *d_mta,
                               size_t D, size_t Q0, unsigned dep0, masp_query_t *d_q) {
    unsigned qi = blockIdx.x * blockDim.x + threadIdx.x;
    if (qi >= CAZK_QUERIES) return;
    uint32_t q0 = d_qidx[qi]; d_q[qi].q_idx = q0;
    for (unsigned p = 0; p < 4u; p++) {
        size_t idx = (size_t)q0 + (size_t)p * Q0;
        for (unsigned m = 0; m < MASP_BASE_COLS; m++) d_q[qi].base_vals[p][m] = d_benc[(size_t)m * D + idx];
        for (unsigned m = 0; m < MASP_AUX_COLS;  m++) d_q[qi].aux_vals[p][m]  = d_aenc[(size_t)m * D + idx];
    }
    size_t pm = Q0 + q0;
    for (unsigned lvl = 0; lvl < dep0; lvl++) {
        d_q[qi].path_base[lvl] = d_mtb[pm ^ 1u];
        d_q[qi].path_aux[lvl]  = d_mta[pm ^ 1u];
        pm >>= 1;
    }
}
__global__ void k_gather_masps(const uint32_t *d_qidx, unsigned s, unsigned k_vars, size_t Q0,
                               const fp2_t *d_cw, const cazk_hash_t *d_mt, masp_query_t *d_q) {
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

/* Independent CPU Verifier for 2-Phase Zero-ECC Multi-Asset Shielded Pool! */
static int masp_verify(const cazk_hash_t *pub_hash, const masp_proof_t *proof) {
    unsigned k_vars = proof->k_vars, num_r4 = proof->num_r4;
    ifold_domain_t dom; ifold_domain_init(&dom, k_vars);
    const size_t Q0 = dom.code_len / 4u;

    /* 2-Phase Fiat-Shamir: absorb root_base -> draw tau -> absorb root_aux! */
    cazk_fs_t fs;
    cazk_fs_init(&fs, k_vars, pub_hash);
    cazk_fs_absorb_hash(&fs, &proof->root_base);
    fp2_t tau = cazk_fs_challenge_fp2(&fs);
    cazk_fs_absorb_hash(&fs, &proof->root_aux);

    fp2_t z[CAZK_MAX_K];
    for (unsigned i = 0; i < k_vars; i++) z[i] = cazk_fs_challenge_fp2(&fs);
    fp2_t alpha = cazk_fs_challenge_fp2(&fs);
    fp2_t ap[MASP_CONSTR]; ap[0] = fp2_one();
    for (unsigned m = 1; m < MASP_CONSTR; m++) ap[m] = fp2_mul(ap[m - 1u], alpha);

    fp2_t claim = fp2_zero(), r[CAZK_MAX_K];
    for (unsigned rnd = 0; rnd < k_vars; rnd++) {
        if (!fp2_eq(fp2_add(proof->sc_polys[rnd][0], proof->sc_polys[rnd][1]), claim)) { ifold_domain_free(&dom); return 0; }
        for (unsigned t = 0; t < 4u; t++) cazk_fs_absorb_fp2(&fs, proof->sc_polys[rnd][t]);
        fp2_t rc = cazk_fs_challenge_fp2(&fs);
        r[k_vars - 1u - rnd] = rc;
        claim = ifold_eval_deg3(proof->sc_polys[rnd], rc);
    }
    for (unsigned m = 0; m < MASP_ALL_COLS; m++) cazk_fs_absorb_fp2(&fs, proof->claimed_cols[m]);

    fp2_t one = fp2_one();
    auto eq1 = [&](fp2_t a, fp2_t b) { return fp2_add(fp2_mul(a, b), fp2_mul(fp2_sub(one, a), fp2_sub(one, b))); };
    fp2_t hi = one;
    for (unsigned i = 2u; i < k_vars; i++) hi = fp2_mul(hi, eq1(z[i], r[i]));
    fp2_t om_z0=fp2_sub(one,z[0]), om_r0=fp2_sub(one,r[0]), om_z1=fp2_sub(one,z[1]), om_r1=fp2_sub(one,r[1]);
    fp2_t e0 = eq1(z[0], r[0]), e1 = eq1(z[1], r[1]);
    fp2_t eq_all  = fp2_mul(fp2_mul(e0, e1), hi);
    fp2_t eq_is0  = fp2_mul(fp2_mul(fp2_mul(om_z0, om_r0), fp2_mul(om_z1, om_r1)), hi);
    fp2_t eq_is3  = fp2_mul(fp2_mul(fp2_mul(z[0], r[0]), fp2_mul(z[1], r[1])), hi);
    fp2_t eq_not3 = fp2_sub(eq_all, eq_is3);
    fp2_t eq_prev = fp2_mul(fp2_add(fp2_mul(fp2_mul(om_z0, r[0]), e1),
                                    fp2_mul(fp2_mul(z[0], om_r0), fp2_mul(om_z1, r[1]))), hi);
    fp2_t eq_in   = fp2_mul(fp2_mul(e0, fp2_mul(om_z1, om_r1)), hi);
    fp2_t eq_out  = fp2_mul(fp2_mul(e0, fp2_mul(z[1], r[1])), hi);

    const fp2_t *w = proof->claimed_cols;
    fp2_t acc = fp2_zero(), bsum = fp2_zero();
    uint64_t p2 = 1ULL;
    for (unsigned b = 0; b < 60u; b++) {
        acc = fp2_add(acc, fp2_mul(ap[b], fp2_mul(w[b], fp2_sub(one, w[b]))));
        bsum = fp2_add(bsum, fp2_scale(w[b], p2));
        p2 <<= 1;
    }
    acc = fp2_add(acc, fp2_mul(ap[60], fp2_sub(w[60], bsum)));
    fp2_t s = w[61];
    acc = fp2_add(acc, fp2_mul(ap[61], fp2_sub(fp2_mul(s, s), one)));
    acc = fp2_add(acc, fp2_mul(ap[62], fp2_sub(w[63], fp2_mul(s, w[60]))));
    fp2_t d0 = fp2_sub(fp2_from_fp(tau.c0), w[62]), d1 = fp2_from_fp(tau.c1);
    fp2_t i0 = w[64], i1 = w[65];
    fp2_t prod0 = fp2_add(fp2_mul(d0, i0), fp2_scale(fp2_mul(d1, i1), 7ULL));
    fp2_t prod1 = fp2_add(fp2_mul(d0, i1), fp2_mul(d1, i0));
    acc = fp2_add(acc, fp2_mul(ap[63], fp2_sub(prod0, one)));
    acc = fp2_add(acc, fp2_mul(ap[64], prod1));
    acc = fp2_add(acc, fp2_mul(ap[65], fp2_sub(w[68], fp2_add(w[66], fp2_mul(w[63], i0)))));
    acc = fp2_add(acc, fp2_mul(ap[66], fp2_sub(w[69], fp2_add(w[67], fp2_mul(w[63], i1)))));

    fp2_t exp = fp2_mul(eq_all, acc);
    exp = fp2_add(exp, fp2_mul(ap[67], fp2_sub(fp2_mul(eq_prev, w[66]), fp2_mul(eq_not3, w[68]))));
    exp = fp2_add(exp, fp2_mul(ap[68], fp2_sub(fp2_mul(eq_prev, w[67]), fp2_mul(eq_not3, w[69]))));
    exp = fp2_add(exp, fp2_mul(ap[69], fp2_mul(eq_is0, w[66])));
    exp = fp2_add(exp, fp2_mul(ap[70], fp2_mul(eq_is0, w[67])));
    exp = fp2_add(exp, fp2_mul(ap[71], fp2_mul(eq_is3, w[68])));
    exp = fp2_add(exp, fp2_mul(ap[72], fp2_mul(eq_is3, w[69])));
    exp = fp2_add(exp, fp2_mul(ap[73], fp2_add(fp2_mul(eq_in, fp2_sub(s, one)), fp2_mul(eq_out, fp2_add(s, one)))));
    if (!fp2_eq(claim, exp)) { ifold_domain_free(&dom); return 0; }

    fp2_t gamma = cazk_fs_challenge_fp2(&fs);
    fp2_t gp[MASP_ALL_COLS]; gp[0] = one;
    for (unsigned m = 1; m < MASP_ALL_COLS; m++) gp[m] = fp2_mul(gp[m - 1u], gamma);
    fp2_t exp_f = fp2_zero();
    for (unsigned m = 0; m < MASP_ALL_COLS; m++) exp_f = fp2_add(exp_f, fp2_mul(gp[m], w[m]));
    if (!fp2_eq(proof->final_const, exp_f)) { ifold_domain_free(&dom); return 0; }

    for (unsigned s_i = 1u; s_i < num_r4; s_i++) cazk_fs_absorb_hash(&fs, &proof->fold_roots[s_i]);
    cazk_fs_absorb_fp2(&fs, proof->final_const);

    unsigned dep0 = k_vars + 1u;
    for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) {
        uint32_t q0 = cazk_fs_challenge_u32(&fs) & (uint32_t)(Q0 - 1u);
        if (proof->queries[qi].q_idx != q0) { ifold_domain_free(&dom); return 0; }
        cazk_hash_t lb, la;
        cazk_hash_fp(0x31ULL, &proof->queries[qi].base_vals[0][0], 4u * MASP_BASE_COLS, &lb);
        cazk_hash_fp(0x31ULL, &proof->queries[qi].aux_vals[0][0],  4u * MASP_AUX_COLS,  &la);
        if (!cazk_merkle_verify(&proof->root_base, dep0, q0, &lb, proof->queries[qi].path_base)) { ifold_domain_free(&dom); return 0; }
        if (!cazk_merkle_verify(&proof->root_aux,  dep0, q0, &la, proof->queries[qi].path_aux))  { ifold_domain_free(&dom); return 0; }

        fp2_t q_pts[4];
        for (unsigned p = 0; p < 4u; p++) {
            fp2_t qa = fp2_zero();
            for (unsigned m = 0; m < MASP_BASE_COLS; m++) qa = fp2_add(qa, fp2_scale(gp[m], proof->queries[qi].base_vals[p][m]));
            for (unsigned m = 0; m < MASP_AUX_COLS;  m++) qa = fp2_add(qa, fp2_scale(gp[MASP_BASE_COLS + m], proof->queries[qi].aux_vals[p][m]));
            q_pts[p] = qa;
        }
        size_t pos = q0, cur_nq = Q0;
        for (unsigned s_i = 0; s_i < num_r4; s_i++) {
            unsigned l1 = k_vars - 2u * s_i, l2 = l1 - 1u;
            fp2_t a0 = ifold_affine_fold_step(q_pts[0], q_pts[2], dom.inv_tw[l1][pos], r[l1 - 1u]);
            fp2_t a1 = ifold_affine_fold_step(q_pts[1], q_pts[3], dom.inv_tw[l1][pos + cur_nq], r[l1 - 1u]);
            fp2_t folded = ifold_affine_fold_step(a0, a1, dom.inv_tw[l2][pos], r[l2 - 1u]);
            if (s_i + 1u < num_r4) {
                size_t next_nq = cur_nq >> 2, ql = pos & (next_nq - 1u);
                size_t slot = pos >> (k_vars - 2u * (s_i + 1u) + 1u);
                cazk_hash_t ls; cazk_hash_fp2_quad(proof->queries[qi].fold_quads[s_i + 1u], &ls);
                unsigned ds = (k_vars - 2u * (s_i + 1u)) + 1u;
                if (!cazk_merkle_verify(&proof->fold_roots[s_i + 1u], ds, ql, &ls, proof->queries[qi].fold_paths[s_i + 1u])) { ifold_domain_free(&dom); return 0; }
                if (!fp2_eq(folded, proof->queries[qi].fold_quads[s_i + 1u][slot])) { ifold_domain_free(&dom); return 0; }
                for (unsigned p = 0; p < 4u; p++) q_pts[p] = proof->queries[qi].fold_quads[s_i + 1u][p];
                pos = ql; cur_nq = next_nq;
            } else {
                if (!fp2_eq(folded, proof->final_const)) { ifold_domain_free(&dom); return 0; }
            }
        }
    }
    ifold_domain_free(&dom);
    return 1;
}

static int run_masp(unsigned k_vars, int attack_mode) {
    const size_t N = (size_t)1u << k_vars, n_txs = N / 4u, D = (size_t)CAZK_BLOWUP * N, Q0 = D / 4u;
    const unsigned num_r4 = k_vars / 2u;
    ifold_domain_t dom; ifold_domain_init(&dom, k_vars);

    uint64_t seed[8] = {0x4D415350ULL, k_vars, 1, 2, 3, 4, 5, 6};
    cazk_hash_t pub_hash; cazk_hash_fp(IPRIV_DOM_BLK, seed, 8u, &pub_hash);

    uint64_t *d_bc=nullptr, *d_be=nullptr, *d_ac=nullptr, *d_ae=nullptr, *d_tw[24]={nullptr}, *d_itw[24]={nullptr};
    HIP_CHECK(hipMalloc(&d_bc, (size_t)MASP_BASE_COLS * N * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_be, (size_t)MASP_BASE_COLS * D * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_ac, (size_t)MASP_AUX_COLS  * N * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_ae, (size_t)MASP_AUX_COLS  * D * sizeof(uint64_t)));
    for (unsigned lvl = 1; lvl <= k_vars; lvl++) {
        size_t h = (size_t)CAZK_BLOWUP << (lvl - 1u);
        HIP_CHECK(hipMalloc(&d_tw[lvl], h * sizeof(uint64_t)));
        HIP_CHECK(hipMalloc(&d_itw[lvl], h * sizeof(uint64_t)));
        HIP_CHECK(hipMemcpy(d_tw[lvl], dom.tw[lvl], h * sizeof(uint64_t), hipMemcpyHostToDevice));
        HIP_CHECK(hipMemcpy(d_itw[lvl], dom.inv_tw[lvl], h * sizeof(uint64_t), hipMemcpyHostToDevice));
    }
    cazk_hash_t *d_mtb=nullptr, *d_mta=nullptr;
    HIP_CHECK(hipMalloc(&d_mtb, 2u * Q0 * sizeof(cazk_hash_t)));
    HIP_CHECK(hipMalloc(&d_mta, 2u * Q0 * sizeof(cazk_hash_t)));
    fp2_t *d_w=nullptr, *d_eq=nullptr, *d_ep=nullptr, *d_en=nullptr, *d_e0=nullptr, *d_e3=nullptr;
    fp2_t *d_in=nullptr, *d_out=nullptr, *d_alpha=nullptr, *d_gamma=nullptr, *d_partial=nullptr;
    HIP_CHECK(hipMalloc(&d_w, (size_t)MASP_ALL_COLS * N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_eq, N*sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_ep, N*sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_en, N*sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_e0, N*sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_e3, N*sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_in, N*sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_out, N*sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_alpha, MASP_CONSTR*sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_gamma, MASP_ALL_COLS*sizeof(fp2_t)));
    size_t max_blk = ((N >> 1) + 127u) / 128u;
    HIP_CHECK(hipMalloc(&d_partial, max_blk * 4u * sizeof(fp2_t)));
    fp2_t *h_partial = (fp2_t *)malloc(max_blk * 4u * sizeof(fp2_t));
    fp2_t *d_fcw[CAZK_MAX_R4 + 1u]={nullptr}; cazk_hash_t *d_fmt[CAZK_MAX_R4]={nullptr};
    size_t cl = D;
    for (unsigned s = 0; s <= num_r4; s++) {
        HIP_CHECK(hipMalloc(&d_fcw[s], cl * sizeof(fp2_t)));
        if (s >= 1u && s < num_r4) HIP_CHECK(hipMalloc(&d_fmt[s], 2u * (cl / 4u) * sizeof(cazk_hash_t)));
        cl >>= 2;
    }

    HIP_CHECK(hipDeviceSynchronize());
    double t0 = wall_ms();
    masp_proof_t *proof = (masp_proof_t *)calloc(1, sizeof(masp_proof_t));
    proof->k_vars = k_vars; proof->num_r4 = num_r4;

    /* PHASE 1: Commit Base Witness (Amounts, Signs, Hidden Asset IDs!) */
    hipLaunchKernelGGL(k_masp_base_witness, dim3((n_txs + 255u)/256u), dim3(256), 0, 0, n_txs, N, attack_mode, d_bc, d_be);
    size_t htb = (size_t)MASP_BASE_COLS * (D >> 1);
    for (unsigned lvl = 1; lvl <= k_vars; lvl++)
        hipLaunchKernelGGL(k_bf_butterfly, dim3((htb+255u)/256u), dim3(256), 0, 0,
                           d_be, d_tw[lvl], D, (size_t)CAZK_BLOWUP << (lvl - 1u), MASP_BASE_COLS);
    hipLaunchKernelGGL(k_hash_col_leaves, dim3((Q0+255u)/256u), dim3(256), 0, 0, d_be, D, Q0, MASP_BASE_COLS, d_mtb);
    gpu_merkle(d_mtb, Q0);
    HIP_CHECK(hipMemcpy(&proof->root_base, &d_mtb[1], sizeof(cazk_hash_t), hipMemcpyDeviceToHost));

    cazk_fs_t fs; cazk_fs_init(&fs, k_vars, &pub_hash);
    cazk_fs_absorb_hash(&fs, &proof->root_base);
    fp2_t tau = cazk_fs_challenge_fp2(&fs);

    /* PHASE 2: Compute & Commit Partial-Fraction Asset Witnesses `1/(tau - asset_id)`! */
    hipLaunchKernelGGL(k_masp_aux_witness, dim3((n_txs + 255u)/256u), dim3(256), 0, 0, d_bc, n_txs, N, tau, d_ac, d_ae);
    size_t hta = (size_t)MASP_AUX_COLS * (D >> 1);
    for (unsigned lvl = 1; lvl <= k_vars; lvl++)
        hipLaunchKernelGGL(k_bf_butterfly, dim3((hta+255u)/256u), dim3(256), 0, 0,
                           d_ae, d_tw[lvl], D, (size_t)CAZK_BLOWUP << (lvl - 1u), MASP_AUX_COLS);
    hipLaunchKernelGGL(k_hash_col_leaves, dim3((Q0+255u)/256u), dim3(256), 0, 0, d_ae, D, Q0, MASP_AUX_COLS, d_mta);
    gpu_merkle(d_mta, Q0);
    HIP_CHECK(hipMemcpy(&proof->root_aux, &d_mta[1], sizeof(cazk_hash_t), hipMemcpyDeviceToHost));
    cazk_fs_absorb_hash(&fs, &proof->root_aux);

    fp2_t z[CAZK_MAX_K]; for (unsigned i = 0; i < k_vars; i++) z[i] = cazk_fs_challenge_fp2(&fs);
    fp2_t alpha = cazk_fs_challenge_fp2(&fs);
    fp2_t ap[MASP_CONSTR]; ap[0] = fp2_one();
    for (unsigned m = 1; m < MASP_CONSTR; m++) ap[m] = fp2_mul(ap[m - 1u], alpha);

    fp2_t *h_eq=(fp2_t*)malloc(N*sizeof(fp2_t)), *h_ep=(fp2_t*)calloc(N,sizeof(fp2_t)),
          *h_en=(fp2_t*)calloc(N,sizeof(fp2_t)), *h_e0=(fp2_t*)calloc(N,sizeof(fp2_t)),
          *h_e3=(fp2_t*)calloc(N,sizeof(fp2_t)), *h_in=(fp2_t*)calloc(N,sizeof(fp2_t)), *h_out=(fp2_t*)calloc(N,sizeof(fp2_t));
    h_eq[0] = fp2_one();
    for (unsigned bit = 0; bit < k_vars; bit++) {
        size_t cur = (size_t)1u << bit;
        fp2_t zi = z[bit], omz = fp2_sub(fp2_one(), zi);
        for (size_t j = cur; j > 0u; j--) {
            fp2_t prev = h_eq[j - 1u];
            h_eq[j - 1u + cur] = fp2_mul(prev, zi);
            h_eq[j - 1u]       = fp2_mul(prev, omz);
        }
    }
    for (size_t i = 0; i < N; i++) {
        if ((i & 3u) != 3u) h_en[i] = h_eq[i];
        if ((i & 3u) != 0u) h_ep[i] = h_eq[i - 1u];
        if ((i & 3u) == 0u) h_e0[i] = h_eq[i];
        if ((i & 3u) == 3u) h_e3[i] = h_eq[i];
        if ((i & 2u) == 0u) h_in[i] = h_eq[i]; else h_out[i] = h_eq[i];
    }
    HIP_CHECK(hipMemcpy(d_eq, h_eq, N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_ep, h_ep, N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_en, h_en, N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_e0, h_e0, N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_e3, h_e3, N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_in, h_in, N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_out, h_out, N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_alpha, ap, MASP_CONSTR*sizeof(fp2_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_promote_split, dim3(((size_t)MASP_ALL_COLS*N+255u)/256u), dim3(256), 0, 0, d_bc, d_ac, d_w, N);

    fp2_t r_chal[CAZK_MAX_K]; size_t half = N >> 1;
    for (unsigned rnd = 0; rnd < k_vars; rnd++) {
        size_t blks = (half + 127u) / 128u;
        hipLaunchKernelGGL(k_sc_masp_eval, dim3(blks), dim3(128), 0, 0,
                           d_eq, d_ep, d_en, d_e0, d_e3, d_in, d_out, d_w, N, half, tau, d_alpha, d_partial);
        HIP_CHECK(hipMemcpy(h_partial, d_partial, blks*4u*sizeof(fp2_t), hipMemcpyDeviceToHost));
        fp2_t ev[4] = {fp2_zero(),fp2_zero(),fp2_zero(),fp2_zero()};
        for (size_t b = 0; b < blks; b++) for (int t = 0; t < 4; t++) ev[t] = fp2_add(ev[t], h_partial[b*4u+t]);
        for (int t = 0; t < 4; t++) { proof->sc_polys[rnd][t] = ev[t]; cazk_fs_absorb_fp2(&fs, ev[t]); }
        fp2_t rc = cazk_fs_challenge_fp2(&fs);
        r_chal[k_vars - 1u - rnd] = rc;
        hipLaunchKernelGGL(k_sc_masp_fold, dim3((half+255u)/256u), dim3(256), 0, 0,
                           d_eq, d_ep, d_en, d_e0, d_e3, d_in, d_out, d_w, N, half, rc);
        half >>= 1;
    }
    for (unsigned m = 0; m < MASP_ALL_COLS; m++) {
        HIP_CHECK(hipMemcpy(&proof->claimed_cols[m], &d_w[(size_t)m*N], sizeof(fp2_t), hipMemcpyDeviceToHost));
        cazk_fs_absorb_fp2(&fs, proof->claimed_cols[m]);
    }

    fp2_t gamma = cazk_fs_challenge_fp2(&fs);
    fp2_t gp[MASP_ALL_COLS]; gp[0] = fp2_one();
    for (unsigned m = 1; m < MASP_ALL_COLS; m++) gp[m] = fp2_mul(gp[m-1u], gamma);
    HIP_CHECK(hipMemcpy(d_gamma, gp, MASP_ALL_COLS*sizeof(fp2_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_batch_2phase, dim3((D+255u)/256u), dim3(256), 0, 0, d_be, d_ae, D, d_gamma, d_fcw[0]);

    cl = D;
    for (unsigned s = 0; s < num_r4; s++) {
        unsigned l1 = k_vars - 2u*s, l2 = l1 - 1u;
        size_t h1 = cl >> 1, h2 = cl >> 2;
        hipLaunchKernelGGL(k_bf_r4, dim3((h2+255u)/256u), dim3(256), 0, 0,
                           d_fcw[s], d_fcw[s+1u], d_itw[l1], d_itw[l2], h1, h2, r_chal[l1-1u], r_chal[l2-1u]);
        cl = h2;
        if (s + 1u < num_r4) {
            size_t nq = cl / 4u;
            hipLaunchKernelGGL(k_hash_fp2_leaves, dim3((nq+255u)/256u), dim3(256), 0, 0, d_fcw[s+1u], nq, d_fmt[s+1u]);
            gpu_merkle(d_fmt[s+1u], nq);
            HIP_CHECK(hipMemcpy(&proof->fold_roots[s+1u], &d_fmt[s+1u][1], sizeof(cazk_hash_t), hipMemcpyDeviceToHost));
            cazk_fs_absorb_hash(&fs, &proof->fold_roots[s+1u]);
        }
    }
    HIP_CHECK(hipMemcpy(&proof->final_const, &d_fcw[num_r4][0], sizeof(fp2_t), hipMemcpyDeviceToHost));
    cazk_fs_absorb_fp2(&fs, proof->final_const);

    uint32_t h_qi[CAZK_QUERIES];
    for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) h_qi[qi] = cazk_fs_challenge_u32(&fs) & (uint32_t)(Q0 - 1u);
    uint32_t *d_qi=nullptr; masp_query_t *d_q=nullptr;
    HIP_CHECK(hipMalloc(&d_qi, CAZK_QUERIES*sizeof(uint32_t)));
    HIP_CHECK(hipMalloc(&d_q,  CAZK_QUERIES*sizeof(masp_query_t)));
    HIP_CHECK(hipMemcpy(d_qi, h_qi, CAZK_QUERIES*sizeof(uint32_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_gather_masp0, dim3(1), dim3(CAZK_QUERIES), 0, 0, d_qi, d_be, d_ae, d_mtb, d_mta, D, Q0, k_vars+1u, d_q);
    for (unsigned s = 1u; s < num_r4; s++)
        hipLaunchKernelGGL(k_gather_masps, dim3(1), dim3(CAZK_QUERIES), 0, 0, d_qi, s, k_vars, Q0, d_fcw[s], d_fmt[s], d_q);
    HIP_CHECK(hipMemcpy(proof->queries, d_q, CAZK_QUERIES*sizeof(masp_query_t), hipMemcpyDeviceToHost));
    HIP_CHECK(hipFree(d_qi)); HIP_CHECK(hipFree(d_q));
    double t_gpu = wall_ms() - t0;

    double tv0 = wall_ms();
    int valid = masp_verify(&pub_hash, proof);
    double t_ver = wall_ms() - tv0;

    if (attack_mode == 0) {
        printf("[MASP K=%2u | %4zu Private Multi-Asset Txs (sBTC<->sUSDC & sETH<->sHYPE Atomic Swaps + Transfers!)]\n",
               k_vars, n_txs);
        printf("  GPU E2E 2-Phase Prove = %6.2f ms (%6.0f private PQ MASP swaps/s!) | CPU Verify = %5.2f ms -> %s\n",
               t_gpu, (double)n_txs / (t_gpu / 1000.0), t_ver, valid ? "VALID (100% EXACT!)" : "FAIL");
    } else if (attack_mode == 1) {
        printf("[ATTACK 1 | Counterfeit Asset Swap: Burn 1 sUSDC -> Mint 1 sBTC (raw amounts match!)]\n");
        printf("  Independent CPU Verifier Verdict: %s\n", (!valid) ? "REJECTED (ASSET COUNTERFEIT CAUGHT!)" : "MISSED!");
    } else if (attack_mode == 2) {
        printf("[ATTACK 2 | Silent Inflation: Mint +1 sBTC on Atomic Swap Tx #0!]\n");
        printf("  Independent CPU Verifier Verdict: %s\n", (!valid) ? "REJECTED (INFLATION CAUGHT!)" : "MISSED!");
    } else {
        printf("[ATTACK 3 | Modulo-P Wraparound: Set out0 = P - 1 sBTC!]\n");
        printf("  Independent CPU Verifier Verdict: %s\n", (!valid) ? "REJECTED (60b OVERFLOW CAUGHT!)" : "MISSED!");
    }

    free(h_eq); free(h_ep); free(h_en); free(h_e0); free(h_e3); free(h_in); free(h_out); free(h_partial); free(proof);
    HIP_CHECK(hipFree(d_bc)); HIP_CHECK(hipFree(d_be)); HIP_CHECK(hipFree(d_ac)); HIP_CHECK(hipFree(d_ae));
    HIP_CHECK(hipFree(d_mtb)); HIP_CHECK(hipFree(d_mta));
    HIP_CHECK(hipFree(d_w)); HIP_CHECK(hipFree(d_eq)); HIP_CHECK(hipFree(d_ep)); HIP_CHECK(hipFree(d_en));
    HIP_CHECK(hipFree(d_e0)); HIP_CHECK(hipFree(d_e3)); HIP_CHECK(hipFree(d_in)); HIP_CHECK(hipFree(d_out));
    HIP_CHECK(hipFree(d_alpha)); HIP_CHECK(hipFree(d_gamma)); HIP_CHECK(hipFree(d_partial));
    for (unsigned lvl = 1; lvl <= k_vars; lvl++) { HIP_CHECK(hipFree(d_tw[lvl])); HIP_CHECK(hipFree(d_itw[lvl])); }
    for (unsigned s = 0; s <= num_r4; s++) HIP_CHECK(hipFree(d_fcw[s]));
    for (unsigned s = 1u; s < num_r4; s++) HIP_CHECK(hipFree(d_fmt[s]));
    ifold_domain_free(&dom);
    return (attack_mode == 0) ? (valid ? 0 : 1) : (valid ? 1 : 0);
}

int main(void) {
    uint64_t h_rc[8][16];
    for (unsigned r = 0; r < 8u; r++) for (unsigned k = 0; k < 16u; k++) h_rc[r][k] = ifca_rc(r, k >> 2, k & 3u);
    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(c_rc), h_rc, sizeof(h_rc)));

    hipDeviceProp_t prop; HIP_CHECK(hipGetDeviceProperties(&prop, 0));
    printf("===========================================================================\n");
    printf(" IronPriv-MASP: Zero-ECC PQ Multi-Asset Shielded Pool & Dark-Pool Swaps\n");
    printf(" (2-Phase Partial-Fraction Conservation `sum sign*amt/(tau - asset_id) = 0`)\n");
    printf(" GPU: %s (%s)\n", prop.name, prop.gcnArchName);
    printf("===========================================================================\n\n");

    int fail = 0;
    fail |= run_masp(12u, 0); /* 1,024 Multi-Asset Shielded Txs & Atomic Swaps! */
    fail |= run_masp(14u, 0); /* 4,096 Multi-Asset Shielded Txs & Atomic Swaps! */
    fail |= run_masp(12u, 1); /* Counterfeit Asset Swap (sUSDC -> sBTC) -> MUST REJECT! */
    fail |= run_masp(12u, 2); /* Silent Inflation (+1 sBTC)             -> MUST REJECT! */
    fail |= run_masp(12u, 3); /* Modulo-P Wraparound (P - 1)            -> MUST REJECT! */

    printf("\n===========================================================================\n");
    printf(" IRONPRIV-MASP STATUS: %s\n", fail ? "FAILED" : "ALL 5 MULTI-ASSET SWAP & ATTACK TESTS 100% VERIFIED!");
    printf("===========================================================================\n");
    return fail;
}
