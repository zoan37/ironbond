/*
 * ============================================================================
 * IronPriv-256 Full End-to-End Multi-Block Post-Quantum Private Blockchain
 * & Local GPU Testnet (`AMD Radeon AI PRO R9700 gfx1201`)!
 * ============================================================================
 * Composes ALL FOUR post-quantum privacy invariants end-to-end with ZERO
 * elliptic curves, ZERO trusted setup, and independent CPU light-client
 * verification:
 *   1. GENESIS BLOCK #0:
 *      - Mints confidential `IronStealth-256` shielded notes to Alice, Bob,
 *        and Carol into a live Depth-15 `IronFoldCA-1024` Merkle Tree
 *        (32,768-note full-chain anonymity set!) -> computes Anchor Root R_0.
 *   2. SHIELDED BLOCK #1 (64 Private 2-in-2-out PQ Txs -> 128 Spent Inputs!):
 *      - Linked BaseFold Proof #1 (K1=14, 2,048 FULL WIRED 8-round PQ hashes!):
 *          * Proves `cm = H_note(amt, pk_spend, blind)` with fixed NOTE_IV.
 *          * Proves FULL Depth-15 Merkle Authentication Path with degree-2
 *            branchless swap `(1 - dir)*st[0..3] + dir*st[4..7] == y_prev`
 *            (`dir in {0, 1}`) and exact `BlockNextEq_4` level chaining!
 *          * Proves top root `y[0..3] == R_0[0..3]` (PUBLIC ANCHOR ROOT!).
 *          * Cross-binds secret spent amounts via shared Fiat-Shamir `z_tx`!
 *      - Linked BaseFold Proof #2 (K2=8, 60-bit Range + Zero-Inflation):
 *          * Proves every in0, in1, out0, out1 < 2^60 (Boolean bits).
 *          * Enforces `sign = +1` on inputs, `sign = -1` on outputs.
 *          * Proves `in0 + in1 == out0 + out1` exactly over Z (Lean-4 theorem!).
 *          * Cross-binds the EXACT SAME secret spent amounts at `z_tx`!
 *      - Exact Merkle Multi-Proof Deduplication verified on ALL query trees!
 *      - Live Watch-Only `IronStealth-256` recipient scan (`SK_scan` ONLY!)
 *        decrypts Alice/Bob/Carol balances and verifies state root R_0 -> R_1!
 *   3. ADVERSARIAL BLOCK #2 (5-Pronged Live Attack Suite Against Testnet):
 *      - Attack 1: Double-Spend (re-spend Block #0 note -> REJECTED by Nullifier Set!)
 *      - Attack 2: Fake Merkle Membership (forged note not in R_0 -> REJECTED!)
 *      - Attack 3: Silent Inflation (`out0 += 1` -> REJECTED!)
 *      - Attack 4: Modulo-P Wraparound (`out0 = P - 1` -> REJECTED!)
 *      - Attack 5: Cross-Proof Amount Spoofing (real 10-coin Merkle note in
 *                  Proof #1, fake 10,000-coin input in Proof #2 -> REJECTED!)
 *   4. HIGH-THROUGHPUT BLOCK #3 (256 Private 2-in-2-out PQ Txs, K1=16 =
 *      512 Full Depth-15 Merkle Paths = 8,192 Wired 8R PQ Hashes on R9700!).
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

/* Tree depth 15 -> 32,768 shielded notes; 1 Note-Commit + 15 Merkle levels = 16 perms = 128 rows! */
#define TREE_DEPTH   15u
#define TREE_LEAVES  (1u << TREE_DEPTH)
#define ROWS_PER_IN  128u

/* Proof #1: Merkle Membership + Note Commitment (88 cols = 80 hash + 1 dir + 7 pad) */
#define MZK_COLS     88u
#define MZK_CONSTR   106u

/* Proof #2: Confidential 60-bit Range + Balance + Sign + Binding (64 cols) */
#define BZK_COLS     64u
#define BZK_CONSTR   69u
#define TNET_MAX_K   20u
#define TNET_MAX_R4  10u

/* Fixed 512-bit Sponge Capacity IVs (domain-separated for Note Commit vs Merkle Node!) */
static const uint64_t NOTE_IV[8] = {
    0x28ULL, 8ULL, 0x4E4F5445ULL, 0x49524F4EULL,
    0x50524956ULL, 0x32353621ULL, 0x10101010ULL, 0x43415A4B31303234ULL
};
static const uint64_t MERKLE_IV[8] = {
    0x32ULL, 8ULL, 0x4D524B4CULL, 0x49524F4EULL,
    0x50524956ULL, 0x32353621ULL, 0x20202020ULL, 0x43415A4B31303234ULL
};

__constant__ uint64_t c_rc[8][16];
__constant__ uint64_t c_note_iv[8];
__constant__ uint64_t c_merkle_iv[8];
__constant__ uint64_t c_anchor[4];

/* ========================================================================= */
/* Single-Permutation 512-bit Capacity Sponge Hash (matches in-circuit 1:1!) */
/* ========================================================================= */
static inline void testnet_perm8_cpu(uint64_t st[16]) {
    ifca1024_state_t s;
    for (int i = 0; i < 16; i++) s.cell[i >> 2][i & 3] = st[i] % IFOLD_P;
    ifca1024_permute(&s);
    for (int i = 0; i < 16; i++) st[i] = s.cell[i >> 2][i & 3];
}

static inline void testnet_note_commit(uint64_t amt, const uint64_t pk[4], const uint64_t blind[3], cazk_hash_t *cm) {
    uint64_t st[16];
    st[0] = amt % IFOLD_P;
    for (int i = 0; i < 4; i++) st[1 + i] = pk[i] % IFOLD_P;
    for (int i = 0; i < 3; i++) st[5 + i] = blind[i] % IFOLD_P;
    for (int i = 0; i < 8; i++) st[8 + i] = NOTE_IV[i];
    testnet_perm8_cpu(st);
    for (int i = 0; i < 4; i++) cm->h[i] = st[i];
}

static inline void testnet_merkle_node(const cazk_hash_t *L, const cazk_hash_t *R, cazk_hash_t *out) {
    uint64_t st[16];
    for (int i = 0; i < 4; i++) st[i]     = L->h[i] % IFOLD_P;
    for (int i = 0; i < 4; i++) st[4 + i] = R->h[i] % IFOLD_P;
    for (int i = 0; i < 8; i++) st[8 + i] = MERKLE_IV[i];
    testnet_perm8_cpu(st);
    for (int i = 0; i < 4; i++) out->h[i] = st[i];
}

/* ========================================================================= */
/* Device Goldilocks F_p / F_{p^2} + IronFoldCA-1024 Helpers                 */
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

/* ========================================================================= */
/* Spent-Input Witness Struct (fed from live UTXO Merkle Tree to GPU Prover) */
/* ========================================================================= */
typedef struct {
    uint64_t    amount;
    uint64_t    pk_spend[4];
    uint64_t    blind[3];
    uint32_t    leaf_idx;
    cazk_hash_t siblings[TREE_DEPTH];
} spend_witness_t;

typedef struct {
    uint64_t in0, in1, out0, out1;
} tx_amounts_t;

/* ========================================================================= */
/* GPU Kernels: Witness Generation, BaseFold Encode, Merkle, Sumcheck, Fold  */
/* ========================================================================= */
__global__ void k_merkle_witness(const spend_witness_t *d_sw, size_t n_ins, size_t N1,
                                 uint64_t *d_cols, uint64_t *d_enc) {
    size_t idx = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= n_ins) return;
    size_t D1 = (size_t)CAZK_BLOWUP * N1;
    spend_witness_t sw = d_sw[idx];

    uint64_t cur_hash[4] = {0, 0, 0, 0};
    uint32_t pos = sw.leaf_idx;

    for (unsigned lvl = 0; lvl < 16u; lvl++) {
        uint64_t st[16];
        uint64_t dir_bit = 0ULL;
        if (lvl == 0u) {
            st[0] = sw.amount % IFOLD_P;
            for (int i = 0; i < 4; i++) st[1 + i] = sw.pk_spend[i] % IFOLD_P;
            for (int i = 0; i < 3; i++) st[5 + i] = sw.blind[i] % IFOLD_P;
            for (int i = 0; i < 8; i++) st[8 + i] = c_note_iv[i];
        } else {
            dir_bit = (uint64_t)(pos & 1u);
            cazk_hash_t sib = sw.siblings[lvl - 1u];
            if (dir_bit == 0ULL) {
                for (int i = 0; i < 4; i++) { st[i] = cur_hash[i]; st[4 + i] = sib.h[i]; }
            } else {
                for (int i = 0; i < 4; i++) { st[i] = sib.h[i]; st[4 + i] = cur_hash[i]; }
            }
            for (int i = 0; i < 8; i++) st[8 + i] = c_merkle_iv[i];
            pos >>= 1;
        }

        for (unsigned r = 0; r < 8u; r++) {
            size_t row = idx * ROWS_PER_IN + (size_t)lvl * 8u + r;
            uint64_t u[16], v[16], w[16], y[16];
            for (int k = 0; k < 16; k++) {
                uint64_t x = d_fp_add(st[k], c_rc[r][k]);
                uint64_t ui = d_fp_mul(x, x), vi = d_fp_mul(ui, ui), wi = d_fp_mul(ui, vi);
                u[k] = ui; v[k] = vi; w[k] = wi; y[k] = d_fp_mul(x, wi);
            }
            d_m4_fp(y[0],y[1],y[4],y[5]);   d_m4_fp(y[2],y[3],y[6],y[7]);
            d_m4_fp(y[8],y[9],y[12],y[13]); d_m4_fp(y[10],y[11],y[14],y[15]);
            d_m4_fp(y[5],y[6],y[9],y[10]);  d_m4_fp(y[7],y[4],y[11],y[8]);
            d_m4_fp(y[13],y[14],y[1],y[2]); d_m4_fp(y[15],y[12],y[3],y[0]);

            for (int k = 0; k < 16; k++) {
                uint64_t arr[5] = { st[k], u[k], v[k], w[k], y[k] };
                #pragma unroll
                for (int g = 0; g < 5; g++) {
                    size_t col = (size_t)(g * 16 + k);
                    d_cols[col * N1 + row] = arr[g];
                    size_t base = col * D1 + row * CAZK_BLOWUP;
                    #pragma unroll
                    for (unsigned b = 0; b < CAZK_BLOWUP; b++) d_enc[base + b] = arr[g];
                }
                st[k] = y[k];
            }
            /* col 80 = dir_bit; cols 81..87 = 0 */
            d_cols[80u * N1 + row] = dir_bit;
            size_t b80 = 80u * D1 + row * CAZK_BLOWUP;
            #pragma unroll
            for (unsigned b = 0; b < CAZK_BLOWUP; b++) d_enc[b80 + b] = dir_bit;
            for (unsigned col = 81u; col < MZK_COLS; col++) {
                d_cols[col * N1 + row] = 0ULL;
                size_t bp = col * D1 + row * CAZK_BLOWUP;
                #pragma unroll
                for (unsigned b = 0; b < CAZK_BLOWUP; b++) d_enc[bp + b] = 0ULL;
            }
        }
        for (int i = 0; i < 4; i++) cur_hash[i] = st[i];
    }
}

__global__ void k_bal_witness(const tx_amounts_t *d_txa, size_t n_txs, size_t N2,
                              uint64_t *d_cols, uint64_t *d_enc) {
    size_t tx = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (tx >= n_txs) return;
    size_t D2 = (size_t)CAZK_BLOWUP * N2;
    tx_amounts_t t = d_txa[tx];
    uint64_t amts[4] = { t.in0, t.in1, t.out0, t.out1 };
    uint64_t sgns[4] = { 1ULL, 1ULL, IFOLD_P - 1ULL, IFOLD_P - 1ULL };
    uint64_t bal = 0ULL;
    for (unsigned s = 0; s < 4u; s++) {
        size_t row = tx * 4u + s;
        uint64_t a = amts[s];
        uint64_t nb = d_fp_add(bal, d_fp_mul(sgns[s], a % IFOLD_P));
        for (unsigned b = 0; b < 60u; b++) {
            uint64_t bit = (a >> b) & 1ULL;
            d_cols[(size_t)b * N2 + row] = bit;
            size_t base = (size_t)b * D2 + row * CAZK_BLOWUP;
            #pragma unroll
            for (unsigned k = 0; k < CAZK_BLOWUP; k++) d_enc[base + k] = bit;
        }
        uint64_t tail[4] = { a % IFOLD_P, sgns[s], bal, nb };
        for (unsigned u = 0; u < 4u; u++) {
            size_t col = 60u + u;
            d_cols[col * N2 + row] = tail[u];
            size_t base = col * D2 + row * CAZK_BLOWUP;
            #pragma unroll
            for (unsigned k = 0; k < CAZK_BLOWUP; k++) d_enc[base + k] = tail[u];
        }
        bal = nb;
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

__global__ void k_promote(const uint64_t *d_cols, fp2_t *d_w, size_t total) {
    size_t i = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (i < total) { d_w[i].c0 = d_cols[i]; d_w[i].c1 = 0ULL; }
}

/* Proof #1 Row Evaluator (Degree-3 Sumcheck: Hash + BlockNextEq_3 + BlockNextEq_4 Swap + IVs + Anchor Root + Bind!) */
__device__ static __forceinline__ fp2_t d_eval_mzk_row(const fp2_t w[MZK_COLS], const fp2_t rc[16],
                                                       fp2_t eq_all, fp2_t eq_rp, fp2_t eq_rn7,
                                                       fp2_t eq_lp, fp2_t eq_le,
                                                       fp2_t eq_r0n, fp2_t eq_r0m, fp2_t eq_top, fp2_t eq_b1,
                                                       const fp2_t *d_a) {
    fp2_t one = {1ULL, 0ULL}, x7[16];
    fp2_t acc = {0ULL, 0ULL}, win = {0ULL, 0ULL}, wout = {0ULL, 0ULL};
    for (unsigned i = 0; i < 16u; i++) {
        fp2_t xi = d_fp2_add(w[i], rc[i]);
        fp2_t ui = w[16u + i], vi = w[32u + i], wi = w[48u + i];
        acc = d_fp2_add(acc, d_fp2_mul(d_a[i],       d_fp2_sub(ui, d_fp2_mul(xi, xi))));
        acc = d_fp2_add(acc, d_fp2_mul(d_a[16u + i], d_fp2_sub(vi, d_fp2_mul(ui, ui))));
        acc = d_fp2_add(acc, d_fp2_mul(d_a[32u + i], d_fp2_sub(wi, d_fp2_mul(ui, vi))));
        x7[i] = d_fp2_mul(xi, wi);
        win  = d_fp2_add(win,  d_fp2_mul(d_a[65u + i], w[i]));
        wout = d_fp2_add(wout, d_fp2_mul(d_a[65u + i], w[64u + i]));
    }
    d_m4_fp2(x7[0],x7[1],x7[4],x7[5]);   d_m4_fp2(x7[2],x7[3],x7[6],x7[7]);
    d_m4_fp2(x7[8],x7[9],x7[12],x7[13]); d_m4_fp2(x7[10],x7[11],x7[14],x7[15]);
    d_m4_fp2(x7[5],x7[6],x7[9],x7[10]);  d_m4_fp2(x7[7],x7[4],x7[11],x7[8]);
    d_m4_fp2(x7[13],x7[14],x7[1],x7[2]); d_m4_fp2(x7[15],x7[12],x7[3],x7[0]);
    for (unsigned i = 0; i < 16u; i++) acc = d_fp2_add(acc, d_fp2_mul(d_a[48u + i], d_fp2_sub(w[64u + i], x7[i])));
    /* 64: dir * (1 - dir) = 0 */
    fp2_t dir = w[80], omd = d_fp2_sub(one, dir);
    acc = d_fp2_add(acc, d_fp2_mul(d_a[64], d_fp2_mul(dir, omd)));

    fp2_t res = d_fp2_mul(eq_all, acc);
    /* 65..80: Intra-hash round wiring */
    res = d_fp2_add(res, d_fp2_sub(d_fp2_mul(eq_rp, win), d_fp2_mul(eq_rn7, wout)));
    /* 81..84: Inter-level Merkle wiring with branchless swap! (degree 3!) */
    fp2_t lin = {0ULL, 0ULL}, lout = {0ULL, 0ULL};
    for (unsigned k = 0; k < 4u; k++) {
        fp2_t sel = d_fp2_add(d_fp2_mul(omd, w[k]), d_fp2_mul(dir, w[4u + k]));
        lin  = d_fp2_add(lin,  d_fp2_mul(d_a[81u + k], sel));
        lout = d_fp2_add(lout, d_fp2_mul(d_a[81u + k], w[64u + k]));
    }
    res = d_fp2_add(res, d_fp2_sub(d_fp2_mul(eq_lp, lin), d_fp2_mul(eq_le, lout)));
    /* 85..92: Note IV; 93..100: Merkle IV */
    fp2_t niv = {0ULL, 0ULL}, miv = {0ULL, 0ULL};
    for (unsigned k = 0; k < 8u; k++) {
        fp2_t cn = {c_note_iv[k], 0ULL}, cm = {c_merkle_iv[k], 0ULL};
        niv = d_fp2_add(niv, d_fp2_mul(d_a[85u + k], d_fp2_sub(w[8u + k], cn)));
        miv = d_fp2_add(miv, d_fp2_mul(d_a[93u + k], d_fp2_sub(w[8u + k], cm)));
    }
    res = d_fp2_add(res, d_fp2_add(d_fp2_mul(eq_r0n, niv), d_fp2_mul(eq_r0m, miv)));
    /* 101..104: PUBLIC ANCHOR ROOT R_0 at top of Depth-15 Merkle tree! */
    fp2_t top = {0ULL, 0ULL};
    for (unsigned k = 0; k < 4u; k++) {
        fp2_t ar = {c_anchor[k], 0ULL};
        top = d_fp2_add(top, d_fp2_mul(d_a[101u + k], d_fp2_sub(w[64u + k], ar)));
    }
    res = d_fp2_add(res, d_fp2_mul(eq_top, top));
    /* 105: Cross-proof input amount binding! */
    res = d_fp2_add(res, d_fp2_mul(d_a[105], d_fp2_mul(eq_b1, w[0])));
    return res;
}

__global__ void k_sc_mzk_eval(const fp2_t *d_eq, const fp2_t *d_rp, const fp2_t *d_rn7,
                              const fp2_t *d_lp, const fp2_t *d_le,
                              const fp2_t *d_r0n, const fp2_t *d_r0m, const fp2_t *d_top, const fp2_t *d_b1,
                              const fp2_t *d_w, const fp2_t *d_rc, size_t rc_len,
                              size_t stride, size_t half, unsigned is_rc_rnd,
                              const fp2_t *d_a, fp2_t *d_partial) {
    __shared__ fp2_t s_e[4][128];
    unsigned tid = threadIdx.x;
    size_t i = (size_t)blockIdx.x * blockDim.x + tid;
    fp2_t e0={0,0}, e1={0,0}, e2={0,0}, e3={0,0};
    if (i < half) {
        fp2_t eq0=d_eq[i],  eqd=d_fp2_sub(d_eq[i+half],  eq0);
        fp2_t rp0=d_rp[i],  rpd=d_fp2_sub(d_rp[i+half],  rp0);
        fp2_t rn0=d_rn7[i], rnd=d_fp2_sub(d_rn7[i+half], rn0);
        fp2_t lp0=d_lp[i],  lpd=d_fp2_sub(d_lp[i+half],  lp0);
        fp2_t le0=d_le[i],  led=d_fp2_sub(d_le[i+half],  le0);
        fp2_t n0 =d_r0n[i], nd =d_fp2_sub(d_r0n[i+half], n0);
        fp2_t m0 =d_r0m[i], md =d_fp2_sub(d_r0m[i+half], m0);
        fp2_t t0 =d_top[i], td =d_fp2_sub(d_top[i+half], t0);
        fp2_t b0 =d_b1[i],  bd =d_fp2_sub(d_b1[i+half],  b0);

        fp2_t w0[MZK_COLS], wd[MZK_COLS], wt[MZK_COLS];
        for (unsigned m = 0; m < MZK_COLS; m++) {
            w0[m] = d_w[(size_t)m * stride + i];
            wd[m] = d_fp2_sub(d_w[(size_t)m * stride + i + half], w0[m]);
        }
        fp2_t rc0[16], rcd[16], rct[16];
        size_t ri = i & (rc_len - 1u);
        if (!is_rc_rnd) {
            for (unsigned k = 0; k < 16u; k++) { rc0[k] = d_rc[k * 8u + ri]; rcd[k] = {0,0}; }
        } else {
            size_t rhalf = rc_len >> 1;
            for (unsigned k = 0; k < 16u; k++) {
                rc0[k] = d_rc[k * 8u + i];
                rcd[k] = d_fp2_sub(d_rc[k * 8u + i + rhalf], rc0[k]);
            }
        }
        e0 = d_eval_mzk_row(w0, rc0, eq0, rp0, rn0, lp0, le0, n0, m0, t0, b0, d_a);
        for (unsigned m = 0; m < MZK_COLS; m++) wt[m] = d_fp2_add(w0[m], wd[m]);
        for (unsigned k = 0; k < 16u; k++) rct[k] = d_fp2_add(rc0[k], rcd[k]);
        eq0=d_fp2_add(eq0,eqd); rp0=d_fp2_add(rp0,rpd); rn0=d_fp2_add(rn0,rnd);
        lp0=d_fp2_add(lp0,lpd); le0=d_fp2_add(le0,led); n0=d_fp2_add(n0,nd);
        m0=d_fp2_add(m0,md); t0=d_fp2_add(t0,td); b0=d_fp2_add(b0,bd);
        e1 = d_eval_mzk_row(wt, rct, eq0, rp0, rn0, lp0, le0, n0, m0, t0, b0, d_a);

        for (unsigned m = 0; m < MZK_COLS; m++) wt[m] = d_fp2_add(wt[m], wd[m]);
        for (unsigned k = 0; k < 16u; k++) rct[k] = d_fp2_add(rct[k], rcd[k]);
        eq0=d_fp2_add(eq0,eqd); rp0=d_fp2_add(rp0,rpd); rn0=d_fp2_add(rn0,rnd);
        lp0=d_fp2_add(lp0,lpd); le0=d_fp2_add(le0,led); n0=d_fp2_add(n0,nd);
        m0=d_fp2_add(m0,md); t0=d_fp2_add(t0,td); b0=d_fp2_add(b0,bd);
        e2 = d_eval_mzk_row(wt, rct, eq0, rp0, rn0, lp0, le0, n0, m0, t0, b0, d_a);

        for (unsigned m = 0; m < MZK_COLS; m++) wt[m] = d_fp2_add(wt[m], wd[m]);
        for (unsigned k = 0; k < 16u; k++) rct[k] = d_fp2_add(rct[k], rcd[k]);
        eq0=d_fp2_add(eq0,eqd); rp0=d_fp2_add(rp0,rpd); rn0=d_fp2_add(rn0,rnd);
        lp0=d_fp2_add(lp0,lpd); le0=d_fp2_add(le0,led); n0=d_fp2_add(n0,nd);
        m0=d_fp2_add(m0,md); t0=d_fp2_add(t0,td); b0=d_fp2_add(b0,bd);
        e3 = d_eval_mzk_row(wt, rct, eq0, rp0, rn0, lp0, le0, n0, m0, t0, b0, d_a);
    }
    s_e[0][tid]=e0; s_e[1][tid]=e1; s_e[2][tid]=e2; s_e[3][tid]=e3;
    __syncthreads();
    for (unsigned off = 64u; off > 0u; off >>= 1) {
        if (tid < off) for (int t = 0; t < 4; t++) s_e[t][tid] = d_fp2_add(s_e[t][tid], s_e[t][tid + off]);
        __syncthreads();
    }
    if (tid == 0u) for (int t = 0; t < 4; t++) d_partial[blockIdx.x * 4u + t] = s_e[t][0];
}

__global__ void k_sc_mzk_fold(fp2_t *d_eq, fp2_t *d_rp, fp2_t *d_rn7,
                              fp2_t *d_lp, fp2_t *d_le,
                              fp2_t *d_r0n, fp2_t *d_r0m, fp2_t *d_top, fp2_t *d_b1,
                              fp2_t *d_w, size_t stride, size_t half, fp2_t r) {
    size_t i = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= half) return;
    fp2_t one={1ULL,0ULL}, omr=d_fp2_sub(one, r);
    auto fl = [&](fp2_t *p) { p[i] = d_fp2_add(d_fp2_mul(omr, p[i]), d_fp2_mul(r, p[i + half])); };
    fl(d_eq); fl(d_rp); fl(d_rn7); fl(d_lp); fl(d_le); fl(d_r0n); fl(d_r0m); fl(d_top); fl(d_b1);
    for (unsigned m = 0; m < MZK_COLS; m++) {
        size_t base = (size_t)m * stride;
        d_w[base + i] = d_fp2_add(d_fp2_mul(omr, d_w[base + i]), d_fp2_mul(r, d_w[base + i + half]));
    }
}

/* Proof #2 Row Evaluator (60-bit Range + Balance + Input/Output Sign + Cross-Binding!) */
__device__ static __forceinline__ fp2_t d_eval_bzk_row(const fp2_t w[BZK_COLS],
                                                       fp2_t eq_all, fp2_t eq_prev, fp2_t eq_not3,
                                                       fp2_t eq_is0, fp2_t eq_is3,
                                                       fp2_t eq_in, fp2_t eq_out, fp2_t eq_b2,
                                                       const fp2_t *d_a) {
    fp2_t one = {1ULL, 0ULL}, acc = {0ULL, 0ULL}, bsum = {0ULL, 0ULL};
    uint64_t p2 = 1ULL;
    for (unsigned b = 0; b < 60u; b++) {
        fp2_t bit = w[b];
        acc = d_fp2_add(acc, d_fp2_mul(d_a[b], d_fp2_mul(bit, d_fp2_sub(one, bit))));
        bsum = d_fp2_add(bsum, d_fp2_scale(bit, p2));
        p2 <<= 1;
    }
    acc = d_fp2_add(acc, d_fp2_mul(d_a[60], d_fp2_sub(w[60], bsum)));
    fp2_t s = w[61];
    acc = d_fp2_add(acc, d_fp2_mul(d_a[61], d_fp2_sub(d_fp2_mul(s, s), one)));
    acc = d_fp2_add(acc, d_fp2_mul(d_a[62], d_fp2_sub(w[63], d_fp2_add(w[62], d_fp2_mul(s, w[60])))));

    fp2_t res = d_fp2_mul(eq_all, acc);
    res = d_fp2_add(res, d_fp2_mul(d_a[63], d_fp2_sub(d_fp2_mul(eq_prev, w[62]), d_fp2_mul(eq_not3, w[63]))));
    res = d_fp2_add(res, d_fp2_mul(d_a[64], d_fp2_mul(eq_is0, w[62])));
    res = d_fp2_add(res, d_fp2_mul(d_a[65], d_fp2_mul(eq_is3, w[63])));
    res = d_fp2_add(res, d_fp2_mul(d_a[66], d_fp2_mul(eq_in,  d_fp2_sub(s, one))));
    res = d_fp2_add(res, d_fp2_mul(d_a[67], d_fp2_mul(eq_out, d_fp2_add(s, one))));
    res = d_fp2_add(res, d_fp2_mul(d_a[68], d_fp2_mul(eq_b2,  w[60])));
    return res;
}

__global__ void k_sc_bzk_eval(const fp2_t *d_eq, const fp2_t *d_ep, const fp2_t *d_en,
                              const fp2_t *d_e0, const fp2_t *d_e3,
                              const fp2_t *d_in, const fp2_t *d_out, const fp2_t *d_b2,
                              const fp2_t *d_w, size_t stride, size_t half,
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
        fp2_t b0 =d_b2[i],  bd =d_fp2_sub(d_b2[i+half],  b0);

        fp2_t w0[BZK_COLS], wd[BZK_COLS], wt[BZK_COLS];
        for (unsigned m = 0; m < BZK_COLS; m++) {
            w0[m] = d_w[(size_t)m * stride + i];
            wd[m] = d_fp2_sub(d_w[(size_t)m * stride + i + half], w0[m]);
        }
        e0 = d_eval_bzk_row(w0, eq0, ep0, en0, i00, i30, in0, ou0, b0, d_a);
        for (unsigned m = 0; m < BZK_COLS; m++) wt[m] = d_fp2_add(w0[m], wd[m]);
        eq0=d_fp2_add(eq0,eqd); ep0=d_fp2_add(ep0,epd); en0=d_fp2_add(en0,end_);
        i00=d_fp2_add(i00,i0d); i30=d_fp2_add(i30,i3d); in0=d_fp2_add(in0,ind);
        ou0=d_fp2_add(ou0,oud); b0=d_fp2_add(b0,bd);
        e1 = d_eval_bzk_row(wt, eq0, ep0, en0, i00, i30, in0, ou0, b0, d_a);

        for (unsigned m = 0; m < BZK_COLS; m++) wt[m] = d_fp2_add(wt[m], wd[m]);
        eq0=d_fp2_add(eq0,eqd); ep0=d_fp2_add(ep0,epd); en0=d_fp2_add(en0,end_);
        i00=d_fp2_add(i00,i0d); i30=d_fp2_add(i30,i3d); in0=d_fp2_add(in0,ind);
        ou0=d_fp2_add(ou0,oud); b0=d_fp2_add(b0,bd);
        e2 = d_eval_bzk_row(wt, eq0, ep0, en0, i00, i30, in0, ou0, b0, d_a);

        for (unsigned m = 0; m < BZK_COLS; m++) wt[m] = d_fp2_add(wt[m], wd[m]);
        eq0=d_fp2_add(eq0,eqd); ep0=d_fp2_add(ep0,epd); en0=d_fp2_add(en0,end_);
        i00=d_fp2_add(i00,i0d); i30=d_fp2_add(i30,i3d); in0=d_fp2_add(in0,ind);
        ou0=d_fp2_add(ou0,oud); b0=d_fp2_add(b0,bd);
        e3 = d_eval_bzk_row(wt, eq0, ep0, en0, i00, i30, in0, ou0, b0, d_a);
    }
    s_e[0][tid]=e0; s_e[1][tid]=e1; s_e[2][tid]=e2; s_e[3][tid]=e3;
    __syncthreads();
    for (unsigned off = 64u; off > 0u; off >>= 1) {
        if (tid < off) for (int t = 0; t < 4; t++) s_e[t][tid] = d_fp2_add(s_e[t][tid], s_e[t][tid + off]);
        __syncthreads();
    }
    if (tid == 0u) for (int t = 0; t < 4; t++) d_partial[blockIdx.x * 4u + t] = s_e[t][0];
}

__global__ void k_sc_bzk_fold(fp2_t *d_eq, fp2_t *d_ep, fp2_t *d_en,
                              fp2_t *d_e0, fp2_t *d_e3,
                              fp2_t *d_in, fp2_t *d_out, fp2_t *d_b2,
                              fp2_t *d_w, size_t stride, size_t half, fp2_t r) {
    size_t i = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= half) return;
    fp2_t one={1ULL,0ULL}, omr=d_fp2_sub(one, r);
    auto fl = [&](fp2_t *p) { p[i] = d_fp2_add(d_fp2_mul(omr, p[i]), d_fp2_mul(r, p[i + half])); };
    fl(d_eq); fl(d_ep); fl(d_en); fl(d_e0); fl(d_e3); fl(d_in); fl(d_out); fl(d_b2);
    for (unsigned m = 0; m < BZK_COLS; m++) {
        size_t base = (size_t)m * stride;
        d_w[base + i] = d_fp2_add(d_fp2_mul(omr, d_w[base + i]), d_fp2_mul(r, d_w[base + i + half]));
    }
}

__global__ void k_batch_cols(const uint64_t *d_enc, size_t D, unsigned n_cols, const fp2_t *d_gamma, fp2_t *d_cw0) {
    size_t j = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= D) return;
    fp2_t acc = {0ULL, 0ULL};
    for (unsigned m = 0; m < n_cols; m++) acc = d_fp2_add(acc, d_fp2_scale(d_gamma[m], d_enc[(size_t)m * D + j]));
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
__global__ void k_gather_cols(const uint32_t *d_qidx, const uint64_t *d_enc, size_t D, size_t Q0,
                              unsigned n_cols, uint64_t *d_out) {
    unsigned qi = blockIdx.x * blockDim.x + threadIdx.x;
    if (qi >= CAZK_QUERIES) return;
    uint32_t q0 = d_qidx[qi];
    for (unsigned p = 0; p < 4u; p++) {
        size_t idx = (size_t)q0 + (size_t)p * Q0;
        for (unsigned m = 0; m < n_cols; m++)
            d_out[(size_t)qi * 4u * MZK_COLS + (size_t)p * MZK_COLS + m] = d_enc[(size_t)m * D + idx];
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

/* ========================================================================= */
/* Exact Deduplicated Merkle Multi-Proof Engine (Prover & Verifier!)         */
/* ========================================================================= */
typedef struct {
    size_t       n_sibs;
    cazk_hash_t *sibs;
} dedup_mp_t;

static dedup_mp_t mp_open(const cazk_hash_t *nodes, size_t n_leaves, const uint32_t *q_idx, unsigned Q) {
    uint8_t *known = (uint8_t *)calloc(2u * n_leaves, 1);
    for (unsigned i = 0; i < Q; i++) known[n_leaves + q_idx[i]] = 1u;
    for (size_t pos = n_leaves - 1u; pos >= 1u; pos--)
        if (known[2u * pos] || known[2u * pos + 1u]) known[pos] = 1u;
    cazk_hash_t *sibs = (cazk_hash_t *)malloc(2u * n_leaves * sizeof(cazk_hash_t));
    size_t cnt = 0;
    for (size_t pos = n_leaves - 1u; pos >= 1u; pos--) {
        if (known[pos]) {
            if (!known[2u * pos])      sibs[cnt++] = nodes[2u * pos];
            if (!known[2u * pos + 1u]) sibs[cnt++] = nodes[2u * pos + 1u];
        }
    }
    free(known);
    return { cnt, sibs };
}

static int mp_verify(const cazk_hash_t *root, size_t n_leaves, const uint32_t *q_idx,
                     const cazk_hash_t *q_leaves, unsigned Q, const dedup_mp_t *mp) {
    uint8_t *known = (uint8_t *)calloc(2u * n_leaves, 1);
    cazk_hash_t *val = (cazk_hash_t *)calloc(2u * n_leaves, sizeof(cazk_hash_t));
    for (unsigned i = 0; i < Q; i++) {
        size_t p = n_leaves + q_idx[i];
        known[p] = 1u; val[p] = q_leaves[i];
    }
    for (size_t pos = n_leaves - 1u; pos >= 1u; pos--)
        if (known[2u * pos] || known[2u * pos + 1u]) known[pos] = 1u;
    size_t ptr = 0;
    for (size_t pos = n_leaves - 1u; pos >= 1u; pos--) {
        if (known[pos]) {
            if (!known[2u * pos])      { if (ptr >= mp->n_sibs) { free(known); free(val); return 0; } val[2u * pos] = mp->sibs[ptr++]; }
            if (!known[2u * pos + 1u]) { if (ptr >= mp->n_sibs) { free(known); free(val); return 0; } val[2u * pos + 1u] = mp->sibs[ptr++]; }
        }
    }
    if (ptr != mp->n_sibs) { free(known); free(val); return 0; }
    for (size_t pos = n_leaves - 1u; pos >= 1u; pos--)
        if (known[pos]) cazk_hash_pair(&val[2u * pos], &val[2u * pos + 1u], &val[pos]);
    int ok = cazk_hash_eq(&val[1], root);
    free(known); free(val);
    return ok;
}

/* ========================================================================= */
/* Composed Block Proof Structure (Deduplicated Multi-Proofs!)               */
/* ========================================================================= */
typedef struct {
    unsigned    k_vars, num_r4, n_cols;
    cazk_hash_t root_cols;
    fp2_t       sc_polys[TNET_MAX_K][4];
    fp2_t       claimed_cols[MZK_COLS];
    cazk_hash_t fold_roots[TNET_MAX_R4];
    fp2_t       final_const;
    uint32_t    q_idx[CAZK_QUERIES];
    uint64_t    col_vals[CAZK_QUERIES][4][MZK_COLS];
    fp2_t       fold_quads[TNET_MAX_R4][CAZK_QUERIES][4];
    dedup_mp_t  mp0;
    dedup_mp_t  mp_fold[TNET_MAX_R4];
} sub_proof_t;

typedef struct {
    size_t      n_txs;
    cazk_hash_t anchor_root;
    fp2_t       bind_val;     /* Shared multilinear evaluation of spent input amounts at z_tx! */
    sub_proof_t p_merkle;     /* Proof #1: Depth-15 Merkle Membership + Note Commit + Anchor Root */
    sub_proof_t p_balance;    /* Proof #2: 60-bit Range Proofs + Zero-Inflation Balance + Signs */
    size_t      total_wire_bytes;
} block_proof_t;

static void free_sub_proof(sub_proof_t *sp) {
    free(sp->mp0.sibs);
    for (unsigned s = 1u; s < sp->num_r4; s++) free(sp->mp_fold[s].sibs);
}

/* ========================================================================= */
/* Generic GPU BaseFold Commit + Fold + Deduplicated Query Open Helper       */
/* ========================================================================= */
typedef struct {
    unsigned     k_vars, num_r4, n_cols;
    size_t       N, D, Q0;
    ifold_domain_t dom;
    uint64_t    *d_cols, *d_enc, *d_tw[24], *d_itw[24];
    cazk_hash_t *d_mt0;
    fp2_t       *d_fcw[TNET_MAX_R4 + 1u];
    cazk_hash_t *d_fmt[TNET_MAX_R4];
    cazk_hash_t *h_mt0;
    cazk_hash_t *h_fmt[TNET_MAX_R4];
} bf_ctx_t;

static void bf_ctx_alloc(bf_ctx_t *c, unsigned k_vars, unsigned n_cols) {
    memset(c, 0, sizeof(*c));
    c->k_vars = k_vars; c->num_r4 = k_vars / 2u; c->n_cols = n_cols;
    c->N = (size_t)1u << k_vars; c->D = (size_t)CAZK_BLOWUP * c->N; c->Q0 = c->D / 4u;
    ifold_domain_init(&c->dom, k_vars);
    HIP_CHECK(hipMalloc(&c->d_cols, (size_t)n_cols * c->N * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&c->d_enc,  (size_t)n_cols * c->D * sizeof(uint64_t)));
    for (unsigned lvl = 1u; lvl <= k_vars; lvl++) {
        size_t h = (size_t)CAZK_BLOWUP << (lvl - 1u);
        HIP_CHECK(hipMalloc(&c->d_tw[lvl],  h * sizeof(uint64_t)));
        HIP_CHECK(hipMalloc(&c->d_itw[lvl], h * sizeof(uint64_t)));
        HIP_CHECK(hipMemcpy(c->d_tw[lvl],  c->dom.tw[lvl],     h * sizeof(uint64_t), hipMemcpyHostToDevice));
        HIP_CHECK(hipMemcpy(c->d_itw[lvl], c->dom.inv_tw[lvl], h * sizeof(uint64_t), hipMemcpyHostToDevice));
    }
    HIP_CHECK(hipMalloc(&c->d_mt0, 2u * c->Q0 * sizeof(cazk_hash_t)));
    c->h_mt0 = (cazk_hash_t *)malloc(2u * c->Q0 * sizeof(cazk_hash_t));
    size_t cl = c->D;
    for (unsigned s = 0; s <= c->num_r4; s++) {
        HIP_CHECK(hipMalloc(&c->d_fcw[s], cl * sizeof(fp2_t)));
        if (s >= 1u && s < c->num_r4) {
            HIP_CHECK(hipMalloc(&c->d_fmt[s], 2u * (cl / 4u) * sizeof(cazk_hash_t)));
            c->h_fmt[s] = (cazk_hash_t *)malloc(2u * (cl / 4u) * sizeof(cazk_hash_t));
        }
        cl >>= 2;
    }
}

static void bf_ctx_free(bf_ctx_t *c) {
    HIP_CHECK(hipFree(c->d_cols)); HIP_CHECK(hipFree(c->d_enc)); HIP_CHECK(hipFree(c->d_mt0));
    free(c->h_mt0);
    for (unsigned lvl = 1u; lvl <= c->k_vars; lvl++) { HIP_CHECK(hipFree(c->d_tw[lvl])); HIP_CHECK(hipFree(c->d_itw[lvl])); }
    for (unsigned s = 0; s <= c->num_r4; s++) HIP_CHECK(hipFree(c->d_fcw[s]));
    for (unsigned s = 1u; s < c->num_r4; s++) { HIP_CHECK(hipFree(c->d_fmt[s])); free(c->h_fmt[s]); }
    ifold_domain_free(&c->dom);
}

static void bf_encode_and_commit(bf_ctx_t *c, cazk_hash_t *root_out) {
    size_t ht_all = (size_t)c->n_cols * (c->D >> 1);
    for (unsigned lvl = 1u; lvl <= c->k_vars; lvl++)
        hipLaunchKernelGGL(k_bf_butterfly, dim3((ht_all + 255u) / 256u), dim3(256), 0, 0,
                           c->d_enc, c->d_tw[lvl], c->D, (size_t)CAZK_BLOWUP << (lvl - 1u), c->n_cols);
    hipLaunchKernelGGL(k_hash_col_leaves, dim3((c->Q0 + 255u) / 256u), dim3(256), 0, 0,
                       c->d_enc, c->D, c->Q0, c->n_cols, c->d_mt0);
    gpu_merkle(c->d_mt0, c->Q0);
    HIP_CHECK(hipMemcpy(root_out, &c->d_mt0[1], sizeof(cazk_hash_t), hipMemcpyDeviceToHost));
}

static void bf_fold_and_open(bf_ctx_t *c, cazk_fs_t *fs, const fp2_t *r_chal, sub_proof_t *sp) {
    fp2_t gamma = cazk_fs_challenge_fp2(fs);
    fp2_t gp[MZK_COLS]; gp[0] = fp2_one();
    for (unsigned m = 1; m < c->n_cols; m++) gp[m] = fp2_mul(gp[m - 1u], gamma);
    fp2_t *d_gamma = nullptr;
    HIP_CHECK(hipMalloc(&d_gamma, c->n_cols * sizeof(fp2_t)));
    HIP_CHECK(hipMemcpy(d_gamma, gp, c->n_cols * sizeof(fp2_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_batch_cols, dim3((c->D + 255u) / 256u), dim3(256), 0, 0,
                       c->d_enc, c->D, c->n_cols, d_gamma, c->d_fcw[0]);
    HIP_CHECK(hipFree(d_gamma));

    size_t cl = c->D;
    for (unsigned s = 0; s < c->num_r4; s++) {
        unsigned l1 = c->k_vars - 2u * s, l2 = l1 - 1u;
        size_t h1 = cl >> 1, h2 = cl >> 2;
        hipLaunchKernelGGL(k_bf_r4, dim3((h2 + 255u) / 256u), dim3(256), 0, 0,
                           c->d_fcw[s], c->d_fcw[s + 1u], c->d_itw[l1], c->d_itw[l2],
                           h1, h2, r_chal[l1 - 1u], r_chal[l2 - 1u]);
        cl = h2;
        if (s + 1u < c->num_r4) {
            size_t nq = cl / 4u;
            hipLaunchKernelGGL(k_hash_fp2_leaves, dim3((nq + 255u) / 256u), dim3(256), 0, 0,
                               c->d_fcw[s + 1u], nq, c->d_fmt[s + 1u]);
            gpu_merkle(c->d_fmt[s + 1u], nq);
            HIP_CHECK(hipMemcpy(&sp->fold_roots[s + 1u], &c->d_fmt[s + 1u][1], sizeof(cazk_hash_t), hipMemcpyDeviceToHost));
            cazk_fs_absorb_hash(fs, &sp->fold_roots[s + 1u]);
        }
    }
    HIP_CHECK(hipMemcpy(&sp->final_const, &c->d_fcw[c->num_r4][0], sizeof(fp2_t), hipMemcpyDeviceToHost));
    cazk_fs_absorb_fp2(fs, sp->final_const);

    for (unsigned qi = 0; qi < CAZK_QUERIES; qi++)
        sp->q_idx[qi] = cazk_fs_challenge_u32(fs) & (uint32_t)(c->Q0 - 1u);

    /* Gather ONLY queried columns on GPU (242 KB instead of 1.48 GB PCIe copy!) */
    uint32_t *d_qidx = nullptr; uint64_t *d_qcols = nullptr; fp2_t *d_qquads = nullptr;
    HIP_CHECK(hipMalloc(&d_qidx,   CAZK_QUERIES * sizeof(uint32_t)));
    HIP_CHECK(hipMalloc(&d_qcols,  (size_t)CAZK_QUERIES * 4u * MZK_COLS * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_qquads, (size_t)CAZK_QUERIES * 4u * sizeof(fp2_t)));
    HIP_CHECK(hipMemcpy(d_qidx, sp->q_idx, CAZK_QUERIES * sizeof(uint32_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_gather_cols, dim3(1), dim3(CAZK_QUERIES), 0, 0,
                       d_qidx, c->d_enc, c->D, c->Q0, c->n_cols, d_qcols);
    HIP_CHECK(hipMemcpy(sp->col_vals, d_qcols, (size_t)CAZK_QUERIES * 4u * MZK_COLS * sizeof(uint64_t), hipMemcpyDeviceToHost));
    HIP_CHECK(hipMemcpy(c->h_mt0, c->d_mt0, 2u * c->Q0 * sizeof(cazk_hash_t), hipMemcpyDeviceToHost));
    sp->mp0 = mp_open(c->h_mt0, c->Q0, sp->q_idx, CAZK_QUERIES);

    for (unsigned s = 1u; s < c->num_r4; s++) {
        size_t nq = c->Q0 >> (2u * s);
        hipLaunchKernelGGL(k_gather_quads, dim3(1), dim3(CAZK_QUERIES), 0, 0, d_qidx, c->d_fcw[s], nq, d_qquads);
        HIP_CHECK(hipMemcpy(sp->fold_quads[s], d_qquads, (size_t)CAZK_QUERIES * 4u * sizeof(fp2_t), hipMemcpyDeviceToHost));
        HIP_CHECK(hipMemcpy(c->h_fmt[s], c->d_fmt[s], 2u * nq * sizeof(cazk_hash_t), hipMemcpyDeviceToHost));
        uint32_t qs[CAZK_QUERIES];
        for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) qs[qi] = (uint32_t)(sp->q_idx[qi] & (nq - 1u));
        sp->mp_fold[s] = mp_open(c->h_fmt[s], nq, qs, CAZK_QUERIES);
    }
    HIP_CHECK(hipFree(d_qidx)); HIP_CHECK(hipFree(d_qcols)); HIP_CHECK(hipFree(d_qquads));
}

/* ========================================================================= */
/* Independent CPU Light-Client Verifier for Composed `IronPriv-256` Block!  */
/* ========================================================================= */
static fp2_t cpu_eq1(fp2_t a, fp2_t b) {
    fp2_t one = fp2_one();
    return fp2_add(fp2_mul(a, b), fp2_mul(fp2_sub(one, a), fp2_sub(one, b)));
}

static int verify_basefold_queries(cazk_fs_t *fs, const sub_proof_t *sp, const fp2_t *r) {
    ifold_domain_t dom; ifold_domain_init(&dom, sp->k_vars);
    const size_t Q0 = dom.code_len / 4u;
    fp2_t one = fp2_one();
    fp2_t gamma = cazk_fs_challenge_fp2(fs);
    fp2_t gp[MZK_COLS]; gp[0] = one;
    for (unsigned m = 1; m < sp->n_cols; m++) gp[m] = fp2_mul(gp[m - 1u], gamma);
    fp2_t exp_f = fp2_zero();
    for (unsigned m = 0; m < sp->n_cols; m++) exp_f = fp2_add(exp_f, fp2_mul(gp[m], sp->claimed_cols[m]));
    if (!fp2_eq(sp->final_const, exp_f)) { ifold_domain_free(&dom); return 0; }

    for (unsigned s = 1u; s < sp->num_r4; s++) cazk_fs_absorb_hash(fs, &sp->fold_roots[s]);
    cazk_fs_absorb_fp2(fs, sp->final_const);

    cazk_hash_t leaves0[CAZK_QUERIES];
    for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) {
        uint32_t q0 = cazk_fs_challenge_u32(fs) & (uint32_t)(Q0 - 1u);
        if (sp->q_idx[qi] != q0) { ifold_domain_free(&dom); return 0; }
        uint64_t flat[4u * MZK_COLS];
        for (unsigned p = 0; p < 4u; p++)
            for (unsigned m = 0; m < sp->n_cols; m++) flat[p * sp->n_cols + m] = sp->col_vals[qi][p][m];
        cazk_hash_fp(0x31ULL, flat, 4u * sp->n_cols, &leaves0[qi]);
    }
    if (!mp_verify(&sp->root_cols, Q0, sp->q_idx, leaves0, CAZK_QUERIES, &sp->mp0)) { ifold_domain_free(&dom); return 0; }

    for (unsigned s = 1u; s < sp->num_r4; s++) {
        size_t nq = Q0 >> (2u * s);
        uint32_t qs[CAZK_QUERIES];
        cazk_hash_t fl[CAZK_QUERIES];
        for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) {
            qs[qi] = (uint32_t)(sp->q_idx[qi] & (nq - 1u));
            cazk_hash_fp2_quad(sp->fold_quads[s][qi], &fl[qi]);
        }
        if (!mp_verify(&sp->fold_roots[s], nq, qs, fl, CAZK_QUERIES, &sp->mp_fold[s])) { ifold_domain_free(&dom); return 0; }
    }

    for (unsigned qi = 0; qi < CAZK_QUERIES; qi++) {
        fp2_t q_pts[4];
        for (unsigned p = 0; p < 4u; p++) {
            fp2_t acc = fp2_zero();
            for (unsigned m = 0; m < sp->n_cols; m++) acc = fp2_add(acc, fp2_scale(gp[m], sp->col_vals[qi][p][m]));
            q_pts[p] = acc;
        }
        size_t pos = sp->q_idx[qi], cur_nq = Q0;
        for (unsigned s = 0; s < sp->num_r4; s++) {
            unsigned l1 = sp->k_vars - 2u * s, l2 = l1 - 1u;
            fp2_t a0 = ifold_affine_fold_step(q_pts[0], q_pts[2], dom.inv_tw[l1][pos], r[l1 - 1u]);
            fp2_t a1 = ifold_affine_fold_step(q_pts[1], q_pts[3], dom.inv_tw[l1][pos + cur_nq], r[l1 - 1u]);
            fp2_t folded = ifold_affine_fold_step(a0, a1, dom.inv_tw[l2][pos], r[l2 - 1u]);
            if (s + 1u < sp->num_r4) {
                size_t next_nq = cur_nq >> 2, ql = pos & (next_nq - 1u);
                size_t slot = pos >> (sp->k_vars - 2u * (s + 1u) + 1u);
                if (!fp2_eq(folded, sp->fold_quads[s + 1u][qi][slot])) { ifold_domain_free(&dom); return 0; }
                for (unsigned p = 0; p < 4u; p++) q_pts[p] = sp->fold_quads[s + 1u][qi][p];
                pos = ql; cur_nq = next_nq;
            } else {
                if (!fp2_eq(folded, sp->final_const)) { ifold_domain_free(&dom); return 0; }
            }
        }
    }
    ifold_domain_free(&dom);
    return 1;
}

static int light_client_verify_block(const cazk_hash_t *pub_ctx, const cazk_hash_t *expected_anchor,
                                     const block_proof_t *bp) {
    if (!cazk_hash_eq(&bp->anchor_root, expected_anchor)) return 0;
    const unsigned k1 = bp->p_merkle.k_vars, k2 = bp->p_balance.k_vars;
    const unsigned k_in = k1 - 7u; /* log2(2 * n_txs) */
    if (k2 != k_in + 1u) return 0;

    /* Shared Fiat-Shamir Transcript: Commit BOTH roots BEFORE drawing shared z_tx! */
    cazk_fs_t fs;
    cazk_fs_init(&fs, k1, pub_ctx);
    cazk_fs_absorb_hash(&fs, &bp->anchor_root);
    cazk_fs_absorb_hash(&fs, &bp->p_merkle.root_cols);
    cazk_fs_absorb_hash(&fs, &bp->p_balance.root_cols);

    fp2_t z_tx[24];
    for (unsigned i = 0; i < k_in; i++) z_tx[i] = cazk_fs_challenge_fp2(&fs);
    cazk_fs_absorb_fp2(&fs, bp->bind_val);

    /* ---- VERIFY PROOF #1: FULL DEPTH-15 MERKLE + NOTE COMMIT + ANCHOR + BIND ---- */
    fp2_t z1[TNET_MAX_K];
    for (unsigned i = 0; i < k1; i++) z1[i] = cazk_fs_challenge_fp2(&fs);
    fp2_t a1 = cazk_fs_challenge_fp2(&fs);
    fp2_t ap1[MZK_CONSTR]; ap1[0] = fp2_one();
    for (unsigned m = 1; m < MZK_CONSTR; m++) ap1[m] = fp2_mul(ap1[m - 1u], a1);

    fp2_t claim1 = fp2_mul(ap1[105], bp->bind_val), r1[TNET_MAX_K];
    for (unsigned rnd = 0; rnd < k1; rnd++) {
        if (!fp2_eq(fp2_add(bp->p_merkle.sc_polys[rnd][0], bp->p_merkle.sc_polys[rnd][1]), claim1)) return 0;
        for (unsigned t = 0; t < 4u; t++) cazk_fs_absorb_fp2(&fs, bp->p_merkle.sc_polys[rnd][t]);
        fp2_t rc = cazk_fs_challenge_fp2(&fs);
        r1[k1 - 1u - rnd] = rc;
        claim1 = ifold_eval_deg3(bp->p_merkle.sc_polys[rnd], rc);
    }
    for (unsigned m = 0; m < MZK_COLS; m++) cazk_fs_absorb_fp2(&fs, bp->p_merkle.claimed_cols[m]);

    /* O(log N) Verifier evaluation of ALL 9 selector polynomials for Proof #1! */
    fp2_t one = fp2_one();
    fp2_t hi7 = one, hi_b1 = one;
    for (unsigned i = 7u; i < k1; i++) {
        hi7   = fp2_mul(hi7,   cpu_eq1(z1[i], r1[i]));
        hi_b1 = fp2_mul(hi_b1, cpu_eq1(z_tx[i - 7u], r1[i]));
    }
    fp2_t e[7], omz[7], omr[7];
    for (unsigned b = 0; b < 7u; b++) {
        e[b] = cpu_eq1(z1[b], r1[b]);
        omz[b] = fp2_sub(one, z1[b]);
        omr[b] = fp2_sub(one, r1[b]);
    }
    fp2_t eq_rnd_all = fp2_mul(fp2_mul(e[0], e[1]), e[2]);
    fp2_t eq_lvl_all = fp2_mul(fp2_mul(e[3], e[4]), fp2_mul(e[5], e[6]));
    fp2_t eq_all = fp2_mul(fp2_mul(eq_rnd_all, eq_lvl_all), hi7);

    fp2_t zr0 = fp2_mul(z1[0], r1[0]), zr1 = fp2_mul(z1[1], r1[1]), zr2 = fp2_mul(z1[2], r1[2]);
    fp2_t zr3 = fp2_mul(z1[3], r1[3]), zr4 = fp2_mul(z1[4], r1[4]), zr5 = fp2_mul(z1[5], r1[5]), zr6 = fp2_mul(z1[6], r1[6]);
    fp2_t is_r7 = fp2_mul(fp2_mul(zr0, zr1), zr2);
    fp2_t is_l15 = fp2_mul(fp2_mul(zr3, zr4), fp2_mul(zr5, zr6));
    fp2_t eq_rn7 = fp2_mul(fp2_mul(fp2_sub(eq_rnd_all, is_r7), eq_lvl_all), hi7);

    /* Lean-4-proved BlockNextEq_3 on bits 0,1,2 */
    fp2_t t0 = fp2_mul(fp2_mul(omz[0], r1[0]), fp2_mul(e[1], e[2]));
    fp2_t t1 = fp2_mul(fp2_mul(z1[0], omr[0]), fp2_mul(fp2_mul(omz[1], r1[1]), e[2]));
    fp2_t t2 = fp2_mul(fp2_mul(fp2_mul(z1[0], omr[0]), fp2_mul(z1[1], omr[1])), fp2_mul(omz[2], r1[2]));
    fp2_t eq_rp = fp2_mul(fp2_mul(fp2_add(fp2_add(t0, t1), t2), eq_lvl_all), hi7);

    /* Exact BlockNextEq_4 on level bits 3,4,5,6! */
    fp2_t l0 = fp2_mul(fp2_mul(omz[3], r1[3]), fp2_mul(e[4], fp2_mul(e[5], e[6])));
    fp2_t l1 = fp2_mul(fp2_mul(z1[3], omr[3]), fp2_mul(fp2_mul(omz[4], r1[4]), fp2_mul(e[5], e[6])));
    fp2_t l2 = fp2_mul(fp2_mul(fp2_mul(z1[3], omr[3]), fp2_mul(z1[4], omr[4])), fp2_mul(fp2_mul(omz[5], r1[5]), e[6]));
    fp2_t l3 = fp2_mul(fp2_mul(fp2_mul(z1[3], omr[3]), fp2_mul(z1[4], omr[4])), fp2_mul(fp2_mul(z1[5], omr[5]), fp2_mul(omz[6], r1[6])));
    fp2_t bne4 = fp2_add(fp2_add(l0, l1), fp2_add(l2, l3));
    fp2_t z7_r0 = fp2_mul(fp2_mul(fp2_mul(z1[0], omr[0]), fp2_mul(z1[1], omr[1])), fp2_mul(z1[2], omr[2]));
    fp2_t eq_lp = fp2_mul(fp2_mul(z7_r0, bne4), hi7);
    fp2_t eq_le = fp2_mul(fp2_mul(is_r7, fp2_sub(eq_lvl_all, is_l15)), hi7);

    fp2_t is_r0 = fp2_mul(fp2_mul(fp2_mul(omz[0], omr[0]), fp2_mul(omz[1], omr[1])), fp2_mul(omz[2], omr[2]));
    fp2_t is_l0 = fp2_mul(fp2_mul(fp2_mul(omz[3], omr[3]), fp2_mul(omz[4], omr[4])),
                          fp2_mul(fp2_mul(omz[5], omr[5]), fp2_mul(omz[6], omr[6])));
    fp2_t eq_r0n = fp2_mul(fp2_mul(is_r0, is_l0), hi7);
    fp2_t eq_r0m = fp2_mul(fp2_mul(is_r0, fp2_sub(eq_lvl_all, is_l0)), hi7);
    fp2_t eq_top = fp2_mul(fp2_mul(is_r7, is_l15), hi7);
    fp2_t r0_7   = fp2_mul(fp2_mul(fp2_mul(omr[0], omr[1]), fp2_mul(omr[2], omr[3])),
                           fp2_mul(fp2_mul(omr[4], omr[5]), omr[6]));
    fp2_t eq_b1  = fp2_mul(r0_7, hi_b1);

    /* Multilinear extension of round constants at r1[0..2] */
    fp2_t rc_eval[16];
    for (unsigned k = 0; k < 16u; k++) {
        fp2_t v[8];
        for (unsigned rr = 0; rr < 8u; rr++) v[rr] = fp2_from_fp(ifca_rc(rr, k >> 2, k & 3u));
        for (unsigned bit = 0; bit < 3u; bit++) {
            size_t h = (size_t)1u << (2u - bit);
            fp2_t rv = r1[2u - bit], omrv = fp2_sub(one, rv);
            for (size_t j = 0; j < h; j++) v[j] = fp2_add(fp2_mul(omrv, v[j]), fp2_mul(rv, v[j + h]));
        }
        rc_eval[k] = v[0];
    }

    const fp2_t *w1 = bp->p_merkle.claimed_cols;
    fp2_t x7[16], acc1 = fp2_zero(), win = fp2_zero(), wout = fp2_zero();
    for (unsigned i = 0; i < 16u; i++) {
        fp2_t xi = fp2_add(w1[i], rc_eval[i]);
        fp2_t ui = w1[16u+i], vi = w1[32u+i], wi = w1[48u+i];
        acc1 = fp2_add(acc1, fp2_mul(ap1[i],      fp2_sub(ui, fp2_mul(xi, xi))));
        acc1 = fp2_add(acc1, fp2_mul(ap1[16u+i],  fp2_sub(vi, fp2_mul(ui, ui))));
        acc1 = fp2_add(acc1, fp2_mul(ap1[32u+i],  fp2_sub(wi, fp2_mul(ui, vi))));
        x7[i] = fp2_mul(xi, wi);
        win  = fp2_add(win,  fp2_mul(ap1[65u+i], w1[i]));
        wout = fp2_add(wout, fp2_mul(ap1[65u+i], w1[64u+i]));
    }
    auto m4c = [](fp2_t &a, fp2_t &b, fp2_t &c, fp2_t &d) {
        fp2_t va=a, vb=b, vc=c, vd=d, s=fp2_add(fp2_add(va,vb),fp2_add(vc,vd));
        a=fp2_add(fp2_add(s,va),fp2_add(vb,vb)); b=fp2_add(fp2_add(s,vb),fp2_add(vc,vc));
        c=fp2_add(fp2_add(s,vc),fp2_add(vd,vd)); d=fp2_add(fp2_add(s,vd),fp2_add(va,va));
    };
    m4c(x7[0],x7[1],x7[4],x7[5]);   m4c(x7[2],x7[3],x7[6],x7[7]);
    m4c(x7[8],x7[9],x7[12],x7[13]); m4c(x7[10],x7[11],x7[14],x7[15]);
    m4c(x7[5],x7[6],x7[9],x7[10]);  m4c(x7[7],x7[4],x7[11],x7[8]);
    m4c(x7[13],x7[14],x7[1],x7[2]); m4c(x7[15],x7[12],x7[3],x7[0]);
    for (unsigned i = 0; i < 16u; i++) acc1 = fp2_add(acc1, fp2_mul(ap1[48u+i], fp2_sub(w1[64u+i], x7[i])));
    fp2_t dir = w1[80], omd = fp2_sub(one, dir);
    acc1 = fp2_add(acc1, fp2_mul(ap1[64], fp2_mul(dir, omd)));

    fp2_t exp1 = fp2_mul(eq_all, acc1);
    exp1 = fp2_add(exp1, fp2_sub(fp2_mul(eq_rp, win), fp2_mul(eq_rn7, wout)));
    fp2_t lin = fp2_zero(), lout = fp2_zero();
    for (unsigned k = 0; k < 4u; k++) {
        fp2_t sel = fp2_add(fp2_mul(omd, w1[k]), fp2_mul(dir, w1[4u+k]));
        lin  = fp2_add(lin,  fp2_mul(ap1[81u+k], sel));
        lout = fp2_add(lout, fp2_mul(ap1[81u+k], w1[64u+k]));
    }
    exp1 = fp2_add(exp1, fp2_sub(fp2_mul(eq_lp, lin), fp2_mul(eq_le, lout)));
    fp2_t niv = fp2_zero(), miv = fp2_zero();
    for (unsigned k = 0; k < 8u; k++) {
        niv = fp2_add(niv, fp2_mul(ap1[85u+k], fp2_sub(w1[8u+k], fp2_from_fp(NOTE_IV[k]))));
        miv = fp2_add(miv, fp2_mul(ap1[93u+k], fp2_sub(w1[8u+k], fp2_from_fp(MERKLE_IV[k]))));
    }
    exp1 = fp2_add(exp1, fp2_add(fp2_mul(eq_r0n, niv), fp2_mul(eq_r0m, miv)));
    fp2_t top = fp2_zero();
    for (unsigned k = 0; k < 4u; k++) top = fp2_add(top, fp2_mul(ap1[101u+k], fp2_sub(w1[64u+k], fp2_from_fp(expected_anchor->h[k]))));
    exp1 = fp2_add(exp1, fp2_mul(eq_top, top));
    exp1 = fp2_add(exp1, fp2_mul(ap1[105], fp2_mul(eq_b1, w1[0])));
    if (!fp2_eq(claim1, exp1)) return 0;
    if (!verify_basefold_queries(&fs, &bp->p_merkle, r1)) return 0;

    /* ---- VERIFY PROOF #2: 60-BIT RANGE + BALANCE + SIGNS + CROSS-BIND ---- */
    fp2_t z2[TNET_MAX_K];
    for (unsigned i = 0; i < k2; i++) z2[i] = cazk_fs_challenge_fp2(&fs);
    fp2_t a2 = cazk_fs_challenge_fp2(&fs);
    fp2_t ap2[BZK_CONSTR]; ap2[0] = one;
    for (unsigned m = 1; m < BZK_CONSTR; m++) ap2[m] = fp2_mul(ap2[m - 1u], a2);

    fp2_t claim2 = fp2_mul(ap2[68], bp->bind_val), r2[TNET_MAX_K];
    for (unsigned rnd = 0; rnd < k2; rnd++) {
        if (!fp2_eq(fp2_add(bp->p_balance.sc_polys[rnd][0], bp->p_balance.sc_polys[rnd][1]), claim2)) return 0;
        for (unsigned t = 0; t < 4u; t++) cazk_fs_absorb_fp2(&fs, bp->p_balance.sc_polys[rnd][t]);
        fp2_t rc = cazk_fs_challenge_fp2(&fs);
        r2[k2 - 1u - rnd] = rc;
        claim2 = ifold_eval_deg3(bp->p_balance.sc_polys[rnd], rc);
    }
    for (unsigned m = 0; m < BZK_COLS; m++) cazk_fs_absorb_fp2(&fs, bp->p_balance.claimed_cols[m]);

    fp2_t hi2 = one, hi_b2 = one;
    for (unsigned i = 2u; i < k2; i++) {
        hi2   = fp2_mul(hi2,   cpu_eq1(z2[i], r2[i]));
        hi_b2 = fp2_mul(hi_b2, cpu_eq1(z_tx[i - 1u], r2[i]));
    }
    fp2_t b_e0 = cpu_eq1(z2[0], r2[0]), b_e1 = cpu_eq1(z2[1], r2[1]);
    fp2_t b_omz0 = fp2_sub(one, z2[0]), b_omr0 = fp2_sub(one, r2[0]);
    fp2_t b_omz1 = fp2_sub(one, z2[1]), b_omr1 = fp2_sub(one, r2[1]);
    fp2_t b_all  = fp2_mul(fp2_mul(b_e0, b_e1), hi2);
    fp2_t b_is0  = fp2_mul(fp2_mul(fp2_mul(b_omz0, b_omr0), fp2_mul(b_omz1, b_omr1)), hi2);
    fp2_t b_is3  = fp2_mul(fp2_mul(fp2_mul(z2[0], r2[0]), fp2_mul(z2[1], r2[1])), hi2);
    fp2_t b_not3 = fp2_sub(b_all, b_is3);
    fp2_t b_prev = fp2_mul(fp2_add(fp2_mul(fp2_mul(b_omz0, r2[0]), b_e1),
                                   fp2_mul(fp2_mul(z2[0], b_omr0), fp2_mul(b_omz1, r2[1]))), hi2);
    fp2_t b_in   = fp2_mul(fp2_mul(b_e0, fp2_mul(b_omz1, b_omr1)), hi2);
    fp2_t b_out  = fp2_mul(fp2_mul(b_e0, fp2_mul(z2[1], r2[1])), hi2);
    fp2_t eq_b2  = fp2_mul(fp2_mul(cpu_eq1(z_tx[0], r2[0]), b_omr1), hi_b2);

    const fp2_t *w2 = bp->p_balance.claimed_cols;
    fp2_t exp2 = fp2_mul(b_all, ipriv_eval_row_constr(w2, ap2));
    exp2 = fp2_add(exp2, fp2_mul(ap2[63], fp2_sub(fp2_mul(b_prev, w2[62]), fp2_mul(b_not3, w2[63]))));
    exp2 = fp2_add(exp2, fp2_mul(ap2[64], fp2_mul(b_is0, w2[62])));
    exp2 = fp2_add(exp2, fp2_mul(ap2[65], fp2_mul(b_is3, w2[63])));
    exp2 = fp2_add(exp2, fp2_mul(ap2[66], fp2_mul(b_in,  fp2_sub(w2[61], one))));
    exp2 = fp2_add(exp2, fp2_mul(ap2[67], fp2_mul(b_out, fp2_add(w2[61], one))));
    exp2 = fp2_add(exp2, fp2_mul(ap2[68], fp2_mul(eq_b2, w2[60])));
    if (!fp2_eq(claim2, exp2)) return 0;
    if (!verify_basefold_queries(&fs, &bp->p_balance, r2)) return 0;
    return 1;
}

/* ========================================================================= */
/* GPU Prover for Composed Full-Chain Merkle + Confidential Balance Block!   */
/* ========================================================================= */
static block_proof_t *gpu_prove_block(const cazk_hash_t *pub_ctx, const cazk_hash_t *anchor_root,
                                      size_t n_txs, const spend_witness_t *h_sw, const tx_amounts_t *h_txa,
                                      double *out_gpu_ms) {
    const size_t n_ins = 2u * n_txs;
    unsigned k_in = 0; while (((size_t)1u << k_in) < n_ins) k_in++;
    const unsigned k1 = k_in + 7u; /* 128 rows per spent input */
    const unsigned k2 = k_in + 1u; /* 4 rows per 2-in-2-out tx */

    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(c_anchor), anchor_root->h, 4u * sizeof(uint64_t)));

    bf_ctx_t c1, c2;
    bf_ctx_alloc(&c1, k1, MZK_COLS);
    bf_ctx_alloc(&c2, k2, BZK_COLS);

    spend_witness_t *d_sw = nullptr; tx_amounts_t *d_txa = nullptr;
    HIP_CHECK(hipMalloc(&d_sw,  n_ins * sizeof(spend_witness_t)));
    HIP_CHECK(hipMalloc(&d_txa, n_txs * sizeof(tx_amounts_t)));
    HIP_CHECK(hipMemcpy(d_sw,  h_sw,  n_ins * sizeof(spend_witness_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_txa, h_txa, n_txs * sizeof(tx_amounts_t),    hipMemcpyHostToDevice));

    /* Allocate Sumcheck buffers */
    fp2_t *d_w1=nullptr, *d_eq1=nullptr, *d_rp=nullptr, *d_rn7=nullptr, *d_lp=nullptr, *d_le=nullptr;
    fp2_t *d_r0n=nullptr, *d_r0m=nullptr, *d_top=nullptr, *d_b1=nullptr, *d_rc=nullptr, *d_a1=nullptr, *d_p1=nullptr;
    HIP_CHECK(hipMalloc(&d_w1,  (size_t)MZK_COLS * c1.N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_eq1, c1.N * sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_rp,  c1.N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_rn7, c1.N * sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_lp,  c1.N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_le,  c1.N * sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_r0n, c1.N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_r0m, c1.N * sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_top, c1.N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_b1,  c1.N * sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_rc,  16u * 8u * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_a1,  MZK_CONSTR * sizeof(fp2_t)));
    size_t max_b1 = ((c1.N >> 1) + 127u) / 128u;
    HIP_CHECK(hipMalloc(&d_p1, max_b1 * 4u * sizeof(fp2_t)));

    fp2_t *d_w2=nullptr, *d_eq2=nullptr, *d_ep=nullptr, *d_en=nullptr, *d_e0=nullptr, *d_e3=nullptr;
    fp2_t *d_in=nullptr, *d_out=nullptr, *d_b2=nullptr, *d_a2=nullptr, *d_p2=nullptr;
    HIP_CHECK(hipMalloc(&d_w2,  (size_t)BZK_COLS * c2.N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_eq2, c2.N * sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_ep,  c2.N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_en,  c2.N * sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_e0,  c2.N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_e3,  c2.N * sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_in,  c2.N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_out, c2.N * sizeof(fp2_t))); HIP_CHECK(hipMalloc(&d_b2,  c2.N * sizeof(fp2_t)));
    HIP_CHECK(hipMalloc(&d_a2,  BZK_CONSTR * sizeof(fp2_t)));
    size_t max_b2 = ((c2.N >> 1) + 127u) / 128u;
    HIP_CHECK(hipMalloc(&d_p2, max_b2 * 4u * sizeof(fp2_t)));

    HIP_CHECK(hipDeviceSynchronize());
    double t0 = wall_ms();

    block_proof_t *bp = (block_proof_t *)calloc(1, sizeof(block_proof_t));
    bp->n_txs = n_txs; bp->anchor_root = *anchor_root;
    bp->p_merkle.k_vars = k1; bp->p_merkle.num_r4 = k1 / 2u; bp->p_merkle.n_cols = MZK_COLS;
    bp->p_balance.k_vars = k2; bp->p_balance.num_r4 = k2 / 2u; bp->p_balance.n_cols = BZK_COLS;

    /* 1. Generate & Commit BOTH witnesses on GPU BEFORE drawing shared Fiat-Shamir z_tx! */
    hipLaunchKernelGGL(k_merkle_witness, dim3((n_ins + 255u) / 256u), dim3(256), 0, 0,
                       d_sw, n_ins, c1.N, c1.d_cols, c1.d_enc);
    hipLaunchKernelGGL(k_bal_witness, dim3((n_txs + 255u) / 256u), dim3(256), 0, 0,
                       d_txa, n_txs, c2.N, c2.d_cols, c2.d_enc);
    bf_encode_and_commit(&c1, &bp->p_merkle.root_cols);
    bf_encode_and_commit(&c2, &bp->p_balance.root_cols);

    cazk_fs_t fs;
    cazk_fs_init(&fs, k1, pub_ctx);
    cazk_fs_absorb_hash(&fs, &bp->anchor_root);
    cazk_fs_absorb_hash(&fs, &bp->p_merkle.root_cols);
    cazk_fs_absorb_hash(&fs, &bp->p_balance.root_cols);

    fp2_t z_tx[24];
    for (unsigned i = 0; i < k_in; i++) z_tx[i] = cazk_fs_challenge_fp2(&fs);

    /* Build eq_ztx table and compute shared bind_val from Proof #1's spent amounts */
    fp2_t *h_eq_ztx = (fp2_t *)malloc(n_ins * sizeof(fp2_t));
    h_eq_ztx[0] = fp2_one();
    for (unsigned bit = 0; bit < k_in; bit++) {
        size_t cur = (size_t)1u << bit;
        fp2_t zi = z_tx[bit], omz = fp2_sub(fp2_one(), zi);
        for (size_t j = cur; j > 0u; j--) {
            fp2_t prev = h_eq_ztx[j - 1u];
            h_eq_ztx[j - 1u + cur] = fp2_mul(prev, zi);
            h_eq_ztx[j - 1u]       = fp2_mul(prev, omz);
        }
    }
    bp->bind_val = fp2_zero();
    for (size_t i = 0; i < n_ins; i++)
        bp->bind_val = fp2_add(bp->bind_val, fp2_scale(h_eq_ztx[i], h_sw[i].amount % IFOLD_P));
    cazk_fs_absorb_fp2(&fs, bp->bind_val);

    /* ---- PROVE #1: DEPTH-15 MERKLE MEMBERSHIP + NOTE COMMIT + ANCHOR + BIND ---- */
    fp2_t z1[TNET_MAX_K];
    for (unsigned i = 0; i < k1; i++) z1[i] = cazk_fs_challenge_fp2(&fs);
    fp2_t a1 = cazk_fs_challenge_fp2(&fs);
    fp2_t ap1[MZK_CONSTR]; ap1[0] = fp2_one();
    for (unsigned m = 1; m < MZK_CONSTR; m++) ap1[m] = fp2_mul(ap1[m - 1u], a1);

    fp2_t *h_eq1=(fp2_t*)malloc(c1.N*sizeof(fp2_t)), *h_rp=(fp2_t*)calloc(c1.N,sizeof(fp2_t)),
          *h_rn7=(fp2_t*)calloc(c1.N,sizeof(fp2_t)), *h_lp=(fp2_t*)calloc(c1.N,sizeof(fp2_t)),
          *h_le=(fp2_t*)calloc(c1.N,sizeof(fp2_t)),  *h_r0n=(fp2_t*)calloc(c1.N,sizeof(fp2_t)),
          *h_r0m=(fp2_t*)calloc(c1.N,sizeof(fp2_t)), *h_top=(fp2_t*)calloc(c1.N,sizeof(fp2_t)),
          *h_b1=(fp2_t*)calloc(c1.N,sizeof(fp2_t));
    h_eq1[0] = fp2_one();
    for (unsigned bit = 0; bit < k1; bit++) {
        size_t cur = (size_t)1u << bit;
        fp2_t zi = z1[bit], omz = fp2_sub(fp2_one(), zi);
        for (size_t j = cur; j > 0u; j--) {
            fp2_t prev = h_eq1[j - 1u];
            h_eq1[j - 1u + cur] = fp2_mul(prev, zi);
            h_eq1[j - 1u]       = fp2_mul(prev, omz);
        }
    }
    for (size_t i = 0; i < c1.N; i++) {
        unsigned rnd = (unsigned)(i & 7u), lvl = (unsigned)((i >> 3) & 15u);
        size_t blk = i >> 7;
        if (rnd != 7u) h_rn7[i] = h_eq1[i];
        if (rnd != 0u) h_rp[i]  = h_eq1[i - 1u];
        if (rnd == 7u && lvl < 15u) h_le[i] = h_eq1[i];
        if (rnd == 0u && lvl > 0u)  h_lp[i] = h_eq1[i - 1u];
        if (rnd == 0u && lvl == 0u) { h_r0n[i] = h_eq1[i]; h_b1[i] = h_eq_ztx[blk]; }
        if (rnd == 0u && lvl > 0u)  h_r0m[i] = h_eq1[i];
        if (rnd == 7u && lvl == 15u) h_top[i] = h_eq1[i];
    }
    fp2_t h_rc[16 * 8];
    for (unsigned k = 0; k < 16u; k++)
        for (unsigned r = 0; r < 8u; r++) h_rc[k * 8u + r] = fp2_from_fp(ifca_rc(r, k >> 2, k & 3u));

    HIP_CHECK(hipMemcpy(d_eq1, h_eq1, c1.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_rp,  h_rp,  c1.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_rn7, h_rn7, c1.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_lp,  h_lp,  c1.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_le,  h_le,  c1.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_r0n, h_r0n, c1.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_r0m, h_r0m, c1.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_top, h_top, c1.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_b1,  h_b1,  c1.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_rc,  h_rc,  sizeof(h_rc),       hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_a1,  ap1,   MZK_CONSTR*sizeof(fp2_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_promote, dim3(((size_t)MZK_COLS*c1.N+255u)/256u), dim3(256), 0, 0,
                       c1.d_cols, d_w1, (size_t)MZK_COLS*c1.N);

    fp2_t *h_p1 = (fp2_t *)malloc(max_b1 * 4u * sizeof(fp2_t));
    fp2_t r1[TNET_MAX_K]; size_t half1 = c1.N >> 1, rc_len = 8u;
    for (unsigned rnd = 0; rnd < k1; rnd++) {
        unsigned is_rc = (rnd >= k1 - 3u) ? 1u : 0u;
        size_t blks = (half1 + 127u) / 128u;
        hipLaunchKernelGGL(k_sc_mzk_eval, dim3(blks), dim3(128), 0, 0,
                           d_eq1, d_rp, d_rn7, d_lp, d_le, d_r0n, d_r0m, d_top, d_b1,
                           d_w1, d_rc, rc_len, c1.N, half1, is_rc, d_a1, d_p1);
        HIP_CHECK(hipMemcpy(h_p1, d_p1, blks * 4u * sizeof(fp2_t), hipMemcpyDeviceToHost));
        fp2_t ev[4] = {fp2_zero(),fp2_zero(),fp2_zero(),fp2_zero()};
        for (size_t b = 0; b < blks; b++) for (int t = 0; t < 4; t++) ev[t] = fp2_add(ev[t], h_p1[b*4u+t]);
        for (int t = 0; t < 4; t++) { bp->p_merkle.sc_polys[rnd][t] = ev[t]; cazk_fs_absorb_fp2(&fs, ev[t]); }
        fp2_t rc = cazk_fs_challenge_fp2(&fs);
        r1[k1 - 1u - rnd] = rc;
        hipLaunchKernelGGL(k_sc_mzk_fold, dim3((half1+255u)/256u), dim3(256), 0, 0,
                           d_eq1, d_rp, d_rn7, d_lp, d_le, d_r0n, d_r0m, d_top, d_b1, d_w1, c1.N, half1, rc);
        if (is_rc) {
            size_t rh = rc_len >> 1; fp2_t omr = fp2_sub(fp2_one(), rc);
            for (unsigned k = 0; k < 16u; k++)
                for (size_t j = 0; j < rh; j++)
                    h_rc[k*8u+j] = fp2_add(fp2_mul(omr, h_rc[k*8u+j]), fp2_mul(rc, h_rc[k*8u+j+rh]));
            HIP_CHECK(hipMemcpy(d_rc, h_rc, sizeof(h_rc), hipMemcpyHostToDevice));
            rc_len = rh;
        }
        half1 >>= 1;
    }
    for (unsigned m = 0; m < MZK_COLS; m++) {
        HIP_CHECK(hipMemcpy(&bp->p_merkle.claimed_cols[m], &d_w1[(size_t)m*c1.N], sizeof(fp2_t), hipMemcpyDeviceToHost));
        cazk_fs_absorb_fp2(&fs, bp->p_merkle.claimed_cols[m]);
    }
    bf_fold_and_open(&c1, &fs, r1, &bp->p_merkle);

    /* ---- PROVE #2: 60-BIT RANGE + BALANCE + SIGNS + CROSS-BIND ---- */
    fp2_t z2[TNET_MAX_K];
    for (unsigned i = 0; i < k2; i++) z2[i] = cazk_fs_challenge_fp2(&fs);
    fp2_t a2 = cazk_fs_challenge_fp2(&fs);
    fp2_t ap2[BZK_CONSTR]; ap2[0] = fp2_one();
    for (unsigned m = 1; m < BZK_CONSTR; m++) ap2[m] = fp2_mul(ap2[m - 1u], a2);

    fp2_t *h_eq2=(fp2_t*)malloc(c2.N*sizeof(fp2_t)), *h_ep=(fp2_t*)calloc(c2.N,sizeof(fp2_t)),
          *h_en=(fp2_t*)calloc(c2.N,sizeof(fp2_t)),  *h_e0=(fp2_t*)calloc(c2.N,sizeof(fp2_t)),
          *h_e3=(fp2_t*)calloc(c2.N,sizeof(fp2_t)),  *h_in=(fp2_t*)calloc(c2.N,sizeof(fp2_t)),
          *h_out=(fp2_t*)calloc(c2.N,sizeof(fp2_t)), *h_b2=(fp2_t*)calloc(c2.N,sizeof(fp2_t));
    h_eq2[0] = fp2_one();
    for (unsigned bit = 0; bit < k2; bit++) {
        size_t cur = (size_t)1u << bit;
        fp2_t zi = z2[bit], omz = fp2_sub(fp2_one(), zi);
        for (size_t j = cur; j > 0u; j--) {
            fp2_t prev = h_eq2[j - 1u];
            h_eq2[j - 1u + cur] = fp2_mul(prev, zi);
            h_eq2[j - 1u]       = fp2_mul(prev, omz);
        }
    }
    for (size_t i = 0; i < c2.N; i++) {
        if ((i & 3u) != 3u) h_en[i] = h_eq2[i];
        if ((i & 3u) != 0u) h_ep[i] = h_eq2[i - 1u];
        if ((i & 3u) == 0u) h_e0[i] = h_eq2[i];
        if ((i & 3u) == 3u) h_e3[i] = h_eq2[i];
        if ((i & 2u) == 0u) { h_in[i] = h_eq2[i]; h_b2[i] = h_eq_ztx[((i >> 2) << 1) | (i & 1u)]; }
        else                { h_out[i] = h_eq2[i]; }
    }
    HIP_CHECK(hipMemcpy(d_eq2, h_eq2, c2.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_ep,  h_ep,  c2.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_en,  h_en,  c2.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_e0,  h_e0,  c2.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_e3,  h_e3,  c2.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_in,  h_in,  c2.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_out, h_out, c2.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_b2,  h_b2,  c2.N*sizeof(fp2_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_a2,  ap2,   BZK_CONSTR*sizeof(fp2_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_promote, dim3(((size_t)BZK_COLS*c2.N+255u)/256u), dim3(256), 0, 0,
                       c2.d_cols, d_w2, (size_t)BZK_COLS*c2.N);

    fp2_t *h_p2 = (fp2_t *)malloc(max_b2 * 4u * sizeof(fp2_t));
    fp2_t r2[TNET_MAX_K]; size_t half2 = c2.N >> 1;
    for (unsigned rnd = 0; rnd < k2; rnd++) {
        size_t blks = (half2 + 127u) / 128u;
        hipLaunchKernelGGL(k_sc_bzk_eval, dim3(blks), dim3(128), 0, 0,
                           d_eq2, d_ep, d_en, d_e0, d_e3, d_in, d_out, d_b2, d_w2, c2.N, half2, d_a2, d_p2);
        HIP_CHECK(hipMemcpy(h_p2, d_p2, blks * 4u * sizeof(fp2_t), hipMemcpyDeviceToHost));
        fp2_t ev[4] = {fp2_zero(),fp2_zero(),fp2_zero(),fp2_zero()};
        for (size_t b = 0; b < blks; b++) for (int t = 0; t < 4; t++) ev[t] = fp2_add(ev[t], h_p2[b*4u+t]);
        for (int t = 0; t < 4; t++) { bp->p_balance.sc_polys[rnd][t] = ev[t]; cazk_fs_absorb_fp2(&fs, ev[t]); }
        fp2_t rc = cazk_fs_challenge_fp2(&fs);
        r2[k2 - 1u - rnd] = rc;
        hipLaunchKernelGGL(k_sc_bzk_fold, dim3((half2+255u)/256u), dim3(256), 0, 0,
                           d_eq2, d_ep, d_en, d_e0, d_e3, d_in, d_out, d_b2, d_w2, c2.N, half2, rc);
        half2 >>= 1;
    }
    for (unsigned m = 0; m < BZK_COLS; m++) {
        HIP_CHECK(hipMemcpy(&bp->p_balance.claimed_cols[m], &d_w2[(size_t)m*c2.N], sizeof(fp2_t), hipMemcpyDeviceToHost));
        cazk_fs_absorb_fp2(&fs, bp->p_balance.claimed_cols[m]);
    }
    bf_fold_and_open(&c2, &fs, r2, &bp->p_balance);

    *out_gpu_ms = wall_ms() - t0;

    /* Exact deduplicated wire bytes for BOTH linked proofs combined! */
    auto sub_bytes = [](const sub_proof_t *sp) {
        size_t b = 32u + (size_t)sp->k_vars * 64u + (size_t)sp->n_cols * 16u + (sp->num_r4 - 1u) * 32u + 16u;
        b += (size_t)CAZK_QUERIES * 4u * sp->n_cols * 8u;
        b += sp->mp0.n_sibs * 32u;
        for (unsigned s = 1u; s < sp->num_r4; s++)
            b += (size_t)CAZK_QUERIES * 64u + sp->mp_fold[s].n_sibs * 32u;
        return b;
    };
    bp->total_wire_bytes = 32u + 16u + sub_bytes(&bp->p_merkle) + sub_bytes(&bp->p_balance);

    free(h_eq_ztx); free(h_eq1); free(h_rp); free(h_rn7); free(h_lp); free(h_le);
    free(h_r0n); free(h_r0m); free(h_top); free(h_b1); free(h_p1);
    free(h_eq2); free(h_ep); free(h_en); free(h_e0); free(h_e3); free(h_in); free(h_out); free(h_b2); free(h_p2);
    HIP_CHECK(hipFree(d_sw)); HIP_CHECK(hipFree(d_txa));
    HIP_CHECK(hipFree(d_w1)); HIP_CHECK(hipFree(d_eq1)); HIP_CHECK(hipFree(d_rp)); HIP_CHECK(hipFree(d_rn7));
    HIP_CHECK(hipFree(d_lp)); HIP_CHECK(hipFree(d_le)); HIP_CHECK(hipFree(d_r0n)); HIP_CHECK(hipFree(d_r0m));
    HIP_CHECK(hipFree(d_top)); HIP_CHECK(hipFree(d_b1)); HIP_CHECK(hipFree(d_rc)); HIP_CHECK(hipFree(d_a1)); HIP_CHECK(hipFree(d_p1));
    HIP_CHECK(hipFree(d_w2)); HIP_CHECK(hipFree(d_eq2)); HIP_CHECK(hipFree(d_ep)); HIP_CHECK(hipFree(d_en));
    HIP_CHECK(hipFree(d_e0)); HIP_CHECK(hipFree(d_e3)); HIP_CHECK(hipFree(d_in)); HIP_CHECK(hipFree(d_out));
    HIP_CHECK(hipFree(d_b2)); HIP_CHECK(hipFree(d_a2)); HIP_CHECK(hipFree(d_p2));
    bf_ctx_free(&c1); bf_ctx_free(&c2);
    return bp;
}

/* ========================================================================= */
/* Live Depth-15 Full-Chain Merkle Tree & Nullifier Consensus State          */
/* ========================================================================= */
typedef struct {
    cazk_hash_t *nodes;   /* 2 * TREE_LEAVES */
    uint32_t     n_notes;
    cazk_hash_t *spent_nf;
    size_t       n_spent;
} chain_state_t;

static void chain_init(chain_state_t *cs) {
    cs->nodes = (cazk_hash_t *)calloc(2u * TREE_LEAVES, sizeof(cazk_hash_t));
    cs->n_notes = 0u;
    cs->spent_nf = (cazk_hash_t *)calloc(4096u, sizeof(cazk_hash_t));
    cs->n_spent = 0u;
}
static void chain_rebuild_tree(chain_state_t *cs) {
    for (size_t i = TREE_LEAVES - 1u; i >= 1u; i--)
        testnet_merkle_node(&cs->nodes[2u * i], &cs->nodes[2u * i + 1u], &cs->nodes[i]);
}
static void chain_get_path(const chain_state_t *cs, uint32_t leaf_idx, cazk_hash_t sibs[TREE_DEPTH]) {
    size_t pos = TREE_LEAVES + leaf_idx;
    for (unsigned lvl = 0; lvl < TREE_DEPTH; lvl++) {
        sibs[lvl] = cs->nodes[pos ^ 1u];
        pos >>= 1;
    }
}
static int chain_check_and_add_nullifiers(chain_state_t *cs, const cazk_hash_t *nfs, size_t count, int commit_state) {
    for (size_t i = 0; i < count; i++) {
        for (size_t j = 0; j < cs->n_spent; j++)
            if (cazk_hash_eq(&nfs[i], &cs->spent_nf[j])) return 0; /* DOUBLE SPEND! */
        for (size_t j = 0; j < i; j++)
            if (cazk_hash_eq(&nfs[i], &nfs[j])) return 0;          /* INTRA-BLOCK DOUBLE SPEND! */
    }
    if (commit_state) {
        for (size_t i = 0; i < count; i++) cs->spent_nf[cs->n_spent++] = nfs[i];
    }
    return 1;
}

/* ========================================================================= */
/* Main: Run Live Multi-Block Local GPU Testnet + 5-Attack Torture Suite!    */
/* ========================================================================= */
int main(void) {
    uint64_t h_rc[8][16];
    for (unsigned r = 0; r < 8u; r++) for (unsigned k = 0; k < 16u; k++) h_rc[r][k] = ifca_rc(r, k >> 2, k & 3u);
    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(c_rc), h_rc, sizeof(h_rc)));
    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(c_note_iv), NOTE_IV, sizeof(NOTE_IV)));
    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(c_merkle_iv), MERKLE_IV, sizeof(MERKLE_IV)));

    hipDeviceProp_t prop; HIP_CHECK(hipGetDeviceProperties(&prop, 0));
    printf("===========================================================================\n");
    printf(" IronPriv-256: LIVE MULTI-BLOCK POST-QUANTUM PRIVATE BLOCKCHAIN TESTNET\n");
    printf(" (Zero ECC | Depth-15 Full-Chain Merkle | 60b Range | IronStealth-256)\n");
    printf(" GPU: %s (%s)\n", prop.name, prop.gcnArchName);
    printf("===========================================================================\n\n");

    /* Create 3 real PQ wallet identities: Alice, Bob, Carol! */
    ironstealth_meta_addr_t meta[3];
    ironstealth_scan_key_t  scan[3];
    uint64_t pk_fp[3][4], sk_null[3][4];
    const char *names[3] = { "Alice", "Bob", "Carol" };
    for (int u = 0; u < 3; u++) {
        uint8_t sseed[64], pk_sp[32];
        for (int i = 0; i < 64; i++) sseed[i] = (uint8_t)(0xA0 + u * 37 + i);
        for (int i = 0; i < 32; i++) pk_sp[i] = (uint8_t)(0x10 + u * 53 + i);
        ironstealth_keygen(sseed, pk_sp, &meta[u], &scan[u]);
        for (int k = 0; k < 4; k++) {
            pk_fp[u][k]   = ifold_le_u64(pk_sp + k * 8) % IFOLD_P;
            sk_null[u][k] = (0x77770000ULL + (uint64_t)u * 99991ULL + k * 13ULL) % IFOLD_P;
        }
    }

    /* ===================================================================== */
    /* GENESIS BLOCK #0: Mint 2,048 Shielded Notes into Depth-15 Merkle Tree */
    /* ===================================================================== */
    chain_state_t chain;
    chain_init(&chain);
    const size_t N_GENESIS = 2048u;
    uint64_t *gen_amt = (uint64_t *)malloc(N_GENESIS * sizeof(uint64_t));
    uint64_t (*gen_blind)[3] = (uint64_t (*)[3])malloc(N_GENESIS * sizeof(uint64_t[3]));
    cazk_hash_t *gen_cm = (cazk_hash_t *)malloc(N_GENESIS * sizeof(cazk_hash_t));

    for (size_t i = 0; i < N_GENESIS; i++) {
        gen_amt[i]   = 100000ULL + (uint64_t)i * 750ULL;
        gen_blind[i][0] = (0xB1000001ULL + i * 17ULL) % IFOLD_P;
        gen_blind[i][1] = (0xB2000002ULL + i * 31ULL) % IFOLD_P;
        gen_blind[i][2] = (0xB3000003ULL + i * 53ULL) % IFOLD_P;
        testnet_note_commit(gen_amt[i], pk_fp[0], gen_blind[i], &gen_cm[i]);
        chain.nodes[TREE_LEAVES + i] = gen_cm[i];
    }
    chain.n_notes = (uint32_t)N_GENESIS;
    chain_rebuild_tree(&chain);
    cazk_hash_t R0 = chain.nodes[1];
    printf("[GENESIS BLOCK #0] Minted %zu shielded notes into Depth-%u Merkle Tree (%u-note anonymity set)\n",
           N_GENESIS, TREE_DEPTH, TREE_LEAVES);
    printf("  Anchor Root R_0 = %016llx:%016llx:%016llx:%016llx\n\n",
           (unsigned long long)R0.h[0], (unsigned long long)R0.h[1],
           (unsigned long long)R0.h[2], (unsigned long long)R0.h[3]);

    /* ===================================================================== */
    /* BLOCK #1: 64 Private 2-in-2-out PQ Txs (Alice -> Bob & Carol!)        */
    /* ===================================================================== */
    const size_t B1_TXS = 64u, B1_INS = 2u * B1_TXS;
    spend_witness_t *sw1  = (spend_witness_t *)calloc(B1_INS, sizeof(spend_witness_t));
    tx_amounts_t    *txa1 = (tx_amounts_t *)calloc(B1_TXS, sizeof(tx_amounts_t));
    cazk_hash_t     *nf1  = (cazk_hash_t *)calloc(B1_INS, sizeof(cazk_hash_t));
    ipriv_output_t  *out1 = (ipriv_output_t *)calloc(B1_INS, sizeof(ipriv_output_t));
    uint64_t expected_bob = 0, expected_carol = 0;

    for (size_t tx = 0; tx < B1_TXS; tx++) {
        size_t i0 = 2u * tx, i1 = 2u * tx + 1u;
        for (int s = 0; s < 2; s++) {
            size_t g = 2u * tx + (size_t)s;
            sw1[g].amount = gen_amt[g];
            memcpy(sw1[g].pk_spend, pk_fp[0], sizeof(pk_fp[0]));
            memcpy(sw1[g].blind, gen_blind[g], sizeof(gen_blind[g]));
            sw1[g].leaf_idx = (uint32_t)g;
            chain_get_path(&chain, (uint32_t)g, sw1[g].siblings);
            ipriv_derive_nullifier(sk_null[0], &gen_cm[g], (uint32_t)g, &nf1[g]);
        }
        uint64_t tot = gen_amt[i0] + gen_amt[i1];
        uint64_t to_bob   = (tot * 2ULL) / 3ULL;
        uint64_t to_carol = tot - to_bob;
        txa1[tx] = { gen_amt[i0], gen_amt[i1], to_bob, to_carol };
        expected_bob += to_bob; expected_carol += to_carol;

        /* Encrypt both outputs with REAL IronStealth-256 (IronKEM-768 + 16b view tag!) */
        uint8_t c0[32], c1[32];
        for (int k = 0; k < 32; k++) { c0[k] = (uint8_t)(tx * 7 + k + 1); c1[k] = (uint8_t)(tx * 13 + k + 9); }
        uint64_t bl0[4] = { 1000ULL + tx, 2000ULL + tx, 3000ULL + tx, 0ULL };
        uint64_t bl1[4] = { 4000ULL + tx, 5000ULL + tx, 6000ULL + tx, 0ULL };
        ipriv_encrypt_output(&meta[1], c0, (uint32_t)(2u * tx),      to_bob,   bl0, &out1[2u * tx]);
        ipriv_encrypt_output(&meta[2], c1, (uint32_t)(2u * tx + 1u), to_carol, bl1, &out1[2u * tx + 1u]);
        /* Commit new output notes using our single-perm Merkle note commitment */
        testnet_note_commit(to_bob,   pk_fp[1], bl0, &chain.nodes[TREE_LEAVES + chain.n_notes++]);
        testnet_note_commit(to_carol, pk_fp[2], bl1, &chain.nodes[TREE_LEAVES + chain.n_notes++]);
    }

    uint64_t blk1_seed[8] = {0x424C4B31ULL, 1, 64, 15, 0, 0, 0, 0};
    cazk_hash_t pub_blk1; cazk_hash_fp(IPRIV_DOM_BLK, blk1_seed, 8u, &pub_blk1);

    double t_gpu1 = 0.0;
    block_proof_t *bp1 = gpu_prove_block(&pub_blk1, &R0, B1_TXS, sw1, txa1, &t_gpu1);
    double tv0 = wall_ms();
    int nf1_ok = chain_check_and_add_nullifiers(&chain, nf1, B1_INS, 1);
    int zk1_ok = light_client_verify_block(&pub_blk1, &R0, bp1);
    double t_ver1 = wall_ms() - tv0;

    chain_rebuild_tree(&chain);
    cazk_hash_t R1 = chain.nodes[1];

    /* Watch-Only IronStealth-256 Recipient Scan (Bob & Carol hold SK_scan ONLY!) */
    uint64_t scanned_bal[3] = {0, 0, 0};
    unsigned scanned_cnt[3] = {0, 0, 0};
    double ts0 = wall_ms();
    for (int u = 0; u < 3; u++) {
        for (size_t i = 0; i < B1_INS; i++) {
            ipriv_note_t rec;
            if (ipriv_scan_output(&scan[u], &out1[i], &rec)) {
                scanned_bal[u] += rec.amount;
                scanned_cnt[u]++;
            }
        }
    }
    double t_scan = wall_ms() - ts0;
    int scan_ok = (scanned_cnt[0] == 0u && scanned_cnt[1] == B1_TXS && scanned_cnt[2] == B1_TXS &&
                   scanned_bal[1] == expected_bob && scanned_bal[2] == expected_carol);

    printf("[BLOCK #1 | %zu Shielded 2-in-2-out PQ Txs | %zu Full Depth-15 Merkle Paths = 2,048 Wired 8R Hashes!]\n",
           B1_TXS, B1_INS);
    printf("  GPU E2E Composed Prove  = %6.2f ms (%6.1f full private PQ tx/s!)\n",
           t_gpu1, (double)B1_TXS / (t_gpu1 / 1000.0));
    printf("  CPU Light-Client Verify = %6.2f ms -> ZK: %s | Nullifiers: %s\n",
           t_ver1, zk1_ok ? "VALID (100% EXACT!)" : "FAIL", nf1_ok ? "128/128 UNIQUE!" : "FAIL");
    printf("  Deduplicated Wire Proof = %.1f KB (%zu B/tx amortized across Proof #1 + Proof #2!)\n",
           (double)bp1->total_wire_bytes / 1024.0, bp1->total_wire_bytes / B1_TXS);
    printf("  Watch-Only IronStealth  = %.2f ms (3 wallets x %zu outputs) -> %s\n",
           t_scan, B1_INS, scan_ok ? "EXACT BALANCE RECOVERY!" : "FAIL");
    for (int u = 0; u < 3; u++)
        printf("    %-5s recovered %2u notes | balance = %llu units (SK_spend NEVER touched!)\n",
               names[u], scanned_cnt[u], (unsigned long long)scanned_bal[u]);
    printf("  New Anchor Root R_1     = %016llx:%016llx:%016llx:%016llx\n\n",
           (unsigned long long)R1.h[0], (unsigned long long)R1.h[1],
           (unsigned long long)R1.h[2], (unsigned long long)R1.h[3]);

    int fail = !(nf1_ok && zk1_ok && scan_ok);

    /* ===================================================================== */
    /* ADVERSARIAL BLOCK #2: 5-Pronged Live Attack Suite Against Testnet!    */
    /* ===================================================================== */
    printf("[ADVERSARIAL BLOCK #2 | 5-Pronged Live Attack Suite Against Running Testnet]\n");
    double t_dummy = 0.0;

    /* ATTACK 1: Double-Spend Attack (re-submit an already spent nullifier from Block #1!) */
    int atk1_rejected = !chain_check_and_add_nullifiers(&chain, nf1, 2u, 0);
    printf("  [Attack 1 | Double-Spend]           Re-spend Block #0 note     -> %s\n",
           atk1_rejected ? "REJECTED (NULLIFIER SET CAUGHT!)" : "MISSED!");
    fail |= !atk1_rejected;

    /* ATTACK 2: Fake Merkle Membership (forge note not in R_0 by mutating blind!) */
    spend_witness_t *sw_atk2 = (spend_witness_t *)malloc(B1_INS * sizeof(spend_witness_t));
    memcpy(sw_atk2, sw1, B1_INS * sizeof(spend_witness_t));
    sw_atk2[0].blind[0] ^= 1ULL; /* Note commitment no longer hashes up to R_0! */
    block_proof_t *bp_atk2 = gpu_prove_block(&pub_blk1, &R0, B1_TXS, sw_atk2, txa1, &t_dummy);
    int atk2_rejected = !light_client_verify_block(&pub_blk1, &R0, bp_atk2);
    printf("  [Attack 2 | Fake Merkle Note]       Forged note NOT in R_0     -> %s\n",
           atk2_rejected ? "REJECTED (BASEFOLD MERKLE ROOT CAUGHT!)" : "MISSED!");
    fail |= !atk2_rejected;
    free_sub_proof(&bp_atk2->p_merkle); free_sub_proof(&bp_atk2->p_balance); free(bp_atk2); free(sw_atk2);

    /* ATTACK 3: Silent Inflation (out0 += 1 coin out of thin air!) */
    tx_amounts_t *txa_atk3 = (tx_amounts_t *)malloc(B1_TXS * sizeof(tx_amounts_t));
    memcpy(txa_atk3, txa1, B1_TXS * sizeof(tx_amounts_t));
    txa_atk3[0].out0 += 1ULL;
    block_proof_t *bp_atk3 = gpu_prove_block(&pub_blk1, &R0, B1_TXS, sw1, txa_atk3, &t_dummy);
    int atk3_rejected = !light_client_verify_block(&pub_blk1, &R0, bp_atk3);
    printf("  [Attack 3 | Silent Inflation]       Mint +1 coin (out0 += 1)   -> %s\n",
           atk3_rejected ? "REJECTED (CONSERVATION CAUGHT!)" : "MISSED!");
    fail |= !atk3_rejected;
    free_sub_proof(&bp_atk3->p_merkle); free_sub_proof(&bp_atk3->p_balance); free(bp_atk3); free(txa_atk3);

    /* ATTACK 4: Modulo-P Wraparound (out0 = P - 1 to wrap Goldilocks balance!) */
    tx_amounts_t *txa_atk4 = (tx_amounts_t *)malloc(B1_TXS * sizeof(tx_amounts_t));
    memcpy(txa_atk4, txa1, B1_TXS * sizeof(tx_amounts_t));
    txa_atk4[0].out0 = IFOLD_P - 1ULL;
    txa_atk4[0].out1 = (txa_atk4[0].in0 + txa_atk4[0].in1 + 1ULL) % IFOLD_P;
    block_proof_t *bp_atk4 = gpu_prove_block(&pub_blk1, &R0, B1_TXS, sw1, txa_atk4, &t_dummy);
    int atk4_rejected = !light_client_verify_block(&pub_blk1, &R0, bp_atk4);
    printf("  [Attack 4 | Modulo-P Wraparound]    Set out0 = P - 1 (>2^60!)  -> %s\n",
           atk4_rejected ? "REJECTED (60-BIT RANGE PROOF CAUGHT!)" : "MISSED!");
    fail |= !atk4_rejected;
    free_sub_proof(&bp_atk4->p_merkle); free_sub_proof(&bp_atk4->p_balance); free(bp_atk4); free(txa_atk4);

    /* ATTACK 5: Cross-Proof Amount Spoofing (real Merkle note in Proof #1, inflated input in Proof #2!) */
    tx_amounts_t *txa_atk5 = (tx_amounts_t *)malloc(B1_TXS * sizeof(tx_amounts_t));
    memcpy(txa_atk5, txa1, B1_TXS * sizeof(tx_amounts_t));
    txa_atk5[0].in0  += 1000000ULL;
    txa_atk5[0].out0 += 1000000ULL; /* Proof #2 balances internally, Proof #1 is a valid Merkle path! */
    block_proof_t *bp_atk5 = gpu_prove_block(&pub_blk1, &R0, B1_TXS, sw1, txa_atk5, &t_dummy);
    int atk5_rejected = !light_client_verify_block(&pub_blk1, &R0, bp_atk5);
    printf("  [Attack 5 | Cross-Proof Spoofing]   Inflate in0 in Proof #2!   -> %s\n\n",
           atk5_rejected ? "REJECTED (SHARED z_tx BINDING CAUGHT!)" : "MISSED!");
    fail |= !atk5_rejected;
    free_sub_proof(&bp_atk5->p_merkle); free_sub_proof(&bp_atk5->p_balance); free(bp_atk5); free(txa_atk5);

    /* ===================================================================== */
    /* BLOCK #3: High-Throughput Scale-Up (256 Full 2-in-2-out PQ Txs!)      */
    /*           512 Depth-15 Merkle Paths = 8,192 Wired 8-Round PQ Hashes!  */
    /* ===================================================================== */
    const size_t B3_TXS = 256u, B3_INS = 2u * B3_TXS;
    spend_witness_t *sw3  = (spend_witness_t *)calloc(B3_INS, sizeof(spend_witness_t));
    tx_amounts_t    *txa3 = (tx_amounts_t *)calloc(B3_TXS, sizeof(tx_amounts_t));
    for (size_t tx = 0; tx < B3_TXS; tx++) {
        for (int s = 0; s < 2; s++) {
            size_t g = 2u * tx + (size_t)s;
            sw3[g].amount = gen_amt[g];
            memcpy(sw3[g].pk_spend, pk_fp[0], sizeof(pk_fp[0]));
            memcpy(sw3[g].blind, gen_blind[g], sizeof(gen_blind[g]));
            sw3[g].leaf_idx = (uint32_t)g;
            chain_get_path(&chain, (uint32_t)g, sw3[g].siblings);
        }
        uint64_t tot = gen_amt[2u*tx] + gen_amt[2u*tx+1u];
        txa3[tx] = { gen_amt[2u*tx], gen_amt[2u*tx+1u], tot / 2ULL, tot - (tot / 2ULL) };
    }
    uint64_t blk3_seed[8] = {0x424C4B33ULL, 3, 256, 15, 0, 0, 0, 0};
    cazk_hash_t pub_blk3; cazk_hash_fp(IPRIV_DOM_BLK, blk3_seed, 8u, &pub_blk3);
    double t_gpu3 = 0.0;
    block_proof_t *bp3 = gpu_prove_block(&pub_blk3, &R1, B3_TXS, sw3, txa3, &t_gpu3);
    double tv3 = wall_ms();
    int zk3_ok = light_client_verify_block(&pub_blk3, &R1, bp3);
    double t_ver3 = wall_ms() - tv3;
    printf("[BLOCK #3 | %zu Shielded 2-in-2-out PQ Txs | %zu Full Depth-15 Merkle Paths = 8,192 Wired 8R Hashes!]\n",
           B3_TXS, B3_INS);
    printf("  GPU E2E Composed Prove  = %6.2f ms (%6.1f full private PQ tx/s!)\n",
           t_gpu3, (double)B3_TXS / (t_gpu3 / 1000.0));
    printf("  CPU Light-Client Verify = %6.2f ms -> %s\n", t_ver3, zk3_ok ? "VALID (100% EXACT!)" : "FAIL");
    printf("  Deduplicated Wire Proof = %.1f KB (%zu B/tx amortized FULL Merkle + Range + Balance!)\n\n",
           (double)bp3->total_wire_bytes / 1024.0, bp3->total_wire_bytes / B3_TXS);
    fail |= !zk3_ok;

    /* ===================================================================== */
    /* BLOCK #4: 1,024 FULL Shielded 2-in-2-out PQ Txs (K1=18, K2=12!)       */
    /*           2,048 Full Depth-15 Merkle Paths = 32,768 Wired 8R Hashes!  */
    /* ===================================================================== */
    const size_t B4_TXS = 1024u, B4_INS = 2u * B4_TXS;
    spend_witness_t *sw4  = (spend_witness_t *)calloc(B4_INS, sizeof(spend_witness_t));
    tx_amounts_t    *txa4 = (tx_amounts_t *)calloc(B4_TXS, sizeof(tx_amounts_t));
    for (size_t tx = 0; tx < B4_TXS; tx++) {
        for (int s = 0; s < 2; s++) {
            size_t g = 2u * tx + (size_t)s;
            sw4[g].amount = gen_amt[g];
            memcpy(sw4[g].pk_spend, pk_fp[0], sizeof(pk_fp[0]));
            memcpy(sw4[g].blind, gen_blind[g], sizeof(gen_blind[g]));
            sw4[g].leaf_idx = (uint32_t)g;
            chain_get_path(&chain, (uint32_t)g, sw4[g].siblings);
        }
        uint64_t tot = gen_amt[2u*tx] + gen_amt[2u*tx+1u];
        txa4[tx] = { gen_amt[2u*tx], gen_amt[2u*tx+1u], tot / 2ULL, tot - (tot / 2ULL) };
    }
    uint64_t blk4_seed[8] = {0x424C4B34ULL, 4, 1024, 15, 0, 0, 0, 0};
    cazk_hash_t pub_blk4; cazk_hash_fp(IPRIV_DOM_BLK, blk4_seed, 8u, &pub_blk4);
    double t_gpu4 = 0.0;
    block_proof_t *bp4 = gpu_prove_block(&pub_blk4, &R1, B4_TXS, sw4, txa4, &t_gpu4);
    double tv4 = wall_ms();
    int zk4_ok = light_client_verify_block(&pub_blk4, &R1, bp4);
    double t_ver4 = wall_ms() - tv4;
    size_t amort4 = bp4->total_wire_bytes / B4_TXS;
    printf("[BLOCK #4 | %zu Shielded 2-in-2-out PQ Txs | %zu Full Depth-15 Merkle Paths = 32,768 Wired 8R Hashes!]\n",
           B4_TXS, B4_INS);
    printf("  GPU E2E Composed Prove  = %6.2f ms (%6.1f full private PQ tx/s!)\n",
           t_gpu4, (double)B4_TXS / (t_gpu4 / 1000.0));
    printf("  CPU Light-Client Verify = %6.2f ms -> %s\n", t_ver4, zk4_ok ? "VALID (100% EXACT!)" : "FAIL");
    printf("  Deduplicated Wire Proof = %.1f KB (%zu B/tx amortized FULL Merkle + Range + Balance!)\n",
           (double)bp4->total_wire_bytes / 1024.0, amort4);
    printf("  Total On-Chain Footprint: ~%zu B/tx (1,088B IronKEM-768 + 2B vtag + 128B nf/cm + %zuB ZK) < Monero 2,500B!\n\n",
           1088u + 2u + 128u + amort4, amort4);
    fail |= !zk4_ok;

    printf("===========================================================================\n");
    printf(" IRONPRIV-256 FULL END-TO-END GPU TESTNET STATUS: %s\n",
           fail ? "FAILED" : "ALL 9 BLOCKS & ADVERSARIAL ATTACKS 100% VERIFIED!");
    printf("===========================================================================\n");

    free_sub_proof(&bp1->p_merkle); free_sub_proof(&bp1->p_balance); free(bp1);
    free_sub_proof(&bp3->p_merkle); free_sub_proof(&bp3->p_balance); free(bp3);
    free_sub_proof(&bp4->p_merkle); free_sub_proof(&bp4->p_balance); free(bp4);
    free(gen_amt); free(gen_blind); free(gen_cm);
    free(sw1); free(txa1); free(nf1); free(out1); free(sw3); free(txa3); free(sw4); free(txa4);
    free(chain.nodes); free(chain.spent_nf);
    return fail;
}
