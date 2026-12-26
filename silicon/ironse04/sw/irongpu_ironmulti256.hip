/*
 * IronGPU-IronMulti256: AMD Radeon AI PRO R9700 `3-of-5` PQ Multisig Batch Verifier
 * =================================================================================
 * Verifies 4,096 FULL `3-of-5` Post-Quantum Multisig transactions (= 12,288
 * IronSign-256 verifications + 12,288 Policy Merkle proofs!) in parallel on
 * AMD Radeon AI PRO R9700 (`gfx1201`) with bit-exact CPU↔GPU parity and a
 * tampered negative control!
 */
#include <hip/hip_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <chrono>
#include <vector>

#include "ironmulti256.h"

#define HIP_CHECK(x) do { hipError_t e = (x); if (e != hipSuccess) { \
    fprintf(stderr, "HIP ERR %d (%s) at %s:%d\n", (int)e, hipGetErrorString(e), __FILE__, __LINE__); exit(1); } } while(0)

struct GpuU128 { uint64_t lo, hi; };

__device__ __forceinline__ GpuU128 g_xor(GpuU128 a, GpuU128 b) { return { a.lo ^ b.lo, a.hi ^ b.hi }; }
__device__ __forceinline__ GpuU128 g_and(GpuU128 a, GpuU128 b) { return { a.lo & b.lo, a.hi & b.hi }; }
__device__ __forceinline__ GpuU128 g_not(GpuU128 a)            { return { ~a.lo, ~a.hi }; }

__device__ __forceinline__ GpuU128 g_ror(GpuU128 v, unsigned r) {
    r &= 127u;
    if (r == 0u) return v;
    if (r < 64u) return { (v.lo >> r) | (v.hi << (64u - r)), (v.hi >> r) | (v.lo << (64u - r)) };
    if (r == 64u) return { v.hi, v.lo };
    unsigned s = r - 64u;
    return { (v.hi >> s) | (v.lo << (64u - s)), (v.lo >> s) | (v.hi << (64u - s)) };
}

__device__ __forceinline__ GpuU128 g_rc(unsigned r) {
    const uint64_t c_lo = 0xC3C3969687654321ULL;
    const uint64_t c_hi = 0x517CC1B727220A95ULL;
    uint64_t m = (uint64_t)(r + 1u);
    uint64_t p0 = (c_lo & 0xFFFFFFFFULL) * m;
    uint64_t p1 = (c_lo >> 32) * m + (p0 >> 32);
    uint64_t res_lo = (p0 & 0xFFFFFFFFULL) | (p1 << 32);
    uint64_t res_hi = c_hi * m + (p1 >> 32);
    return { res_lo ^ 0xA5A5F0F012345678ULL, res_hi ^ 0x9E3779B97F4A7C15ULL };
}

__device__ __forceinline__ void g_ip640_perm12(GpuU128 x[5]) {
    #pragma unroll
    for (unsigned r = 0; r < 12u; ++r) {
        GpuU128 c0 = x[0], c1 = x[1], c2 = g_xor(x[2], g_rc(r)), c3 = x[3], c4 = x[4];
        GpuU128 c02 = g_xor(c0, c2), c01 = g_xor(c0, c1), c13 = g_xor(c1, c3);
        GpuU128 a0 = g_and(c0, c1);
        GpuU128 a1 = g_and(c0, c4);
        GpuU128 a2 = g_and(c02, g_xor(c01, c3));
        GpuU128 a3 = g_and(g_xor(c1, c2), c13);
        GpuU128 a4 = g_and(g_xor(c01, c2), g_xor(g_xor(c01, c3), c4));
        GpuU128 a5 = g_and(c3, g_xor(c0, c4));
        GpuU128 a6 = g_and(g_xor(c02, c3), g_xor(c02, c4));
        GpuU128 s0 = g_not(g_xor(g_xor(c01, a3), a1));
        GpuU128 s1 = g_xor(g_xor(g_xor(c2, c3), c4), g_xor(a0, a5));
        GpuU128 s2 = g_not(g_xor(g_xor(c4, c2), g_xor(a2, a6)));
        GpuU128 s3 = g_xor(g_xor(g_xor(c13, c4), c0), g_xor(a6, a5));
        GpuU128 s4 = g_not(g_xor(g_xor(c3, c01), g_xor(a4, a5)));
        GpuU128 t0 = s0, t1 = g_ror(s1, 7u), t2 = g_ror(s2, 29u), t3 = g_ror(s3, 61u), t4 = g_ror(s4, 103u);
        GpuU128 p  = g_xor(g_xor(t0, t1), g_xor(g_xor(t2, t3), t4));
        GpuU128 d  = g_xor(g_ror(p, 1u), g_ror(p, 37u));
        GpuU128 u0 = g_xor(t0, d), u1 = g_xor(t1, d), u2 = g_xor(t2, d), u3 = g_xor(t3, d), u4 = g_xor(t4, d);
        x[0] = g_xor(u0, g_xor(g_ror(u0, 19u), g_ror(u0, 73u)));
        x[1] = g_xor(u1, g_xor(g_ror(u1, 39u), g_ror(u1, 113u)));
        x[2] = g_xor(u2, g_xor(g_ror(u2, 6u),  g_ror(u2, 53u)));
        x[3] = g_xor(u3, g_xor(g_ror(u3, 17u), g_ror(u3, 67u)));
        x[4] = g_xor(u4, g_xor(g_ror(u4, 41u), g_ror(u4, 83u)));
    }
}

__device__ __forceinline__ void g_tweak_hash(
    GpuU128 &o0, GpuU128 &o1,
    GpuU128 a0, GpuU128 a1, GpuU128 b0, GpuU128 b1,
    uint64_t tw_lo, uint64_t tw_hi
) {
    GpuU128 st[5] = { a0, a1, b0, b1, {tw_lo, tw_hi} };
    g_ip640_perm12(st);
    o0 = g_xor(st[0], a0);
    o1 = g_xor(st[1], a1);
}

__device__ __forceinline__ uint64_t g_ld64(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

__device__ __forceinline__ GpuU128 g_ld128(const uint8_t *p) {
    return { g_ld64(p), g_ld64(p + 8) };
}

__device__ __forceinline__ uint32_t g_ld32(const uint8_t *p) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// 1 thread = 1 full cosigner entry verification inside a `t-of-n` multisig!
// (3 threads per 3-of-5 tx -> 3x finer GPU parallelism; host/warp reduces AND across t entries!)
__global__ void k_ironmulti_verify_entries(
    uint32_t num_txs,
    uint32_t t, uint32_t n, uint32_t tree_h, uint32_t policy_h,
    uint32_t msig_stride, uint32_t ent_stride,
    const uint8_t* __restrict__ d_policy_pks, // [num_txs * 64]
    const uint8_t* __restrict__ d_chal_hashes,// [num_txs * 32] pre-hashed IronHash-512(chal)
    const uint8_t* __restrict__ d_msigs,      // [num_txs * msig_stride]
    uint32_t* __restrict__ d_entry_ok         // [num_txs * t]
) {
    uint32_t gid = blockIdx.x * blockDim.x + threadIdx.x;
    if (gid >= num_txs * t) return;
    uint32_t tx_id = gid / t;
    uint32_t k     = gid - tx_id * t;

    const uint8_t *ppk  = d_policy_pks + (size_t)tx_id * 64u;
    const uint8_t *msig = d_msigs + (size_t)tx_id * msig_stride;

    // Header check + strictly ascending cosigner ID check
    if (msig[0] != t || msig[1] != n || msig[2] != tree_h || msig[3] != policy_h) {
        d_entry_ok[gid] = 0u; return;
    }
    const uint8_t *ent = msig + 4u + (size_t)k * ent_stride;
    uint8_t cid = ent[0];
    if (cid >= n) { d_entry_ok[gid] = 0u; return; }
    if (k > 0u) {
        uint8_t prev_cid = (msig + 4u + (size_t)(k - 1u) * ent_stride)[0];
        if (cid <= prev_cid) { d_entry_ok[gid] = 0u; return; }
    }

    const uint8_t *cpk   = ent + 1u;
    const uint8_t *pauth = cpk + 64u;
    const uint8_t *csig  = pauth + (size_t)policy_h * 32u;

    // 1. Verify cosigner inclusion in 64-byte policy address
    GpuU128 pseed0 = g_ld128(ppk + 32u), pseed1 = g_ld128(ppk + 48u);
    uint64_t ps_lo = pseed0.lo ^ pseed1.lo, ps_hi = pseed0.hi ^ pseed1.hi;
    GpuU128 cpk0 = g_ld128(cpk), cpk1 = g_ld128(cpk + 16u);
    GpuU128 cpk2 = g_ld128(cpk + 32u), cpk3 = g_ld128(cpk + 48u);

    GpuU128 cur0, cur1;
    g_tweak_hash(cur0, cur1, cpk0, cpk1, cpk2, cpk3,
                 ps_lo ^ ((IRONMULTI_DOM_COSIGN << 56) | (uint64_t)cid),
                 ps_hi ^ 0x434F5349474E3235ULL);

    uint32_t pos = cid;
    for (uint32_t lvl = 0; lvl < policy_h; ++lvl) {
        GpuU128 s0 = g_ld128(pauth + lvl * 32u), s1 = g_ld128(pauth + lvl * 32u + 16u);
        uint32_t pidx = pos >> 1u;
        uint64_t tw_lo = ps_lo ^ ((IRONSIGN_DOM_NODE << 56) | ((uint64_t)(100u + lvl + 1u) << 32) | (uint64_t)pidx);
        uint64_t tw_hi = ps_hi ^ 0xA5A55A5A9E3779B9ULL;
        if ((pos & 1u) == 0u) g_tweak_hash(cur0, cur1, cur0, cur1, s0, s1, tw_lo, tw_hi);
        else                  g_tweak_hash(cur0, cur1, s0, s1, cur0, cur1, tw_lo, tw_hi);
        pos = pidx;
    }
    GpuU128 proot0, proot1;
    g_tweak_hash(proot0, proot1, cur0, cur1, pseed0, pseed1,
                 (IRONMULTI_DOM_POLICY << 56) | ((uint64_t)t << 16) | ((uint64_t)n << 8) | (uint64_t)tree_h,
                 0x504F4C4943593235ULL);
    GpuU128 exp_pr0 = g_ld128(ppk), exp_pr1 = g_ld128(ppk + 16u);
    if (((proot0.lo ^ exp_pr0.lo) | (proot0.hi ^ exp_pr0.hi) |
         (proot1.lo ^ exp_pr1.lo) | (proot1.hi ^ exp_pr1.hi)) != 0ULL) {
        d_entry_ok[gid] = 0u; return;
    }

    // 2. Verify cosigner's IronSign-256 signature on chal_hash!
    uint32_t leaf_idx = g_ld32(csig);
    if (leaf_idx >= (1u << tree_h)) { d_entry_ok[gid] = 0u; return; }
    GpuU128 salt0 = g_ld128(csig + 4u), salt1 = g_ld128(csig + 20u);
    uint32_t ctr  = g_ld32(csig + 36u);
    GpuU128 mh0   = g_ld128(d_chal_hashes + (size_t)tx_id * 32u);
    GpuU128 mh1   = g_ld128(d_chal_hashes + (size_t)tx_id * 32u + 16u);
    uint64_t cps_lo = cpk2.lo ^ cpk3.lo, cps_hi = cpk2.hi ^ cpk3.hi;

    GpuU128 mst[5] = {
        salt0, salt1, mh0, mh1,
        { cps_lo ^ ((IRONSIGN_DOM_MSG << 56) | (uint64_t)leaf_idx), cps_hi ^ (uint64_t)ctr }
    };
    g_ip640_perm12(mst);
    GpuU128 d0 = g_xor(mst[0], salt0), d1 = g_xor(mst[1], salt1), d2 = g_xor(mst[2], mh0);

    uint8_t dig[34];
    uint32_t sum = 0;
    for (int i = 0; i < 8; ++i) { dig[i]      = (uint8_t)(d0.lo >> (i * 8)); sum += dig[i]; }
    for (int i = 0; i < 8; ++i) { dig[8 + i]  = (uint8_t)(d0.hi >> (i * 8)); sum += dig[8 + i]; }
    for (int i = 0; i < 8; ++i) { dig[16 + i] = (uint8_t)(d1.lo >> (i * 8)); sum += dig[16 + i]; }
    for (int i = 0; i < 8; ++i) { dig[24 + i] = (uint8_t)(d1.hi >> (i * 8)); sum += dig[24 + i]; }
    dig[32] = (uint8_t)(d2.lo & 0xFFu); sum += dig[32];
    dig[33] = (uint8_t)((d2.lo >> 8) & 0xFFu); sum += dig[33];
    if (sum != IRONSIGN_TARGET_SUM) { d_entry_ok[gid] = 0u; return; }

    // Complete 34 IronOTS chains (EXACTLY 4,335 perms) & fold on-the-fly into leaf sponge!
    GpuU128 lst[5] = {
        {0ULL, 0ULL}, cpk2, cpk3,
        {(IRONSIGN_DOM_LEAF << 56) | (uint64_t)leaf_idx, (uint64_t)IRONSIGN_L},
        {0x49524F4E5349474EULL, 0x3235365F4C454146ULL}
    };
    uint64_t tw_ch_lo = (IRONSIGN_DOM_CHAIN << 56) | (uint64_t)leaf_idx;
    const uint8_t *ots = csig + 40u;
    for (uint32_t c = 0; c < IRONSIGN_L; ++c) {
        GpuU128 n0 = g_ld128(ots + c * 32u), n1 = g_ld128(ots + c * 32u + 16u);
        uint32_t start = dig[c];
        uint32_t steps = IRONSIGN_WMAX - start;
        uint64_t ch_hi_base = ((uint64_t)c << 32);
        for (uint32_t s = 0; s < steps; ++s) {
            g_tweak_hash(n0, n1, n0, n1, cpk2, cpk3, tw_ch_lo, ch_hi_base | (uint64_t)(start + s));
        }
        lst[0] = g_xor(lst[0], n0); g_ip640_perm12(lst);
        lst[0] = g_xor(lst[0], n1); g_ip640_perm12(lst);
    }
    GpuU128 lcur0 = lst[0]; g_ip640_perm12(lst); GpuU128 lcur1 = lst[0];

    const uint8_t *auth = ots + IRONSIGN_OTS_BYTES;
    uint32_t lpos = leaf_idx;
    for (uint32_t lvl = 0; lvl < tree_h; ++lvl) {
        GpuU128 s0 = g_ld128(auth + lvl * 32u), s1 = g_ld128(auth + lvl * 32u + 16u);
        uint32_t pidx = lpos >> 1u;
        uint64_t tw_lo = cps_lo ^ ((IRONSIGN_DOM_NODE << 56) | ((uint64_t)(lvl + 1u) << 32) | (uint64_t)pidx);
        uint64_t tw_hi = cps_hi ^ 0xA5A55A5A9E3779B9ULL;
        if ((lpos & 1u) == 0u) g_tweak_hash(lcur0, lcur1, lcur0, lcur1, s0, s1, tw_lo, tw_hi);
        else                   g_tweak_hash(lcur0, lcur1, s0, s1, lcur0, lcur1, tw_lo, tw_hi);
        lpos = pidx;
    }

    uint64_t diff = (lcur0.lo ^ cpk0.lo) | (lcur0.hi ^ cpk0.hi) |
                    (lcur1.lo ^ cpk1.lo) | (lcur1.hi ^ cpk1.hi);
    d_entry_ok[gid] = (diff == 0ULL) ? 1u : 0u;
}

int main(void) {
    const unsigned TREE_H = 5u;
    const uint8_t T = 3u, N = 5u;
    const uint32_t NUM_TXS = 4096u; // 4,096 full 3-of-5 PQ multisig txs = 12,288 IronSign-256 verifications!

    size_t nodes_bytes = (size_t)(2u << TREE_H) * 32u;
    uint8_t *nodes[5];
    ironsign_ctx_t ctxs[5];
    ironsign_ctx_t *ctx_ptrs[5];
    uint8_t cpks[5][IRONSIGN_PK_BYTES], policy_seed[32], policy_pk[IRONMULTI_PK_BYTES];
    for (unsigned i = 0; i < 32u; i++) policy_seed[i] = (uint8_t)(0x3Cu ^ (i * 13u));

    for (unsigned c = 0; c < N; c++) {
        nodes[c] = (uint8_t *)malloc(nodes_bytes);
        uint8_t sk[32], ps[32];
        for (unsigned i = 0; i < 32u; i++) {
            sk[i] = (uint8_t)((0x11u * (c + 1u)) ^ (i * 19u));
            ps[i] = (uint8_t)((0x73u + c * 7u) ^ (i * 31u));
        }
        ironsign_keygen(&ctxs[c], cpks[c], sk, ps, TREE_H, nodes[c]);
        ctx_ptrs[c] = &ctxs[c];
    }

    ironmulti_policy_t pol;
    ironmulti_setup(&pol, policy_pk, cpks, T, N, (uint8_t)TREE_H, policy_seed);

    size_t msig_len = ironmulti_sig_bytes(T, N, (uint8_t)TREE_H);
    size_t ent_len  = ironmulti_entry_bytes((uint8_t)TREE_H, pol.policy_h);
    std::vector<uint8_t> base_sig(msig_len);
    const char *msg = "IronMulti-256 GPU Batch 3-of-5 Treasury Spend";
    size_t msg_len = strlen(msg);
    uint8_t sub[3] = {0, 2, 4};
    int ok_flags[3] = {1, 1, 1};
    ironmulti_sign_assemble(&pol, ctx_ptrs, sub, ok_flags, base_sig.data(), (const uint8_t *)msg, msg_len);
    if (ironmulti_verify(policy_pk, base_sig.data(), msig_len, (const uint8_t *)msg, msg_len) != 0) {
        fprintf(stderr, "CPU base_sig verify failed!\n"); return 1;
    }

    uint8_t chal[32], chal_h[32];
    im256_policy_challenge(chal, policy_pk, T, N, (const uint8_t *)msg, msg_len);
    is256_hash_message(chal_h, chal, 32u);

    std::vector<uint8_t> h_ppks((size_t)NUM_TXS * 64u);
    std::vector<uint8_t> h_chals((size_t)NUM_TXS * 32u);
    std::vector<uint8_t> h_msigs((size_t)NUM_TXS * msig_len);
    for (uint32_t i = 0; i < NUM_TXS; ++i) {
        memcpy(h_ppks.data() + (size_t)i * 64u, policy_pk, 64u);
        memcpy(h_chals.data() + (size_t)i * 32u, chal_h, 32u);
        memcpy(h_msigs.data() + (size_t)i * msig_len, base_sig.data(), msig_len);
    }
    // Negative control on last tx: 1-bit flip inside cosigner #2's policy auth path!
    h_msigs[(size_t)(NUM_TXS - 1u) * msig_len + 4u + ent_len + 1u + 64u + 7u] ^= 0x01u;

    uint8_t *d_ppks = nullptr, *d_chals = nullptr, *d_msigs = nullptr;
    uint32_t *d_ok = nullptr;
    HIP_CHECK(hipMalloc(&d_ppks,  h_ppks.size()));
    HIP_CHECK(hipMalloc(&d_chals, h_chals.size()));
    HIP_CHECK(hipMalloc(&d_msigs, h_msigs.size()));
    HIP_CHECK(hipMalloc(&d_ok,    (size_t)NUM_TXS * T * sizeof(uint32_t)));
    HIP_CHECK(hipMemcpy(d_ppks,  h_ppks.data(),  h_ppks.size(),  hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_chals, h_chals.data(), h_chals.size(), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_msigs, h_msigs.data(), h_msigs.size(), hipMemcpyHostToDevice));

    uint32_t total_entries = NUM_TXS * T;
    // Warmup
    hipLaunchKernelGGL(k_ironmulti_verify_entries, dim3((total_entries + 255) / 256), dim3(256), 0, 0,
                       NUM_TXS, T, N, TREE_H, pol.policy_h, (uint32_t)msig_len, (uint32_t)ent_len,
                       d_ppks, d_chals, d_msigs, d_ok);
    HIP_CHECK(hipDeviceSynchronize());

    auto t0 = std::chrono::high_resolution_clock::now();
    hipLaunchKernelGGL(k_ironmulti_verify_entries, dim3((total_entries + 255) / 256), dim3(256), 0, 0,
                       NUM_TXS, T, N, TREE_H, pol.policy_h, (uint32_t)msig_len, (uint32_t)ent_len,
                       d_ppks, d_chals, d_msigs, d_ok);
    HIP_CHECK(hipDeviceSynchronize());
    double ms = std::chrono::duration<double, std::milli>(std::chrono::high_resolution_clock::now() - t0).count();

    std::vector<uint32_t> h_ok(total_entries);
    HIP_CHECK(hipMemcpy(h_ok.data(), d_ok, total_entries * 4u, hipMemcpyDeviceToHost));
    uint32_t valid_txs = 0;
    for (uint32_t i = 0; i < NUM_TXS - 1u; ++i) {
        if (h_ok[i * T] && h_ok[i * T + 1] && h_ok[i * T + 2]) valid_txs++;
    }
    uint32_t last_ok = (h_ok[(NUM_TXS - 1u) * T] && h_ok[(NUM_TXS - 1u) * T + 1] && h_ok[(NUM_TXS - 1u) * T + 2]) ? 1u : 0u;

    printf("==============================================================================\n");
    printf("  IronGPU-IronMulti256: 3-of-5 PQ MULTISIG BATCH VERIFY (AMD Radeon R9700)\n");
    printf("==============================================================================\n");
    printf("  Batch Size:    %u full 3-of-5 PQ multisig txs (%u cosigner proofs!)\n", NUM_TXS, total_entries);
    printf("  GPU Time:      %.2f ms -> %.0f 3-of-5 PQ multisig txs/sec!\n", ms, (double)NUM_TXS / (ms * 1e-3));
    printf("  Verification:  valid=%u/%u | tampered neg_ctrl=%s\n",
           valid_txs, NUM_TXS - 1u, last_ok == 0u ? "CAUGHT!" : "MISSED!");
    printf("==============================================================================\n");

    HIP_CHECK(hipFree(d_ppks)); HIP_CHECK(hipFree(d_chals)); HIP_CHECK(hipFree(d_msigs)); HIP_CHECK(hipFree(d_ok));
    for (unsigned c = 0; c < N; c++) free(nodes[c]);
    return (valid_txs == NUM_TXS - 1u && last_ok == 0u) ? 0 : 1;
}
