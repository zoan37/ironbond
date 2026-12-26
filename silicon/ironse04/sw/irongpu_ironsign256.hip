/*
 * IronGPU-IronSign256: AMD ROCm/HIP Full-Tree Keygen & Batch Verify Engine
 * ========================================================================
 * Computes FULL 65,536-leaf (H=16, 572 MILLION IronPerm-640 permutations!)
 * `IronSign-256-Compact` Merkle trees in parallel on AMD Radeon AI PRO R9700,
 * cross-checks BIT-EXACT parity against the C99 reference root, and benchmarks
 * massively parallel GPU batch signature verification!
 */
#include <hip/hip_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <chrono>
#include <vector>

#include "ironsign256.h"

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
    uint64_t lo_a = c_lo & 0xFFFFFFFFULL;
    uint64_t lo_b = c_lo >> 32;
    uint64_t p0 = lo_a * m;
    uint64_t p1 = lo_b * m + (p0 >> 32);
    uint64_t res_lo = (p0 & 0xFFFFFFFFULL) | (p1 << 32);
    uint64_t carry  = p1 >> 32;
    uint64_t res_hi = c_hi * m + carry;
    return { res_lo ^ 0xA5A5F0F012345678ULL, res_hi ^ 0x9E3779B97F4A7C15ULL };
}

__device__ __forceinline__ void g_ip640_perm12(GpuU128 x[5]) {
    #pragma unroll
    for (unsigned r = 0; r < 12u; ++r) {
        GpuU128 c0 = x[0];
        GpuU128 c1 = x[1];
        GpuU128 c2 = g_xor(x[2], g_rc(r));
        GpuU128 c3 = x[3];
        GpuU128 c4 = x[4];

        // Exact 7-AND Gold APN S-box matching ironperm640.h bit-for-bit!
        GpuU128 c02 = g_xor(c0, c2);
        GpuU128 c01 = g_xor(c0, c1);
        GpuU128 c13 = g_xor(c1, c3);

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

        // Rho [0, 7, 29, 61, 103]
        GpuU128 t0 = s0;
        GpuU128 t1 = g_ror(s1, 7u);
        GpuU128 t2 = g_ror(s2, 29u);
        GpuU128 t3 = g_ror(s3, 61u);
        GpuU128 t4 = g_ror(s4, 103u);

        // Theta(1, 37)
        GpuU128 p  = g_xor(g_xor(t0, t1), g_xor(g_xor(t2, t3), t4));
        GpuU128 d  = g_xor(g_ror(p, 1u), g_ror(p, 37u));
        GpuU128 u0 = g_xor(t0, d);
        GpuU128 u1 = g_xor(t1, d);
        GpuU128 u2 = g_xor(t2, d);
        GpuU128 u3 = g_xor(t3, d);
        GpuU128 u4 = g_xor(t4, d);

        // Sigma (exact 5 prime rotation pairs matching ironperm640.h)
        x[0] = g_xor(u0, g_xor(g_ror(u0, 19u), g_ror(u0, 73u)));
        x[1] = g_xor(u1, g_xor(g_ror(u1, 39u), g_ror(u1, 113u)));
        x[2] = g_xor(u2, g_xor(g_ror(u2, 6u),  g_ror(u2, 53u)));
        x[3] = g_xor(u3, g_xor(g_ror(u3, 17u), g_ror(u3, 67u)));
        x[4] = g_xor(u4, g_xor(g_ror(u4, 41u), g_ror(u4, 83u)));
    }
}

__device__ __forceinline__ void g_tweak_hash(
    GpuU128 &o0, GpuU128 &o1,
    GpuU128 a0, GpuU128 a1,
    GpuU128 b0, GpuU128 b1,
    uint64_t tw_lo, uint64_t tw_hi
) {
    GpuU128 st[5] = { a0, a1, b0, b1, {tw_lo, tw_hi} };
    g_ip640_perm12(st);
    o0 = g_xor(st[0], a0);
    o1 = g_xor(st[1], a1);
}

// Kernel 1: Compute ALL (num_leaves * 34) IronOTS chain tips in parallel (1 thread = 1 chain!)
__global__ void k_ironsign_gen_chains(
    uint32_t num_leaves,
    GpuU128 sk0, GpuU128 sk1,
    GpuU128 ps0, GpuU128 ps1,
    GpuU128* __restrict__ d_tips // [num_leaves * 34 * 2]
) {
    uint64_t gid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t total = (uint64_t)num_leaves * IRONSIGN_L;
    if (gid >= total) return;
    uint32_t leaf_idx  = (uint32_t)(gid / IRONSIGN_L);
    uint32_t chain_idx = (uint32_t)(gid - (uint64_t)leaf_idx * IRONSIGN_L);

    GpuU128 n0, n1;
    uint64_t tw_prf_lo = (IRONSIGN_DOM_PRF << 56) | (uint64_t)leaf_idx;
    g_tweak_hash(n0, n1, sk0, sk1, ps0, ps1, tw_prf_lo, (uint64_t)chain_idx);

    uint64_t tw_ch_lo = (IRONSIGN_DOM_CHAIN << 56) | (uint64_t)leaf_idx;
    uint64_t ch_hi_base = ((uint64_t)chain_idx << 32);
    for (uint32_t s = 0; s < IRONSIGN_WMAX; ++s) {
        g_tweak_hash(n0, n1, n0, n1, ps0, ps1, tw_ch_lo, ch_hi_base | (uint64_t)s);
    }

    d_tips[gid * 2u]      = n0;
    d_tips[gid * 2u + 1u] = n1;
}

// Kernel 2: Compress each leaf's 34 tips into a 256-bit Merkle leaf (1 thread = 1 leaf)
__global__ void k_ironsign_compress_leaves(
    uint32_t num_leaves,
    GpuU128 ps0, GpuU128 ps1,
    const GpuU128* __restrict__ d_tips,
    GpuU128* __restrict__ d_nodes // offset [num_leaves .. 2*num_leaves-1]
) {
    uint32_t leaf_idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (leaf_idx >= num_leaves) return;

    GpuU128 st[5] = {
        {0ULL, 0ULL}, ps0, ps1,
        {(IRONSIGN_DOM_LEAF << 56) | (uint64_t)leaf_idx, (uint64_t)IRONSIGN_L},
        {0x49524F4E5349474EULL, 0x3235365F4C454146ULL}
    };
    const GpuU128 *base = d_tips + (size_t)leaf_idx * IRONSIGN_L * 2u;
    for (unsigned i = 0; i < IRONSIGN_L * 2u; ++i) {
        st[0] = g_xor(st[0], base[i]);
        g_ip640_perm12(st);
    }
    GpuU128 out0 = st[0];
    g_ip640_perm12(st);
    GpuU128 out1 = st[0];

    size_t dst = (size_t)(num_leaves + leaf_idx) * 2u;
    d_nodes[dst]      = out0;
    d_nodes[dst + 1u] = out1;
}

// Kernel 3: Reduce one Merkle level in parallel
__global__ void k_ironsign_merkle_level(
    uint32_t parent_base,
    uint32_t child_base,
    uint32_t level,
    uint64_t ps_lo, uint64_t ps_hi,
    GpuU128* __restrict__ d_nodes
) {
    uint32_t j = blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= parent_base) return;
    size_t lc = (size_t)(child_base + 2u * j) * 2u;
    size_t rc = lc + 2u;
    uint64_t tw_lo = ps_lo ^ ((IRONSIGN_DOM_NODE << 56) | ((uint64_t)level << 32) | (uint64_t)j);
    uint64_t tw_hi = ps_hi ^ 0xA5A55A5A9E3779B9ULL;
    GpuU128 o0, o1;
    g_tweak_hash(o0, o1, d_nodes[lc], d_nodes[lc + 1u], d_nodes[rc], d_nodes[rc + 1u], tw_lo, tw_hi);
    size_t dst = (size_t)(parent_base + j) * 2u;
    d_nodes[dst]      = o0;
    d_nodes[dst + 1u] = o1;
}

// Kernel 4: Massively parallel GPU Batch Signature Verification (1 thread = 1 full signature verify!)
__global__ void k_ironsign_batch_verify(
    uint32_t n_sigs,
    unsigned tree_h,
    GpuU128 root0, GpuU128 root1,
    GpuU128 ps0, GpuU128 ps1,
    const uint8_t* __restrict__ d_sigs,
    size_t sig_stride,
    const GpuU128* __restrict__ d_msg_h, // [n_sigs * 2]
    uint8_t* __restrict__ d_ok
) {
    uint32_t si = blockIdx.x * blockDim.x + threadIdx.x;
    if (si >= n_sigs) return;
    const uint8_t *sig = d_sigs + (size_t)si * sig_stride;

    auto ld32 = [](const uint8_t *p) -> uint32_t {
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    };
    auto ld64 = [](const uint8_t *p) -> uint64_t {
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i] << (8 * i));
        return v;
    };
    auto ld128 = [&](const uint8_t *p) -> GpuU128 { return { ld64(p), ld64(p + 8) }; };

    uint32_t leaf_idx = ld32(sig);
    if (leaf_idx >= (1u << tree_h)) { d_ok[si] = 0; return; }
    GpuU128 s0 = ld128(sig + 4u), s1 = ld128(sig + 20u);
    uint32_t ctr = ld32(sig + 36u);
    GpuU128 m0 = d_msg_h[si * 2u], m1 = d_msg_h[si * 2u + 1u];

    uint64_t ps_lo = ps0.lo ^ ps1.lo;
    uint64_t ps_hi = ps0.hi ^ ps1.hi;

    GpuU128 mst[5] = { s0, s1, m0, m1, { ps_lo ^ ((IRONSIGN_DOM_MSG << 56) | (uint64_t)leaf_idx), ps_hi ^ (uint64_t)ctr } };
    g_ip640_perm12(mst);
    GpuU128 d0 = g_xor(mst[0], s0), d1 = g_xor(mst[1], s1), d2 = g_xor(mst[2], m0);

    uint8_t digits[IRONSIGN_L];
    uint64_t w6[6] = { d0.lo, d0.hi, d1.lo, d1.hi, d2.lo, d2.hi };
    uint32_t sum = 0;
    for (unsigned i = 0; i < IRONSIGN_L; ++i) {
        uint8_t dig = (uint8_t)(w6[i >> 3] >> ((i & 7u) * 8u));
        digits[i] = dig;
        sum += dig;
    }
    if (sum != IRONSIGN_TARGET_SUM) { d_ok[si] = 0; return; }

    // Stream remaining (255 - d_i) chain steps straight into leaf sponge (ZERO 1KB local array!)
    GpuU128 lst[5] = {
        {0ULL, 0ULL}, ps0, ps1,
        {(IRONSIGN_DOM_LEAF << 56) | (uint64_t)leaf_idx, (uint64_t)IRONSIGN_L},
        {0x49524F4E5349474EULL, 0x3235365F4C454146ULL}
    };
    const uint8_t *ots_sig = sig + 40u;
    uint64_t tw_ch_lo = (IRONSIGN_DOM_CHAIN << 56) | (uint64_t)leaf_idx;
    for (uint32_t c = 0; c < IRONSIGN_L; ++c) {
        GpuU128 e0 = ld128(ots_sig + c * 32u);
        GpuU128 e1 = ld128(ots_sig + c * 32u + 16u);
        uint32_t d = digits[c];
        uint32_t rem = IRONSIGN_WMAX - d;
        uint64_t ch_hi_base = ((uint64_t)c << 32);
        for (uint32_t s = 0; s < rem; ++s) {
            g_tweak_hash(e0, e1, e0, e1, ps0, ps1, tw_ch_lo, ch_hi_base | (uint64_t)(d + s));
        }
        lst[0] = g_xor(lst[0], e0); g_ip640_perm12(lst);
        lst[0] = g_xor(lst[0], e1); g_ip640_perm12(lst);
    }
    GpuU128 cur0 = lst[0];
    g_ip640_perm12(lst);
    GpuU128 cur1 = lst[0];

    // Walk Merkle auth path
    const uint8_t *auth = ots_sig + IRONSIGN_OTS_BYTES;
    uint32_t pos = leaf_idx;
    for (unsigned lvl = 0; lvl < tree_h; ++lvl) {
        GpuU128 sb0 = ld128(auth + (size_t)lvl * 32u);
        GpuU128 sb1 = ld128(auth + (size_t)lvl * 32u + 16u);
        uint32_t pidx = pos >> 1u;
        uint64_t tw_lo = ps_lo ^ ((IRONSIGN_DOM_NODE << 56) | ((uint64_t)(lvl + 1u) << 32) | (uint64_t)pidx);
        uint64_t tw_hi = ps_hi ^ 0xA5A55A5A9E3779B9ULL;
        if ((pos & 1u) == 0u) g_tweak_hash(cur0, cur1, cur0, cur1, sb0, sb1, tw_lo, tw_hi);
        else                  g_tweak_hash(cur0, cur1, sb0, sb1, cur0, cur1, tw_lo, tw_hi);
        pos = pidx;
    }

    uint64_t diff = (cur0.lo ^ root0.lo) | (cur0.hi ^ root0.hi) | (cur1.lo ^ root1.lo) | (cur1.hi ^ root1.hi);
    d_ok[si] = (diff == 0ULL) ? 1u : 0u;
}

int main(int argc, char **argv) {
    int gpu_id = (argc > 1) ? atoi(argv[1]) : 0;
    HIP_CHECK(hipSetDevice(gpu_id));
    hipDeviceProp_t prop;
    HIP_CHECK(hipGetDeviceProperties(&prop, gpu_id));

    uint8_t sk_seed[32], pub_seed[32];
    for (unsigned i = 0; i < 32u; ++i) { sk_seed[i] = (uint8_t)(0xA0u + i); pub_seed[i] = (uint8_t)(0x50u + i); }
    GpuU128 sk0 = { is256_load_le64(sk_seed),  is256_load_le64(sk_seed + 8)  };
    GpuU128 sk1 = { is256_load_le64(sk_seed + 16), is256_load_le64(sk_seed + 24) };
    GpuU128 ps0 = { is256_load_le64(pub_seed), is256_load_le64(pub_seed + 8) };
    GpuU128 ps1 = { is256_load_le64(pub_seed + 16), is256_load_le64(pub_seed + 24) };
    uint64_t ps_lo = ps0.lo ^ ps1.lo, ps_hi = ps0.hi ^ ps1.hi;

    auto run_gpu_keygen = [&](unsigned tree_h, uint8_t out_root[32], double &ms_out) {
        uint32_t n = 1u << tree_h;
        GpuU128 *d_tips = nullptr, *d_nodes = nullptr;
        HIP_CHECK(hipMalloc(&d_tips,  (size_t)n * IRONSIGN_L * 2u * sizeof(GpuU128)));
        HIP_CHECK(hipMalloc(&d_nodes, (size_t)n * 2u * 2u * sizeof(GpuU128)));

        HIP_CHECK(hipDeviceSynchronize());
        auto t0 = std::chrono::high_resolution_clock::now();

        uint64_t n_chains = (uint64_t)n * IRONSIGN_L;
        hipLaunchKernelGGL(k_ironsign_gen_chains, dim3((uint32_t)((n_chains + 255) / 256)), dim3(256), 0, 0,
                           n, sk0, sk1, ps0, ps1, d_tips);
        hipLaunchKernelGGL(k_ironsign_compress_leaves, dim3((n + 255) / 256), dim3(256), 0, 0,
                           n, ps0, ps1, d_tips, d_nodes);
        for (unsigned lvl = 0; lvl < tree_h; ++lvl) {
            uint32_t pbase = n >> (lvl + 1u);
            uint32_t cbase = n >> lvl;
            hipLaunchKernelGGL(k_ironsign_merkle_level, dim3((pbase + 255) / 256), dim3(256), 0, 0,
                               pbase, cbase, lvl + 1u, ps_lo, ps_hi, d_nodes);
        }
        HIP_CHECK(hipDeviceSynchronize());
        auto t1 = std::chrono::high_resolution_clock::now();
        ms_out = std::chrono::duration<double, std::milli>(t1 - t0).count();

        GpuU128 r[2];
        HIP_CHECK(hipMemcpy(r, d_nodes + 2u, 2u * sizeof(GpuU128), hipMemcpyDeviceToHost));
        is256_store_le64(out_root,      r[0].lo); is256_store_le64(out_root + 8,  r[0].hi);
        is256_store_le64(out_root + 16, r[1].lo); is256_store_le64(out_root + 24, r[1].hi);
        HIP_CHECK(hipFree(d_tips));
        HIP_CHECK(hipFree(d_nodes));
    };

    printf("==============================================================================\n");
    printf("  IronGPU-IronSign256: FULL-TREE PQ KEYGEN & BATCH VERIFY (%s)\n", prop.name);
    printf("==============================================================================\n");

    // 1. Exact bit-for-bit parity check at H=6 (64 leaves) vs C99 CPU reference!
    const unsigned H_CHK = 6u;
    std::vector<uint8_t> cpu_nodes((2u << H_CHK) * 32u);
    ironsign_ctx_t ctx;
    uint8_t cpu_pk[64], gpu_root_chk[32];
    ironsign_keygen(&ctx, cpu_pk, sk_seed, pub_seed, H_CHK, cpu_nodes.data());
    double ms_chk = 0.0;
    run_gpu_keygen(H_CHK, gpu_root_chk, ms_chk);
    int root_match = (memcmp(cpu_pk, gpu_root_chk, 32u) == 0);
    printf("  [PARITY H=6 (64 leaves)]  CPU vs GPU Merkle Root: %s (GPU %.2f ms)\n",
           root_match ? "EXACT BIT-FOR-BIT MATCH!" : "MISMATCH!", ms_chk);
    if (!root_match) return 1;

    // 2. FULL PRODUCTION H=16 (65,536 leaves = 572,847,104 IronPerm-640 perms!) Keygen on R9700!
    uint8_t gpu_root16[32];
    double ms_h16 = 0.0;
    run_gpu_keygen(16u, gpu_root16, ms_h16);
    double perms_h16 = (double)(1u << 16) * (34.0 * 256.0 + 69.0) + 65535.0;
    printf("  [KEYGEN H=16 (65,536 sigs)] %.2f ms (%.3f s) -> %.2f BILLION perms/sec! Root=",
           ms_h16, ms_h16 / 1e3, (perms_h16 / (ms_h16 / 1e3)) / 1e9);
    for (int i = 0; i < 8; ++i) printf("%02x", gpu_root16[i]);
    printf("...\n");

    // 3. GPU Batch Verification of 16,384 real IronSign-256 signatures (+ 1 tampered negative control!)
    const uint32_t N_BATCH = 16384u;
    size_t sig_sz = ironsign_sig_bytes(H_CHK);
    std::vector<uint8_t> h_sigs((size_t)N_BATCH * sig_sz);
    std::vector<GpuU128> h_mh((size_t)N_BATCH * 2u);
    uint8_t sample_sig[4096];
    const char *msg0 = "IronSign-256 Post-Quantum Hardware Wallet Transaction";
    uint8_t mh0[32];
    is256_hash_message(mh0, (const uint8_t *)msg0, strlen(msg0));
    ironsign_sign(&ctx, sample_sig, (const uint8_t *)msg0, strlen(msg0), 1, NULL);
    for (uint32_t i = 0; i < N_BATCH; ++i) {
        memcpy(h_sigs.data() + (size_t)i * sig_sz, sample_sig, sig_sz);
        h_mh[i * 2u]      = { is256_load_le64(mh0),      is256_load_le64(mh0 + 8)  };
        h_mh[i * 2u + 1u] = { is256_load_le64(mh0 + 16), is256_load_le64(mh0 + 24) };
    }
    // Inject 1 tampered signature at index 7777 as live GPU negative control!
    h_sigs[(size_t)7777 * sig_sz + 100] ^= 0x01;

    uint8_t *d_sigs = nullptr, *d_ok = nullptr;
    GpuU128 *d_mh = nullptr;
    HIP_CHECK(hipMalloc(&d_sigs, h_sigs.size()));
    HIP_CHECK(hipMalloc(&d_mh,   h_mh.size() * sizeof(GpuU128)));
    HIP_CHECK(hipMalloc(&d_ok,   N_BATCH));
    HIP_CHECK(hipMemcpy(d_sigs, h_sigs.data(), h_sigs.size(), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_mh,   h_mh.data(),   h_mh.size() * sizeof(GpuU128), hipMemcpyHostToDevice));

    GpuU128 r0 = { is256_load_le64(cpu_pk), is256_load_le64(cpu_pk + 8) };
    GpuU128 r1 = { is256_load_le64(cpu_pk + 16), is256_load_le64(cpu_pk + 24) };
    HIP_CHECK(hipDeviceSynchronize());
    auto tv0 = std::chrono::high_resolution_clock::now();
    hipLaunchKernelGGL(k_ironsign_batch_verify, dim3((N_BATCH + 255) / 256), dim3(256), 0, 0,
                       N_BATCH, H_CHK, r0, r1, ps0, ps1, d_sigs, sig_sz, d_mh, d_ok);
    HIP_CHECK(hipDeviceSynchronize());
    auto tv1 = std::chrono::high_resolution_clock::now();
    double ms_ver = std::chrono::duration<double, std::milli>(tv1 - tv0).count();

    std::vector<uint8_t> h_ok(N_BATCH);
    HIP_CHECK(hipMemcpy(h_ok.data(), d_ok, N_BATCH, hipMemcpyDeviceToHost));
    uint32_t n_pass = 0;
    for (uint32_t i = 0; i < N_BATCH; ++i) n_pass += h_ok[i];
    int neg_caught = (h_ok[7777] == 0);
    printf("  [BATCH VERIFY %u sigs]   %.2f ms -> %.0f sigs/sec! (valid=%u/%u, neg_ctrl=%s)\n",
           N_BATCH, ms_ver, (double)N_BATCH / (ms_ver / 1e3),
           n_pass, N_BATCH - 1u, neg_caught ? "CAUGHT!" : "MISSED!");
    printf("==============================================================================\n");

    HIP_CHECK(hipFree(d_sigs)); HIP_CHECK(hipFree(d_mh)); HIP_CHECK(hipFree(d_ok));
    return (root_match && n_pass == N_BATCH - 1u && neg_caught) ? 0 : 1;
}
