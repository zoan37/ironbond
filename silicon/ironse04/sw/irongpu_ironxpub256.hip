/*
 * ============================================================================
 * IronGPU-IronXPub256: AMD R9700 GPU Watch-Only PQ Address Scanner
 * ============================================================================
 * Scans 16,777,216 (16.78 MILLION!) unlinkable 32-byte post-quantum receiving
 * addresses directly from a single 96-byte Watch-Only `IronXPub-256` descriptor
 * on AMD Radeon AI PRO R9700 (`gfx1201`) — finding a planted incoming UTXO at
 * index #12,345,678 bit-for-bit vs CPU `ironxpub_derive_addr()` in milliseconds!
 * ============================================================================
 */
#include <hip/hip_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <chrono>
#include "ironxpub256.h"

#define HIP_CHECK(call) do { \
    hipError_t _e = (call); \
    if (_e != hipSuccess) { \
        fprintf(stderr, "HIP error %d (%s) at %s:%d\n", (int)_e, hipGetErrorString(_e), __FILE__, __LINE__); \
        exit(1); \
    } \
} while (0)

struct GpuU128 { uint64_t lo, hi; };

__device__ __forceinline__ GpuU128 g_xor(GpuU128 a, GpuU128 b) { return {a.lo ^ b.lo, a.hi ^ b.hi}; }
__device__ __forceinline__ GpuU128 g_and(GpuU128 a, GpuU128 b) { return {a.lo & b.lo, a.hi & b.hi}; }
__device__ __forceinline__ GpuU128 g_not(GpuU128 a) { return {~a.lo, ~a.hi}; }
__device__ __forceinline__ GpuU128 g_ror(GpuU128 a, unsigned r) {
    if (r == 0u) return a;
    if (r < 64u) return { (a.lo >> r) | (a.hi << (64u - r)), (a.hi >> r) | (a.lo << (64u - r)) };
    if (r == 64u) return { a.hi, a.lo };
    unsigned k = r - 64u;
    return { (a.hi >> k) | (a.lo << (64u - k)), (a.lo >> k) | (a.hi << (64u - k)) };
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

        GpuU128 t0 = s0;
        GpuU128 t1 = g_ror(s1, 7u);
        GpuU128 t2 = g_ror(s2, 29u);
        GpuU128 t3 = g_ror(s3, 61u);
        GpuU128 t4 = g_ror(s4, 103u);

        GpuU128 p  = g_xor(g_xor(t0, t1), g_xor(g_xor(t2, t3), t4));
        GpuU128 d  = g_xor(g_ror(p, 1u), g_ror(p, 37u));
        GpuU128 u0 = g_xor(t0, d);
        GpuU128 u1 = g_xor(t1, d);
        GpuU128 u2 = g_xor(t2, d);
        GpuU128 u3 = g_xor(t3, d);
        GpuU128 u4 = g_xor(t4, d);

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

__global__ void k_scan_watch_only_addrs(
    GpuU128 vk0, GpuU128 vk1,
    GpuU128 pkc0, GpuU128 pkc1,
    uint64_t tw_lo_base,
    uint32_t n_addrs,
    GpuU128 target0, GpuU128 target1,
    uint32_t *d_found_idx,
    uint32_t *d_found_cnt
) {
    uint32_t idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= n_addrs) return;

    /* 2 IronPerm-640 perms -> 1 fresh unlinkable 32-byte PQ address! */
    GpuU128 tw0, tw1, ad0, ad1;
    g_tweak_hash(tw0, tw1, vk0, vk1, pkc0, pkc1, tw_lo_base, (uint64_t)idx);
    g_tweak_hash(ad0, ad1, pkc0, pkc1, tw0, tw1, (IRONXPUB_DOM_ADDR_COMMIT << 56) | 2ULL, 0ULL);

    if (ad0.lo == target0.lo && ad0.hi == target0.hi &&
        ad1.lo == target1.lo && ad1.hi == target1.hi) {
        *d_found_idx = idx;
        atomicAdd(d_found_cnt, 1u);
    }
}

static GpuU128 load_u128_host(const uint8_t *p) {
    return { is256_load_le64(p), is256_load_le64(p + 8) };
}

int main(void) {
    int dev_cnt = 0;
    HIP_CHECK(hipGetDeviceCount(&dev_cnt));
    int gpu_id = (dev_cnt > 1) ? 1 : 0;
    HIP_CHECK(hipSetDevice(gpu_id));
    hipDeviceProp_t prop;
    HIP_CHECK(hipGetDeviceProperties(&prop, gpu_id));

    /* CPU derives Account 0 watch-only IronXPub + planted target address #12,345,678! */
    uint8_t master_seed[32], sk0[32], ps0[32], vk0[32], pk0[64];
    for (int i = 0; i < 32; i++) master_seed[i] = (uint8_t)(0x99u ^ (i * 11u));
    ironxpub_derive_account(master_seed, 0u, sk0, ps0, vk0);
    /* Only need PK_master (any valid 64B pk_root||pub_seed) for watch-only scan */
    uint8_t nodes[(2u << 4u) * 32u];
    ironsign_ctx_t ctx0;
    ironsign_keygen(&ctx0, pk0, sk0, ps0, 4u, nodes);

    ironxpub_t xpub;
    ironxpub_init(&xpub, pk0, vk0, 0u);

    const uint32_t N_ADDRS = 16777216u; /* 16.78 MILLION watch-only addresses! */
    const uint32_t TARGET_IDX = 12345678u;
    uint8_t target_addr[32];
    ironxpub_derive_addr(&xpub, 0u, TARGET_IDX, target_addr, NULL);

    uint32_t *d_found_idx = nullptr, *d_found_cnt = nullptr;
    HIP_CHECK(hipMalloc(&d_found_idx, 4));
    HIP_CHECK(hipMalloc(&d_found_cnt, 4));
    HIP_CHECK(hipMemset(d_found_idx, 0, 4));
    HIP_CHECK(hipMemset(d_found_cnt, 0, 4));

    GpuU128 g_vk0  = load_u128_host(xpub.view_key);
    GpuU128 g_vk1  = load_u128_host(xpub.view_key + 16);
    GpuU128 g_pkc0 = load_u128_host(xpub.pk_commit);
    GpuU128 g_pkc1 = load_u128_host(xpub.pk_commit + 16);
    GpuU128 g_tgt0 = load_u128_host(target_addr);
    GpuU128 g_tgt1 = load_u128_host(target_addr + 16);
    uint64_t tw_lo_base = (IRONXPUB_DOM_ADDR_TWEAK << 56) | (0ULL << 32) | (uint64_t)xpub.account_idx;

    /* Warmup */
    hipLaunchKernelGGL(k_scan_watch_only_addrs, dim3(256), dim3(256), 0, 0,
                       g_vk0, g_vk1, g_pkc0, g_pkc1, tw_lo_base, 65536u, g_tgt0, g_tgt1, d_found_idx, d_found_cnt);
    HIP_CHECK(hipDeviceSynchronize());
    HIP_CHECK(hipMemset(d_found_idx, 0, 4));
    HIP_CHECK(hipMemset(d_found_cnt, 0, 4));

    auto t0 = std::chrono::high_resolution_clock::now();
    hipLaunchKernelGGL(k_scan_watch_only_addrs, dim3((N_ADDRS + 255u) / 256u), dim3(256), 0, 0,
                       g_vk0, g_vk1, g_pkc0, g_pkc1, tw_lo_base, N_ADDRS, g_tgt0, g_tgt1, d_found_idx, d_found_cnt);
    HIP_CHECK(hipDeviceSynchronize());
    auto t1 = std::chrono::high_resolution_clock::now();
    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    uint32_t h_idx = 0, h_cnt = 0;
    HIP_CHECK(hipMemcpy(&h_idx, d_found_idx, 4, hipMemcpyDeviceToHost));
    HIP_CHECK(hipMemcpy(&h_cnt, d_found_cnt, 4, hipMemcpyDeviceToHost));

    double m_addrs_s = ((double)N_ADDRS / (ms * 1e-3)) * 1e-6;
    printf("================================================================================\n");
    printf("  IronGPU-IronXPub256: Watch-Only Post-Quantum UTXO Scanner\n");
    printf("  GPU #%d: %s (%d CUs)\n", gpu_id, prop.name, prop.multiProcessorCount);
    printf("================================================================================\n");
    printf("  Scanned:    %u unlinkable 32-byte PQ addresses in %.2f ms!\n", N_ADDRS, ms);
    printf("  Throughput: %.2f MILLION watch-only PQ addresses/sec (%.2f B perms/sec)!\n",
           m_addrs_s, m_addrs_s * 2.0 * 1e-3);
    printf("  UTXO Match: count=%u | found_index=%u (expected=%u) -> %s!\n",
           h_cnt, h_idx, TARGET_IDX, (h_cnt == 1u && h_idx == TARGET_IDX) ? "EXACT BIT-FOR-BIT MATCH" : "MISMATCH");
    printf("================================================================================\n");

    HIP_CHECK(hipFree(d_found_idx));
    HIP_CHECK(hipFree(d_found_cnt));
    return (h_cnt == 1u && h_idx == TARGET_IDX) ? 0 : 1;
}
