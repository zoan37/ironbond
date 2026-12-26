/*
 * ============================================================================
 * IronGPU-IronSplit256: AMD R9700 GPU Combinatorial & 1M-Recovery Verifier
 * ============================================================================
 * 1. Exhaustive Combinatorial Verification: verifies ALL C(16, 5) = 4,368
 *    subsets of a real CPU-dealt 5-of-16 IronSplit-256 PQ-VSS vault on GPU
 *    (full 4-level IronPerm-640 Merkle auth + GF(2^8) Lagrange + C_seed)!
 * 2. High-Throughput Stress Benchmark: verifies 1,048,576 (1M!) parallel
 *    3-of-5 PQ-VSS verifiable recoveries (including 1 poisoned dishonest-dealer
 *    negative control caught!) on AMD Radeon AI PRO R9700 (`gfx1201`)!
 *
 * Build on bosgame:
 *   ROCM_PATH=/opt/rocm HIP_PATH=/opt/rocm /opt/rocm/bin/hipcc -O3 -std=c++17 \
 *     --offload-arch=gfx1201 irongpu_ironsplit256.hip -o irongpu_ironsplit256
 * ============================================================================
 */
#include <hip/hip_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <chrono>
#include <vector>
#include "ironsplit256.h"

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

/* Exact bit-for-bit device mirror of ip640_permute (sw/ironperm640.h) */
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

__device__ __forceinline__ uint8_t g_gf_mul(uint8_t a, uint8_t b) {
    uint8_t acc = 0;
    #pragma unroll
    for (int i = 0; i < 8; i++) {
        uint8_t mask = (uint8_t)(-(uint8_t)(b & 1u));
        acc ^= (uint8_t)(a & mask);
        uint8_t hi = (uint8_t)(-(uint8_t)((a >> 7) & 1u));
        a = (uint8_t)((uint8_t)(a << 1) ^ (uint8_t)(0x1Bu & hi));
        b >>= 1;
    }
    return acc;
}

__device__ __forceinline__ uint8_t g_gf_inv(uint8_t a) {
    uint8_t a2   = g_gf_mul(a, a);
    uint8_t a3   = g_gf_mul(a2, a);
    uint8_t a6   = g_gf_mul(a3, a3);
    uint8_t a12  = g_gf_mul(a6, a6);
    uint8_t a15  = g_gf_mul(a12, a3);
    uint8_t a30  = g_gf_mul(a15, a15);
    uint8_t a60  = g_gf_mul(a30, a30);
    uint8_t a120 = g_gf_mul(a60, a60);
    uint8_t a126 = g_gf_mul(a120, a6);
    uint8_t a127 = g_gf_mul(a126, a);
    return g_gf_mul(a127, a127);
}

__device__ void g_sponge_hash32(const uint8_t *msg, int len, uint8_t out[32]) {
    GpuU128 st[5] = {{0ULL,0ULL}, {0ULL,0ULL}, {0ULL,0ULL}, {0ULL,0ULL}, {0ULL, 0x49524F4E53504C54ULL}};
    int off = 0;
    while (off + 16 <= len) {
        uint64_t w0 = 0, w1 = 0;
        #pragma unroll
        for (int k = 0; k < 8; k++) {
            w0 |= ((uint64_t)msg[off + k]) << (k * 8);
            w1 |= ((uint64_t)msg[off + 8 + k]) << (k * 8);
        }
        st[0].lo ^= w0;
        st[0].hi ^= w1;
        g_ip640_perm12(st);
        off += 16;
    }
    uint8_t blk[16];
    #pragma unroll
    for (int k = 0; k < 16; k++) blk[k] = 0;
    int rem = len - off;
    for (int k = 0; k < rem; k++) blk[k] = msg[off + k];
    blk[rem] ^= 0x80u;
    blk[15]  ^= 0x01u;
    uint64_t w0 = 0, w1 = 0;
    #pragma unroll
    for (int k = 0; k < 8; k++) {
        w0 |= ((uint64_t)blk[k]) << (k * 8);
        w1 |= ((uint64_t)blk[8 + k]) << (k * 8);
    }
    st[0].lo ^= w0;
    st[0].hi ^= w1;
    g_ip640_perm12(st);
    #pragma unroll
    for (int k = 0; k < 8; k++) {
        out[k]      = (uint8_t)(st[0].lo >> (k * 8));
        out[8 + k]  = (uint8_t)(st[0].hi >> (k * 8));
    }
    g_ip640_perm12(st);
    #pragma unroll
    for (int k = 0; k < 8; k++) {
        out[16 + k] = (uint8_t)(st[0].lo >> (k * 8));
        out[24 + k] = (uint8_t)(st[0].hi >> (k * 8));
    }
}

__device__ int g_verify_share(const ironsplit_share_t &sh, const uint8_t exp_root[32]) {
    uint8_t buf[116];
    buf[0] = IRONSPLIT_DOM_LEAF;
    buf[1] = sh.threshold;
    buf[2] = sh.total_shares;
    buf[3] = sh.share_idx;
    for (int i = 0; i < 16; i++) buf[4 + i]  = sh.policy_nonce[i];
    for (int i = 0; i < 32; i++) buf[20 + i] = sh.leaf_salt[i];
    for (int i = 0; i < 32; i++) buf[52 + i] = sh.y_seed[i];
    for (int i = 0; i < 32; i++) buf[84 + i] = sh.y_salt[i];
    uint8_t cur[32];
    g_sponge_hash32(buf, 116, cur);

    uint8_t pos = (uint8_t)(sh.share_idx - 1u);
    uint8_t nbuf[83];
    nbuf[0] = IRONSPLIT_DOM_NODE;
    for (int i = 0; i < 16; i++) nbuf[3 + i] = sh.policy_nonce[i];
    for (int lv = 0; lv < 4; lv++) {
        nbuf[1] = (uint8_t)lv;
        nbuf[2] = (uint8_t)(pos >> 1);
        if ((pos & 1u) == 0u) {
            for (int i = 0; i < 32; i++) { nbuf[19 + i] = cur[i]; nbuf[51 + i] = sh.auth_path[lv][i]; }
        } else {
            for (int i = 0; i < 32; i++) { nbuf[19 + i] = sh.auth_path[lv][i]; nbuf[51 + i] = cur[i]; }
        }
        g_sponge_hash32(nbuf, 83, cur);
        pos >>= 1;
    }

    uint8_t rbuf[83];
    rbuf[0] = IRONSPLIT_DOM_ROOT;
    rbuf[1] = sh.threshold;
    rbuf[2] = sh.total_shares;
    for (int i = 0; i < 16; i++) rbuf[3 + i]  = sh.policy_nonce[i];
    for (int i = 0; i < 32; i++) rbuf[19 + i] = cur[i];
    for (int i = 0; i < 32; i++) rbuf[51 + i] = sh.seed_commit[i];
    uint8_t calc_root[32];
    g_sponge_hash32(rbuf, 83, calc_root);
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (calc_root[i] ^ exp_root[i]);
    return (diff == 0) ? 1 : 0;
}

/* Kernel 1: Exhaustively verify ALL C(16, 5) = 4,368 subsets of a 5-of-16 vault! */
__global__ void k_verify_all_subsets_5of16(
    const ironsplit_share_t *d_shares16,
    const uint8_t *d_subsets, /* 5 bytes per subset */
    uint32_t n_subsets,
    const uint8_t *d_root,
    const uint8_t *d_expected_seed,
    uint32_t *d_ok_cnt
) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_subsets) return;

    ironsplit_share_t sub[5];
    for (int i = 0; i < 5; i++) sub[i] = d_shares16[d_subsets[tid * 5 + i]];

    for (int i = 0; i < 5; i++) {
        if (!g_verify_share(sub[i], d_root)) return;
    }

    uint8_t rec_seed[32], rec_salt[32];
    for (int b = 0; b < 32; b++) { rec_seed[b] = 0; rec_salt[b] = 0; }
    for (int i = 0; i < 5; i++) {
        uint8_t xi = sub[i].share_idx;
        uint8_t num = 1u, den = 1u;
        for (int j = 0; j < 5; j++) {
            if (i == j) continue;
            uint8_t xj = sub[j].share_idx;
            num = g_gf_mul(num, xj);
            den = g_gf_mul(den, (uint8_t)(xi ^ xj));
        }
        uint8_t li = g_gf_mul(num, g_gf_inv(den));
        for (int b = 0; b < 32; b++) {
            rec_seed[b] ^= g_gf_mul(sub[i].y_seed[b], li);
            rec_salt[b] ^= g_gf_mul(sub[i].y_salt[b], li);
        }
    }

    uint8_t cbuf[83];
    cbuf[0] = IRONSPLIT_DOM_SEED;
    cbuf[1] = 5; cbuf[2] = 16;
    for (int i = 0; i < 16; i++) cbuf[3 + i]  = sub[0].policy_nonce[i];
    for (int i = 0; i < 32; i++) cbuf[19 + i] = rec_salt[i];
    for (int i = 0; i < 32; i++) cbuf[51 + i] = rec_seed[i];
    uint8_t calc_c[32];
    g_sponge_hash32(cbuf, 83, calc_c);

    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (calc_c[i] ^ sub[0].seed_commit[i]) | (rec_seed[i] ^ d_expected_seed[i]);
    if (diff == 0) atomicAdd(d_ok_cnt, 1u);
}

/* Kernel 2: High-throughput 1M-recovery stress test (3-of-5 PQ-VSS + poisoned neg-ctrl!) */
__global__ void k_bench_1m_recover_3of5(
    const ironsplit_share_t *d_shares5,
    const uint8_t *d_root,
    const uint8_t *d_expected_seed,
    uint32_t n_tasks,
    uint32_t poison_tid,
    uint32_t *d_pass_cnt,
    uint32_t *d_fail_cnt
) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_tasks) return;

    /* Rotate across all 10 distinct 3-of-5 subsets */
    const uint8_t S3[10][3] = {
        {0,1,2}, {0,1,3}, {0,1,4}, {0,2,3}, {0,2,4},
        {0,3,4}, {1,2,3}, {1,2,4}, {1,3,4}, {2,3,4}
    };
    uint32_t sel = tid % 10u;
    ironsplit_share_t sub[3];
    sub[0] = d_shares5[S3[sel][0]];
    sub[1] = d_shares5[S3[sel][1]];
    sub[2] = d_shares5[S3[sel][2]];

    /* Inject 1-bit adversarial tamper on poison_tid to verify GPU catches it! */
    if (tid == poison_tid) sub[1].y_seed[7] ^= 0x01u;

    for (int i = 0; i < 3; i++) {
        if (!g_verify_share(sub[i], d_root)) { atomicAdd(d_fail_cnt, 1u); return; }
    }

    uint8_t rec_seed[32], rec_salt[32];
    for (int b = 0; b < 32; b++) { rec_seed[b] = 0; rec_salt[b] = 0; }
    for (int i = 0; i < 3; i++) {
        uint8_t xi = sub[i].share_idx;
        uint8_t num = 1u, den = 1u;
        for (int j = 0; j < 3; j++) {
            if (i == j) continue;
            uint8_t xj = sub[j].share_idx;
            num = g_gf_mul(num, xj);
            den = g_gf_mul(den, (uint8_t)(xi ^ xj));
        }
        uint8_t li = g_gf_mul(num, g_gf_inv(den));
        for (int b = 0; b < 32; b++) {
            rec_seed[b] ^= g_gf_mul(sub[i].y_seed[b], li);
            rec_salt[b] ^= g_gf_mul(sub[i].y_salt[b], li);
        }
    }

    uint8_t cbuf[83];
    cbuf[0] = IRONSPLIT_DOM_SEED;
    cbuf[1] = 3; cbuf[2] = 5;
    for (int i = 0; i < 16; i++) cbuf[3 + i]  = sub[0].policy_nonce[i];
    for (int i = 0; i < 32; i++) cbuf[19 + i] = rec_salt[i];
    for (int i = 0; i < 32; i++) cbuf[51 + i] = rec_seed[i];
    uint8_t calc_c[32];
    g_sponge_hash32(cbuf, 83, calc_c);

    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (calc_c[i] ^ sub[0].seed_commit[i]) | (rec_seed[i] ^ d_expected_seed[i]);
    if (diff == 0) atomicAdd(d_pass_cnt, 1u);
    else           atomicAdd(d_fail_cnt, 1u);
}

static void host_rng(void *ctx, uint8_t *out, size_t len) {
    uint64_t *s = (uint64_t *)ctx;
    for (size_t i = 0; i < len; i++) {
        *s += 0x9E3779B97F4A7C15ULL;
        uint64_t z = *s;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        z = z ^ (z >> 31);
        out[i] = (uint8_t)(z & 0xFFu);
    }
}

int main(void) {
    int dev_cnt = 0;
    HIP_CHECK(hipGetDeviceCount(&dev_cnt));
    int gpu_id = (dev_cnt > 1) ? 1 : 0;
    HIP_CHECK(hipSetDevice(gpu_id));
    hipDeviceProp_t prop;
    HIP_CHECK(hipGetDeviceProperties(&prop, gpu_id));

    uint8_t master_seed[32];
    for (int i = 0; i < 32; i++) master_seed[i] = (uint8_t)(0x5Au ^ (i * 17u));
    uint64_t rng_st = 0xCAFEBABE1337BEEFULL;

    /* 1. Exhaustive C(16, 5) = 4,368 subsets of 5-of-16 PQ-VSS */
    uint8_t root16[32];
    ironsplit_share_t sh16[16];
    if (ironsplit_deal(master_seed, 5, 16, host_rng, &rng_st, root16, sh16) != IRONSPLIT_OK) {
        fprintf(stderr, "CPU 5-of-16 deal failed!\n"); return 1;
    }
    std::vector<uint8_t> h_subsets;
    h_subsets.reserve(4368 * 5);
    for (uint8_t a = 0; a < 16; a++)
      for (uint8_t b = a + 1; b < 16; b++)
        for (uint8_t c = b + 1; c < 16; c++)
          for (uint8_t d = c + 1; d < 16; d++)
            for (uint8_t e = d + 1; e < 16; e++) {
                h_subsets.push_back(a); h_subsets.push_back(b); h_subsets.push_back(c);
                h_subsets.push_back(d); h_subsets.push_back(e);
            }
    uint32_t n_sub = (uint32_t)(h_subsets.size() / 5);

    ironsplit_share_t *d_sh16 = nullptr;
    uint8_t *d_sub = nullptr, *d_root16 = nullptr, *d_seed = nullptr;
    uint32_t *d_ok16 = nullptr;
    HIP_CHECK(hipMalloc(&d_sh16, sizeof(sh16)));
    HIP_CHECK(hipMalloc(&d_sub, h_subsets.size()));
    HIP_CHECK(hipMalloc(&d_root16, 32));
    HIP_CHECK(hipMalloc(&d_seed, 32));
    HIP_CHECK(hipMalloc(&d_ok16, 4));
    HIP_CHECK(hipMemcpy(d_sh16, sh16, sizeof(sh16), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_sub, h_subsets.data(), h_subsets.size(), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_root16, root16, 32, hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_seed, master_seed, 32, hipMemcpyHostToDevice));
    HIP_CHECK(hipMemset(d_ok16, 0, 4));

    auto t0 = std::chrono::high_resolution_clock::now();
    hipLaunchKernelGGL(k_verify_all_subsets_5of16, dim3((n_sub + 127) / 128), dim3(128), 0, 0,
                       d_sh16, d_sub, n_sub, d_root16, d_seed, d_ok16);
    HIP_CHECK(hipDeviceSynchronize());
    auto t1 = std::chrono::high_resolution_clock::now();
    uint32_t h_ok16 = 0;
    HIP_CHECK(hipMemcpy(&h_ok16, d_ok16, 4, hipMemcpyDeviceToHost));
    double ms_sub = std::chrono::duration<double, std::milli>(t1 - t0).count();

    /* 2. 1,048,576 (1M!) parallel 3-of-5 PQ-VSS recoveries + poisoned neg-ctrl */
    uint8_t root5[32];
    ironsplit_share_t sh5[5];
    ironsplit_deal(master_seed, 3, 5, host_rng, &rng_st, root5, sh5);
    const uint32_t N_TASKS = 1048576u;
    const uint32_t POISON_TID = 777777u;

    ironsplit_share_t *d_sh5 = nullptr;
    uint8_t *d_root5 = nullptr;
    uint32_t *d_pass = nullptr, *d_fail = nullptr;
    HIP_CHECK(hipMalloc(&d_sh5, sizeof(sh5)));
    HIP_CHECK(hipMalloc(&d_root5, 32));
    HIP_CHECK(hipMalloc(&d_pass, 4));
    HIP_CHECK(hipMalloc(&d_fail, 4));
    HIP_CHECK(hipMemcpy(d_sh5, sh5, sizeof(sh5), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_root5, root5, 32, hipMemcpyHostToDevice));
    HIP_CHECK(hipMemset(d_pass, 0, 4));
    HIP_CHECK(hipMemset(d_fail, 0, 4));

    auto t2 = std::chrono::high_resolution_clock::now();
    hipLaunchKernelGGL(k_bench_1m_recover_3of5, dim3((N_TASKS + 255) / 256), dim3(256), 0, 0,
                       d_sh5, d_root5, d_seed, N_TASKS, POISON_TID, d_pass, d_fail);
    HIP_CHECK(hipDeviceSynchronize());
    auto t3 = std::chrono::high_resolution_clock::now();
    uint32_t h_pass = 0, h_fail = 0;
    HIP_CHECK(hipMemcpy(&h_pass, d_pass, 4, hipMemcpyDeviceToHost));
    HIP_CHECK(hipMemcpy(&h_fail, d_fail, 4, hipMemcpyDeviceToHost));
    double ms_1m = std::chrono::duration<double, std::milli>(t3 - t2).count();

    printf("================================================================================\n");
    printf("  IronGPU-IronSplit256: GPU PQ-VSS Combinatorial & 1M-Recovery Verifier\n");
    printf("  GPU #%d: %s (%d CUs)\n", gpu_id, prop.name, prop.multiProcessorCount);
    printf("================================================================================\n");
    printf("  [1] Exhaustive C(16,5) 5-of-16 Subsets: %u / %u VALID in %.2f ms (%.0f subsets/sec!)\n",
           h_ok16, n_sub, ms_sub, (double)n_sub / (ms_sub * 1e-3));
    printf("  [2] 1M Batch 3-of-5 PQ-VSS Recoveries:  %u / %u VALID + %u poisoned CAUGHT in %.2f ms!\n",
           h_pass, N_TASKS - 1, h_fail, ms_1m);
    printf("      Throughput: %.2f MILLION verifiable 3-of-5 PQ-VSS recoveries/sec!\n",
           ((double)N_TASKS / (ms_1m * 1e-3)) * 1e-6);
    printf("================================================================================\n");

    HIP_CHECK(hipFree(d_sh16)); HIP_CHECK(hipFree(d_sub)); HIP_CHECK(hipFree(d_root16));
    HIP_CHECK(hipFree(d_seed)); HIP_CHECK(hipFree(d_ok16)); HIP_CHECK(hipFree(d_sh5));
    HIP_CHECK(hipFree(d_root5)); HIP_CHECK(hipFree(d_pass)); HIP_CHECK(hipFree(d_fail));
    return (h_ok16 == n_sub && h_pass == N_TASKS - 1 && h_fail == 1) ? 0 : 1;
}
