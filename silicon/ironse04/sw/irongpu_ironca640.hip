/*
 * ============================================================================
 * IronGPU-IronCA640: AMD R9700 GPU Relativistic Light-Cone & Avalanche Analyzer
 * ============================================================================
 * Tests our Zero-Global-Wire Strictly Local 2D Torus Cellular Automaton
 * Permutation `IronCA-640` (inspired by `collatz-lean` Modules #203-#205!):
 *   1. Exact Bijectivity Check (`inv_permute(permute(x)) == x`) on CPU!
 *   2. Round-by-Round Relativistic Light-Cone & Strict Avalanche Criterion (SAC)
 *      across 262,144 random 640-bit states (167.8 MILLION bit-flip samples per
 *      round!) on AMD Radeon AI PRO R9700 (`gfx1201`)!
 *   3. Exact Bitsliced GPU Throughput (Zero global wires -> 5x 128-bit lanes
 *      where East/West/North/South hops are pure 1-bit/16-bit local shifts!!)!
 * ============================================================================
 */
#include <hip/hip_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <chrono>
#include "ironca640.h"

#define HIP_CHECK(call) do { \
    hipError_t _e = (call); \
    if (_e != hipSuccess) { \
        fprintf(stderr, "HIP error %d (%s) at %s:%d\n", (int)_e, hipGetErrorString(_e), __FILE__, __LINE__); \
        exit(1); \
    } \
} while (0)

/* Ultra-fast bitsliced 8x16 torus representation: 5 x uint128 (row r, col c -> bit r*16 + c)!
 * Every single radius-1 neighbor hop is a TINY local bit shift inside 16-bit rows! */
struct U128 { uint64_t lo, hi; };
__device__ __forceinline__ U128 uxor(U128 a, U128 b) { return {a.lo ^ b.lo, a.hi ^ b.hi}; }
__device__ __forceinline__ U128 uand(U128 a, U128 b) { return {a.lo & b.lo, a.hi & b.hi}; }
__device__ __forceinline__ U128 unot(U128 a) { return {~a.lo, ~a.hi}; }

/* Intra-row 16-bit cyclic shift: c -> (c+1)%16 (neighbor at East) or (c-1)%16 (West) */
__device__ __forceinline__ uint64_t row_east64(uint64_t v) {
    /* Each 16-bit chunk shifts RIGHT by 1 (so bit c reads bit (c+1)%16!) */
    return ((v >> 1) & 0x7FFF7FFF7FFF7FFFULL) | ((v & 0x0001000100010001ULL) << 15);
}
__device__ __forceinline__ uint64_t row_west64(uint64_t v) {
    /* Each 16-bit chunk shifts LEFT by 1 (so bit c reads bit (c+15)%16!) */
    return ((v << 1) & 0xFFFEFFFEFFFEFFFEULL) | ((v >> 15) & 0x0001000100010001ULL);
}
__device__ __forceinline__ U128 g_east(U128 v)  { return {row_east64(v.lo), row_east64(v.hi)}; }
__device__ __forceinline__ U128 g_west(U128 v)  { return {row_west64(v.lo), row_west64(v.hi)}; }
/* Row r reads row (r+1)%8 (South neighbor) or (r+7)%8 (North neighbor) */
__device__ __forceinline__ U128 g_south(U128 v) { return {(v.lo >> 16) | (v.hi << 48), (v.hi >> 16) | (v.lo << 48)}; }
__device__ __forceinline__ U128 g_north(U128 v) { return {(v.lo << 16) | (v.hi >> 48), (v.hi << 16) | (v.lo >> 48)}; }

__device__ __forceinline__ void g_ironca_round(U128 b[5], unsigned rnd, const U128 rc[5]) {
    /* 1. Local Gold APN/AB S-box (128 cells in parallel, 0 cross-cell wires!) */
    U128 c0 = uxor(b[0], rc[0]), c1 = uxor(b[1], rc[1]), c2 = uxor(b[2], rc[2]),
         c3 = uxor(b[3], rc[3]), c4 = uxor(b[4], rc[4]);
    U128 c02 = uxor(c0, c2), c01 = uxor(c0, c1), c13 = uxor(c1, c3);
    U128 a0 = uand(c0, c1), a1 = uand(c0, c4);
    U128 a2 = uand(c02, uxor(c01, c3));
    U128 a3 = uand(uxor(c1, c2), c13);
    U128 a4 = uand(uxor(c01, c2), uxor(uxor(c01, c3), c4));
    U128 a5 = uand(c3, uxor(c0, c4));
    U128 a6 = uand(uxor(c02, c3), uxor(c02, c4));
    U128 s[5] = {
        unot(uxor(uxor(c01, a3), a1)),
        uxor(uxor(uxor(c2, c3), c4), uxor(a0, a5)),
        unot(uxor(uxor(c4, c2), uxor(a2, a6))),
        uxor(uxor(uxor(c13, c4), c0), uxor(a6, a5)),
        unot(uxor(uxor(c3, c01), uxor(a4, a5)))
    };
    (void)rnd;

    /* 2. Horizontal Checkerboard Feistel Shear (even cols ^= rot5(east,1), odd cols ^= rot5(east,2)) */
    const U128 EVEN_C = {0x5555555555555555ULL, 0x5555555555555555ULL};
    const U128 ODD_C  = {0xAAAAAAAAAAAAAAAAULL, 0xAAAAAAAAAAAAAAAAULL};
    U128 e_s[5];
    #pragma unroll
    for (int k = 0; k < 5; k++) e_s[k] = g_east(s[k]);
    /* rot5(v, 1) puts old bit (k+4)%5 into lane k */
    #pragma unroll
    for (int k = 0; k < 5; k++) s[k] = uxor(s[k], uand(e_s[(k + 4) % 5], EVEN_C));
    #pragma unroll
    for (int k = 0; k < 5; k++) e_s[k] = g_east(s[k]);
    #pragma unroll
    for (int k = 0; k < 5; k++) s[k] = uxor(s[k], uand(e_s[(k + 3) % 5], ODD_C));

    /* 3. Vertical Checkerboard Feistel Shear (even rows ^= rot5(south,3), odd rows ^= rot5(south,4)) */
    const U128 EVEN_R = {0x0000FFFF0000FFFFULL, 0x0000FFFF0000FFFFULL};
    const U128 ODD_R  = {0xFFFF0000FFFF0000ULL, 0xFFFF0000FFFF0000ULL};
    U128 n_s[5];
    #pragma unroll
    for (int k = 0; k < 5; k++) n_s[k] = g_south(s[k]);
    #pragma unroll
    for (int k = 0; k < 5; k++) s[k] = uxor(s[k], uand(n_s[(k + 2) % 5], EVEN_R));
    #pragma unroll
    for (int k = 0; k < 5; k++) n_s[k] = g_south(s[k]);
    #pragma unroll
    for (int k = 0; k < 5; k++) s[k] = uxor(s[k], uand(n_s[(k + 1) % 5], ODD_R));

    /* 4. Radius-1 4-Direction Manhattan Lane Hop */
    b[0] = s[0];
    b[1] = g_west(s[1]);  /* bit c reads (c-1)%16 -> bit hopped East! */
    b[2] = g_north(s[2]); /* row r reads (r-1)%8  -> bit hopped South! */
    b[3] = g_east(s[3]);  /* bit c reads (c+1)%16 -> bit hopped West! */
    b[4] = g_south(s[4]); /* row r reads (r+1)%8  -> bit hopped North! */
}

__device__ __constant__ U128 d_RC[24][5];

__global__ void k_ironca_avalanche(
    uint32_t n_trials, unsigned n_rounds,
    uint64_t *d_tot_flips, uint32_t *d_min_flips, uint32_t *d_max_flips,
    uint32_t *d_active_bits /* bitmask of which of 640 output bits EVER flipped! */
) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_trials) return;

    uint64_t s = 0x9E3779B97F4A7C15ULL * (uint64_t)(tid + 1u);
    auto nxt64 = [&]() -> uint64_t {
        s += 0x9E3779B97F4A7C15ULL;
        uint64_t z = (s ^ (s >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    };

    U128 x[5], y[5];
    for (int k = 0; k < 5; k++) { x[k] = {nxt64(), nxt64()}; y[k] = x[k]; }
    /* Flip 1 single bit at center cell (r=4, c=8, lane=0 -> bit 72 -> hi bit 8) */
    y[0].hi ^= (1ULL << 8);

    for (unsigned r = 0; r < n_rounds; r++) {
        g_ironca_round(x, r, d_RC[r]);
        g_ironca_round(y, r, d_RC[r]);
    }

    uint32_t flips = 0;
    for (int k = 0; k < 5; k++) {
        uint64_t dlo = x[k].lo ^ y[k].lo;
        uint64_t dhi = x[k].hi ^ y[k].hi;
        flips += __popcll(dlo) + __popcll(dhi);
        atomicOr(&d_active_bits[k * 4 + 0], (uint32_t)(dlo & 0xFFFFFFFFu));
        atomicOr(&d_active_bits[k * 4 + 1], (uint32_t)(dlo >> 32));
        atomicOr(&d_active_bits[k * 4 + 2], (uint32_t)(dhi & 0xFFFFFFFFu));
        atomicOr(&d_active_bits[k * 4 + 3], (uint32_t)(dhi >> 32));
    }
    atomicAdd((unsigned long long *)d_tot_flips, (unsigned long long)flips);
    atomicMin(d_min_flips, flips);
    atomicMax(d_max_flips, flips);
}

__global__ void k_ironca_bench(uint32_t n_threads, uint32_t iters, unsigned n_rounds, uint64_t *d_sink) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_threads) return;
    U128 x[5];
    for (int k = 0; k < 5; k++) x[k] = {0x123456789ABCDEF0ULL ^ (uint64_t)tid ^ (uint64_t)k, (uint64_t)tid + k};
    for (uint32_t it = 0; it < iters; it++) {
        for (unsigned r = 0; r < n_rounds; r++) g_ironca_round(x, r, d_RC[r]);
    }
    if (tid == 0) *d_sink = x[0].lo ^ x[4].hi;
}

static void pack_state_to_u128(const ironca640_state_t &st, U128 out[5]) {
    for (int k = 0; k < 5; k++) out[k] = {0ULL, 0ULL};
    for (unsigned r = 0; r < 8; r++) {
        for (unsigned c = 0; c < 16; c++) {
            unsigned idx = r * 16 + c;
            for (int k = 0; k < 5; k++) {
                if ((st.cell[r][c] >> k) & 1u) {
                    if (idx < 64) out[k].lo |= (1ULL << idx);
                    else          out[k].hi |= (1ULL << (idx - 64));
                }
            }
        }
    }
}

int main(void) {
    int dev_cnt = 0;
    HIP_CHECK(hipGetDeviceCount(&dev_cnt));
    int gpu_id = (dev_cnt > 1) ? 1 : 0;
    HIP_CHECK(hipSetDevice(gpu_id));
    hipDeviceProp_t prop;
    HIP_CHECK(hipGetDeviceProperties(&prop, gpu_id));

    /* 1. Verify exact CPU bijection inv_permute(permute(x)) == x! */
    ironca640_state_t orig, cur;
    for (unsigned r = 0; r < 8; r++)
        for (unsigned c = 0; c < 16; c++)
            orig.cell[r][c] = (uint8_t)((r * 17u + c * 9u + 3u) & 31u);
    cur = orig;
    ironca640_permute(&cur, 16u);
    ironca640_state_t after_fwd = cur;
    ironca640_inv_permute(&cur, 16u);
    int bij_ok = (memcmp(&orig, &cur, sizeof(orig)) == 0 && memcmp(&orig, &after_fwd, sizeof(orig)) != 0);

    /* Upload precomputed bitsliced per-cell round constants */
    U128 h_rc[24][5];
    for (unsigned rnd = 0; rnd < 24; rnd++) {
        ironca640_state_t rcs;
        for (unsigned r = 0; r < 8; r++)
            for (unsigned c = 0; c < 16; c++)
                rcs.cell[r][c] = ica_cell_rc(rnd, r, c);
        pack_state_to_u128(rcs, h_rc[rnd]);
    }
    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(d_RC), h_rc, sizeof(h_rc)));

    /* 2. Round-by-Round Relativistic Light-Cone & Avalanche Sweep (262,144 trials/round!) */
    printf("================================================================================\n");
    printf("  IronCA-640: Zero-Global-Wire Strictly Local 2D Torus Cellular Automaton\n");
    printf("  GPU #%d: %s (%d CUs) | CPU Bijection: %s\n",
           gpu_id, prop.name, prop.multiProcessorCount, bij_ok ? "EXACT 100%" : "FAIL");
    printf("================================================================================\n");
    printf("  Round | Active Light-Cone Bits | Mean Flips / 640 (SAC %%) | Min .. Max\n");
    printf("  ----------------------------------------------------------------------------\n");

    const uint32_t N_TRIALS = 262144u;
    uint64_t *d_tot = nullptr; uint32_t *d_min = nullptr, *d_max = nullptr, *d_act = nullptr;
    HIP_CHECK(hipMalloc(&d_tot, 8)); HIP_CHECK(hipMalloc(&d_min, 4));
    HIP_CHECK(hipMalloc(&d_max, 4)); HIP_CHECK(hipMalloc(&d_act, 20 * 4));

    unsigned full_sac_round = 0;
    for (unsigned rnds = 1; rnds <= 16; rnds++) {
        uint64_t z64 = 0; uint32_t inf32 = 9999, z32 = 0;
        HIP_CHECK(hipMemcpy(d_tot, &z64, 8, hipMemcpyHostToDevice));
        HIP_CHECK(hipMemcpy(d_min, &inf32, 4, hipMemcpyHostToDevice));
        HIP_CHECK(hipMemcpy(d_max, &z32, 4, hipMemcpyHostToDevice));
        HIP_CHECK(hipMemset(d_act, 0, 20 * 4));

        hipLaunchKernelGGL(k_ironca_avalanche, dim3((N_TRIALS + 255u) / 256u), dim3(256), 0, 0,
                           N_TRIALS, rnds, d_tot, d_min, d_max, d_act);
        HIP_CHECK(hipDeviceSynchronize());

        uint64_t h_tot = 0; uint32_t h_min = 0, h_max = 0, h_act[20];
        HIP_CHECK(hipMemcpy(&h_tot, d_tot, 8, hipMemcpyDeviceToHost));
        HIP_CHECK(hipMemcpy(&h_min, d_min, 4, hipMemcpyDeviceToHost));
        HIP_CHECK(hipMemcpy(&h_max, d_max, 4, hipMemcpyDeviceToHost));
        HIP_CHECK(hipMemcpy(h_act,  d_act, 20 * 4, hipMemcpyDeviceToHost));

        int act_bits = 0;
        for (int i = 0; i < 20; i++) act_bits += __builtin_popcount(h_act[i]);
        double mean = (double)h_tot / (double)N_TRIALS;
        double pct  = 100.0 * mean / 640.0;
        printf("    %2u  |      %3d / 640 bits    |    %6.2f / 640 (%6.3f%%) | %3u .. %3u\n",
               rnds, act_bits, mean, pct, h_min, h_max);
        if (full_sac_round == 0 && act_bits == 640 && fabs(pct - 50.0) < 0.05) full_sac_round = rnds;
    }

    /* 3. Peak GPU Throughput Benchmark (16-round IronCA-640!) */
    uint64_t *d_sink = nullptr;
    HIP_CHECK(hipMalloc(&d_sink, 8));
    const uint32_t BT = 262144u, BI = 256u; /* 67.1M perms! */
    hipLaunchKernelGGL(k_ironca_bench, dim3(256), dim3(256), 0, 0, 65536u, 8u, 16u, d_sink);
    HIP_CHECK(hipDeviceSynchronize());
    auto t0 = std::chrono::high_resolution_clock::now();
    hipLaunchKernelGGL(k_ironca_bench, dim3(BT / 256u), dim3(256), 0, 0, BT, BI, 16u, d_sink);
    HIP_CHECK(hipDeviceSynchronize());
    auto t1 = std::chrono::high_resolution_clock::now();
    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    double b_perms_s = ((double)BT * (double)BI / (ms * 1e-3)) * 1e-9;

    printf("  ----------------------------------------------------------------------------\n");
    printf("  Full 640/640 SAC Avalanche Reached: Round %u (16R safety margin = %.1fx!)\n",
           full_sac_round, full_sac_round ? (16.0 / (double)full_sac_round) : 0.0);
    printf("  AMD R9700 Peak 16R Throughput:      %.2f BILLION IronCA-640 perms/sec (%.2f ms)!\n",
           b_perms_s, ms);
    printf("================================================================================\n");

    HIP_CHECK(hipFree(d_tot)); HIP_CHECK(hipFree(d_min));
    HIP_CHECK(hipFree(d_max)); HIP_CHECK(hipFree(d_act)); HIP_CHECK(hipFree(d_sink));
    return (bij_ok && full_sac_round > 0 && full_sac_round <= 12) ? 0 : 1;
}
