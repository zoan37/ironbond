/*
 * IronGPU-IronFoldCA1024: AMD Radeon AI PRO R9700 (gfx1201) GPU Throughput
 *                         & CPU-Parity Benchmark for `IronFoldCA-1024`
 *                         (ZK-Native Zero-Global-Wire 4x4 Goldilocks CA!)
 */
#include <hip/hip_runtime.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include "ironfold_ca1024.h"

#define HIP_CHECK(call) do { \
    hipError_t err = (call); \
    if (err != hipSuccess) { fprintf(stderr, "HIP err: %s\n", hipGetErrorString(err)); exit(1); } \
} while (0)

static double wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

__constant__ uint64_t c_rc[8][16];

__device__ static __forceinline__ uint64_t d_fp_add(uint64_t a, uint64_t b) {
    uint64_t s = a + b;
    uint64_t carry = (s < a) ? 0xFFFFFFFFULL : 0ULL;
    uint64_t s2 = s + carry;
    if (s2 < s) s2 += 0xFFFFFFFFULL;
    if (s2 >= IFOLD_P) s2 -= IFOLD_P;
    return s2;
}

__device__ static __forceinline__ uint64_t d_fp_mul(uint64_t a, uint64_t b) {
    unsigned __int128 prod = (unsigned __int128)a * (unsigned __int128)b;
    uint64_t lo = (uint64_t)prod;
    uint64_t hi = (uint64_t)(prod >> 64);
    uint64_t hi_lo = hi & 0xFFFFFFFFULL;
    uint64_t hi_hi = hi >> 32;
    uint64_t t1 = (lo >= hi_hi) ? (lo - hi_hi) : (uint64_t)((unsigned __int128)lo + IFOLD_P - hi_hi);
    if (t1 >= IFOLD_P) t1 -= IFOLD_P;
    uint64_t t2 = (hi_lo << 32) - hi_lo;
    return d_fp_add(t1, t2);
}

__device__ static __forceinline__ void d_m4(uint64_t &a, uint64_t &b, uint64_t &c, uint64_t &d) {
    uint64_t va = a, vb = b, vc = c, vd = d;
    uint64_t s = d_fp_add(d_fp_add(va, vb), d_fp_add(vc, vd));
    a = d_fp_add(d_fp_add(s, va), d_fp_add(vb, vb));
    b = d_fp_add(d_fp_add(s, vb), d_fp_add(vc, vc));
    c = d_fp_add(d_fp_add(s, vc), d_fp_add(vd, vd));
    d = d_fp_add(d_fp_add(s, vd), d_fp_add(va, va));
}

__device__ static __forceinline__ void d_ifca_permute(uint64_t st[16]) {
    #pragma unroll
    for (unsigned rnd = 0; rnd < 8u; rnd++) {
        #pragma unroll
        for (int i = 0; i < 16; i++) {
            uint64_t x = d_fp_add(st[i], c_rc[rnd][i]);
            uint64_t x2 = d_fp_mul(x, x);
            uint64_t x4 = d_fp_mul(x2, x2);
            st[i] = d_fp_mul(x, d_fp_mul(x2, x4));
        }
        /* Even 2x2 MDS plaquettes */
        d_m4(st[0],  st[1],  st[4],  st[5]);
        d_m4(st[2],  st[3],  st[6],  st[7]);
        d_m4(st[8],  st[9],  st[12], st[13]);
        d_m4(st[10], st[11], st[14], st[15]);
        /* Odd 2x2 MDS plaquettes (torus shifted by (1,1)!) */
        d_m4(st[5],  st[6],  st[9],  st[10]);
        d_m4(st[7],  st[4],  st[11], st[8]);
        d_m4(st[13], st[14], st[1],  st[2]);
        d_m4(st[15], st[12], st[3],  st[0]);
    }
}

__global__ void k_parity(uint64_t *d_state) {
    if (threadIdx.x == 0 && blockIdx.x == 0) {
        uint64_t st[16];
        for (int i = 0; i < 16; i++) st[i] = d_state[i];
        d_ifca_permute(st);
        for (int i = 0; i < 16; i++) d_state[i] = st[i];
    }
}

__global__ void k_bench(uint32_t n_threads, uint32_t iters, uint64_t *d_sink) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_threads) return;
    uint64_t st[16];
    for (int i = 0; i < 16; i++) st[i] = ((uint64_t)tid * 17ULL + (uint64_t)i + 1ULL) % IFOLD_P;
    for (uint32_t it = 0; it < iters; it++) d_ifca_permute(st);
    if (tid == 0u) d_sink[0] = st[0] ^ st[15];
}

int main(void) {
    uint64_t h_rc[8][16];
    for (unsigned rnd = 0; rnd < 8u; rnd++)
        for (unsigned r = 0; r < 4u; r++)
            for (unsigned c = 0; c < 4u; c++)
                h_rc[rnd][r * 4u + c] = ifca_rc(rnd, r, c);
    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(c_rc), h_rc, sizeof(h_rc)));

    /* 1. Bit-exact CPU <-> GPU parity check */
    ifca1024_state_t cpu_st;
    uint64_t h_st[16], g_st[16];
    for (int i = 0; i < 16; i++) {
        h_st[i] = (uint64_t)(i * 123456789ULL + 42ULL) % IFOLD_P;
        cpu_st.cell[i / 4][i % 4] = h_st[i];
    }
    ifca1024_permute(&cpu_st);

    uint64_t *d_st = nullptr;
    HIP_CHECK(hipMalloc(&d_st, 16u * sizeof(uint64_t)));
    HIP_CHECK(hipMemcpy(d_st, h_st, 16u * sizeof(uint64_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_parity, dim3(1), dim3(1), 0, 0, d_st);
    HIP_CHECK(hipMemcpy(g_st, d_st, 16u * sizeof(uint64_t), hipMemcpyDeviceToHost));

    int exact = 1;
    for (int i = 0; i < 16; i++) if (g_st[i] != cpu_st.cell[i / 4][i % 4]) exact = 0;

    hipDeviceProp_t prop;
    HIP_CHECK(hipGetDeviceProperties(&prop, 0));
    printf("===========================================================================\n");
    printf(" IronGPU-IronFoldCA1024 on %s (%s)\n", prop.name, prop.gcnArchName);
    printf("===========================================================================\n");
    printf("[PARITY] CPU C99 <-> GPU HIP 1,024-Bit Exact Match : %s\n", exact ? "100% EXACT!" : "MISMATCH!");

    /* 2. Throughput benchmark: 131,072 threads x 128 perms = 16.78M 1,024-bit PQ perms! */
    const uint32_t NT = 131072u, IT = 128u;
    uint64_t *d_sink = nullptr;
    HIP_CHECK(hipMalloc(&d_sink, sizeof(uint64_t)));
    hipLaunchKernelGGL(k_bench, dim3(NT / 256u), dim3(256), 0, 0, NT, 2u, d_sink);
    HIP_CHECK(hipDeviceSynchronize());

    double t0 = wall_ms();
    hipLaunchKernelGGL(k_bench, dim3(NT / 256u), dim3(256), 0, 0, NT, IT, d_sink);
    HIP_CHECK(hipDeviceSynchronize());
    double dt_s = (wall_ms() - t0) / 1000.0;
    double perms_s = ((double)NT * (double)IT) / dt_s;
    printf("[BENCH ] %.2fM 8-round 1,024-bit Goldilocks CA perms in %.2f ms\n",
           ((double)NT * IT) / 1e6, dt_s * 1000.0);
    printf("         -> %.2f MILLION perms/sec (%.2f GB/s @ 512-bit PQ rate!)\n",
           perms_s / 1e6, (perms_s * 64.0) / 1e9);

    HIP_CHECK(hipFree(d_st)); HIP_CHECK(hipFree(d_sink));
    return exact ? 0 : 1;
}
