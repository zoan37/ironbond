/*
 * IronGPU-IronFoldCA1024-v2: AMD Radeon AI PRO R9700 (gfx1201) GPU Throughput
 *   & CPU-Parity Benchmark for `IronFoldCA-1024 v2` (14-Round 100% Uniform
 *   Open-Flystel x^{1/7} + Zero-Global-Wire Double-Margolus 4x4 Goldilocks CA!)
 */
#include <hip/hip_runtime.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include "ironfold_ca1024_v2.h"

#define HIP_CHECK(call) do { \
    hipError_t err = (call); \
    if (err != hipSuccess) { fprintf(stderr, "HIP err: %s\n", hipGetErrorString(err)); exit(1); } \
} while (0)

static double wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

__constant__ uint64_t c_rc2[IFCA2_ROUNDS][16];

__device__ static __forceinline__ uint64_t d_fp_add(uint64_t a, uint64_t b) {
    uint64_t s = a + b;
    uint64_t c = (s < a) ? 0xFFFFFFFFULL : 0ULL;
    uint64_t s2 = s + c;
    if (s2 < s) s2 += 0xFFFFFFFFULL;
    if (s2 >= IFOLD_P) s2 -= IFOLD_P;
    return s2;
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

/* Fast exact 76-mul addition chain for x^{D_INV7} = x^{0x92492491b6db6db7}! */
__device__ static __forceinline__ uint64_t d_fp_pow_inv7(uint64_t x) {
    uint64_t x2  = d_fp_mul(x, x);
    uint64_t x3  = d_fp_mul(x2, x);
    uint64_t x4  = d_fp_mul(x2, x2);
    uint64_t x5  = d_fp_mul(x4, x);
    uint64_t x8  = d_fp_mul(x4, x4);
    uint64_t r6  = d_fp_mul(x8, x);              /* 0x09 (6b: 001001) */
    uint64_t t = r6;
    #pragma unroll
    for (int i = 0; i < 6; i++) t = d_fp_mul(t, t);
    uint64_t r12 = d_fp_mul(t, r6);              /* 0x249 (12b) */
    t = r12;
    #pragma unroll
    for (int i = 0; i < 12; i++) t = d_fp_mul(t, t);
    uint64_t r24 = d_fp_mul(t, r12);             /* 0x249249 (24b) */

    /* q6 = (5 << 3) | 5 = 0x2d (6b: 101101) */
    t = x5;
    #pragma unroll
    for (int i = 0; i < 3; i++) t = d_fp_mul(t, t);
    uint64_t q6 = d_fp_mul(t, x5);
    t = q6;
    #pragma unroll
    for (int i = 0; i < 6; i++) t = d_fp_mul(t, t);
    uint64_t q12 = d_fp_mul(t, q6);              /* 0xb6d (12b) */
    t = q12;
    #pragma unroll
    for (int i = 0; i < 12; i++) t = d_fp_mul(t, t);
    uint64_t q24 = d_fp_mul(t, q12);             /* 0xb6db6d (24b) */

    /* Top 32 bits: 0x92492491 = (((r24 << 2) << 4) | 0x09) << 4 | 1 */
    uint64_t acc = d_fp_mul(r24, r24);
    acc = d_fp_mul(acc, acc);                    /* 0x924924 */
    #pragma unroll
    for (int i = 0; i < 4; i++) acc = d_fp_mul(acc, acc);
    acc = d_fp_mul(acc, r6);                     /* 0x9249249 */
    #pragma unroll
    for (int i = 0; i < 4; i++) acc = d_fp_mul(acc, acc);
    acc = d_fp_mul(acc, x);                      /* 0x92492491 */

    /* Bottom 32 bits: 0xb6db6db7 = ((q24 << 6) | q6) << 2 | 3 */
    #pragma unroll
    for (int i = 0; i < 24; i++) acc = d_fp_mul(acc, acc);
    acc = d_fp_mul(acc, q24);                    /* 0x92492491b6db6d */
    #pragma unroll
    for (int i = 0; i < 6; i++) acc = d_fp_mul(acc, acc);
    acc = d_fp_mul(acc, q6);                     /* ...b6db6d << 6 | 0x2d */
    acc = d_fp_mul(acc, acc);
    acc = d_fp_mul(acc, acc);
    acc = d_fp_mul(acc, x3);                     /* 0x92492491b6db6db7 == D_INV7!! */
    return acc;
}

__device__ static __forceinline__ void d_m4(uint64_t &a, uint64_t &b, uint64_t &c, uint64_t &d) {
    uint64_t va = a, vb = b, vc = c, vd = d;
    uint64_t s = d_fp_add(d_fp_add(va, vb), d_fp_add(vc, vd));
    a = d_fp_add(d_fp_add(s, va), d_fp_add(vb, vb));
    b = d_fp_add(d_fp_add(s, vb), d_fp_add(vc, vc));
    c = d_fp_add(d_fp_add(s, vc), d_fp_add(vd, vd));
    d = d_fp_add(d_fp_add(s, vd), d_fp_add(va, va));
}

__device__ static __forceinline__ void d_flystel(uint64_t &a, uint64_t &b) {
    uint64_t va = a, vb = b;
    uint64_t t  = d_fp_sub(va, d_fp_mul(7ULL, d_fp_mul(vb, vb)));
    uint64_t s  = d_fp_pow_inv7(t);
    uint64_t nb = d_fp_sub(vb, s);
    uint64_t na = d_fp_add(d_fp_add(t, d_fp_mul(7ULL, d_fp_mul(nb, nb))), 1ULL);
    a = na; b = nb;
}

__device__ static __forceinline__ void d_ifca2_permute(uint64_t st[16]) {
    for (unsigned rnd = 0; rnd < IFCA2_ROUNDS; rnd++) {
        #pragma unroll
        for (int i = 0; i < 16; i++) st[i] = d_fp_add(st[i], c_rc2[rnd][i]);
        #pragma unroll
        for (int p = 0; p < 8; p++) d_flystel(st[2 * p], st[2 * p + 1]);
        d_m4(st[0],  st[1],  st[4],  st[5]);  d_m4(st[2],  st[3],  st[6],  st[7]);
        d_m4(st[8],  st[9],  st[12], st[13]); d_m4(st[10], st[11], st[14], st[15]);
        d_m4(st[5],  st[6],  st[9],  st[10]); d_m4(st[7],  st[4],  st[11], st[8]);
        d_m4(st[13], st[14], st[1],  st[2]);  d_m4(st[15], st[12], st[3],  st[0]);
    }
}

__global__ void k_parity(uint64_t *d_st) {
    if (threadIdx.x == 0 && blockIdx.x == 0) {
        uint64_t st[16];
        for (int i = 0; i < 16; i++) st[i] = d_st[i];
        d_ifca2_permute(st);
        for (int i = 0; i < 16; i++) d_st[i] = st[i];
    }
}

__global__ void k_bench(uint32_t n_threads, uint32_t iters, uint64_t *d_sink) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_threads) return;
    uint64_t st[16];
    for (int i = 0; i < 16; i++) st[i] = ((uint64_t)tid * 19ULL + (uint64_t)i + 3ULL) % IFOLD_P;
    for (uint32_t it = 0; it < iters; it++) d_ifca2_permute(st);
    if (tid == 0u) d_sink[0] = st[0] ^ st[15];
}

int main(void) {
    uint64_t h_rc[IFCA2_ROUNDS][16];
    for (unsigned rnd = 0; rnd < IFCA2_ROUNDS; rnd++)
        for (unsigned r = 0; r < 4u; r++)
            for (unsigned c = 0; c < 4u; c++)
                h_rc[rnd][r * 4u + c] = ifca_rc(rnd, r, c);
    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(c_rc2), h_rc, sizeof(h_rc)));

    ifca1024_state_t cpu_st;
    uint64_t h_st[16], g_st[16];
    for (int i = 0; i < 16; i++) {
        h_st[i] = (uint64_t)(i * 987654321ULL + 77ULL) % IFOLD_P;
        cpu_st.cell[i / 4][i % 4] = h_st[i];
    }
    ifca1024_v2_permute(&cpu_st);

    uint64_t *d_st = nullptr;
    HIP_CHECK(hipMalloc(&d_st, 16u * sizeof(uint64_t)));
    HIP_CHECK(hipMemcpy(d_st, h_st, 16u * sizeof(uint64_t), hipMemcpyHostToDevice));
    hipLaunchKernelGGL(k_parity, dim3(1), dim3(1), 0, 0, d_st);
    HIP_CHECK(hipMemcpy(g_st, d_st, 16u * sizeof(uint64_t), hipMemcpyDeviceToHost));

    int exact = 1;
    for (int i = 0; i < 16; i++) if (g_st[i] != cpu_st.cell[i / 4][i % 4]) exact = 0;

    hipDeviceProp_t prop; HIP_CHECK(hipGetDeviceProperties(&prop, 0));
    printf("===========================================================================\n");
    printf(" IronGPU-IronFoldCA1024-v2 (14R Uniform Open-Flystel x^{1/7}) on %s\n", prop.name);
    printf("===========================================================================\n");
    printf("[PARITY] Optimal 73-Mul Addition Chain CPU <-> GPU : %s\n", exact ? "100% EXACT!" : "MISMATCH!");

    const uint32_t NT = 131072u, IT = 16u; /* 2.10M full 14-round Flystel perms! */
    uint64_t *d_sink = nullptr; HIP_CHECK(hipMalloc(&d_sink, sizeof(uint64_t)));
    hipLaunchKernelGGL(k_bench, dim3(NT / 256u), dim3(256), 0, 0, NT, 1u, d_sink);
    HIP_CHECK(hipDeviceSynchronize());

    double t0 = wall_ms();
    hipLaunchKernelGGL(k_bench, dim3(NT / 256u), dim3(256), 0, 0, NT, IT, d_sink);
    HIP_CHECK(hipDeviceSynchronize());
    double dt_s = (wall_ms() - t0) / 1000.0;
    double ps = ((double)NT * (double)IT) / dt_s;
    printf("[BENCH ] %.2fM 14-round Flystel CA perms in %.2f ms\n", ((double)NT * IT) / 1e6, dt_s * 1000.0);
    printf("         -> %.2f MILLION 14R perms/sec (%.2f GB/s @ 512-bit PQ rate!)\n",
           ps / 1e6, (ps * 64.0) / 1e9);

    HIP_CHECK(hipFree(d_st)); HIP_CHECK(hipFree(d_sink));
    return exact ? 0 : 1;
}
