// ============================================================================
// IronGPU-Bench: Peak AMD Radeon AI PRO R9700 (gfx1201) Throughput Benchmark
// for `IronPerm-640 v2` (12-Round Post-Quantum 512b-Capacity Permutation!)
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>

struct U128 { uint64_t lo, hi; };
__device__ __forceinline__ U128 ux(U128 a, U128 b) { return {a.lo ^ b.lo, a.hi ^ b.hi}; }
__device__ __forceinline__ U128 ua(U128 a, U128 b) { return {a.lo & b.lo, a.hi & b.hi}; }
__device__ __forceinline__ U128 un(U128 a)         { return {~a.lo, ~a.hi}; }
__device__ __forceinline__ U128 ror(U128 v, int r) {
    if (r == 0) return v;
    if (r < 64) return { (v.lo >> r) | (v.hi << (64 - r)), (v.hi >> r) | (v.lo << (64 - r)) };
    r -= 64;
    return { (v.hi >> r) | (v.lo << (64 - r)), (v.lo >> r) | (v.hi << (64 - r)) };
}

__device__ __constant__ uint64_t RC_LO[12] = {
    0x6666666695511559ULL, 0x2229FD9D1CB5587AULL, 0xDFEC93D3A4199B9BULL, 0x9BB02A0A2B7DDEBCULL,
    0x5773C040B2E221DDULL, 0x133756773A4664FEULL, 0xCFFAECCDC1AAA81FULL, 0x8BBE8304490EEB40ULL,
    0x4782193AD0732E61ULL, 0x0345AF7157D77182ULL, 0xBF0945A7DF3BB4A3ULL, 0x7ACCDBDE669FF7C4ULL
};
__device__ __constant__ uint64_t RC_HI[12] = {
    0xCF4BB80E58687680ULL, 0x20C879C57F8A8116ULL, 0x72453B7CA6AC8BABULL, 0xC3C1FD33CDCE9641ULL,
    0x153EBEEAF4F0A0D7ULL, 0x66BB80A21C12AB6CULL, 0xB83842594334B602ULL, 0x09B504106A56C098ULL,
    0x5B31C5C79178CB2DULL, 0xACAE877EB89AD5C3ULL, 0xFE2B4935DFBCE059ULL, 0x4FA80AED06DEEAEFULL
};

__global__ void bench_ip640_kernel(int iters, uint64_t* sink) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    U128 x0 = {tid, tid ^ 0x517CC1B727220A95ULL};
    U128 x1 = {tid * 3ULL, 0xDEADBEEFCAFEBABEULL};
    U128 x2 = {0x0123456789ABCDEFULL, tid};
    U128 x3 = {0xFEDCBA9876543210ULL, ~tid};
    U128 x4 = {0xA55A5AA53C3CC3C3ULL, tid ^ 0x9E3779B97F4A7C15ULL};

    for (int it = 0; it < iters; it++) {
        #pragma unroll
        for (int r = 0; r < 12; r++) {
            U128 c0 = x0, c1 = x1, c2 = {x2.lo ^ RC_LO[r], x2.hi ^ RC_HI[r]}, c3 = x3, c4 = x4;
            U128 c02 = ux(c0, c2), c01 = ux(c0, c1), c13 = ux(c1, c3);
            U128 a0 = ua(c0, c1);
            U128 a1 = ua(c0, c4);
            U128 a2 = ua(c02, ux(c01, c3));
            U128 a3 = ua(ux(c1, c2), c13);
            U128 a4 = ua(ux(c01, c2), ux(ux(c01, c3), c4));
            U128 a5 = ua(c3, ux(c0, c4));
            U128 a6 = ua(ux(c02, c3), ux(c02, c4));
            U128 s0 = un(ux(ux(c01, a3), a1));
            U128 s1 = ux(ux(ux(c2, c3), c4), ux(a0, a5));
            U128 s2 = un(ux(ux(c4, c2), ux(a2, a6)));
            U128 s3 = ux(ux(ux(c13, c4), c0), ux(a6, a5));
            U128 s4 = un(ux(ux(c3, c01), ux(a4, a5)));
            U128 t0 = s0, t1 = ror(s1, 7), t2 = ror(s2, 29), t3 = ror(s3, 61), t4 = ror(s4, 103);
            U128 P = ux(t0, ux(t1, ux(t2, ux(t3, t4))));
            U128 D = ux(ror(P, 1), ror(P, 37));
            U128 u0 = ux(t0, D), u1 = ux(t1, D), u2 = ux(t2, D), u3 = ux(t3, D), u4 = ux(t4, D);
            x0 = ux(u0, ux(ror(u0, 19), ror(u0, 73)));
            x1 = ux(u1, ux(ror(u1, 39), ror(u1, 113)));
            x2 = ux(u2, ux(ror(u2,  6), ror(u2, 53)));
            x3 = ux(u3, ux(ror(u3, 17), ror(u3, 67)));
            x4 = ux(u4, ux(ror(u4, 41), ror(u4, 83)));
        }
    }
    if (tid == 0) sink[0] = x0.lo ^ x1.hi ^ x2.lo ^ x3.hi ^ x4.lo;
}

int main(int argc, char** argv) {
    int gpu_id = (argc > 1) ? atoi(argv[1]) : 1;
    hipSetDevice(gpu_id);
    hipDeviceProp_t prop; hipGetDeviceProperties(&prop, gpu_id);
    uint64_t* d_sink; hipMalloc(&d_sink, 8);
    int blocks = 1024, threads = 256, iters = 4096; // 1,073,741,824 (1.07 BILLION!) 12R perms!
    uint64_t total_perms = (uint64_t)blocks * threads * iters;

    // Warmup
    hipLaunchKernelGGL(bench_ip640_kernel, dim3(blocks), dim3(threads), 0, 0, 64, d_sink);
    hipDeviceSynchronize();

    hipEvent_t e0, e1; hipEventCreate(&e0); hipEventCreate(&e1);
    hipEventRecord(e0);
    hipLaunchKernelGGL(bench_ip640_kernel, dim3(blocks), dim3(threads), 0, 0, iters, d_sink);
    hipEventRecord(e1); hipEventSynchronize(e1);
    float ms = 0; hipEventElapsedTime(&ms, e0, e1);
    double gp_s = (double)total_perms / (ms * 1e-3) / 1e9;
    double gbs  = gp_s * 16.0; // 16 bytes (128-bit rate) per 12R permutation!
    double state_gbs = gp_s * 80.0; // 80 bytes full 640-bit state!
    printf("===========================================================================\n");
    printf("  IronGPU-Bench: Peak `IronPerm-640 v2` (12-Round PQ) Throughput on GPU %d\n", gpu_id);
    printf("  Device: %s\n", prop.name);
    printf("  Workload: 1,073,741,824 (1.074 BILLION!) full 12-round permutations\n");
    printf("  Time:     %.2f ms\n", ms);
    printf("  Speed:    %.2f BILLION 12R perms/sec | %.1f GB/s sponge rate (%.1f GB/s state)!\n",
           gp_s, gbs, state_gbs);
    printf("===========================================================================\n");
    return 0;
}
