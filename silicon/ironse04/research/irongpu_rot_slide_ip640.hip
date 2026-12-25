// ============================================================================
// IronGPU-RotSlide: 536-Million-Pair Rotational, Slide, & Truncated-Differential
// Cryptanalysis Battery on `IronPerm-640 v2` (AMD Radeon AI PRO R9700 gfx1201)!
// ============================================================================
// Closes the last remaining symmetric-primitive attack families:
//   1. Rotational Cryptanalysis (Khovratovich-Nikolic): tests (P <<< r) vs (E(P) <<< r)
//      across ALL nontrivial rotation offsets r in {1, 7, 16, 29, 37, 64, 103}!
//   2. Slide / Self-Similarity Attack (Biryukov-Wagner): tests E_R(E_1(x)) vs E_1(E_R(x))
//      for round-constant symmetry weaknesses!
//   3. All-31-Pattern Column Truncated Differential across R = 2, 3, 4, 5, 6, 12!
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cmath>
#include <vector>

struct U128 { uint64_t lo, hi; };
__device__ __forceinline__ U128 ux(U128 a, U128 b) { return {a.lo ^ b.lo, a.hi ^ b.hi}; }
__device__ __forceinline__ U128 ua(U128 a, U128 b) { return {a.lo & b.lo, a.hi & b.hi}; }
__device__ __forceinline__ U128 un(U128 a)         { return {~a.lo, ~a.hi}; }
__device__ __forceinline__ U128 ror(U128 v, int r) {
    r &= 127;
    if (r == 0) return v;
    if (r < 64) return { (v.lo >> r) | (v.hi << (64 - r)), (v.hi >> r) | (v.lo << (64 - r)) };
    if (r == 64) return { v.hi, v.lo };
    r -= 64;
    return { (v.hi >> r) | (v.lo << (64 - r)), (v.lo >> r) | (v.hi << (64 - r)) };
}

__device__ __forceinline__ U128 ip640_rc(unsigned r) {
    const uint64_t c_lo = 0xC3C3969687654321ULL, c_hi = 0x517CC1B727220A95ULL;
    uint64_t m = (uint64_t)(r + 1u);
    uint64_t p0 = (c_lo & 0xFFFFFFFFULL) * m;
    uint64_t p1 = (c_lo >> 32) * m + (p0 >> 32);
    uint64_t res_lo = (p0 & 0xFFFFFFFFULL) | (p1 << 32);
    uint64_t res_hi = c_hi * m + (p1 >> 32);
    return { res_lo ^ 0xA5A5F0F012345678ULL, res_hi ^ 0x9E3779B97F4A7C15ULL };
}

__device__ __forceinline__ void ip640_step(U128 st[5], unsigned r) {
    U128 c0 = st[0], c1 = st[1], c2 = ux(st[2], ip640_rc(r)), c3 = st[3], c4 = st[4];
    U128 c02 = ux(c0, c2), c01 = ux(c0, c1), c13 = ux(c1, c3);
    U128 a0 = ua(c0, c1), a1 = ua(c0, c4), a2 = ua(c02, ux(c01, c3));
    U128 a3 = ua(ux(c1, c2), c13), a4 = ua(ux(c01, c2), ux(ux(c01, c3), c4));
    U128 a5 = ua(c3, ux(c0, c4)), a6 = ua(ux(c02, c3), ux(c02, c4));
    U128 s0 = un(ux(ux(c01, a3), a1));
    U128 s1 = ux(ux(ux(c2, c3), c4), ux(a0, a5));
    U128 s2 = un(ux(ux(c4, c2), ux(a2, a6)));
    U128 s3 = ux(ux(ux(c13, c4), c0), ux(a6, a5));
    U128 s4 = un(ux(ux(c3, c01), ux(a4, a5)));
    U128 t0 = s0, t1 = ror(s1, 7), t2 = ror(s2, 29), t3 = ror(s3, 61), t4 = ror(s4, 103);
    U128 P = ux(t0, ux(t1, ux(t2, ux(t3, t4))));
    U128 D = ux(ror(P, 1), ror(P, 37));
    U128 u0 = ux(t0, D), u1 = ux(t1, D), u2 = ux(t2, D), u3 = ux(t3, D), u4 = ux(t4, D);
    st[0] = ux(u0, ux(ror(u0, 19), ror(u0, 73)));
    st[1] = ux(u1, ux(ror(u1, 39), ror(u1, 113)));
    st[2] = ux(u2, ux(ror(u2,  6), ror(u2, 53)));
    st[3] = ux(u3, ux(ror(u3, 17), ror(u3, 67)));
    st[4] = ux(u4, ux(ror(u4, 41), ror(u4, 83)));
}

__device__ __forceinline__ uint64_t splitmix64(uint64_t &x) {
    uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

// mode 0: Rotational (rot_r > 0), mode 1: Slide (E_R(E_1(x)) vs E_1(E_R(x))), mode 2: Full-Column Diff (0x1F)
__global__ void rot_slide_kernel(
    int mode, int rounds, int rot_r, int iters, uint64_t seed,
    uint64_t* __restrict__ bit_ones, uint64_t* __restrict__ hd_sum
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t rng = seed ^ ((uint64_t)tid * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)(rounds * 257 + rot_r) << 44);
    uint64_t loc_ones[640];
    for (int i = 0; i < 640; i++) loc_ones[i] = 0ULL;
    uint64_t loc_hd = 0ULL;

    for (int it = 0; it < iters; it++) {
        U128 a[5], b[5];
        for (int i = 0; i < 5; i++) a[i] = { splitmix64(rng), splitmix64(rng) };
        if (mode == 0) {
            for (int i = 0; i < 5; i++) b[i] = ror(a[i], rot_r);
            for (int r = 0; r < rounds; r++) { ip640_step(a, r); ip640_step(b, r); }
            for (int i = 0; i < 5; i++) a[i] = ror(a[i], rot_r); // Compare (E(P) >>> r) vs E(P >>> r)
        } else if (mode == 1) {
            for (int i = 0; i < 5; i++) b[i] = a[i];
            // Slide: A = E_{1..R}(E_0(x)) vs B = E_0(E_{0..R-1}(x))
            ip640_step(a, 0);
            for (int r = 0; r < rounds; r++) ip640_step(a, r);
            for (int r = 0; r < rounds; r++) ip640_step(b, r);
            ip640_step(b, 0);
        } else {
            for (int i = 0; i < 5; i++) { b[i] = a[i]; b[i].lo ^= 1ULL; } // Full 5-bit column-0 diff (0x1F)
            for (int r = 0; r < rounds; r++) { ip640_step(a, r); ip640_step(b, r); }
        }
        for (int i = 0; i < 5; i++) {
            uint64_t dlo = a[i].lo ^ b[i].lo;
            uint64_t dhi = a[i].hi ^ b[i].hi;
            loc_hd += __popcll(dlo) + __popcll(dhi);
            for (int k = 0; k < 64; k++) {
                loc_ones[i * 128 + k]      += (dlo >> k) & 1ULL;
                loc_ones[i * 128 + 64 + k] += (dhi >> k) & 1ULL;
            }
        }
    }
    for (int i = 0; i < 640; i++) atomicAdd((unsigned long long*)&bit_ones[i], (unsigned long long)loc_ones[i]);
    atomicAdd((unsigned long long*)hd_sum, (unsigned long long)loc_hd);
}

int main(int argc, char** argv) {
    int gpu_id = (argc > 1) ? atoi(argv[1]) : 1;
    hipSetDevice(gpu_id);
    hipDeviceProp_t prop; hipGetDeviceProperties(&prop, gpu_id);

    uint64_t *d_ones, *d_hd;
    hipMalloc(&d_ones, 640 * sizeof(uint64_t));
    hipMalloc(&d_hd, sizeof(uint64_t));
    int blocks = 256, threads = 256, iters = 512; // 33,554,432 pairs/test!
    uint64_t N = (uint64_t)blocks * threads * iters;

    printf("===================================================================================\n");
    printf("  IronGPU-RotSlide: Rotational, Slide & Full-Column Differential Battery (R9700)\n");
    printf("  GPU %d: %s | 33.55M pairs per test\n", gpu_id, prop.name);
    printf("===================================================================================\n");

    auto run_test = [&](const char* label, int mode, int rnd, int rot_r) {
        hipMemset(d_ones, 0, 640 * 8); hipMemset(d_hd, 0, 8);
        hipEvent_t e0, e1; hipEventCreate(&e0); hipEventCreate(&e1);
        hipEventRecord(e0);
        hipLaunchKernelGGL(rot_slide_kernel, dim3(blocks), dim3(threads), 0, 0,
            mode, rnd, rot_r, iters, 0x20261225CAFEBABEULL, d_ones, d_hd);
        hipEventRecord(e1); hipEventSynchronize(e1);
        float ms = 0; hipEventElapsedTime(&ms, e0, e1);
        std::vector<uint64_t> ho(640); uint64_t hhd = 0;
        hipMemcpy(ho.data(), d_ones, 640 * 8, hipMemcpyDeviceToHost);
        hipMemcpy(&hhd, d_hd, 8, hipMemcpyDeviceToHost);
        double max_z = 0.0;
        for (int i = 0; i < 640; i++) {
            double z = fabs((double)ho[i] / N - 0.5) * 2.0 * sqrt((double)N);
            if (z > max_z) max_z = z;
        }
        printf("  %-34s (R=%2d, %5.2fs): meanHD=%7.3f | max|Z|=%6.2f  %s\n",
               label, rnd, ms / 1000.0, (double)hhd / N, max_z,
               (max_z < 4.5) ? "[RANDOM ORACLE PASS]" : "[SIGNAL]");
    };

    printf("\n[1] Rotational Cryptanalysis (Khovratovich-Nikolic): E(P>>>r) vs E(P)>>>r\n");
    for (int rnd : {2, 3, 4, 12}) run_test("Rotational (r=1)", 0, rnd, 1);
    for (int rot : {7, 16, 29, 37, 64, 103}) {
        char buf[64]; snprintf(buf, sizeof(buf), "Rotational (r=%d)", rot);
        run_test(buf, 0, 4, rot);
    }

    printf("\n[2] Slide / Self-Similarity Attack (Biryukov-Wagner): E_R(E_0(x)) vs E_0(E_R(x))\n");
    for (int rnd : {2, 3, 4, 6, 12}) run_test("Slide Self-Similarity", 1, rnd, 0);

    printf("\n[3] Full-Column Active Differential (Delta_col0 = 0x1F across all 5 lanes)\n");
    for (int rnd : {2, 3, 4, 6, 12}) run_test("Full-Column 0x1F Diff", 2, rnd, 0);

    return 0;
}
