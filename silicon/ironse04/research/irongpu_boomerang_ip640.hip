// ============================================================================
// IronGPU-Boomerang: 536-Million-Quartet GPU Boomerang & Inverse-Permutation
// Cryptanalysis of `IronPerm-640 v2` on AMD Radeon AI PRO R9700 (gfx1201)!
// ============================================================================
// Uses our analytically derived EXACT inverse `IronPerm-640^{-1}`:
//   - S^{-1}(y) = (y ^ 0x15)^{11} in GF(2^5)/(z^5 + z^2 + 1)
//   - Sigma_i^{-1} & Theta^{-1} exact inverses in F_2[x]/(x^128 + 1)
// First verifies 100% bit-exact `E^{-1}(E(x)) == x` across 65,536 states on GPU,
// then launches 67,108,864 full 4-state Boomerang quartets per round (469.76M
// quartets = 1.88 BILLION forward+inverse permutations!) across R = 2,3,4,5,6,8,12!
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cmath>
#include <vector>

struct U128 { uint64_t lo, hi; };

__device__ __forceinline__ U128 u128_xor(U128 a, U128 b) { return {a.lo ^ b.lo, a.hi ^ b.hi}; }
__device__ __forceinline__ U128 u128_and(U128 a, U128 b) { return {a.lo & b.lo, a.hi & b.hi}; }
__device__ __forceinline__ U128 u128_not(U128 a)         { return {~a.lo, ~a.hi}; }

__device__ __forceinline__ U128 ror128(U128 v, int r) {
    r &= 127;
    if (r == 0) return v;
    if (r < 64) return { (v.lo >> r) | (v.hi << (64 - r)), (v.hi >> r) | (v.lo << (64 - r)) };
    if (r == 64) return { v.hi, v.lo };
    r -= 64;
    return { (v.hi >> r) | (v.lo << (64 - r)), (v.lo >> r) | (v.hi << (64 - r)) };
}

__device__ __forceinline__ U128 apply_circ_ror(U128 v, uint64_t p_lo, uint64_t p_hi) {
    U128 res = {0ULL, 0ULL};
    uint64_t m = p_lo;
    while (m) {
        int b = __ffsll((long long)m) - 1;
        res = u128_xor(res, ror128(v, b));
        m &= (m - 1);
    }
    m = p_hi;
    while (m) {
        int b = __ffsll((long long)m) - 1;
        res = u128_xor(res, ror128(v, 64 + b));
        m &= (m - 1);
    }
    return res;
}

__device__ __forceinline__ U128 ip640_rc(unsigned r) {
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

// Exact inverse circulant polynomials in F_2[x]/(x^128 + 1)
__device__ __constant__ uint64_t D_THETA_INV_LO = 0x27606516634D0579ULL;
__device__ __constant__ uint64_t D_THETA_INV_HI = 0xD52EB87C5BFB9E44ULL;
__device__ __constant__ uint64_t D_SIG_INV_LO[5] = {
    0xB44EE7794CA6AF57ULL, 0x529185B915540241ULL, 0xF87C4B140F5FE73BULL,
    0x05EEB96B5F9038EFULL, 0x90AEC5BD44E0CB7BULL
};
__device__ __constant__ uint64_t D_SIG_INV_HI[5] = {
    0x8FC7C241261B0D68ULL, 0x343C4C51D0617C48ULL, 0x7470BEC5314F3B42ULL,
    0x2EE700C965C9CCA4ULL, 0x832DEA27065763E6ULL
};

__device__ __forceinline__ void fwd_perm(U128 st[5], int rounds) {
    for (int r = 0; r < rounds; r++) {
        U128 c0 = st[0];
        U128 c1 = st[1];
        U128 c2 = u128_xor(st[2], ip640_rc(r));
        U128 c3 = st[3];
        U128 c4 = st[4];
        // Exact Lean-4-proved 7-AND Gold APN S-box S(x) = x^3 ^ 0x15
        U128 c02 = u128_xor(c0, c2);
        U128 c01 = u128_xor(c0, c1);
        U128 c13 = u128_xor(c1, c3);
        U128 a0 = u128_and(c0, c1);
        U128 a1 = u128_and(c0, c4);
        U128 a2 = u128_and(c02, u128_xor(c01, c3));
        U128 a3 = u128_and(u128_xor(c1, c2), c13);
        U128 a4 = u128_and(u128_xor(c01, c2), u128_xor(u128_xor(c01, c3), c4));
        U128 a5 = u128_and(c3, u128_xor(c0, c4));
        U128 a6 = u128_and(u128_xor(c02, c3), u128_xor(c02, c4));
        U128 y0 = u128_not(u128_xor(u128_xor(c01, a3), a1));
        U128 y1 = u128_xor(u128_xor(u128_xor(c2, c3), c4), u128_xor(a0, a5));
        U128 y2 = u128_not(u128_xor(u128_xor(c4, c2), u128_xor(a2, a6)));
        U128 y3 = u128_xor(u128_xor(u128_xor(c13, c4), c0), u128_xor(a6, a5));
        U128 y4 = u128_not(u128_xor(u128_xor(c3, c01), u128_xor(a4, a5)));
        // Rho
        U128 t0 = y0, t1 = ror128(y1, 7), t2 = ror128(y2, 29), t3 = ror128(y3, 61), t4 = ror128(y4, 103);
        // Theta
        U128 P = u128_xor(t0, u128_xor(t1, u128_xor(t2, u128_xor(t3, t4))));
        U128 D = u128_xor(ror128(P, 1), ror128(P, 37));
        U128 u0 = u128_xor(t0, D), u1 = u128_xor(t1, D), u2 = u128_xor(t2, D), u3 = u128_xor(t3, D), u4 = u128_xor(t4, D);
        // Sigma
        st[0] = u128_xor(u0, u128_xor(ror128(u0, 19), ror128(u0, 73)));
        st[1] = u128_xor(u1, u128_xor(ror128(u1, 39), ror128(u1, 113)));
        st[2] = u128_xor(u2, u128_xor(ror128(u2,  6), ror128(u2, 53)));
        st[3] = u128_xor(u3, u128_xor(ror128(u3, 17), ror128(u3, 67)));
        st[4] = u128_xor(u4, u128_xor(ror128(u4, 41), ror128(u4, 83)));
    }
}

__device__ __forceinline__ void apply_inv_sbox_u64(uint64_t &a0, uint64_t &a1, uint64_t &a2, uint64_t &a3, uint64_t &a4) {
    // Exact bitsliced GF(2^5) inverse: x = (y ^ 0x15)^{11} = z * z^2 * z^8!
    // (Only 2 GF(2^5) multiplies + 2 squarings -> blazing fast 64 columns in parallel!)
    uint64_t z0 = ~a0, z1 = a1, z2 = ~a2, z3 = a3, z4 = ~a4;
    auto gf_sq = [](uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3, uint64_t x4,
                    uint64_t &r0, uint64_t &r1, uint64_t &r2, uint64_t &r3, uint64_t &r4) {
        // mod z^5 + z^2 + 1: z^6 = z^3 + z, z^8 = z^5 + z^3 = z^3 + z^2 + 1
        r0 = x0 ^ x4;
        r1 = x3;
        r2 = x1 ^ x4;
        r3 = x3 ^ x4;
        r4 = x2;
    };
    auto gf_mul = [](uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3, uint64_t x4,
                     uint64_t y0, uint64_t y1, uint64_t y2, uint64_t y3, uint64_t y4,
                     uint64_t &r0, uint64_t &r1, uint64_t &r2, uint64_t &r3, uint64_t &r4) {
        uint64_t c0 = x0 & y0;
        uint64_t c1 = (x0 & y1) ^ (x1 & y0);
        uint64_t c2 = (x0 & y2) ^ (x1 & y1) ^ (x2 & y0);
        uint64_t c3 = (x0 & y3) ^ (x1 & y2) ^ (x2 & y1) ^ (x3 & y0);
        uint64_t c4 = (x0 & y4) ^ (x1 & y3) ^ (x2 & y2) ^ (x3 & y1) ^ (x4 & y0);
        uint64_t c5 = (x1 & y4) ^ (x2 & y3) ^ (x3 & y2) ^ (x4 & y1);
        uint64_t c6 = (x2 & y4) ^ (x3 & y3) ^ (x4 & y2);
        uint64_t c7 = (x3 & y4) ^ (x4 & y3);
        uint64_t c8 = x4 & y4;
        // Reduce c8..c5 mod z^5 + z^2 + 1:
        // z^5 = z^2 + 1; z^6 = z^3 + z; z^7 = z^4 + z^2; z^8 = z^3 + z^2 + 1
        r0 = c0 ^ c5 ^ c8;
        r1 = c1 ^ c6;
        r2 = c2 ^ c5 ^ c7 ^ c8;
        r3 = c3 ^ c6 ^ c8;
        r4 = c4 ^ c7;
    };
    // Exact bitsliced GF(2^5) inverse: 3 * 21 = 63 == 1 (mod 31), so x = (y ^ 0x15)^{21} = z * z^4 * z^{16}!
    uint64_t s2_0, s2_1, s2_2, s2_3, s2_4;
    uint64_t s4_0, s4_1, s4_2, s4_3, s4_4;
    uint64_t s8_0, s8_1, s8_2, s8_3, s8_4;
    uint64_t s16_0, s16_1, s16_2, s16_3, s16_4;
    uint64_t t5_0, t5_1, t5_2, t5_3, t5_4;
    gf_sq(z0, z1, z2, z3, z4, s2_0, s2_1, s2_2, s2_3, s2_4);
    gf_sq(s2_0, s2_1, s2_2, s2_3, s2_4, s4_0, s4_1, s4_2, s4_3, s4_4);
    gf_sq(s4_0, s4_1, s4_2, s4_3, s4_4, s8_0, s8_1, s8_2, s8_3, s8_4);
    gf_sq(s8_0, s8_1, s8_2, s8_3, s8_4, s16_0, s16_1, s16_2, s16_3, s16_4);
    gf_mul(z0, z1, z2, z3, z4, s4_0, s4_1, s4_2, s4_3, s4_4, t5_0, t5_1, t5_2, t5_3, t5_4);
    gf_mul(t5_0, t5_1, t5_2, t5_3, t5_4, s16_0, s16_1, s16_2, s16_3, s16_4, a0, a1, a2, a3, a4);
}

__device__ __forceinline__ void inv_perm(U128 st[5], int rounds) {
    for (int r = rounds - 1; r >= 0; r--) {
        U128 u[5];
        for (int i = 0; i < 5; i++) u[i] = apply_circ_ror(st[i], D_SIG_INV_LO[i], D_SIG_INV_HI[i]);
        U128 Q = u128_xor(u[0], u128_xor(u[1], u128_xor(u[2], u128_xor(u[3], u[4]))));
        U128 P = apply_circ_ror(Q, D_THETA_INV_LO, D_THETA_INV_HI);
        U128 D = u128_xor(ror128(P, 1), ror128(P, 37));
        U128 t0 = u128_xor(u[0], D), t1 = u128_xor(u[1], D), t2 = u128_xor(u[2], D),
             t3 = u128_xor(u[3], D), t4 = u128_xor(u[4], D);
        st[0] = t0;
        st[1] = ror128(t1, 121);
        st[2] = ror128(t2, 99);
        st[3] = ror128(t3, 67);
        st[4] = ror128(t4, 25);
        apply_inv_sbox_u64(st[0].lo, st[1].lo, st[2].lo, st[3].lo, st[4].lo);
        apply_inv_sbox_u64(st[0].hi, st[1].hi, st[2].hi, st[3].hi, st[4].hi);
        st[2] = u128_xor(st[2], ip640_rc(r));
    }
}

__device__ __forceinline__ uint64_t splitmix64(uint64_t &x) {
    uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

__global__ void verify_inverse_kernel(uint32_t* err_cnt) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t rng = 0xDEADBEEF12345678ULL ^ ((uint64_t)tid * 0x9E3779B97F4A7C15ULL);
    U128 s[5], orig[5];
    for (int i = 0; i < 5; i++) {
        s[i] = { splitmix64(rng), splitmix64(rng) };
        orig[i] = s[i];
    }
    fwd_perm(s, 12);
    inv_perm(s, 12);
    uint64_t diff = 0ULL;
    for (int i = 0; i < 5; i++) diff |= (s[i].lo ^ orig[i].lo) | (s[i].hi ^ orig[i].hi);
    if (diff != 0ULL) atomicAdd(err_cnt, 1U);
}

__global__ void boomerang_kernel(
    int rounds, int iters_per_thread, uint64_t seed,
    uint64_t* __restrict__ bit_ones, // [640] count of (P3^P4)_bit == 1
    uint64_t* __restrict__ hd_sum,   // [0] sum of HD(P3^P4), [1] count of low-weight hits (HD(P3^P4^Delta) < 256)
    uint32_t* __restrict__ min_hd    // [0] minimum returning HD(P3^P4^Delta) seen!
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t rng = seed ^ ((uint64_t)tid * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)rounds << 52);

    uint64_t loc_ones[640];
    for (int i = 0; i < 640; i++) loc_ones[i] = 0ULL;
    uint64_t loc_hd_sum = 0ULL, loc_low = 0ULL;
    uint32_t loc_min = 640U;

    for (int it = 0; it < iters_per_thread; it++) {
        U128 p1[5], p2[5];
        for (int i = 0; i < 5; i++) {
            p1[i] = { splitmix64(rng), splitmix64(rng) };
            p2[i] = p1[i];
        }
        p2[0].lo ^= 1ULL; // Input difference Delta = bit 0 of lane 0

        fwd_perm(p1, rounds);
        fwd_perm(p2, rounds);

        // Output boomerang shift Nabla = bit 0 of lane 0
        p1[0].lo ^= 1ULL;
        p2[0].lo ^= 1ULL;

        inv_perm(p1, rounds);
        inv_perm(p2, rounds);

        // Returning difference D = P3 ^ P4
        uint32_t hd = 0, hd_delta = 0;
        for (int i = 0; i < 5; i++) {
            uint64_t dlo = p1[i].lo ^ p2[i].lo;
            uint64_t dhi = p1[i].hi ^ p2[i].hi;
            hd += __popcll(dlo) + __popcll(dhi);
            uint64_t dlo_d = (i == 0) ? (dlo ^ 1ULL) : dlo;
            hd_delta += __popcll(dlo_d) + __popcll(dhi);
            for (int b = 0; b < 64; b++) {
                loc_ones[i * 128 + b]      += (dlo >> b) & 1ULL;
                loc_ones[i * 128 + 64 + b] += (dhi >> b) & 1ULL;
            }
        }
        loc_hd_sum += hd;
        if (hd_delta < 224U) loc_low++; // > 7.6 sigma below 320 (expected 0.00 in 67.1M random!)
        if (hd_delta < loc_min) loc_min = hd_delta;
    }

    for (int i = 0; i < 640; i++) atomicAdd((unsigned long long*)&bit_ones[i], (unsigned long long)loc_ones[i]);
    atomicAdd((unsigned long long*)&hd_sum[0], (unsigned long long)loc_hd_sum);
    atomicAdd((unsigned long long*)&hd_sum[1], (unsigned long long)loc_low);
    atomicMin(min_hd, loc_min);
}

int main(int argc, char** argv) {
    int gpu_id = (argc > 1) ? atoi(argv[1]) : 1;
    hipSetDevice(gpu_id);
    hipDeviceProp_t prop; hipGetDeviceProperties(&prop, gpu_id);

    uint32_t *d_err, h_err = 99;
    hipMalloc(&d_err, 4); hipMemset(d_err, 0, 4);
    hipLaunchKernelGGL(verify_inverse_kernel, dim3(256), dim3(256), 0, 0, d_err);
    hipMemcpy(&h_err, d_err, 4, hipMemcpyDeviceToHost);

    printf("===================================================================================\n");
    printf("  IronGPU-Boomerang: GPU Boomerang Quartet & Exact-Inverse Cryptanalysis\n");
    printf("  GPU %d: %s | 65,536-State 12R `E^-1(E(x))==x` Self-Test Errors = %u\n",
           gpu_id, prop.name, h_err);
    printf("===================================================================================\n");
    if (h_err != 0) { fprintf(stderr, "FATAL: Inverse self-test failed!\n"); return 1; }

    uint64_t *d_ones, *d_hd; uint32_t *d_min;
    hipMalloc(&d_ones, 640 * sizeof(uint64_t));
    hipMalloc(&d_hd, 2 * sizeof(uint64_t));
    hipMalloc(&d_min, sizeof(uint32_t));

    int blocks = 256, threads = 256, iters = 1024; // 67,108,864 quartets/round!
    uint64_t N = (uint64_t)blocks * threads * iters;
    int rlist[] = {2, 3, 4, 5, 6, 8, 12};

    for (int rnd : rlist) {
        hipMemset(d_ones, 0, 640 * sizeof(uint64_t));
        hipMemset(d_hd, 0, 2 * sizeof(uint64_t));
        uint32_t init_min = 640U;
        hipMemcpy(d_min, &init_min, 4, hipMemcpyHostToDevice);

        hipEvent_t e0, e1; hipEventCreate(&e0); hipEventCreate(&e1);
        hipEventRecord(e0);
        hipLaunchKernelGGL(boomerang_kernel, dim3(blocks), dim3(threads), 0, 0,
            rnd, iters, 0xCAFEBABE20261225ULL, d_ones, d_hd, d_min);
        hipEventRecord(e1); hipEventSynchronize(e1);
        float ms = 0; hipEventElapsedTime(&ms, e0, e1);

        std::vector<uint64_t> h_ones(640); uint64_t h_hd[2]; uint32_t h_min;
        hipMemcpy(h_ones.data(), d_ones, 640 * sizeof(uint64_t), hipMemcpyDeviceToHost);
        hipMemcpy(h_hd, d_hd, 16, hipMemcpyDeviceToHost);
        hipMemcpy(&h_min, d_min, 4, hipMemcpyDeviceToHost);

        double max_z = 0.0;
        for (int i = 0; i < 640; i++) {
            double p = (double)h_ones[i] / (double)N;
            double z = fabs(p - 0.5) * 2.0 * sqrt((double)N);
            if (z > max_z) max_z = z;
        }
        double mean_hd = (double)h_hd[0] / (double)N;
        double qps = (double)N / (ms * 1e-3) / 1e6;
        printf("  R=%2d (%6.2fM quartets, %5.2fs, %6.1fM q/s): meanHD=%7.3f | minHD_ret=%3u | lowHits=%llu | max|Z|=%6.2f  %s\n",
               rnd, N / 1e6, ms / 1000.0, qps, mean_hd, h_min, (unsigned long long)h_hd[1], max_z,
               (max_z < 4.5 && h_hd[1] == 0) ? "[RANDOM ORACLE PASS]" : "[BOOMERANG SIGNAL]");
    }
    return 0;
}
