// ============================================================================
// IronGPU-Boomerang-CA2: 470-Million-Quartet GPU Boomerang & Exact-Inverse
// Red-Team Cryptanalysis of `IronCA-640 v2` on AMD Radeon AI PRO R9700!
// ============================================================================
// Uses the EXACT analytical inverse `IronCA-640 v2^{-1}`:
//   - Linear inverse: Odd H(1,2,16,18) -> Even H(1,2,16,18) (since H^2 = I!)
//   - S-box inverse: S^{-1}(y) = (y ^ 0x15)^{11} in GF(2^5)/(z^5 + z^2 + 1)
// 1. Verifies 100% bit-exact `E^{-1}(E(x)) == x` across 65,536 states on GPU.
// 2. Launches 67,108,864 full 4-state Boomerang quartets per round (469.76M
//    quartets = 1.88 BILLION forward+inverse CA perms!) across R=2,3,4,5,6,8,12
//    testing BOTH single-cell delta AND worst-case full-plaquette delta!
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cmath>
#include <vector>

struct U128 { uint64_t lo, hi; };
__device__ __forceinline__ U128 uxor(U128 a, U128 b) { return {a.lo ^ b.lo, a.hi ^ b.hi}; }
__device__ __forceinline__ U128 uand(U128 a, U128 b) { return {a.lo & b.lo, a.hi & b.hi}; }
__device__ __forceinline__ U128 unot(U128 a)         { return {~a.lo, ~a.hi}; }
__device__ __forceinline__ U128 uor(U128 a, U128 b)  { return {a.lo | b.lo, a.hi | b.hi}; }

__device__ __forceinline__ U128 shl128(U128 v, int s) {
    if (s == 0) return v;
    if (s < 64) return { v.lo << s, (v.hi << s) | (v.lo >> (64 - s)) };
    return { 0ULL, v.lo << (s - 64) };
}
__device__ __forceinline__ U128 shr128(U128 v, int s) {
    if (s == 0) return v;
    if (s < 64) return { (v.lo >> s) | (v.hi << (64 - s)), v.hi >> s };
    return { v.hi >> (s - 64), 0ULL };
}
__device__ __forceinline__ U128 rotl128(U128 v, int s) { return uor(shl128(v, s), shr128(v, 128 - s)); }
__device__ __forceinline__ U128 rotr128(U128 v, int s) { return uor(shr128(v, s), shl128(v, 128 - s)); }

// Row-wise 16-bit rotate left/right by 1 across all 8 rows simultaneously
__device__ __forceinline__ U128 row_ror1(U128 v) {
    const uint64_t M_LO = 0x0001000100010001ULL;
    const uint64_t M_HI = 0x7FFF7FFF7FFF7FFFULL;
    return { ((v.lo >> 1) & M_HI) | ((v.lo & M_LO) << 15),
             ((v.hi >> 1) & M_HI) | ((v.hi & M_LO) << 15) };
}
__device__ __forceinline__ U128 row_rol1(U128 v) {
    const uint64_t M_HI = 0x8000800080008000ULL;
    const uint64_t M_LO = 0xFFFEFFFEFFFEFFFEULL;
    return { ((v.lo << 1) & M_LO) | ((v.lo & M_HI) >> 15),
             ((v.hi << 1) & M_LO) | ((v.hi & M_HI) >> 15) };
}

__device__ __constant__ uint64_t D_RC_LO[12][5];
__device__ __constant__ uint64_t D_RC_HI[12][5];

// Exact bitsliced Even 2x2 H(1,2,16,18) MDS plaquette layer (self-inverse!)
__device__ __forceinline__ void even_mds(U128 x[5]) {
    const U128 ER = { 0x0000FFFF0000FFFFULL, 0x0000FFFF0000FFFFULL };
    const U128 EC = { 0x5555555555555555ULL, 0x5555555555555555ULL };
    U128 v[5], h[5], vd[5], hd[5];
    for (int i = 0; i < 5; i++) {
        U128 vt = uand(uxor(x[i], shr128(x[i], 16)), ER);
        v[i] = uor(vt, shl128(vt, 16));
        U128 ht = uand(uxor(x[i], shr128(x[i], 1)), EC);
        h[i] = uor(ht, shl128(ht, 1));
    }
    // Swap partner for m2 (horiz partner's vertical XOR = swap adjacent cols of v)
    for (int i = 0; i < 5; i++) {
        vd[i] = uor(shl128(uand(v[i], EC), 1), uand(shr128(v[i], 1), EC));
        hd[i] = uor(shl128(uand(h[i], ER), 16), uand(shr128(h[i], 16), ER));
    }
    // m2(vd): {vd4, vd0, vd1^vd4, vd2, vd3}
    U128 m2_0 = vd[4], m2_1 = vd[0], m2_2 = uxor(vd[1], vd[4]), m2_3 = vd[2], m2_4 = vd[3];
    // m16(hd): {hd1^hd4, hd2, hd1^hd3^hd4, hd2^hd4, hd0^hd3}
    U128 m16_0 = uxor(hd[1], hd[4]);
    U128 m16_1 = hd[2];
    U128 m16_2 = uxor(m16_0, hd[3]);
    U128 m16_3 = uxor(hd[2], hd[4]);
    U128 m16_4 = uxor(hd[0], hd[3]);
    x[0] = uxor(x[0], uxor(m2_0, m16_0));
    x[1] = uxor(x[1], uxor(m2_1, m16_1));
    x[2] = uxor(x[2], uxor(m2_2, m16_2));
    x[3] = uxor(x[3], uxor(m2_3, m16_3));
    x[4] = uxor(x[4], uxor(m2_4, m16_4));
}

__device__ __forceinline__ void odd_mds(U128 x[5]) {
    for (int i = 0; i < 5; i++) x[i] = row_ror1(rotr128(x[i], 16));
    even_mds(x);
    for (int i = 0; i < 5; i++) x[i] = rotl128(row_rol1(x[i]), 16);
}

__device__ __forceinline__ void fwd_sbox(U128 st[5]) {
    U128 c0 = st[0], c1 = st[1], c2 = st[2], c3 = st[3], c4 = st[4];
    U128 c02 = uxor(c0, c2), c01 = uxor(c0, c1), c13 = uxor(c1, c3);
    U128 a0 = uand(c0, c1);
    U128 a1 = uand(c0, c4);
    U128 a2 = uand(c02, uxor(c01, c3));
    U128 a3 = uand(uxor(c1, c2), c13);
    U128 a4 = uand(uxor(c01, c2), uxor(uxor(c01, c3), c4));
    U128 a5 = uand(c3, uxor(c0, c4));
    U128 a6 = uand(uxor(c02, c3), uxor(c02, c4));
    st[0] = unot(uxor(uxor(c01, a3), a1));
    st[1] = uxor(uxor(uxor(c2, c3), c4), uxor(a0, a5));
    st[2] = unot(uxor(uxor(c4, c2), uxor(a2, a6)));
    st[3] = uxor(uxor(uxor(c13, c4), c0), uxor(a6, a5));
    st[4] = unot(uxor(uxor(c3, c01), uxor(a4, a5)));
}

__device__ __forceinline__ void inv_sbox_u64(uint64_t &a0, uint64_t &a1, uint64_t &a2, uint64_t &a3, uint64_t &a4) {
    // Exact inverse of S(x) = x^3 ^ 0x15 in GF(2^5)/(z^5 + z^2 + 1):
    // Since 3 * 21 = 63 = 2*31 + 1 == 1 (mod 31), x = (y ^ 0x15)^21 = z * z^4 * z^16!
    uint64_t z0 = ~a0, z1 = a1, z2 = ~a2, z3 = a3, z4 = ~a4;
    auto sq = [](uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3, uint64_t x4,
                 uint64_t &r0, uint64_t &r1, uint64_t &r2, uint64_t &r3, uint64_t &r4) {
        // z^6 = z^3 + z; z^8 = z^3 + z^2 + 1
        r0 = x0 ^ x4;
        r1 = x3;
        r2 = x1 ^ x4;
        r3 = x3 ^ x4;
        r4 = x2;
    };
    auto mul = [](uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3, uint64_t x4,
                  uint64_t y0, uint64_t y1, uint64_t y2, uint64_t y3, uint64_t y4,
                  uint64_t &r0, uint64_t &r1, uint64_t &r2, uint64_t &r3, uint64_t &r4) {
        uint64_t p0 = x0 & y0;
        uint64_t p1 = (x0 & y1) ^ (x1 & y0);
        uint64_t p2 = (x0 & y2) ^ (x1 & y1) ^ (x2 & y0);
        uint64_t p3 = (x0 & y3) ^ (x1 & y2) ^ (x2 & y1) ^ (x3 & y0);
        uint64_t p4 = (x0 & y4) ^ (x1 & y3) ^ (x2 & y2) ^ (x3 & y1) ^ (x4 & y0);
        uint64_t p5 = (x1 & y4) ^ (x2 & y3) ^ (x3 & y2) ^ (x4 & y1);
        uint64_t p6 = (x2 & y4) ^ (x3 & y3) ^ (x4 & y2);
        uint64_t p7 = (x3 & y4) ^ (x4 & y3);
        uint64_t p8 = x4 & y4;
        r0 = p0 ^ p5 ^ p8;
        r1 = p1 ^ p6;
        r2 = p2 ^ p5 ^ p7 ^ p8;
        r3 = p3 ^ p6 ^ p8;
        r4 = p4 ^ p7;
    };
    uint64_t s2_0,s2_1,s2_2,s2_3,s2_4; sq(z0,z1,z2,z3,z4, s2_0,s2_1,s2_2,s2_3,s2_4);
    uint64_t s4_0,s4_1,s4_2,s4_3,s4_4; sq(s2_0,s2_1,s2_2,s2_3,s2_4, s4_0,s4_1,s4_2,s4_3,s4_4);
    uint64_t s5_0,s5_1,s5_2,s5_3,s5_4; mul(z0,z1,z2,z3,z4, s4_0,s4_1,s4_2,s4_3,s4_4, s5_0,s5_1,s5_2,s5_3,s5_4);
    uint64_t s8_0,s8_1,s8_2,s8_3,s8_4; sq(s4_0,s4_1,s4_2,s4_3,s4_4, s8_0,s8_1,s8_2,s8_3,s8_4);
    uint64_t s16_0,s16_1,s16_2,s16_3,s16_4; sq(s8_0,s8_1,s8_2,s8_3,s8_4, s16_0,s16_1,s16_2,s16_3,s16_4);
    mul(s5_0,s5_1,s5_2,s5_3,s5_4, s16_0,s16_1,s16_2,s16_3,s16_4, a0,a1,a2,a3,a4);
}

__device__ __forceinline__ void inv_sbox(U128 st[5]) {
    inv_sbox_u64(st[0].lo, st[1].lo, st[2].lo, st[3].lo, st[4].lo);
    inv_sbox_u64(st[0].hi, st[1].hi, st[2].hi, st[3].hi, st[4].hi);
}

__device__ __forceinline__ void fwd_perm(U128 st[5], int rounds) {
    for (int r = 0; r < rounds; r++) {
        for (int i = 0; i < 5; i++) st[i] = uxor(st[i], {D_RC_LO[r][i], D_RC_HI[r][i]});
        fwd_sbox(st);
        even_mds(st);
        odd_mds(st);
    }
}

__device__ __forceinline__ void inv_perm(U128 st[5], int rounds) {
    for (int r = rounds - 1; r >= 0; r--) {
        odd_mds(st);
        even_mds(st);
        inv_sbox(st);
        for (int i = 0; i < 5; i++) st[i] = uxor(st[i], {D_RC_LO[r][i], D_RC_HI[r][i]});
    }
}

__device__ __forceinline__ uint64_t sm64(uint64_t &x) {
    uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

__global__ void selftest_inv_kernel(uint32_t *errs) {
    uint64_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t rng = 0x123456789ABCDEF0ULL ^ (tid * 0x9E3779B97F4A7C15ULL);
    U128 orig[5], st[5];
    for (int i = 0; i < 5; i++) { orig[i] = {sm64(rng), sm64(rng)}; st[i] = orig[i]; }
    fwd_perm(st, 12);
    inv_perm(st, 12);
    uint64_t diff = 0;
    for (int i = 0; i < 5; i++) diff |= (st[i].lo ^ orig[i].lo) | (st[i].hi ^ orig[i].hi);
    if (diff) atomicAdd(errs, 1U);
}

__global__ void boomerang_kernel(
    int rounds, int mode, int q_per_thread,
    unsigned long long *sum_hd, unsigned long long *bit_cnt
) {
    uint64_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t rng = 0xCAFEBABE00000001ULL ^ (tid * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)rounds << 48) ^ ((uint64_t)mode << 56);
    unsigned long long l_hd = 0;
    uint32_t l_bc[64] = {0};

    // Input delta (alpha) & Output delta (nabla):
    // mode 0: 1-bit cell (0,0) -> 1-bit cell (0,0)
    // mode 1: full 2x2 plaquette (0..1, 0..1) -> full 2x2 plaquette (0..1, 0..1)
    const uint64_t d_lo = (mode == 0) ? 1ULL : 0x0000000000030003ULL;

    for (int q = 0; q < q_per_thread; q++) {
        U128 p1[5], p2[5];
        for (int i = 0; i < 5; i++) { p1[i] = {sm64(rng), sm64(rng)}; p2[i] = p1[i]; }
        p2[0].lo ^= d_lo;
        if (mode == 1) { p2[1].lo ^= d_lo; p2[2].lo ^= d_lo; }

        fwd_perm(p1, rounds);
        fwd_perm(p2, rounds);

        // Apply output difference nabla at ciphertext side
        p1[0].lo ^= d_lo; p2[0].lo ^= d_lo;
        if (mode == 1) { p1[3].lo ^= d_lo; p2[3].lo ^= d_lo; }

        inv_perm(p1, rounds);
        inv_perm(p2, rounds);

        // Returning difference: p1' ^ p2' ^ alpha (for ideal random oracle: HD = 320.0, each bit = 0.5)
        p1[0].lo ^= d_lo;
        if (mode == 1) { p1[1].lo ^= d_lo; p1[2].lo ^= d_lo; }

        uint32_t hd = 0;
        for (int i = 0; i < 5; i++) {
            uint64_t xlo = p1[i].lo ^ p2[i].lo;
            uint64_t xhi = p1[i].hi ^ p2[i].hi;
            hd += __popcll(xlo) + __popcll(xhi);
        }
        l_hd += hd;
        uint64_t probe = p1[0].lo ^ p2[0].lo;
        for (int b = 0; b < 64; b++) l_bc[b] += (uint32_t)((probe >> b) & 1ULL);
    }
    atomicAdd(sum_hd, l_hd);
    for (int b = 0; b < 64; b++) atomicAdd(&bit_cnt[b], (unsigned long long)l_bc[b]);
}

int main(int argc, char** argv) {
    int gpu_id = (argc > 1) ? atoi(argv[1]) : 0;
    hipSetDevice(gpu_id);
    hipDeviceProp_t prop; hipGetDeviceProperties(&prop, gpu_id);

    // Precompute exact bitplaned round constants matching ironca640_v2.h!
    uint64_t h_rc_lo[12][5] = {{0}}, h_rc_hi[12][5] = {{0}};
    for (int rnd = 0; rnd < 12; rnd++) {
        for (int r = 0; r < 8; r++) {
            for (int c = 0; c < 16; c++) {
                uint32_t v = (rnd + 1u) * 29u + r * 11u + c * 7u + 13u;
                uint32_t rc = (v ^ (v >> 5)) & 31u;
                int idx = r * 16 + c;
                for (int b = 0; b < 5; b++) {
                    if ((rc >> b) & 1u) {
                        if (idx < 64) h_rc_lo[rnd][b] |= (1ULL << idx);
                        else          h_rc_hi[rnd][b] |= (1ULL << (idx - 64));
                    }
                }
            }
        }
    }
    hipMemcpyToSymbol(HIP_SYMBOL(D_RC_LO), h_rc_lo, sizeof(h_rc_lo));
    hipMemcpyToSymbol(HIP_SYMBOL(D_RC_HI), h_rc_hi, sizeof(h_rc_hi));

    // 1. Exact inverse self-test on 65,536 random 640-bit states
    uint32_t *d_errs, h_errs = 0;
    hipMalloc(&d_errs, 4); hipMemset(d_errs, 0, 4);
    hipLaunchKernelGGL(selftest_inv_kernel, dim3(256), dim3(256), 0, 0, d_errs);
    hipMemcpy(&h_errs, d_errs, 4, hipMemcpyDeviceToHost);
    printf("==================================================================================\n");
    printf("  IronGPU-Boomerang-CA2: 470M-Quartet Boomerang Red-Team of `IronCA-640 v2`\n");
    printf("  GPU: %s | 12R Inverse Self-Test: 65,536 / 65,536 (errors=%u)\n", prop.name, h_errs);
    printf("==================================================================================\n");
    if (h_errs != 0) { fprintf(stderr, "FATAL: inverse self-test failed!\n"); return 1; }

    unsigned long long *d_hd, *d_bc;
    hipMalloc(&d_hd, 8); hipMalloc(&d_bc, 64 * 8);
    int rlist[] = {2, 3, 4, 5, 6, 8, 12};
    const int BLOCKS = 2048, TPB = 256, QPT = 128; // 67,108,864 quartets per round!
    const double NQ = (double)BLOCKS * TPB * QPT;

    for (int mode = 0; mode < 2; mode++) {
        printf("\n--- Mode %d (%s) : %.2fM quartets/round ---\n",
               mode, mode == 0 ? "1-bit cell delta" : "Full 2x2 plaquette delta", NQ / 1e6);
        for (int r : rlist) {
            hipMemset(d_hd, 0, 8); hipMemset(d_bc, 0, 64 * 8);
            hipEvent_t t0, t1; hipEventCreate(&t0); hipEventCreate(&t1);
            hipEventRecord(t0);
            hipLaunchKernelGGL(boomerang_kernel, dim3(BLOCKS), dim3(TPB), 0, 0, r, mode, QPT, d_hd, d_bc);
            hipEventRecord(t1); hipEventSynchronize(t1);
            float ms = 0; hipEventElapsedTime(&ms, t0, t1);
            unsigned long long h_hd = 0, h_bc[64];
            hipMemcpy(&h_hd, d_hd, 8, hipMemcpyDeviceToHost);
            hipMemcpy(h_bc, d_bc, 64 * 8, hipMemcpyDeviceToHost);
            double mean_hd = (double)h_hd / NQ;
            double max_z = 0.0;
            double sd = sqrt(NQ * 0.25);
            for (int b = 0; b < 64; b++) {
                double z = fabs((double)h_bc[b] - 0.5 * NQ) / sd;
                if (z > max_z) max_z = z;
            }
            printf("  R=%2d | meanHD=%8.4f (ideal 320.0) | max|Z|=%6.2f | %7.1f ms (%5.2fB perms/s) | %s\n",
                   r, mean_hd, max_z, ms, (4.0 * NQ / (ms * 1e-3)) / 1e9,
                   (max_z < 4.5 && fabs(mean_hd - 320.0) < 0.05) ? "RANDOM ORACLE PASS" : "DISTINGUISHED!");
        }
    }
    return 0;
}
