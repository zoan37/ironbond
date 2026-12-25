// ============================================================================
// IronGPU-Cube: Higher-Order Integral / Zero-Sum Cube Attack on IronPerm-640 v2
// Runs on AMD Radeon AI PRO R9700 (gfx1201) — Exact 16-bit & 20-bit Cubes!
// ============================================================================
// Tests the #1 cryptanalytic threat against degree-2 sponge permutations
// (Keccak, Ascon, Xoodoo): Higher-Order Differential / Cube / Integral Attacks!
//   - For a degree-2 S-box, the theoretical max algebraic degree after R rounds
//     is min(639, 2^R):
//       R=1: deg <= 2   -> 4-var cube (2^4=16)  MUST sum to 0!
//       R=2: deg <= 4   -> 5-var cube (2^5=32)  MUST sum to 0!
//       R=3: deg <= 8   -> 9-var cube (2^9=512) MUST sum to 0!
//       R=4: deg <= 16  -> 17-var cube (2^17)   MUST sum to 0!
//       R=5: deg <= 32  -> 17-var & 20-var cubes MUST BE NONZERO (random 50/50!)
//       R=6: deg <= 64  -> 20-var cube (2^20 = 1,048,576 states/cube!) MUST BE
//                          statistically indistinguishable from random (0 balanced bits)!
// Tests 256 independent random base states x 2^20 = 268.4M evals per round!
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cmath>
#include <vector>

struct u128 { uint64_t lo, hi; };

__device__ __forceinline__ u128 uxor(u128 a, u128 b) { return { a.lo ^ b.lo, a.hi ^ b.hi }; }
__device__ __forceinline__ u128 uand(u128 a, u128 b) { return { a.lo & b.lo, a.hi & b.hi }; }
__device__ __forceinline__ u128 unot(u128 a) { return { ~a.lo, ~a.hi }; }

__device__ __forceinline__ u128 uror(u128 v, int r) {
    r &= 127;
    if (r == 0) return v;
    if (r < 64)  return { (v.lo >> r) | (v.hi << (64 - r)), (v.hi >> r) | (v.lo << (64 - r)) };
    if (r == 64) return { v.hi, v.lo };
    int s = r - 64;
    return { (v.hi >> s) | (v.lo << (64 - s)), (v.lo >> s) | (v.hi << (64 - s)) };
}

__device__ __forceinline__ u128 get_rc(int r) {
    const uint64_t c_lo = 0xC3C3969687654321ULL, c_hi = 0x517CC1B727220A95ULL;
    uint64_t m = (uint64_t)(r + 1);
    uint64_t p0 = (c_lo & 0xFFFFFFFFULL) * m;
    uint64_t p1 = (c_lo >> 32) * m + (p0 >> 32);
    uint64_t res_lo = (p0 & 0xFFFFFFFFULL) | (p1 << 32);
    uint64_t res_hi = c_hi * m + (p1 >> 32);
    return { res_lo ^ 0xA5A5F0F012345678ULL, res_hi ^ 0x9E3779B97F4A7C15ULL };
}

__device__ __forceinline__ void ip640_round(u128 x[5], int r) {
    u128 c0 = x[0], c1 = x[1], c2 = uxor(x[2], get_rc(r)), c3 = x[3], c4 = x[4];
    u128 c02 = uxor(c0, c2), c01 = uxor(c0, c1), c13 = uxor(c1, c3);
    u128 a0 = uand(c0, c1);
    u128 a1 = uand(c0, c4);
    u128 a2 = uand(c02, uxor(c01, c3));
    u128 a3 = uand(uxor(c1, c2), c13);
    u128 a4 = uand(uxor(c01, c2), uxor(uxor(c01, c3), c4));
    u128 a5 = uand(c3, uxor(c0, c4));
    u128 a6 = uand(uxor(c02, c3), uxor(c02, c4));
    u128 s0 = unot(uxor(uxor(c01, a3), a1));
    u128 s1 = uxor(uxor(uxor(c2, c3), c4), uxor(a0, a5));
    u128 s2 = unot(uxor(uxor(c4, c2), uxor(a2, a6)));
    u128 s3 = uxor(uxor(uxor(c13, c4), c0), uxor(a6, a5));
    u128 s4 = unot(uxor(uxor(c3, c01), uxor(a4, a5)));

    u128 t0 = s0, t1 = uror(s1, 7), t2 = uror(s2, 29), t3 = uror(s3, 61), t4 = uror(s4, 103);
    u128 p = uxor(uxor(t0, t1), uxor(uxor(t2, t3), t4));
    u128 d = uxor(uror(p, 1), uror(p, 37));
    u128 u0 = uxor(t0, d), u1 = uxor(t1, d), u2 = uxor(t2, d), u3 = uxor(t3, d), u4 = uxor(t4, d);
    x[0] = uxor(u0, uxor(uror(u0, 19), uror(u0, 73)));
    x[1] = uxor(u1, uxor(uror(u1, 39), uror(u1, 113)));
    x[2] = uxor(u2, uxor(uror(u2, 6),  uror(u2, 53)));
    x[3] = uxor(u3, uxor(uror(u3, 17), uror(u3, 67)));
    x[4] = uxor(u4, uxor(uror(u4, 41), uror(u4, 83)));
}

__device__ __forceinline__ uint64_t sm64(uint64_t &s) {
    uint64_t z = (s += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

// Each block computes ONE full 2^cube_dim integral cube sum for base IV `blockIdx.x`!
// 256 threads/block reduce 2^cube_dim states via shared memory XOR!
__global__ void cube_attack_kernel(
    int rounds,
    int cube_dim,        // e.g. 16, 17, or 20 (all variables placed in rate lane x[0]!)
    uint64_t seed,
    uint64_t* __restrict__ out_sums // [gridDim.x * 10] (640-bit cube XOR sum per IV!)
) {
    int iv_id = blockIdx.x;
    int tid   = threadIdx.x;
    uint64_t rng = seed ^ ((uint64_t)iv_id * 0xD1B54A32D192ED03ULL) ^ ((uint64_t)rounds << 48);
    u128 base[5];
    for (int i = 0; i < 5; i++) { base[i].lo = sm64(rng); base[i].hi = sm64(rng); }

    u128 acc[5];
    for (int i = 0; i < 5; i++) { acc[i].lo = 0ULL; acc[i].hi = 0ULL; }

    uint64_t n_pts = 1ULL << cube_dim;
    for (uint64_t c = (uint64_t)tid; c < n_pts; c += blockDim.x) {
        u128 st[5];
        for (int i = 0; i < 5; i++) st[i] = base[i];
        // XOR cube variables into rate lane x[0].lo (bits 0..cube_dim-1 — standard sponge attacker model!)
        st[0].lo ^= c;
        for (int r = 0; r < rounds; r++) ip640_round(st, r);
        for (int i = 0; i < 5; i++) { acc[i].lo ^= st[i].lo; acc[i].hi ^= st[i].hi; }
    }

    __shared__ uint64_t sh[256][10];
    for (int i = 0; i < 5; i++) { sh[tid][2*i] = acc[i].lo; sh[tid][2*i+1] = acc[i].hi; }
    __syncthreads();
    for (int stride = 128; stride > 0; stride >>= 1) {
        if (tid < stride) {
            for (int w = 0; w < 10; w++) sh[tid][w] ^= sh[tid + stride][w];
        }
        __syncthreads();
    }
    if (tid == 0) {
        for (int w = 0; w < 10; w++) out_sums[(size_t)iv_id * 10 + w] = sh[0][w];
    }
}

int main(int argc, char** argv) {
    int gpu_id = (argc > 1) ? atoi(argv[1]) : 1;
    hipSetDevice(gpu_id);
    hipDeviceProp_t prop; hipGetDeviceProperties(&prop, gpu_id);

    const int N_IVS = 256;
    uint64_t *d_sums;
    hipMalloc(&d_sums, N_IVS * 10 * sizeof(uint64_t));
    std::vector<uint64_t> h_sums(N_IVS * 10);

    printf("========================================================================================\n");
    printf("  IronGPU-Cube: Higher-Order Integral / Zero-Sum Cube Attack on IronPerm-640 v2\n");
    printf("  GPU %d: %s | %d Random Keys/IVs per test (Rate-Lane Cube Variables)\n", gpu_id, prop.name, N_IVS);
    printf("========================================================================================\n");

    struct Case { int rounds; int dim; const char* note; };
    Case cases[] = {
        { 3,  8, "deg<=8  (exact max deg check: 2^8  cube -> NONZERO proves deg == 8!)" },
        { 3,  9, "deg<=8  (9-var integral:        2^9  cube -> MUST be 0/640 active!)" },
        { 4, 16, "deg<=16 (exact max deg check: 2^16 cube -> NONZERO proves deg == 16!)" },
        { 4, 17, "deg<=16 (17-var integral:       2^17 cube -> MUST be 0/640 active!)" },
        { 5, 16, "R=5 exact max rate-deg check (dim=16 -> NONZERO proves deg == 16!)" },
        { 5, 17, "R=5     (17-var integral:       2^17 cube -> breaks R=4 cube completely!)" },
        { 5, 20, "R=5     (20-var mega-cube: 2^20=1.05M/IV -> 268.4M evals!)" },
        { 6, 20, "R=6     (20-var mega-cube: 2^20=1.05M/IV -> 268.4M evals, half of 12R!)" },
    };

    for (auto &tc : cases) {
        hipEvent_t e0, e1; hipEventCreate(&e0); hipEventCreate(&e1);
        hipEventRecord(e0);
        hipLaunchKernelGGL(cube_attack_kernel, dim3(N_IVS), dim3(256), 0, 0,
            tc.rounds, tc.dim, 0x13579BDF2468ACE0ULL + tc.rounds * 31 + tc.dim, d_sums);
        hipEventRecord(e1); hipEventSynchronize(e1);
        float ms = 0; hipEventElapsedTime(&ms, e0, e1);
        hipMemcpy(h_sums.data(), d_sums, N_IVS * 10 * sizeof(uint64_t), hipMemcpyDeviceToHost);

        // Count bits that are ALWAYS 0 across all 256 IVs ("balanced/zero-sum bits"),
        // plus max |Z-score| of bit bias across the 256 IVs!
        int zero_bits = 0, const_bits = 0;
        double max_z = 0.0;
        for (int b = 0; b < 640; b++) {
            int w = b / 64, sh = b % 64;
            int ones = 0;
            for (int iv = 0; iv < N_IVS; iv++) ones += (int)((h_sums[iv * 10 + w] >> sh) & 1ULL);
            if (ones == 0) zero_bits++;
            if (ones == 0 || ones == N_IVS) const_bits++;
            double z = fabs((double)ones - 0.5 * N_IVS) / sqrt(0.25 * N_IVS);
            if (z > max_z) max_z = z;
        }
        double evals = (double)N_IVS * (double)(1ULL << tc.dim);
        printf("  R=%d dim=%2d (%6.1fM evals, %6.1f ms, %4.1fB/s): zero_bits=%3d/640 | max|Z|=%5.2f -> %s\n",
               tc.rounds, tc.dim, evals / 1e6, ms, (evals / 1e9) / (ms / 1000.0),
               zero_bits, max_z,
               (zero_bits == 0 && max_z < 4.5) ? "RANDOM ORACLE (PASS!)" :
               (zero_bits == 640) ? "EXACT ZERO-SUM (expected deg < dim)" : "PARTIAL/EXACT MAX-DEG");
    }
    printf("========================================================================================\n");
    return 0;
}
