// ============================================================================
// IronGPU-Torture: Multi-Billion-Sample Cryptanalytic Torture Suite on
// `IronPerm-640 v2` (AMD Radeon AI PRO R9700, gfx1201)
// ============================================================================
// Runs THREE distinct modern cryptanalytic distinguishers across Rounds 2..6:
//   1. Higher-Order 2nd-Derivative Differential (Quartet / 2D-Cube):
//        D_{d1, d2} P(x) = P(x) ^ P(x^d1) ^ P(x^d2) ^ P(x^d1^d2)
//      Checks mean HD & max single-bit bias over 100.7M quartets (= 402.7M evals/rnd!)
//   2. Linear Cryptanalysis (Walsh-Hadamard Correlation):
//        Pr[ <a_k, x> == <b_k, P(x)> ] across 64 masks (weight-1, weight-2, full-col!)
//      Checks max linear bias over 503.3M samples/rnd!
//   3. 2-Column Rho-Cancellation Differential Attack (the EXACT Bitwuzla
//      minimum-weight 2-round attack spacing delta=7, dA=1, dB=2!):
//      Tests whether ANY differential bias survives past Round 3 over 201.3M pairs!
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cmath>

struct u128 { uint64_t lo, hi; };
__device__ __forceinline__ u128 u128_xor(u128 a, u128 b) { return {a.lo ^ b.lo, a.hi ^ b.hi}; }
__device__ __forceinline__ u128 u128_and(u128 a, u128 b) { return {a.lo & b.lo, a.hi & b.hi}; }
__device__ __forceinline__ u128 u128_not(u128 a)         { return {~a.lo, ~a.hi}; }

__device__ __forceinline__ u128 ror128(u128 v, int r) {
    if (r == 0) return v;
    if (r < 64) return {(v.lo >> r) | (v.hi << (64 - r)), (v.hi >> r) | (v.lo << (64 - r))};
    if (r == 64) return {v.hi, v.lo};
    int s = r - 64;
    return {(v.hi >> s) | (v.lo << (64 - s)), (v.lo >> s) | (v.hi << (64 - s))};
}

__device__ __forceinline__ uint64_t splitmix64(uint64_t &x) {
    uint64_t z = (x += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

__device__ __forceinline__ void ironperm640_v2_round(u128 S[5], int r) {
    uint64_t c_lo = 0xC3C3969687654321ULL, c_hi = 0x517CC1B727220A95ULL;
    unsigned __int128 prod = (unsigned __int128)(r + 1) * (((unsigned __int128)c_hi << 64) | c_lo);
    u128 rc = {(uint64_t)prod ^ 0xA5A5F0F012345678ULL, (uint64_t)(prod >> 64) ^ 0x9E3779B97F4A7C15ULL};
    S[2] = u128_xor(S[2], rc);

    u128 x0 = S[0], x1 = S[1], x2 = S[2], x3 = S[3], x4 = S[4];
    u128 x02 = u128_xor(x0, x2), x01 = u128_xor(x0, x1), x04 = u128_xor(x0, x4);
    u128 a0 = u128_and(x0, x1);
    u128 a1 = u128_and(x0, x4);
    u128 a2 = u128_and(x02, u128_xor(x01, x3));
    u128 a3 = u128_and(u128_xor(x1, x2), u128_xor(x1, x3));
    u128 a4 = u128_and(u128_xor(x01, x2), u128_xor(u128_xor(x01, x3), x4));
    u128 a5 = u128_and(x3, x04);
    u128 a6 = u128_and(u128_xor(x02, x3), u128_xor(x02, x4));

    u128 y0 = u128_not(u128_xor(u128_xor(x01, a3), a1));
    u128 y1 = u128_xor(u128_xor(u128_xor(u128_xor(x2, x3), x4), a0), a5);
    u128 y2 = u128_not(u128_xor(u128_xor(u128_xor(x4, x2), a2), a6));
    u128 y3 = u128_xor(u128_xor(u128_xor(u128_xor(u128_xor(x1, x3), x4), x0), a6), a5);
    u128 y4 = u128_not(u128_xor(u128_xor(u128_xor(x3, x01), a4), a5));

    u128 t0 = y0, t1 = ror128(y1, 7), t2 = ror128(y2, 29), t3 = ror128(y3, 61), t4 = ror128(y4, 103);
    u128 P = u128_xor(u128_xor(u128_xor(t0, t1), u128_xor(t2, t3)), t4);
    u128 D = u128_xor(ror128(P, 1), ror128(P, 37));
    u128 u0 = u128_xor(t0, D), u1 = u128_xor(t1, D), u2 = u128_xor(t2, D), u3 = u128_xor(t3, D), u4 = u128_xor(t4, D);
    S[0] = u128_xor(u128_xor(u0, ror128(u0, 19)), ror128(u0, 73));
    S[1] = u128_xor(u128_xor(u1, ror128(u1, 39)), ror128(u1, 113));
    S[2] = u128_xor(u128_xor(u2, ror128(u2,  6)), ror128(u2,  53));
    S[3] = u128_xor(u128_xor(u3, ror128(u3, 17)), ror128(u3,  67));
    S[4] = u128_xor(u128_xor(u4, ror128(u4, 41)), ror128(u4,  83));
}

// Mode 0: 2nd-Order Differential Quartet D_{d1,d2} P(x)
// Mode 1: Linear Approximation Correlation <a_k, x> == <b_k, P(x)>
// Mode 2: 2-Column Rho-Cancellation Differential (dx: lane0 bit0 + lane1 bit7 -> cancels in Theta!)
__global__ void torture_kernel(int mode, int nr, int iters, unsigned long long *d_cnt, unsigned long long *d_hd_sum) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t rng = 0xCAFEBABE20261225ULL ^ ((uint64_t)tid * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)(mode * 16 + nr) << 44);

    uint32_t loc_cnt[64];
    for (int k = 0; k < 64; k++) loc_cnt[k] = 0;
    unsigned long long loc_sum = 0;

    for (int it = 0; it < iters; it++) {
        u128 x[5];
        for (int i = 0; i < 5; i++) { x[i].lo = splitmix64(rng); x[i].hi = splitmix64(rng); }

        if (mode == 0) {
            // 2nd-order differential quartet: d1 = (lane0, bit0), d2 = (lane1, bit0) (SAME column!)
            u128 s0[5], s1[5], s2[5], s3[5];
            for (int i = 0; i < 5; i++) s0[i] = s1[i] = s2[i] = s3[i] = x[i];
            s1[0].lo ^= 1ULL;
            s2[1].lo ^= 1ULL;
            s3[0].lo ^= 1ULL; s3[1].lo ^= 1ULL;
            for (int r = 0; r < nr; r++) {
                ironperm640_v2_round(s0, r); ironperm640_v2_round(s1, r);
                ironperm640_v2_round(s2, r); ironperm640_v2_round(s3, r);
            }
            uint32_t hd = 0;
            u128 d[5];
            for (int i = 0; i < 5; i++) {
                d[i].lo = s0[i].lo ^ s1[i].lo ^ s2[i].lo ^ s3[i].lo;
                d[i].hi = s0[i].hi ^ s1[i].hi ^ s2[i].hi ^ s3[i].hi;
                hd += __popcll(d[i].lo) + __popcll(d[i].hi);
            }
            loc_sum += hd;
            for (int k = 0; k < 64; k++) {
                int l = k % 5, bp = (k * 10) % 128;
                uint64_t w = (bp < 64) ? d[l].lo : d[l].hi;
                loc_cnt[k] += (uint32_t)((w >> (bp & 63)) & 1ULL);
            }
        } else if (mode == 1) {
            // Linear cryptanalysis: compare 64 input/output linear masks!
            uint32_t in_par[4];
            in_par[0] = (uint32_t)(x[0].lo & 1ULL);                                      // single bit
            in_par[1] = (uint32_t)((x[0].lo ^ x[1].lo) & 1ULL);                          // 2-bit col mask
            in_par[2] = (uint32_t)((x[0].lo ^ x[1].lo ^ x[2].lo ^ x[3].lo ^ x[4].lo) & 1ULL); // full 5-bit col parity
            in_par[3] = (uint32_t)(__popcll(x[0].lo) & 1);                               // 64-bit lane parity
            u128 s[5];
            for (int i = 0; i < 5; i++) s[i] = x[i];
            for (int r = 0; r < nr; r++) ironperm640_v2_round(s, r);
            for (int k = 0; k < 64; k++) {
                uint32_t a = in_par[k & 3];
                int l = (k >> 2) % 5;
                int bp = ((k >> 2) * 19) % 128;
                uint64_t w = (bp < 64) ? s[l].lo : s[l].hi;
                uint32_t b = (uint32_t)((w >> (bp & 63)) & 1ULL);
                loc_cnt[k] += (a == b) ? 1U : 0U;
            }
        } else {
            // Mode 2: Exact Bitwuzla Rho-Cancellation Differential (lane 0 bit 0 ^ lane 1 bit 7)!
            u128 s0[5], s1[5];
            for (int i = 0; i < 5; i++) s0[i] = s1[i] = x[i];
            s1[0].lo ^= 1ULL;
            s1[1].lo ^= (1ULL << 7);
            for (int r = 0; r < nr; r++) {
                ironperm640_v2_round(s0, r); ironperm640_v2_round(s1, r);
            }
            uint32_t hd = 0;
            u128 d[5];
            for (int i = 0; i < 5; i++) {
                d[i].lo = s0[i].lo ^ s1[i].lo; d[i].hi = s0[i].hi ^ s1[i].hi;
                hd += __popcll(d[i].lo) + __popcll(d[i].hi);
            }
            loc_sum += hd;
            for (int k = 0; k < 64; k++) {
                int l = k % 5, bp = (k * 10) % 128;
                uint64_t w = (bp < 64) ? d[l].lo : d[l].hi;
                loc_cnt[k] += (uint32_t)((w >> (bp & 63)) & 1ULL);
            }
        }
    }
    atomicAdd(d_hd_sum, loc_sum);
    for (int k = 0; k < 64; k++) atomicAdd(&d_cnt[k], (unsigned long long)loc_cnt[k]);
}

int main() {
    hipSetDevice(1);
    hipDeviceProp_t prop; hipGetDeviceProperties(&prop, 1);
    const int threads = 256, blocks = 512; // 131,072 threads
    unsigned long long *d_cnt, *d_sum;
    hipMalloc(&d_cnt, 64 * 8); hipMalloc(&d_sum, 8);

    const char* mnames[3] = {
        "ATTACK 1: Higher-Order 2nd-Derivative Quartet D_{d1,d2} P(x)",
        "ATTACK 2: Linear Cryptanalysis (64 Walsh-Hadamard Masks)",
        "ATTACK 3: Bitwuzla Rho-Cancellation 2-Col Diff (lane0[0]^lane1[7])"
    };
    int miters[3] = { 768, 3840, 1536 }; // 100.7M quartets (=403M evals), 503.3M linear, 201.3M Rho-cancel pairs (=403M evals)!
    printf("==================================================================================\n");
    printf("  IronGPU-Torture Suite on IronPerm-640 v2 | GPU 1: %s\n", prop.name);
    printf("==================================================================================\n");
    for (int mode = 0; mode < 3; mode++) {
        double N = (double)threads * blocks * miters[mode];
        printf("\n=== %s (%.1fM samples/round) ===\n", mnames[mode], N / 1e6);
        for (int nr = 2; nr <= 6; nr++) {
            hipMemset(d_cnt, 0, 64 * 8); hipMemset(d_sum, 0, 8);
            hipEvent_t e0, e1; hipEventCreate(&e0); hipEventCreate(&e1);
            hipEventRecord(e0);
            hipLaunchKernelGGL(torture_kernel, dim3(blocks), dim3(threads), 0, 0, mode, nr, miters[mode], d_cnt, d_sum);
            hipEventRecord(e1); hipEventSynchronize(e1);
            float ms = 0; hipEventElapsedTime(&ms, e0, e1);
            unsigned long long h_cnt[64], h_sum = 0;
            hipMemcpy(h_cnt, d_cnt, sizeof(h_cnt), hipMemcpyDeviceToHost);
            hipMemcpy(&h_sum, d_sum, 8, hipMemcpyDeviceToHost);
            double max_z = 0, max_b = 0;
            for (int k = 0; k < 64; k++) {
                double b = fabs((double)h_cnt[k] / N - 0.5);
                double z = b / sqrt(0.25 / N);
                if (z > max_z) { max_z = z; max_b = b; }
            }
            double mean = (double)h_sum / N;
            printf("  R=%d | %.2fs | max|bias|=%.2e (Z=%6.2f)%s -> %s\n",
                   nr, ms/1000.0, max_b, max_z,
                   (mode != 1) ? "" : " (linear)",
                   (max_z < 4.5) ? "PASS (RANDOM ORACLE!)" : "DISTINGUISHED");
            if (mode != 1 && nr >= 3) printf("       (mean HD = %.4f / 640.0000)\n", mean);
        }
    }
    return 0;
}
