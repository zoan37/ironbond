// ============================================================================
// IronGPU-Verify Round-6 (`irongpu_verify_ironca_v3_r6.hip`)
// AMD Radeon AI PRO R9700 —
//   1. Massive Higher-Order Differential / Cube Attack (`dim = 16, 20, 24`,
//      up to 16.78M-point cubes) on Full-State & x0-Rate modes (`R = 3..7, 16`)
//   2. Full-Cipher Differential-Linear (`DLCT`) Attack (`2^28 = 268.4M` pairs/R)
//      using exact worst-case S-box DLCT `(dx=1, lm=9)` & `wA=4` plaquette!
//   3. Truncated Differential Multi-Plaquette Attack (`2^28 = 268.4M` pairs/R)
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cmath>

__device__ __forceinline__ uint64_t splitmix64(uint64_t &x) {
    uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

struct State640 { uint64_t lo[5]; uint64_t hi[5]; };

__constant__ uint64_t c_rc_lo[16][5];
__constant__ uint64_t c_rc_hi[16][5];

__device__ __forceinline__ void sbox5_bitslice(
    uint64_t &p0, uint64_t &p1, uint64_t &p2, uint64_t &p3, uint64_t &p4
) {
    uint64_t c0 = p0, c1 = p1, c2 = p2, c3 = p3, c4 = p4;
    uint64_t c02 = c0 ^ c2, c01 = c0 ^ c1, c13 = c1 ^ c3;
    uint64_t a0 = c0 & c1, a1 = c0 & c4, a2 = c02 & (c01 ^ c3);
    uint64_t a3 = (c1 ^ c2) & c13, a4 = (c01 ^ c2) & (c01 ^ c3 ^ c4);
    uint64_t a5 = c3 & (c0 ^ c4), a6 = (c02 ^ c3) & (c02 ^ c4);
    p0 = ~(c01 ^ a3 ^ a1);
    p1 = c2 ^ c3 ^ c4 ^ a0 ^ a5;
    p2 = ~(c4 ^ c2 ^ a2 ^ a6);
    p3 = c13 ^ c4 ^ c0 ^ a6 ^ a5;
    p4 = ~(c3 ^ c01 ^ a4 ^ a5);
}

__device__ __forceinline__ void even_mds_half(uint64_t p[5]) {
    constexpr uint64_t EC = 0x5555555555555555ULL, ER = 0x0000FFFF0000FFFFULL;
    uint64_t u[5], q[5];
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        uint64_t x = p[b];
        uint64_t vt = (x ^ (x >> 16)) & ER; uint64_t vf = vt | (vt << 16);
        u[b] = ((vf & EC) << 1) | ((vf >> 1) & EC);
        uint64_t ht = (x ^ (x >> 1)) & EC; uint64_t hf = ht | (ht << 1);
        q[b] = ((hf & ER) << 16) | ((hf >> 16) & ER);
    }
    uint64_t o0=p[0]^u[4]^(q[1]^q[4]), o1=p[1]^u[0]^q[2], o2=p[2]^(u[1]^u[4])^(q[1]^q[3]^q[4]);
    uint64_t o3=p[3]^u[2]^(q[2]^q[4]), o4=p[4]^u[3]^(q[0]^q[3]);
    p[0]=o0; p[1]=o1; p[2]=o2; p[3]=o3; p[4]=o4;
}

__device__ __forceinline__ void shift_grid_m1(State640 &s) {
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        uint64_t nlo = (s.lo[b] >> 16) | ((s.hi[b] & 0xFFFFULL) << 48);
        uint64_t nhi = (s.hi[b] >> 16) | ((s.lo[b] & 0xFFFFULL) << 48);
        s.lo[b] = ((nlo >> 1) & 0x7FFF7FFF7FFF7FFFULL) | ((nlo & 0x0001000100010001ULL) << 15);
        s.hi[b] = ((nhi >> 1) & 0x7FFF7FFF7FFF7FFFULL) | ((nhi & 0x0001000100010001ULL) << 15);
    }
}

__device__ __forceinline__ void shift_grid_p1(State640 &s) {
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        uint64_t lo = ((s.lo[b] << 1) & 0xFFFEFFFEFFFEFFFEULL) | ((s.lo[b] >> 15) & 0x0001000100010001ULL);
        uint64_t hi = ((s.hi[b] << 1) & 0xFFFEFFFEFFFEFFFEULL) | ((s.hi[b] >> 15) & 0x0001000100010001ULL);
        s.lo[b] = (lo << 16) | (hi >> 48); s.hi[b] = (hi << 16) | (lo >> 48);
    }
}

__device__ __forceinline__ void shear_rot_fwd(State640 &s) {
    constexpr uint64_t EC = 0x5555555555555555ULL, OC = 0xAAAAAAAAAAAAAAAAULL;
    constexpr uint64_t C0 = 0x1111111111111111ULL, C1 = 0x2222222222222222ULL;
    constexpr uint64_t C2 = 0x4444444444444444ULL, C3 = 0x8888888888888888ULL;
    uint64_t slo[5], shi[5];
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        slo[b] = (s.lo[b] & EC) | ((s.lo[b] & OC) << 16) | ((s.hi[b] & OC) >> 48);
        shi[b] = (s.hi[b] & EC) | ((s.hi[b] & OC) << 16) | ((s.lo[b] & OC) >> 48);
    }
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        s.lo[b] = (slo[b] & C0) | (slo[(b+4)%5] & C1) | (slo[(b+3)%5] & C2) | (slo[(b+2)%5] & C3);
        s.hi[b] = (shi[b] & C0) | (shi[(b+4)%5] & C1) | (shi[(b+3)%5] & C2) | (shi[(b+2)%5] & C3);
    }
}

__device__ __forceinline__ void ironca_v3_fwd(State640 &s, int nrounds) {
    for (int rnd = 0; rnd < nrounds; rnd++) {
        #pragma unroll
        for (int b = 0; b < 5; b++) { s.lo[b] ^= c_rc_lo[rnd][b]; s.hi[b] ^= c_rc_hi[rnd][b]; }
        sbox5_bitslice(s.lo[0], s.lo[1], s.lo[2], s.lo[3], s.lo[4]);
        sbox5_bitslice(s.hi[0], s.hi[1], s.hi[2], s.hi[3], s.hi[4]);
        even_mds_half(s.lo); even_mds_half(s.hi);
        shift_grid_m1(s);
        even_mds_half(s.lo); even_mds_half(s.hi);
        shift_grid_p1(s);
        shear_rot_fwd(s);
    }
}

// --- KERNEL 1: Higher-Order Differential / Cube Attack (up to 2^24 points/cube) ---
// mode 0 = full-state (cube bits span all 5 bitplanes of cells 0..4!)
// mode 1 = x0-rate-only (cube bits are strictly on bitplane b=0, cells 0..dim-1!)
__global__ void kernel_cube_attack(
    int nrounds, int dim, int mode, uint64_t iv_seed, uint64_t *d_xor_out
) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    uint64_t total = 1ULL << dim;

    // Build fixed base state from iv_seed
    State640 base;
    uint64_t st = iv_seed;
    #pragma unroll
    for (int b = 0; b < 5; b++) { base.lo[b] = splitmix64(st); base.hi[b] = splitmix64(st); }

    uint64_t acc_lo[5] = {0,0,0,0,0}, acc_hi[5] = {0,0,0,0,0};
    for (uint64_t idx = tid; idx < total; idx += stride) {
        State640 s = base;
        if (mode == 0) {
            // Distribute cube bits across all 5 bitplanes of cells 0..4 (25 bits available)
            s.lo[0] ^= (idx & 0x1FULL);
            s.lo[1] ^= ((idx >> 5) & 0x1FULL);
            s.lo[2] ^= ((idx >> 10) & 0x1FULL);
            s.lo[3] ^= ((idx >> 15) & 0x1FULL);
            s.lo[4] ^= ((idx >> 20) & 0x1FULL);
        } else {
            // Strictly x0-rate-only (1 bit/cell on bitplane 0)
            s.lo[0] ^= idx;
        }
        ironca_v3_fwd(s, nrounds);
        #pragma unroll
        for (int b = 0; b < 5; b++) { acc_lo[b] ^= s.lo[b]; acc_hi[b] ^= s.hi[b]; }
    }
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        atomicXor((unsigned long long *)&d_xor_out[b],     (unsigned long long)acc_lo[b]);
        atomicXor((unsigned long long *)&d_xor_out[5 + b], (unsigned long long)acc_hi[b]);
    }
}

// --- KERNEL 2: Full-Cipher Differential-Linear (`DLCT`) Attack (2^28 pairs/R) ---
// Pattern 0: single cell (0,0) delta = 1 (worst-case S5 DLCT dx=1)
// Pattern 1: Bitwuzla-optimal wA=4 Even plaquette {(0,0),(0,1),(1,0),(1,1)} all delta = 1
// Tests 64 output linear masks:
//   m = 0..31:  worst-case S5 DLCT mask (lm = 9 = bits 0 & 3) on 32 distinct cells
//   m = 32..63: 1-bit x0 mask on 32 cells + 16 column-parity masks (folded into 32)
__global__ void kernel_dlct_full(
    int nrounds, int pattern, uint64_t pairs_per_thread, uint64_t seed, uint64_t *d_counts
) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = seed ^ (tid * 0x9e3779b97f4a7c15ULL + 0x517cc1b727220a95ULL);
    uint64_t loc[64];
    #pragma unroll
    for (int i = 0; i < 64; i++) loc[i] = 0;

    uint64_t d0 = (pattern == 0) ? 1ULL : (1ULL | 2ULL | (1ULL << 16) | (1ULL << 17));
    for (uint64_t p = 0; p < pairs_per_thread; p++) {
        State640 s0, s1;
        #pragma unroll
        for (int b = 0; b < 5; b++) {
            s0.lo[b] = splitmix64(st); s0.hi[b] = splitmix64(st);
            s1.lo[b] = s0.lo[b];       s1.hi[b] = s0.hi[b];
        }
        s1.lo[0] ^= d0;
        ironca_v3_fwd(s0, nrounds);
        ironca_v3_fwd(s1, nrounds);

        uint64_t dlo0 = s0.lo[0] ^ s1.lo[0], dlo3 = s0.lo[3] ^ s1.lo[3];
        uint64_t dhi0 = s0.hi[0] ^ s1.hi[0], dhi3 = s0.hi[3] ^ s1.hi[3];
        uint64_t dl9_lo = dlo0 ^ dlo3;  // exact worst-case S5 DLCT output mask lm = 9 (b0 ^ b3)!
        uint64_t dl9_hi = dhi0 ^ dhi3;

        // Column parity of d0 and d3 (16 columns)
        uint64_t x0 = dlo0 ^ dhi0; uint32_t c0 = (uint32_t)(x0 ^ (x0 >> 32)); uint16_t cp0 = (uint16_t)(c0 ^ (c0 >> 16));
        uint64_t x3 = dlo3 ^ dhi3; uint32_t c3 = (uint32_t)(x3 ^ (x3 >> 32)); uint16_t cp3 = (uint16_t)(c3 ^ (c3 >> 16));
        uint16_t cp9 = cp0 ^ cp3;

        #pragma unroll
        for (int k = 0; k < 32; k++) {
            // 32 cells spaced across the 8x16 torus with exact lm=9
            uint64_t bit = (k < 16) ? ((dl9_lo >> (k * 4)) & 1ULL) : ((dl9_hi >> ((k - 16) * 4)) & 1ULL);
            loc[k] += bit;
        }
        #pragma unroll
        for (int k = 0; k < 16; k++) {
            loc[32 + k] += (cp0 >> k) & 1ULL;
            loc[48 + k] += (cp9 >> k) & 1ULL;
        }
    }
    #pragma unroll
    for (int i = 0; i < 64; i++)
        atomicAdd((unsigned long long *)&d_counts[i], (unsigned long long)loc[i]);
}

// --- KERNEL 3: Truncated Differential Multi-Plaquette Attack (2^28 pairs/R) ---
// Random nonzero difference inside a SINGLE Even 2x2 plaquette {(0,0),(0,1),(1,0),(1,1)} (20 bits).
// Measures active-cell counts and zero-plaquette hits across all 32 output Even plaquettes!
__global__ void kernel_trunc_plaquette(
    int nrounds, uint64_t pairs_per_thread, uint64_t seed,
    uint64_t *d_active_cells_sum, uint64_t *d_zero_plaq_hits
) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = seed ^ (tid * 0xd1b54a32d192ed03ULL + 0x94d049bb133111ebULL);
    uint64_t act_sum[32] = {0};
    uint64_t z_hits = 0;

    constexpr uint64_t PLAQ0 = 1ULL | 2ULL | (1ULL << 16) | (1ULL << 17);
    for (uint64_t p = 0; p < pairs_per_thread; p++) {
        State640 s0, s1;
        uint64_t dm[5];
        uint64_t any = 0;
        #pragma unroll
        for (int b = 0; b < 5; b++) {
            s0.lo[b] = splitmix64(st); s0.hi[b] = splitmix64(st);
            dm[b] = splitmix64(st) & PLAQ0;
            any |= dm[b];
        }
        if (any == 0) dm[0] = 1ULL;
        #pragma unroll
        for (int b = 0; b < 5; b++) { s1.lo[b] = s0.lo[b] ^ dm[b]; s1.hi[b] = s0.hi[b]; }

        ironca_v3_fwd(s0, nrounds);
        ironca_v3_fwd(s1, nrounds);

        // Active cell bitmask (lo = rows 0..3, hi = rows 4..7)
        uint64_t alo = 0, ahi = 0;
        #pragma unroll
        for (int b = 0; b < 5; b++) { alo |= (s0.lo[b] ^ s1.lo[b]); ahi |= (s0.hi[b] ^ s1.hi[b]); }

        // Check all 32 Even 2x2 plaquettes: r0 in {0,2,4,6}, c0 in {0,2,4,6,8,10,12,14}
        #pragma unroll
        for (int idx = 0; idx < 32; idx++) {
            int pr = idx / 8; // 0..3 -> rows 2*pr, 2*pr+1
            int pc = idx % 8; // 0..7 -> cols 2*pc, 2*pc+1
            uint64_t w = (pr < 2) ? alo : ahi;
            int sh = ((pr & 1) * 32) + (pc * 2);
            uint64_t m = ((w >> sh) & 3ULL) | (((w >> (sh + 16)) & 3ULL) << 2);
            act_sum[idx] += __popcll(m);
            if (m == 0) z_hits++;
        }
    }
    #pragma unroll
    for (int i = 0; i < 32; i++)
        atomicAdd((unsigned long long *)&d_active_cells_sum[i], (unsigned long long)act_sum[i]);
    atomicAdd((unsigned long long *)d_zero_plaq_hits, (unsigned long long)z_hits);
}

static void init_rc() {
    uint64_t hlo[16][5] = {}, hhi[16][5] = {};
    for (int rnd = 0; rnd < 16; rnd++) {
        for (int r = 0; r < 8; r++) {
            for (int c = 0; c < 16; c++) {
                int v = (rnd + 1) * 29 + r * 11 + c * 7 + 13;
                int rc = (v ^ (v >> 5)) & 31;
                for (int b = 0; b < 5; b++) if ((rc >> b) & 1) {
                    if (r < 4) hlo[rnd][b] |= 1ULL << (r * 16 + c);
                    else       hhi[rnd][b] |= 1ULL << ((r - 4) * 16 + c);
                }
            }
        }
    }
    hipMemcpyToSymbol(c_rc_lo, hlo, sizeof(hlo));
    hipMemcpyToSymbol(c_rc_hi, hhi, sizeof(hhi));
}

int main() {
    init_rc();
    printf("========================================================================================\n");
    printf("  IronGPU-Verify Round-6: Cube (dim<=24) + Full-Cipher DLCT (2^28) + Truncated Plaq\n");
    printf("========================================================================================\n");

    // --- TEST 1: Higher-Order Differential / Cube Attack ---
    uint64_t *d_xor = nullptr;
    hipMalloc(&d_xor, 10 * sizeof(uint64_t));
    uint64_t h_xor[10];

    printf("\n[1] Higher-Order Differential / Cube Attack (`dim = 16, 20, 24` -> up to 16.78M-point cubes):\n");
    const char *mnames[2] = {"Full-State (deg = 2^R)", "x0-Rate-Only (deg = 2^(R-1))"};
    for (int mode = 0; mode < 2; mode++) {
        printf("  Mode %d: %s\n", mode, mnames[mode]);
        int dims[3] = {16, 20, 24};
        int rlist[6] = {3, 4, 5, 6, 7, 16};
        for (int ri = 0; ri < 6; ri++) {
            int R = rlist[ri];
            int dim = (R <= 4) ? 16 : (R == 5 ? 20 : 24);
            // Actually run dim=24 on R=5,6,7,16 and dim=16/20 on R=3,4,5 so we see exact algebraic cliff!
            if (mode == 0 && R == 4) dim = 20;
            if (mode == 0 && R >= 5) dim = 24;
            if (mode == 1 && R == 5) dim = 20;
            if (mode == 1 && R >= 6) dim = 24;
            hipMemset(d_xor, 0, 10 * sizeof(uint64_t));
            int blocks = (dim >= 24) ? 2048 : 256;
            kernel_cube_attack<<<blocks, 256>>>(R, dim, mode, 0xCA640BEEF0000001ULL ^ (R * 97 + mode * 13), d_xor);
            hipDeviceSynchronize();
            hipMemcpy(h_xor, d_xor, 10 * sizeof(uint64_t), hipMemcpyDeviceToHost);
            int nz_bits = 0;
            for (int i = 0; i < 10; i++) nz_bits += __builtin_popcountll(h_xor[i]);
            const char *verdict = (nz_bits == 0) ? "EXACT ZERO-SUM (deg < dim)" :
                                  ((nz_bits >= 265 && nz_bits <= 375) ? "RANDOM-ORACLE (deg >= dim!)" : "BIASED");
            printf("    R=%2d | dim=%2d (2^%2d = %8llu pts) | active_xor_bits = %3d / 640 | %s\n",
                   R, dim, dim, (unsigned long long)(1ULL << dim), nz_bits, verdict);
        }
    }
    hipFree(d_xor);

    // --- TEST 2: Full-Cipher Differential-Linear (`DLCT`) Attack (2^28 = 268.4M pairs/R) ---
    uint64_t *d_cnt = nullptr;
    hipMalloc(&d_cnt, 64 * sizeof(uint64_t));
    uint64_t h_cnt[64];
    const int blocks = 1024, threads = 256;
    const uint64_t ppt = 1024; // 1024*256*1024 = 2^28 = 268,435,456 pairs (536.9M perms/R!)
    const double N = (double)blocks * threads * ppt;
    const double sd = sqrt(N * 0.25);

    printf("\n[2] Full-Cipher Differential-Linear (`DLCT`) Attack (`2^28 = 268.4M` pairs/R = 536.9M perms/R):\n");
    const char *pnames[2] = {"Single-Cell dx=1 (max S5 DLCT)", "Opt-W4 Even Plaquette dx=1"};
    int dl_rounds[5] = {3, 4, 5, 6, 16};
    for (int pat = 0; pat < 2; pat++) {
        printf("  Pattern %d: %s\n", pat, pnames[pat]);
        for (int ri = 0; ri < 5; ri++) {
            int R = dl_rounds[ri];
            hipMemset(d_cnt, 0, 64 * sizeof(uint64_t));
            kernel_dlct_full<<<blocks, threads>>>(R, pat, ppt, 0xD1C70001ULL ^ (R * 31 + pat * 997), d_cnt);
            hipDeviceSynchronize();
            hipMemcpy(h_cnt, d_cnt, 64 * sizeof(uint64_t), hipMemcpyDeviceToHost);
            double mz_lm9 = 0.0, mz_cp = 0.0;
            for (int i = 0; i < 32; i++) mz_lm9 = fmax(mz_lm9, fabs((double)h_cnt[i] - 0.5 * N) / sd);
            for (int i = 32; i < 64; i++) mz_cp = fmax(mz_cp, fabs((double)h_cnt[i] - 0.5 * N) / sd);
            double mz = fmax(mz_lm9, mz_cp);
            printf("    R=%2d | max|Z|_lm9 = %6.2f | max|Z|_colpar = %6.2f | %s\n",
                   R, mz_lm9, mz_cp, (mz < 4.5) ? "RANDOM-ORACLE" : "DISTINGUISHED");
        }
    }
    hipFree(d_cnt);

    // --- TEST 3: Truncated Differential Multi-Plaquette Attack (2^28 pairs/R) ---
    uint64_t *d_act = nullptr, *d_zh = nullptr;
    hipMalloc(&d_act, 32 * sizeof(uint64_t));
    hipMalloc(&d_zh, sizeof(uint64_t));
    uint64_t h_act[32], h_zh = 0;

    // Ideal random 4-cell plaquette: each 5-bit cell is active with prob 31/32.
    // Expected active cells/plaquette = 4 * (31/32) = 3.875.
    // Variance of active cells in one plaquette = 4 * (31/32) * (1/32) = 0.12109375.
    // Expected zero-plaquette hits across 32 plaquettes * N pairs = 32 * N * (1/32)^4 = 32 * N / 2^20.
    const double exp_act = 3.875;
    const double sd_act = sqrt(0.12109375 / N);
    const double exp_zh = 32.0 * N / 1048576.0;
    const double sd_zh = sqrt(exp_zh * (1.0 - 1.0 / 1048576.0));

    printf("\n[3] Truncated Differential Multi-Plaquette Attack (`2^28 = 268.4M` pairs/R, 1 Even Plaq -> 32 Plaqs):\n");
    for (int ri = 0; ri < 5; ri++) {
        int R = dl_rounds[ri];
        hipMemset(d_act, 0, 32 * sizeof(uint64_t));
        hipMemset(d_zh, 0, sizeof(uint64_t));
        kernel_trunc_plaquette<<<blocks, threads>>>(R, ppt, 0x780C0001ULL ^ (R * 53), d_act, d_zh);
        hipDeviceSynchronize();
        hipMemcpy(h_act, d_act, 32 * sizeof(uint64_t), hipMemcpyDeviceToHost);
        hipMemcpy(&h_zh, d_zh, sizeof(uint64_t), hipMemcpyDeviceToHost);
        double mz_act = 0.0;
        for (int i = 0; i < 32; i++) {
            double mean = (double)h_act[i] / N;
            mz_act = fmax(mz_act, fabs(mean - exp_act) / sd_act);
        }
        double z_zh = ((double)h_zh - exp_zh) / sd_zh;
        printf("    R=%2d | max|Z|_act_cells = %6.2f | zero_plaq_hits = %6llu (exp %.1f, Z=%+5.2f) | %s\n",
               R, mz_act, (unsigned long long)h_zh, exp_zh, z_zh,
               (mz_act < 4.5 && fabs(z_zh) < 4.5) ? "RANDOM-ORACLE" : "DISTINGUISHED");
    }
    hipFree(d_act); hipFree(d_zh);
    printf("\n[DONE] Round-6 GPU Cube + Full-Cipher DLCT + Truncated Plaquette suite complete!\n");
    return 0;
}
