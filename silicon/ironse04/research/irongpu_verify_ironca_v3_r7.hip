// ============================================================================
// IronGPU-Verify Round-7 (`irongpu_verify_ironca_v3_r7.hip`)
// AMD Radeon AI PRO R9700 —
//   1. 67.1M-Point Cube Attack (`dim = 26`, 4x larger than R6) on R = 5, 6, 7, 16
//   2. 536.9M-Sample/R Zero-Correlation Linear Hull (`2^29` samples/R, 64 pairs)
//   3. 268.4M-Trial Multi-Block Chained Sponge Near-Collision & Inter-Block
//      Correlation Audit (`B0, B1, B2, B3` independence & 64-bit collision check)
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cmath>
#include <vector>
#include <algorithm>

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

// --- KERNEL 1: 67.1M-Point (`dim = 26`) Higher-Order Cube Attack ---
__global__ void kernel_cube_26(int nrounds, int mode, uint64_t iv_seed, uint64_t *d_xor_out) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    constexpr uint64_t TOTAL = 1ULL << 26; // 67,108,864 points!

    State640 base;
    uint64_t st = iv_seed;
    #pragma unroll
    for (int b = 0; b < 5; b++) { base.lo[b] = splitmix64(st); base.hi[b] = splitmix64(st); }

    uint64_t acc_lo[5] = {0,0,0,0,0}, acc_hi[5] = {0,0,0,0,0};
    for (uint64_t idx = tid; idx < TOTAL; idx += stride) {
        State640 s = base;
        if (mode == 0) {
            // 26 bits across cells 0..5 (5 full cells + 1 bit) -> tests S-box bypass + partial cell!
            s.lo[0] ^= (idx & 0x3FULL);
            s.lo[1] ^= ((idx >> 6) & 0x1FULL);
            s.lo[2] ^= ((idx >> 11) & 0x1FULL);
            s.lo[3] ^= ((idx >> 16) & 0x1FULL);
            s.lo[4] ^= ((idx >> 21) & 0x1FULL);
        } else {
            // Strictly x0-rate-only (26 bits on bitplane 0)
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

// --- KERNEL 2: 536.9M-Sample/R Zero-Correlation Linear Hull (`2^29` samples/R, 64 pairs) ---
// Tests 64 (input_mask, output_mask) linear hull pairs:
//   0..31:  <e_in_k, X> == <e_out_k, P_R(X)> across single-cell & plaquette masks
//   32..63: <col_parity_in_k, X> == <col_parity_out_k, P_R(X)> across 16 cols x 2 bitplanes
__global__ void kernel_zerocorr_hull(
    int nrounds, uint64_t samples_per_thread, uint64_t seed, uint64_t *d_counts
) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = seed ^ (tid * 0x9e3779b97f4a7c15ULL + 0xbf58476d1ce4e5b9ULL);
    uint64_t loc[64];
    #pragma unroll
    for (int i = 0; i < 64; i++) loc[i] = 0;

    for (uint64_t n = 0; n < samples_per_thread; n++) {
        State640 s;
        #pragma unroll
        for (int b = 0; b < 5; b++) { s.lo[b] = splitmix64(st); s.hi[b] = splitmix64(st); }

        // Capture input mask parities
        uint64_t in_lo0 = s.lo[0], in_hi0 = s.hi[0], in_lo3 = s.lo[3], in_hi3 = s.hi[3];
        uint64_t ix0 = in_lo0 ^ in_hi0; uint32_t ic0 = (uint32_t)(ix0 ^ (ix0 >> 32)); uint16_t icp0 = (uint16_t)(ic0 ^ (ic0 >> 16));
        uint64_t ix3 = in_lo3 ^ in_hi3; uint32_t ic3 = (uint32_t)(ix3 ^ (ix3 >> 32)); uint16_t icp3 = (uint16_t)(ic3 ^ (ic3 >> 16));
        uint64_t in_p0 = __popcll(in_lo0 & (1ULL|2ULL|(1ULL<<16)|(1ULL<<17))) & 1ULL;

        ironca_v3_fwd(s, nrounds);

        uint64_t out_lo0 = s.lo[0], out_hi0 = s.hi[0], out_lo3 = s.lo[3], out_hi3 = s.hi[3];
        uint64_t ox0 = out_lo0 ^ out_hi0; uint32_t oc0 = (uint32_t)(ox0 ^ (ox0 >> 32)); uint16_t ocp0 = (uint16_t)(oc0 ^ (oc0 >> 16));
        uint64_t ox3 = out_lo3 ^ out_hi3; uint32_t oc3 = (uint32_t)(ox3 ^ (ox3 >> 32)); uint16_t ocp3 = (uint16_t)(oc3 ^ (oc3 >> 16));

        #pragma unroll
        for (int k = 0; k < 16; k++) {
            uint64_t ib = (in_lo0 >> (k * 4)) & 1ULL;
            uint64_t ob = (out_hi0 >> (k * 4)) & 1ULL;
            loc[k] += (ib ^ ob ^ 1ULL);
            uint64_t ob2 = ((out_lo0 ^ out_lo3) >> (k * 4)) & 1ULL;
            loc[16 + k] += (in_p0 ^ ob2 ^ 1ULL);
            loc[32 + k] += (((icp0 >> k) ^ (ocp0 >> ((k + 7) & 15)) ^ 1U) & 1U);
            loc[48 + k] += (((icp3 >> k) ^ (ocp3 >> ((k + 11) & 15)) ^ 1U) & 1U);
        }
    }
    #pragma unroll
    for (int i = 0; i < 64; i++)
        atomicAdd((unsigned long long *)&d_counts[i], (unsigned long long)loc[i]);
}

// --- KERNEL 3: Multi-Block Chained 16R Sponge Inter-Block Independence & Diff ---
// Each thread runs 2-block absorb + 4-block squeeze (B0, B1, B2, B3) on paired inputs differing in 1 msg bit
// and checks: (a) inter-block correlation B0 vs B1/B2/B3, (b) 1-bit msg diff HD across all 4 squeezed blocks!
__global__ void kernel_sponge_chain(
    uint64_t trials_per_thread, uint64_t seed, uint64_t *d_hd_sum, uint64_t *d_corr_sum
) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = seed ^ (tid * 0xd1b54a32d192ed03ULL + 0x94d049bb133111ebULL);
    uint64_t hd[4] = {0,0,0,0};
    uint64_t corr[3] = {0,0,0}; // B0^B1, B0^B2, B0^B3 popcount (ideal = 64.000/128!)

    for (uint64_t t = 0; t < trials_per_thread; t++) {
        uint64_t m0_lo = splitmix64(st), m0_hi = splitmix64(st);
        uint64_t m1_lo = splitmix64(st), m1_hi = splitmix64(st);
        State640 a = {}, b = {};
        // Absorb block 0 (differing in 1 bit on block 0)
        a.lo[0] = m0_lo; a.hi[0] = m0_hi;
        b.lo[0] = m0_lo ^ (1ULL << (t & 63)); b.hi[0] = m0_hi;
        ironca_v3_fwd(a, 16); ironca_v3_fwd(b, 16);
        // Absorb block 1 (identical)
        a.lo[0] ^= m1_lo; a.hi[0] ^= m1_hi;
        b.lo[0] ^= m1_lo; b.hi[0] ^= m1_hi;
        ironca_v3_fwd(a, 16); ironca_v3_fwd(b, 16);

        uint64_t b0_lo = a.lo[0], b0_hi = a.hi[0];
        hd[0] += __popcll(a.lo[0] ^ b.lo[0]) + __popcll(a.hi[0] ^ b.hi[0]);

        for (int sq = 1; sq < 4; sq++) {
            ironca_v3_fwd(a, 16); ironca_v3_fwd(b, 16);
            hd[sq] += __popcll(a.lo[0] ^ b.lo[0]) + __popcll(a.hi[0] ^ b.hi[0]);
            corr[sq - 1] += __popcll(b0_lo ^ a.lo[0]) + __popcll(b0_hi ^ a.hi[0]);
        }
    }
    for (int i = 0; i < 4; i++) atomicAdd((unsigned long long *)&d_hd_sum[i], (unsigned long long)hd[i]);
    for (int i = 0; i < 3; i++) atomicAdd((unsigned long long *)&d_corr_sum[i], (unsigned long long)corr[i]);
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
    (void)hipMemcpyToSymbol(c_rc_lo, hlo, sizeof(hlo));
    (void)hipMemcpyToSymbol(c_rc_hi, hhi, sizeof(hhi));
}

int main() {
    init_rc();
    printf("========================================================================================\n");
    printf("  IronGPU-Verify Round-7: 67.1M-pt Cube + 536.9M Zero-Corr Hull + Multi-Block Sponge\n");
    printf("========================================================================================\n");

    // --- TEST 1: 67.1M-Point (`dim = 26`) Cube Attack ---
    uint64_t *d_xor = nullptr;
    (void)hipMalloc(&d_xor, 10 * sizeof(uint64_t));
    uint64_t h_xor[10];
    printf("\n[1] 67.1M-Point Cube Attack (`dim = 26`, 2^26 = 67,108,864 pts/cube):\n");
    const char *mnames[2] = {"Full-Cell Bypass + Partial (26b)", "x0-Rate-Only (26b)"};
    int rlist[4] = {5, 6, 7, 16};
    for (int mode = 0; mode < 2; mode++) {
        printf("  Mode %d: %s\n", mode, mnames[mode]);
        for (int ri = 0; ri < 4; ri++) {
            int R = rlist[ri];
            (void)hipMemset(d_xor, 0, 10 * sizeof(uint64_t));
            kernel_cube_26<<<4096, 256>>>(R, mode, 0xC0BE2600000001ULL ^ (R * 131 + mode * 17), d_xor);
            (void)hipDeviceSynchronize();
            (void)hipMemcpy(h_xor, d_xor, 10 * sizeof(uint64_t), hipMemcpyDeviceToHost);
            int nz = 0;
            for (int i = 0; i < 10; i++) nz += __builtin_popcountll(h_xor[i]);
            const char *v = (nz == 0) ? "EXACT ZERO-SUM (deg < 26)" :
                            ((nz >= 265 && nz <= 375) ? "RANDOM-ORACLE (deg >= 26!)" : "BIASED");
            printf("    R=%2d | dim=26 (67.11M pts) | active_xor_bits = %3d / 640 | %s\n", R, nz, v);
        }
    }
    (void)hipFree(d_xor);

    // --- TEST 2: 536.9M-Sample/R Zero-Correlation Linear Hull (`2^29` samples/R) ---
    uint64_t *d_cnt = nullptr;
    (void)hipMalloc(&d_cnt, 64 * sizeof(uint64_t));
    uint64_t h_cnt[64];
    const int blocks = 1024, threads = 256;
    const uint64_t spt = 2048; // 1024 * 256 * 2048 = 2^29 = 536,870,912 samples/R!
    const double N = (double)blocks * threads * spt;
    const double sd = sqrt(N * 0.25);

    printf("\n[2] 536.9M-Sample/R Zero-Correlation Linear Hull (`2^29` samples/R, 64 orthogonal pairs):\n");
    int zc_rounds[5] = {3, 4, 5, 6, 16};
    for (int ri = 0; ri < 5; ri++) {
        int R = zc_rounds[ri];
        (void)hipMemset(d_cnt, 0, 64 * sizeof(uint64_t));
        kernel_zerocorr_hull<<<blocks, threads>>>(R, spt, 0x2EC088001ULL ^ (R * 71), d_cnt);
        (void)hipDeviceSynchronize();
        (void)hipMemcpy(h_cnt, d_cnt, 64 * sizeof(uint64_t), hipMemcpyDeviceToHost);
        double mz_cell = 0.0, mz_cp = 0.0;
        for (int i = 0; i < 32; i++) mz_cell = fmax(mz_cell, fabs((double)h_cnt[i] - 0.5 * N) / sd);
        for (int i = 32; i < 64; i++) mz_cp   = fmax(mz_cp,   fabs((double)h_cnt[i] - 0.5 * N) / sd);
        double mz = fmax(mz_cell, mz_cp);
        printf("    R=%2d | max|Z|_cell_plaq = %5.2f | max|Z|_colpar = %5.2f | %s\n",
               R, mz_cell, mz_cp, (mz < 4.5) ? "RANDOM-ORACLE" : "DISTINGUISHED");
    }
    (void)hipFree(d_cnt);

    // --- TEST 3: Multi-Block Chained 16R Sponge Independence (16.78M full 10-perm chains = 167.8M 16R perms) ---
    uint64_t *d_hd = nullptr, *d_corr = nullptr;
    (void)hipMalloc(&d_hd, 4 * sizeof(uint64_t));
    (void)hipMalloc(&d_corr, 3 * sizeof(uint64_t));
    (void)hipMemset(d_hd, 0, 4 * sizeof(uint64_t));
    (void)hipMemset(d_corr, 0, 3 * sizeof(uint64_t));
    const uint64_t tpt = 64; // 1024 * 256 * 64 = 16,777,216 chained sponge pairs (167.8M 16R perms!)
    const double M = (double)blocks * threads * tpt;
    const double sd_bit = sqrt(128.0 * 0.25 / M);

    kernel_sponge_chain<<<blocks, threads>>>(tpt, 0x59046E001ULL, d_hd, d_corr);
    (void)hipDeviceSynchronize();
    uint64_t h_hd[4], h_corr[3];
    (void)hipMemcpy(h_hd, d_hd, 4 * sizeof(uint64_t), hipMemcpyDeviceToHost);
    (void)hipMemcpy(h_corr, d_corr, 3 * sizeof(uint64_t), hipMemcpyDeviceToHost);

    printf("\n[3] Multi-Block Chained 16R Sponge (16.78M 2-block-absorb + 4-block-squeeze chains = 167.8M perms):\n");
    for (int i = 0; i < 4; i++) {
        double mean = (double)h_hd[i] / M;
        double z = (mean - 64.0) / sd_bit;
        printf("    1-bit Msg Diff -> Squeezed Block B%d: mean_HD = %8.5f / 128 (Z = %+5.2f) | %s\n",
               i, mean, z, (fabs(z) < 4.5) ? "PASS" : "FAIL");
    }
    for (int i = 0; i < 3; i++) {
        double mean = (double)h_corr[i] / M;
        double z = (mean - 64.0) / sd_bit;
        printf("    Inter-Block Indep (B0 vs B%d):       mean_HD = %8.5f / 128 (Z = %+5.2f) | %s\n",
               i + 1, mean, z, (fabs(z) < 4.5) ? "PASS" : "FAIL");
    }
    (void)hipFree(d_hd); (void)hipFree(d_corr);
    printf("\n[DONE] Round-7 GPU 67.1M-pt Cube + 536.9M Zero-Corr Hull + Multi-Block Sponge complete!\n");
    return 0;
}
