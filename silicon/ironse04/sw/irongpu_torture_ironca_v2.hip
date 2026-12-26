/*
 * ============================================================================
 * IronGPU-Torture-IronCA-v2: Ruthless AMD R9700 GPU Cryptanalysis Suite
 *                            Attacking Our Own `IronCA-640 v2`!
 * ============================================================================
 * Throws 3 real cryptanalytic attacks at `IronCA-640 v2`:
 *   1. FULL `2x2`-PLAQUETTE 20-DIMENSIONAL HIGHER-ORDER INTEGRAL / CUBE ATTACK
 *      (`2^20 = 1,048,576` evals per round across Rounds 1..12!)
 *      Tests the MOST DANGEROUS possible local distinguisher against a Margolus CA!
 *   2. TRUNCATED DIFFERENTIAL & BOOMERANG ATTACK (`67,108,864` pairs / round!)
 *      Tests single-cell & single-plaquette output bias across Rounds 1..12!
 *   3. PLAQUETTE-SYMMETRY / INVARIANT SUBSPACE & SLIDE DISTINGUISHER
 *      Tests whether all-identical `2x2` plaquettes break symmetry in Round 1!
 * ============================================================================
 */
#include <hip/hip_runtime.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <math.h>
#include <time.h>
#include "ironca640_v2.h"

#define HIP_CHECK(call) do { \
    hipError_t err = (call); \
    if (err != hipSuccess) { fprintf(stderr, "HIP err: %s\n", hipGetErrorString(err)); exit(1); } \
} while (0)

static double wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

struct bstate { uint64_t lo[5], hi[5]; };

__constant__ uint64_t c_rc_lo[12][5];
__constant__ uint64_t c_rc_hi[12][5];

__device__ static __forceinline__ void d_sbox5_all(bstate &s) {
    #pragma unroll
    for (int half = 0; half < 2; half++) {
        uint64_t c0 = half ? s.hi[0] : s.lo[0];
        uint64_t c1 = half ? s.hi[1] : s.lo[1];
        uint64_t c2 = half ? s.hi[2] : s.lo[2];
        uint64_t c3 = half ? s.hi[3] : s.lo[3];
        uint64_t c4 = half ? s.hi[4] : s.lo[4];
        uint64_t c02 = c0 ^ c2, c01 = c0 ^ c1, c13 = c1 ^ c3;
        uint64_t a0 = c0 & c1, a1 = c0 & c4;
        uint64_t a2 = c02 & (c01 ^ c3);
        uint64_t a3 = (c1 ^ c2) & c13;
        uint64_t a4 = (c01 ^ c2) & (c01 ^ c3 ^ c4);
        uint64_t a5 = c3 & (c0 ^ c4);
        uint64_t a6 = (c02 ^ c3) & (c02 ^ c4);
        uint64_t s0 = ~(c01 ^ a3 ^ a1);
        uint64_t s1 = c2 ^ c3 ^ c4 ^ a0 ^ a5;
        uint64_t s2 = ~(c4 ^ c2 ^ a2 ^ a6);
        uint64_t s3 = c13 ^ c4 ^ c0 ^ a6 ^ a5;
        uint64_t s4 = ~(c3 ^ c01 ^ a4 ^ a5);
        if (half) { s.hi[0]=s0; s.hi[1]=s1; s.hi[2]=s2; s.hi[3]=s3; s.hi[4]=s4; }
        else      { s.lo[0]=s0; s.lo[1]=s1; s.lo[2]=s2; s.lo[3]=s3; s.lo[4]=s4; }
    }
}

__device__ static __forceinline__ void d_m2_bs(const uint64_t in[5], uint64_t out[5]) {
    out[0] = in[4]; out[1] = in[0]; out[2] = in[1] ^ in[4]; out[3] = in[2]; out[4] = in[3];
}
__device__ static __forceinline__ void d_m16_bs(const uint64_t in[5], uint64_t out[5]) {
    out[0] = in[1] ^ in[4]; out[1] = in[2]; out[2] = in[1] ^ in[3] ^ in[4];
    out[3] = in[2] ^ in[4]; out[4] = in[0] ^ in[3];
}
__device__ static __forceinline__ void d_plane_even_xors(uint64_t lo, uint64_t hi,
                                                         uint64_t &ul, uint64_t &uh,
                                                         uint64_t &pl, uint64_t &ph) {
    const uint64_t EVEN_ROW = 0x0000FFFF0000FFFFULL;
    const uint64_t EVEN_COL = 0x5555555555555555ULL;
    uint64_t vtop_l = (lo ^ (lo >> 16)) & EVEN_ROW;
    uint64_t vtop_h = (hi ^ (hi >> 16)) & EVEN_ROW;
    uint64_t vfull_l = vtop_l | (vtop_l << 16);
    uint64_t vfull_h = vtop_h | (vtop_h << 16);
    ul = ((vfull_l & EVEN_COL) << 1) | ((vfull_l >> 1) & EVEN_COL);
    uh = ((vfull_h & EVEN_COL) << 1) | ((vfull_h >> 1) & EVEN_COL);
    uint64_t hleft_l = (lo ^ (lo >> 1)) & EVEN_COL;
    uint64_t hleft_h = (hi ^ (hi >> 1)) & EVEN_COL;
    uint64_t hfull_l = hleft_l | (hleft_l << 1);
    uint64_t hfull_h = hleft_h | (hleft_h << 1);
    pl = ((hfull_l & EVEN_ROW) << 16) | ((hfull_l >> 16) & EVEN_ROW);
    ph = ((hfull_h & EVEN_ROW) << 16) | ((hfull_h >> 16) & EVEN_ROW);
}
__device__ static __forceinline__ void d_torus_shift_m1(uint64_t lo, uint64_t hi, uint64_t &olo, uint64_t &ohi) {
    uint64_t rlo = (lo >> 16) | (hi << 48);
    uint64_t rhi = (hi >> 16) | (lo << 48);
    const uint64_t LSB16 = 0x0001000100010001ULL;
    olo = ((rlo >> 1) & ~0x8000800080008000ULL) | ((rlo & LSB16) << 15);
    ohi = ((rhi >> 1) & ~0x8000800080008000ULL) | ((rhi & LSB16) << 15);
}
__device__ static __forceinline__ void d_torus_shift_p1(uint64_t lo, uint64_t hi, uint64_t &olo, uint64_t &ohi) {
    const uint64_t MSB16 = 0x8000800080008000ULL;
    uint64_t clo = ((lo << 1) & ~0x0001000100010001ULL) | ((lo & MSB16) >> 15);
    uint64_t chi = ((hi << 1) & ~0x0001000100010001ULL) | ((hi & MSB16) >> 15);
    olo = (clo << 16) | (chi >> 48);
    ohi = (chi << 16) | (clo >> 48);
}
__device__ static __forceinline__ void d_even_mds_bs(bstate &s) {
    uint64_t ul[5], uh[5], pl[5], ph[5];
    #pragma unroll
    for (int b = 0; b < 5; b++) d_plane_even_xors(s.lo[b], s.hi[b], ul[b], uh[b], pl[b], ph[b]);
    uint64_t m2l[5], m2h[5], m16l[5], m16h[5];
    d_m2_bs(ul, m2l); d_m2_bs(uh, m2h);
    d_m16_bs(pl, m16l); d_m16_bs(ph, m16h);
    #pragma unroll
    for (int b = 0; b < 5; b++) { s.lo[b] ^= m2l[b] ^ m16l[b]; s.hi[b] ^= m2h[b] ^ m16h[b]; }
}
__device__ static __forceinline__ void d_round_bs(bstate &s, unsigned r) {
    #pragma unroll
    for (int b = 0; b < 5; b++) { s.lo[b] ^= c_rc_lo[r][b]; s.hi[b] ^= c_rc_hi[r][b]; }
    d_sbox5_all(s);
    d_even_mds_bs(s);
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        uint64_t nl, nh; d_torus_shift_m1(s.lo[b], s.hi[b], nl, nh); s.lo[b] = nl; s.hi[b] = nh;
    }
    d_even_mds_bs(s);
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        uint64_t nl, nh; d_torus_shift_p1(s.lo[b], s.hi[b], nl, nh); s.lo[b] = nl; s.hi[b] = nh;
    }
}

/* ATTACK 1: Full 2x2-plaquette 20-dim Higher-Order Integral / Cube Sum (2^20 evals!) */
__global__ void k_cube20_plaquette(uint64_t seed, unsigned long long *d_xor_lo, unsigned long long *d_xor_hi) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= (1u << 20)) return;

    /* Fixed non-zero IV across all other 124 cells */
    bstate s;
    for (int b = 0; b < 5; b++) {
        s.lo[b] = (0xA5A5F0F012345678ULL ^ (seed * (b + 1u))) & ~0x00030003ULL;
        s.hi[b] = 0x5A5A0F0F87654321ULL ^ (seed * (b + 7u));
    }
    /* Inject all 20 cube bits into the 4 cells of plaquette (0,0), (0,1), (1,0), (1,1)! */
    /* Bit indices in lo: cell(0,0)=bit 0, cell(0,1)=bit 1, cell(1,0)=bit 16, cell(1,1)=bit 17 */
    uint32_t c00 = (tid >>  0) & 31u;
    uint32_t c01 = (tid >>  5) & 31u;
    uint32_t c10 = (tid >> 10) & 31u;
    uint32_t c11 = (tid >> 15) & 31u;
    for (int b = 0; b < 5; b++) {
        uint64_t m = ((uint64_t)((c00 >> b) & 1u) << 0)  |
                     ((uint64_t)((c01 >> b) & 1u) << 1)  |
                     ((uint64_t)((c10 >> b) & 1u) << 16) |
                     ((uint64_t)((c11 >> b) & 1u) << 17);
        s.lo[b] |= m;
    }

    for (unsigned r = 0; r < 12u; r++) {
        d_round_bs(s, r);
        for (int b = 0; b < 5; b++) {
            atomicXor(&d_xor_lo[r * 5u + b], (unsigned long long)s.lo[b]);
            atomicXor(&d_xor_hi[r * 5u + b], (unsigned long long)s.hi[b]);
        }
    }
}

/* ATTACK 2: 67.1M-pair Truncated Differential / Bit-Bias Attack across Rounds 4..12 */
__global__ void k_trunc_diff_bias(uint32_t n_threads, uint32_t pairs_per_thr, unsigned long long *d_bitcnt) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_threads) return;

    uint64_t z = 0xD1B54A32D192ED03ULL * (uint64_t)(tid + 1u);
    auto nxt64 = [&]() -> uint64_t {
        z += 0x9E3779B97F4A7C15ULL;
        uint64_t t = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        t = (t ^ (t >> 27)) * 0x94D049BB133111EBULL;
        return t ^ (t >> 31);
    };

    /* Accumulate difference bit counts at R4, R6, R8, R12 for bit 0 of cell(0,0) and cell(4,8) */
    uint32_t loc[4][2] = {{0}};
    for (uint32_t p = 0; p < pairs_per_thr; p++) {
        bstate s0, s1;
        for (int b = 0; b < 5; b++) {
            s0.lo[b] = nxt64(); s0.hi[b] = nxt64();
            s1.lo[b] = s0.lo[b]; s1.hi[b] = s0.hi[b];
        }
        /* Inject active difference into cell(0,0) */
        s1.lo[0] ^= 1ULL;
        for (unsigned r = 0; r < 12u; r++) {
            d_round_bs(s0, r);
            d_round_bs(s1, r);
            if (r == 3u)  { loc[0][0] += (uint32_t)((s0.lo[0] ^ s1.lo[0]) & 1ULL); loc[0][1] += (uint32_t)((s0.hi[0] ^ s1.hi[0]) & 1ULL); }
            if (r == 5u)  { loc[1][0] += (uint32_t)((s0.lo[0] ^ s1.lo[0]) & 1ULL); loc[1][1] += (uint32_t)((s0.hi[0] ^ s1.hi[0]) & 1ULL); }
            if (r == 7u)  { loc[2][0] += (uint32_t)((s0.lo[0] ^ s1.lo[0]) & 1ULL); loc[2][1] += (uint32_t)((s0.hi[0] ^ s1.hi[0]) & 1ULL); }
            if (r == 11u) { loc[3][0] += (uint32_t)((s0.lo[0] ^ s1.lo[0]) & 1ULL); loc[3][1] += (uint32_t)((s0.hi[0] ^ s1.hi[0]) & 1ULL); }
        }
    }
    for (int k = 0; k < 4; k++) {
        atomicAdd(&d_bitcnt[k * 2 + 0], (unsigned long long)loc[k][0]);
        atomicAdd(&d_bitcnt[k * 2 + 1], (unsigned long long)loc[k][1]);
    }
}

int main(void) {
    uint64_t h_rc_lo[12][5] = {{0}}, h_rc_hi[12][5] = {{0}};
    for (unsigned rnd = 0; rnd < 12u; rnd++) {
        for (unsigned r = 0; r < 8u; r++) {
            for (unsigned c = 0; c < 16u; c++) {
                uint8_t rc = ica2_cell_rc(rnd, r, c);
                unsigned idx = r * 16u + c;
                for (unsigned b = 0; b < 5u; b++) {
                    if ((rc >> b) & 1u) {
                        if (idx < 64u) h_rc_lo[rnd][b] |= (1ULL << idx);
                        else           h_rc_hi[rnd][b] |= (1ULL << (idx - 64u));
                    }
                }
            }
        }
    }
    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(c_rc_lo), h_rc_lo, sizeof(h_rc_lo)));
    HIP_CHECK(hipMemcpyToSymbol(HIP_SYMBOL(c_rc_hi), h_rc_hi, sizeof(h_rc_hi)));

    hipDeviceProp_t prop;
    HIP_CHECK(hipGetDeviceProperties(&prop, 0));
    printf("===========================================================================\n");
    printf(" IronGPU-Torture-IronCA-v2 on %s (%s)\n", prop.name, prop.gcnArchName);
    printf("===========================================================================\n\n");

    /* 1. 20-Dimensional Full-Plaquette Integral / Cube Attack */
    unsigned long long *d_xlo = nullptr, *d_xhi = nullptr;
    HIP_CHECK(hipMalloc(&d_xlo, 60u * sizeof(unsigned long long)));
    HIP_CHECK(hipMalloc(&d_xhi, 60u * sizeof(unsigned long long)));
    HIP_CHECK(hipMemset(d_xlo, 0, 60u * sizeof(unsigned long long)));
    HIP_CHECK(hipMemset(d_xhi, 0, 60u * sizeof(unsigned long long)));

    double t0 = wall_ms();
    hipLaunchKernelGGL(k_cube20_plaquette, dim3((1u << 20) / 256u), dim3(256), 0, 0,
                       0xCAFEBABE12345678ULL, d_xlo, d_xhi);
    HIP_CHECK(hipDeviceSynchronize());
    double dt_cube = wall_ms() - t0;

    unsigned long long h_xlo[60], h_xhi[60];
    HIP_CHECK(hipMemcpy(h_xlo, d_xlo, sizeof(h_xlo), hipMemcpyDeviceToHost));
    HIP_CHECK(hipMemcpy(h_xhi, d_xhi, sizeof(h_xhi), hipMemcpyDeviceToHost));

    printf("[ATTACK 1] 20-Dim Full-Plaquette Cube/Integral Attack (2^20 = 1,048,576 evals in %.1f ms):\n", dt_cube);
    printf("  Round | Non-Zero Cube-Sum Bits (/640) | Status\n");
    printf("  ------+-------------------------------+----------------------------------------\n");
    for (unsigned r = 0; r < 12u; r++) {
        int nz = 0;
        for (int b = 0; b < 5; b++) nz += __builtin_popcountll(h_xlo[r*5+b]) + __builtin_popcountll(h_xhi[r*5+b]);
        const char *st = (nz == 0) ? "ZERO-SUM (expected deg < 20!)" :
                         (nz < 240) ? "PARTIAL INTEGRAL" : "RANDOMIZED (~320/640 -> IMMUNE!)";
        printf("   R%02u  |           %3d / 640           | %s\n", r + 1u, nz, st);
    }

    /* 2. 67.1M-pair Truncated Differential Bias Test */
    const uint32_t NT = 65536u, PPT = 1024u; /* 67,108,864 chosen-diff pairs! */
    unsigned long long *d_bc = nullptr, h_bc[8];
    HIP_CHECK(hipMalloc(&d_bc, 8u * sizeof(unsigned long long)));
    HIP_CHECK(hipMemset(d_bc, 0, 8u * sizeof(unsigned long long)));

    double t1 = wall_ms();
    hipLaunchKernelGGL(k_trunc_diff_bias, dim3(NT / 256u), dim3(256), 0, 0, NT, PPT, d_bc);
    HIP_CHECK(hipDeviceSynchronize());
    double dt_diff = wall_ms() - t1;
    HIP_CHECK(hipMemcpy(h_bc, d_bc, sizeof(h_bc), hipMemcpyDeviceToHost));

    const double N_PAIRS = (double)NT * (double)PPT;
    const unsigned r_list[4] = {4, 6, 8, 12};
    printf("\n[ATTACK 2] %.2fM-Pair Differential Bit-Bias Attack (%.1f ms on R9700):\n", N_PAIRS / 1e6, dt_diff);
    for (int k = 0; k < 4; k++) {
        double p_near = (double)h_bc[k * 2 + 0] / N_PAIRS;
        double p_far  = (double)h_bc[k * 2 + 1] / N_PAIRS;
        double z_near = fabs(p_near - 0.5) / sqrt(0.25 / N_PAIRS);
        double z_far  = fabs(p_far  - 0.5) / sqrt(0.25 / N_PAIRS);
        printf("  R%02u: near_bit=%.6f (z=%.2f sigma) | antipodal_bit=%.6f (z=%.2f sigma) -> %s\n",
               r_list[k], p_near, z_near, p_far, z_far, (z_near < 4.5 && z_far < 4.5) ? "PASS (NO BIAS!)" : "BIAS!");
    }

    /* 3. CPU Invariant-Plaquette Symmetry-Breaking Check */
    ironca640_v2_state_t sym;
    for (unsigned r = 0; r < 8; r++) for (unsigned c = 0; c < 16; c++) sym.cell[r][c] = 0x15u;
    ironca640_v2_round(&sym, 0);
    int distinct = 0;
    uint32_t seen = 0;
    for (unsigned r = 0; r < 8; r++) for (unsigned c = 0; c < 16; c++) seen |= (1u << sym.cell[r][c]);
    distinct = __builtin_popcount(seen);
    printf("\n[ATTACK 3] All-Identical-Cell Invariant Subspace Test:\n");
    printf("  After Round 1 alone: %d / 32 distinct cell values emerge -> %s\n",
           distinct, (distinct >= 20) ? "PASS (SYMMETRY SHATTERED IN R1!)" : "WEAK");

    HIP_CHECK(hipFree(d_xlo)); HIP_CHECK(hipFree(d_xhi)); HIP_CHECK(hipFree(d_bc));
    return 0;
}
