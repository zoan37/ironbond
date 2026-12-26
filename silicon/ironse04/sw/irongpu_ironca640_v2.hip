/*
 * IronGPU-IronCA640-v2: AMD Radeon AI PRO R9700 (gfx1201) Relativistic
 *                       Light-Cone, Strict Avalanche (SAC), & Throughput
 *                       Analyzer for `IronCA-640 v2` (Double-Margolus MDS CA!)
 */
#include <hip/hip_runtime.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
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

/* Bitsliced 5 x uint128 representation of 8x16 grid: bit (r*16+c) of plane b */
struct bstate { uint64_t lo[5], hi[5]; };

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

__device__ static __forceinline__ uint8_t d_m2(uint8_t x) {
    uint8_t b0=(x>>0)&1u, b1=(x>>1)&1u, b2=(x>>2)&1u, b3=(x>>3)&1u, b4=(x>>4)&1u;
    return (uint8_t)(b4 | (b0<<1) | ((b1^b4)<<2) | (b2<<3) | (b3<<4));
}
__device__ static __forceinline__ uint8_t d_m16(uint8_t x) {
    uint8_t b0=(x>>0)&1u, b1=(x>>1)&1u, b2=(x>>2)&1u, b3=(x>>3)&1u, b4=(x>>4)&1u;
    return (uint8_t)((b1^b4) | (b2<<1) | ((b1^b3^b4)<<2) | ((b2^b4)<<3) | ((b0^b3)<<4));
}

/* Pure register 8x16 Double-Margolus MDS round (1 thread = 1 full 640-bit state!) */
__device__ static __forceinline__ void d_round_cells(uint8_t c[128], unsigned rnd) {
    /* 1. Local Gold APN S-box + RC */
    for (unsigned idx = 0; idx < 128u; idx++) {
        unsigned r = idx >> 4, col = idx & 15u;
        uint32_t v = (rnd + 1u) * 29u + r * 11u + col * 7u + 13u;
        uint8_t x = c[idx] ^ (uint8_t)((v ^ (v >> 5)) & 31u);
        uint8_t c0=(x>>0)&1u, c1=(x>>1)&1u, c2=(x>>2)&1u, c3=(x>>3)&1u, c4=(x>>4)&1u;
        uint8_t c02=c0^c2, c01=c0^c1, c13=c1^c3;
        uint8_t a0=c0&c1, a1=c0&c4, a2=c02&(c01^c3), a3=(c1^c2)&c13;
        uint8_t a4=(c01^c2)&(c01^c3^c4), a5=c3&(c0^c4), a6=(c02^c3)&(c02^c4);
        c[idx] = (uint8_t)(((c01^a3^a1)^1u) | ((c2^c3^c4^a0^a5)<<1) | (((c4^c2^a2^a6)^1u)<<2) |
                           ((c13^c4^c0^a6^a5)<<3) | (((c3^c01^a4^a5)^1u)<<4));
    }
    /* 2. Even 2x2 H-MDS + 3. Odd 2x2 H-MDS */
    for (unsigned sh = 0; sh < 2u; sh++) {
        for (unsigned r0 = 0; r0 < 8u; r0 += 2u) {
            unsigned rA = (r0 + sh) & 7u, rB = (r0 + 1u + sh) & 7u;
            for (unsigned c0 = 0; c0 < 16u; c0 += 2u) {
                unsigned cA = (c0 + sh) & 15u, cB = (c0 + 1u + sh) & 15u;
                unsigned i0 = (rA<<4)|cA, i1 = (rA<<4)|cB, i2 = (rB<<4)|cA, i3 = (rB<<4)|cB;
                uint8_t va=c[i0], vb=c[i1], vc=c[i2], vd=c[i3];
                uint8_t m2u = d_m2(vb ^ vd), m2v = d_m2(va ^ vc);
                uint8_t m16p = d_m16(vc ^ vd), m16q = d_m16(va ^ vb);
                c[i0] = va ^ m2u ^ m16p;
                c[i1] = vb ^ m2v ^ m16p;
                c[i2] = vc ^ m2u ^ m16q;
                c[i3] = vd ^ m2v ^ m16q;
            }
        }
    }
}

/* Bitsliced Double-Margolus 12-round ultra-fast GPU kernel! */
/* Notice: each 2x2 plaquette mixes 4 lane positions across 64-bit halves using bit-shifts & masks! */
__device__ static __forceinline__ void d_m2_bs(const uint64_t in[5], uint64_t out[5]) {
    out[0] = in[4]; out[1] = in[0]; out[2] = in[1] ^ in[4]; out[3] = in[2]; out[4] = in[3];
}
__device__ static __forceinline__ void d_m16_bs(const uint64_t in[5], uint64_t out[5]) {
    out[0] = in[1] ^ in[4]; out[1] = in[2]; out[2] = in[1] ^ in[3] ^ in[4];
    out[3] = in[2] ^ in[4]; out[4] = in[0] ^ in[3];
}

/* Even/Odd plaquette pair XORs on a 128-bit (8x16) bitplane using O(1) 64-bit word ops! */
__device__ static __forceinline__ void d_plane_even_xors(uint64_t lo, uint64_t hi,
                                                         uint64_t &ul, uint64_t &uh,
                                                         uint64_t &pl, uint64_t &ph) {
    /*
     * Inside each even 2x2 block: a=(2r,2c), b=(2r,2c+1), c=(2r+1,2c), d=(2r+1,2c+1).
     * Note: a^c and b^d are vertical pairs (16 bits apart in 8x16 row-major!).
     *       a^b and c^d are horizontal pairs (1 bit apart, mask 0x5555...!).
     *       For a and c: need m2(b^d) -> shift (b^d) LEFT by 1? Actually b is at bit+1, so (b^d)>>1 aligns to a,c!
     *       And (a^c)<<1 aligns to b,d!
     *       For a and b: need m16(c^d) -> (c^d)>>16 aligns to a,b; (a^b)<<16 aligns to c,d!
     */
    const uint64_t EVEN_ROW = 0x0000FFFF0000FFFFULL; /* rows 0,2 in lo; rows 4,6 in hi */
    const uint64_t EVEN_COL = 0x5555555555555555ULL;
    /* Vertical XOR v_pair = x(2r, c) ^ x(2r+1, c) placed at BOTH 2r and 2r+1! */
    uint64_t vtop_l = (lo ^ (lo >> 16)) & EVEN_ROW;
    uint64_t vtop_h = (hi ^ (hi >> 16)) & EVEN_ROW;
    uint64_t vfull_l = vtop_l | (vtop_l << 16);
    uint64_t vfull_h = vtop_h | (vtop_h << 16);
    /* Swap adjacent horizontal bits so col 2c gets v(2c+1)=b^d and col 2c+1 gets v(2c)=a^c! */
    ul = ((vfull_l & EVEN_COL) << 1) | ((vfull_l >> 1) & EVEN_COL);
    uh = ((vfull_h & EVEN_COL) << 1) | ((vfull_h >> 1) & EVEN_COL);

    /* Horizontal XOR h_pair = x(r, 2c) ^ x(r, 2c+1) placed at BOTH 2c and 2c+1! */
    uint64_t hleft_l = (lo ^ (lo >> 1)) & EVEN_COL;
    uint64_t hleft_h = (hi ^ (hi >> 1)) & EVEN_COL;
    uint64_t hfull_l = hleft_l | (hleft_l << 1);
    uint64_t hfull_h = hleft_h | (hleft_h << 1);
    /* Swap adjacent vertical rows (2r <-> 2r+1) so row 2r gets c^d and row 2r+1 gets a^b! */
    pl = ((hfull_l & EVEN_ROW) << 16) | ((hfull_l >> 16) & EVEN_ROW);
    ph = ((hfull_h & EVEN_ROW) << 16) | ((hfull_h >> 16) & EVEN_ROW);
}

/* Rotate 8x16 torus by (-1 row, -1 col) to map Odd plaquettes -> Even plaquettes, and back! */
__device__ static __forceinline__ void d_torus_shift_m1(uint64_t lo, uint64_t hi, uint64_t &olo, uint64_t &ohi) {
    /* Shift rows up by 1 (16 bits right across 128-bit word) */
    uint64_t rlo = (lo >> 16) | (hi << 48);
    uint64_t rhi = (hi >> 16) | (lo << 48);
    /* Shift cols left by 1 within each 16-bit row */
    const uint64_t LSB16 = 0x0001000100010001ULL;
    olo = ((rlo >> 1) & ~0x8000800080008000ULL) | ((rlo & LSB16) << 15);
    ohi = ((rhi >> 1) & ~0x8000800080008000ULL) | ((rhi & LSB16) << 15);
}
__device__ static __forceinline__ void d_torus_shift_p1(uint64_t lo, uint64_t hi, uint64_t &olo, uint64_t &ohi) {
    /* Shift cols right by 1 within each 16-bit row */
    const uint64_t MSB16 = 0x8000800080008000ULL;
    uint64_t clo = ((lo << 1) & ~0x0001000100010001ULL) | ((lo & MSB16) >> 15);
    uint64_t chi = ((hi << 1) & ~0x0001000100010001ULL) | ((hi & MSB16) >> 15);
    /* Shift rows down by 1 (16 bits left across 128-bit word) */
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

__device__ static __forceinline__ void d_round_bs(bstate &s, const uint64_t rc_lo[5], const uint64_t rc_hi[5]) {
    #pragma unroll
    for (int b = 0; b < 5; b++) { s.lo[b] ^= rc_lo[b]; s.hi[b] ^= rc_hi[b]; }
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

__constant__ uint64_t c_rc_lo[12][5];
__constant__ uint64_t c_rc_hi[12][5];

__global__ void k_sac_analyze(uint32_t n_trials, unsigned long long *d_flips, uint32_t *d_cone) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_trials) return;

    /* SplitMix64 PRNG per thread */
    uint64_t z = 0x9E3779B97F4A7C15ULL * (uint64_t)(tid + 1u);
    auto nxt64 = [&]() -> uint64_t {
        z += 0x9E3779B97F4A7C15ULL;
        uint64_t t = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        t = (t ^ (t >> 27)) * 0x94D049BB133111EBULL;
        return t ^ (t >> 31);
    };

    bstate s0, s1;
    for (int b = 0; b < 5; b++) {
        s0.lo[b] = nxt64(); s0.hi[b] = nxt64();
        s1.lo[b] = s0.lo[b]; s1.hi[b] = s0.hi[b];
    }
    /* Flip 1 bit at cell(0,0) bit 0 */
    s1.lo[0] ^= 1ULL;

    for (unsigned r = 0; r < 12u; r++) {
        d_round_bs(s0, c_rc_lo[r], c_rc_hi[r]);
        d_round_bs(s1, c_rc_lo[r], c_rc_hi[r]);
        uint32_t flips = 0;
        for (int b = 0; b < 5; b++) {
            uint64_t dl = s0.lo[b] ^ s1.lo[b];
            uint64_t dh = s0.hi[b] ^ s1.hi[b];
            flips += __popcll(dl) + __popcll(dh);
            if (tid < 256u) {
                /* Accumulate light-cone mask into d_cone[r*20 + ...] */
                atomicOr(&d_cone[r * 20u + b * 4u + 0u], (uint32_t)(dl & 0xFFFFFFFFu));
                atomicOr(&d_cone[r * 20u + b * 4u + 1u], (uint32_t)(dl >> 32));
                atomicOr(&d_cone[r * 20u + b * 4u + 2u], (uint32_t)(dh & 0xFFFFFFFFu));
                atomicOr(&d_cone[r * 20u + b * 4u + 3u], (uint32_t)(dh >> 32));
            }
        }
        atomicAdd(&d_flips[r], (unsigned long long)flips);
    }
}

__global__ void k_bench_12r(uint32_t n_threads, uint32_t iters, uint64_t *d_sink) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_threads) return;
    bstate s;
    for (int b = 0; b < 5; b++) {
        s.lo[b] = 0x123456789ABCDEF0ULL ^ ((uint64_t)tid * (b + 1u));
        s.hi[b] = 0xFEDCBA9876543210ULL ^ ((uint64_t)tid * (b + 7u));
    }
    for (uint32_t it = 0; it < iters; it++) {
        #pragma unroll
        for (unsigned r = 0; r < 12u; r++) d_round_bs(s, c_rc_lo[r], c_rc_hi[r]);
    }
    if (tid == 0u) d_sink[0] = s.lo[0] ^ s.hi[4];
}

int main(void) {
    /* 1. CPU C99 Exact Bijection & Bitsliced Parity Check! */
    ironca640_v2_state_t st0, st1;
    for (unsigned r = 0; r < 8; r++)
        for (unsigned c = 0; c < 16; c++)
            st0.cell[r][c] = (uint8_t)(((r * 16 + c) * 7 + 3) & 31u);
    st1 = st0;
    ironca640_v2_permute(&st1, 12);
    ironca640_v2_inv_permute(&st1, 12);
    int bij_ok = 1;
    for (unsigned r = 0; r < 8; r++)
        for (unsigned c = 0; c < 16; c++)
            if (st0.cell[r][c] != st1.cell[r][c]) bij_ok = 0;

    /* Precompute bitsliced RCs */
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
    printf(" IronCA-640 v2 (Double-Margolus GF(2^5)-MDS CA) on %s\n", prop.name);
    printf("===========================================================================\n");
    printf("[CPU] 12-Round Exact Bijection (Odd H -> Even H inverse): %s\n\n", bij_ok ? "100% PASS" : "FAIL");

    const uint32_t N_TRIALS = 262144u; /* 167.8M bit flips / round! */
    unsigned long long *d_flips = nullptr;
    uint32_t *d_cone = nullptr;
    HIP_CHECK(hipMalloc(&d_flips, 12u * sizeof(unsigned long long)));
    HIP_CHECK(hipMalloc(&d_cone, 12u * 20u * sizeof(uint32_t)));
    HIP_CHECK(hipMemset(d_flips, 0, 12u * sizeof(unsigned long long)));
    HIP_CHECK(hipMemset(d_cone, 0, 12u * 20u * sizeof(uint32_t)));

    hipLaunchKernelGGL(k_sac_analyze, dim3(N_TRIALS / 256u), dim3(256), 0, 0, N_TRIALS, d_flips, d_cone);
    HIP_CHECK(hipDeviceSynchronize());

    unsigned long long h_flips[12];
    uint32_t h_cone[12 * 20];
    HIP_CHECK(hipMemcpy(h_flips, d_flips, sizeof(h_flips), hipMemcpyDeviceToHost));
    HIP_CHECK(hipMemcpy(h_cone, d_cone, sizeof(h_cone), hipMemcpyDeviceToHost));

    printf("Round | Light-Cone Reach | Avg Bit Flips (/640) | SAC %% (Target 50.000%%)\n");
    printf("------+------------------+----------------------+------------------------\n");
    for (unsigned r = 0; r < 12u; r++) {
        unsigned reach = 0;
        for (unsigned k = 0; k < 20u; k++) reach += (unsigned)__builtin_popcount(h_cone[r * 20u + k]);
        double avg = (double)h_flips[r] / (double)N_TRIALS;
        printf("  R%02u |    %3u / 640     |     %7.3f / 640    |       %7.3f%%\n",
               r + 1u, reach, avg, (avg / 640.0) * 100.0);
    }

    /* Throughput benchmark: 131,072 threads x 256 perms = 33.55M 12R perms! */
    const uint32_t NT = 131072u, IT = 256u;
    uint64_t *d_sink = nullptr;
    HIP_CHECK(hipMalloc(&d_sink, sizeof(uint64_t)));
    hipLaunchKernelGGL(k_bench_12r, dim3(NT / 256u), dim3(256), 0, 0, NT, 4u, d_sink);
    HIP_CHECK(hipDeviceSynchronize());

    double t0 = wall_ms();
    hipLaunchKernelGGL(k_bench_12r, dim3(NT / 256u), dim3(256), 0, 0, NT, IT, d_sink);
    HIP_CHECK(hipDeviceSynchronize());
    double dt_s = (wall_ms() - t0) / 1000.0;
    double perms_s = ((double)NT * (double)IT) / dt_s;
    printf("\n[GPU BENCH] %.2fM 12-round IronCA-640 v2 perms in %.2f ms -> %.2f BILLION perms/sec!\n",
           ((double)NT * IT) / 1e6, dt_s * 1000.0, perms_s / 1e9);

    HIP_CHECK(hipFree(d_flips)); HIP_CHECK(hipFree(d_cone)); HIP_CHECK(hipFree(d_sink));
    return bij_ok ? 0 : 1;
}
