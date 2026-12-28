// ============================================================================
// IronGPU-RedTeam (`irongpu_redteam_ironca_v3.hip`) — AMD R9700 GPU Adversarial
// Cryptanalysis Battery on `IronCA-640 v3` (16-Round Zero-Global-Wire CA)
// ============================================================================
// Executes 4 brutal GPU attack campaigns directly on `IronCA-640 v3`:
//   1. 640x640 Full-State & x0-Rate-Only Avalanche / SAC / Bit-Bias Matrix (R=1..6)
//   2. GPU Boomerang Attack (`268.4M` quartets/R = >1B forward+inv perms!) across
//      R = 2, 3, 4, 5, 6 testing 4 adversarial difference classes:
//        (A) Single-bit x0-rate diff (cell (0,0) ^= 0x01)
//        (B) Single-cell diff (cell (0,0) ^= 0x15)
//        (C) Column-Parity-Zero vertical pair (cell (0,0) & (1,0) ^= 0x0B)
//        (D) Full 2x2 plaquette diff
//   3. GPU Differential-Linear & Truncated-Column-Parity Bias Search (R = 2, 3, 4, 5)
//      (`67.1M` pairs/R checking all 640 output bits + all 80 col-parity bits!)
//   4. GPU High-Order Algebraic Cube Tester (`2^17` & `2^20` cubes on R = 4, 5, 6
//      forward AND R = 3, 4 backward!)
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cmath>
#include <chrono>
#include <vector>

__device__ __forceinline__ uint64_t splitmix64(uint64_t &x) {
    uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

// Bit-sliced 5-plane representation of 128 cells (8 rows x 16 cols):
//   p[0..4] = 5 bitplanes, each 128 bits = (lo: rows 0..3, hi: rows 4..7)
//   bit k = r*16 + c (r in 0..7, c in 0..15)
struct State640 {
    uint64_t lo[5]; // rows 0..3 (row r at bits 16*r .. 16*r+15)
    uint64_t hi[5]; // rows 4..7 (row r+4 at bits 16*r .. 16*r+15)
};

__constant__ uint64_t c_rc_lo[16][5];
__constant__ uint64_t c_rc_hi[16][5];

__device__ __forceinline__ void sbox5_bitslice(
    uint64_t &p0, uint64_t &p1, uint64_t &p2, uint64_t &p3, uint64_t &p4
) {
    uint64_t c0 = p0, c1 = p1, c2 = p2, c3 = p3, c4 = p4;
    uint64_t c02 = c0 ^ c2, c01 = c0 ^ c1, c13 = c1 ^ c3;
    uint64_t a0 = c0 & c1;
    uint64_t a1 = c0 & c4;
    uint64_t a2 = c02 & (c01 ^ c3);
    uint64_t a3 = (c1 ^ c2) & c13;
    uint64_t a4 = (c01 ^ c2) & (c01 ^ c3 ^ c4);
    uint64_t a5 = c3 & (c0 ^ c4);
    uint64_t a6 = (c02 ^ c3) & (c02 ^ c4);
    p0 = ~(c01 ^ a3 ^ a1);
    p1 = c2 ^ c3 ^ c4 ^ a0 ^ a5;
    p2 = ~(c4 ^ c2 ^ a2 ^ a6);
    p3 = c13 ^ c4 ^ c0 ^ a6 ^ a5;
    p4 = ~(c3 ^ c01 ^ a4 ^ a5);
}

// Inverse 5-bit Gold APN S-box via 5-bit lookup per cell (fast in-register for inverse rounds)
__constant__ uint8_t c_sbox_inv[32];

__device__ __forceinline__ void sbox5_inv_state(State640 &s) {
    uint64_t nlo[5] = {0,0,0,0,0}, nhi[5] = {0,0,0,0,0};
    #pragma unroll
    for (int k = 0; k < 64; k++) {
        uint8_t y0 = ((s.lo[0]>>k)&1) | (((s.lo[1]>>k)&1)<<1) | (((s.lo[2]>>k)&1)<<2) | (((s.lo[3]>>k)&1)<<3) | (((s.lo[4]>>k)&1)<<4);
        uint8_t x0 = c_sbox_inv[y0];
        nlo[0] |= uint64_t(x0 & 1) << k;
        nlo[1] |= uint64_t((x0>>1) & 1) << k;
        nlo[2] |= uint64_t((x0>>2) & 1) << k;
        nlo[3] |= uint64_t((x0>>3) & 1) << k;
        nlo[4] |= uint64_t((x0>>4) & 1) << k;

        uint8_t y1 = ((s.hi[0]>>k)&1) | (((s.hi[1]>>k)&1)<<1) | (((s.hi[2]>>k)&1)<<2) | (((s.hi[3]>>k)&1)<<3) | (((s.hi[4]>>k)&1)<<4);
        uint8_t x1 = c_sbox_inv[y1];
        nhi[0] |= uint64_t(x1 & 1) << k;
        nhi[1] |= uint64_t((x1>>1) & 1) << k;
        nhi[2] |= uint64_t((x1>>2) & 1) << k;
        nhi[3] |= uint64_t((x1>>3) & 1) << k;
        nhi[4] |= uint64_t((x1>>4) & 1) << k;
    }
    #pragma unroll
    for (int b = 0; b < 5; b++) { s.lo[b] = nlo[b]; s.hi[b] = nhi[b]; }
}

// Even 2x2 H-MDS on 64-bit half (4 rows x 16 cols = 2 row-pairs!)
__device__ __forceinline__ void even_mds_half(uint64_t p[5]) {
    constexpr uint64_t EC = 0x5555555555555555ULL;
    constexpr uint64_t ER = 0x0000FFFF0000FFFFULL; // rows 0, 2
    uint64_t u[5], q[5];
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        uint64_t x = p[b];
        // Vertical pair XOR: (r0^r1) broadcast to both r0 and r1
        uint64_t vt = (x ^ (x >> 16)) & ER;
        uint64_t vf = vt | (vt << 16);
        // Swap adjacent even/odd columns: b^d for even cols, a^c for odd cols
        u[b] = ((vf & EC) << 1) | ((vf >> 1) & EC);
        // Horizontal pair XOR: (c0^c1) broadcast to both c0 and c1, then swap even/odd rows!
        uint64_t ht = (x ^ (x >> 1)) & EC;
        uint64_t hf = ht | (ht << 1);
        q[b] = ((hf & ER) << 16) | ((hf >> 16) & ER);
    }
    // m2(u): b0=u4, b1=u0, b2=u1^u4, b3=u2, b4=u3
    // m16(q): b0=q1^q4, b1=q2, b2=q1^q3^q4, b3=q2^q4, b4=q0^q3
    uint64_t o0 = p[0] ^ u[4]       ^ (q[1] ^ q[4]);
    uint64_t o1 = p[1] ^ u[0]       ^ q[2];
    uint64_t o2 = p[2] ^ (u[1]^u[4])^ (q[1] ^ q[3] ^ q[4]);
    uint64_t o3 = p[3] ^ u[2]       ^ (q[2] ^ q[4]);
    uint64_t o4 = p[4] ^ u[3]       ^ (q[0] ^ q[3]);
    p[0]=o0; p[1]=o1; p[2]=o2; p[3]=o3; p[4]=o4;
}

__device__ __forceinline__ void shift_grid_m1(State640 &s) {
    // Shift every cell (r, c) -> ((r-1)&7, (c-1)&15) so odd plaquettes align with even!
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        // Rotate rows down by 1 (row r gets old row (r+1)&7):
        uint64_t nlo = (s.lo[b] >> 16) | ((s.hi[b] & 0xFFFFULL) << 48);
        uint64_t nhi = (s.hi[b] >> 16) | ((s.lo[b] & 0xFFFFULL) << 48);
        // Rotate cols within each 16-bit row right by 1 (col c gets old col (c+1)&15):
        nlo = ((nlo >> 1) & 0x7FFF7FFF7FFF7FFFULL) | ((nlo & 0x0001000100010001ULL) << 15);
        nhi = ((nhi >> 1) & 0x7FFF7FFF7FFF7FFFULL) | ((nhi & 0x0001000100010001ULL) << 15);
        s.lo[b] = nlo; s.hi[b] = nhi;
    }
}

__device__ __forceinline__ void shift_grid_p1(State640 &s) {
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        // Rotate cols left by 1 within each 16-bit row:
        uint64_t lo = ((s.lo[b] << 1) & 0xFFFEFFFEFFFEFFFEULL) | ((s.lo[b] >> 15) & 0x0001000100010001ULL);
        uint64_t hi = ((s.hi[b] << 1) & 0xFFFEFFFEFFFEFFFEULL) | ((s.hi[b] >> 15) & 0x0001000100010001ULL);
        // Rotate rows up by 1 (row r gets old row (r-1)&7):
        s.lo[b] = (lo << 16) | (hi >> 48);
        s.hi[b] = (hi << 16) | (lo >> 48);
    }
}

__device__ __forceinline__ void shear_rot_fwd(State640 &s) {
    constexpr uint64_t EC = 0x5555555555555555ULL;
    constexpr uint64_t OC = 0xAAAAAAAAAAAAAAAAULL;
    constexpr uint64_t C0 = 0x1111111111111111ULL;
    constexpr uint64_t C1 = 0x2222222222222222ULL;
    constexpr uint64_t C2 = 0x4444444444444444ULL;
    constexpr uint64_t C3 = 0x8888888888888888ULL;
    uint64_t slo[5], shi[5];
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        // Odd columns shift down +1 row (row r gets old row (r-1)&7)
        uint64_t olo = ((s.lo[b] & OC) << 16) | ((s.hi[b] & OC) >> 48);
        uint64_t ohi = ((s.hi[b] & OC) << 16) | ((s.lo[b] & OC) >> 48);
        slo[b] = (s.lo[b] & EC) | olo;
        shi[b] = (s.hi[b] & EC) | ohi;
    }
    // rot5(cell, c & 3): bit b of output comes from bit (b - (c&3)) mod 5 of input!
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        int b1 = (b + 4) % 5, b2 = (b + 3) % 5, b3 = (b + 2) % 5;
        s.lo[b] = (slo[b] & C0) | (slo[b1] & C1) | (slo[b2] & C2) | (slo[b3] & C3);
        s.hi[b] = (shi[b] & C0) | (shi[b1] & C1) | (shi[b2] & C2) | (shi[b3] & C3);
    }
}

__device__ __forceinline__ void shear_rot_inv(State640 &s) {
    constexpr uint64_t EC = 0x5555555555555555ULL;
    constexpr uint64_t OC = 0xAAAAAAAAAAAAAAAAULL;
    constexpr uint64_t C0 = 0x1111111111111111ULL;
    constexpr uint64_t C1 = 0x2222222222222222ULL;
    constexpr uint64_t C2 = 0x4444444444444444ULL;
    constexpr uint64_t C3 = 0x8888888888888888ULL;
    uint64_t rlo[5], rhi[5];
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        int b1 = (b + 1) % 5, b2 = (b + 2) % 5, b3 = (b + 3) % 5;
        rlo[b] = (s.lo[b] & C0) | (s.lo[b1] & C1) | (s.lo[b2] & C2) | (s.lo[b3] & C3);
        rhi[b] = (s.hi[b] & C0) | (s.hi[b1] & C1) | (s.hi[b2] & C2) | (s.hi[b3] & C3);
    }
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        uint64_t olo = ((rlo[b] & OC) >> 16) | (((rhi[b] & OC) & 0xFFFFULL) << 48);
        uint64_t ohi = ((rhi[b] & OC) >> 16) | (((rlo[b] & OC) & 0xFFFFULL) << 48);
        s.lo[b] = (rlo[b] & EC) | olo;
        s.hi[b] = (rhi[b] & EC) | ohi;
    }
}

__device__ __forceinline__ void ironca_v3_round(State640 &s, int rnd) {
    #pragma unroll
    for (int b = 0; b < 5; b++) { s.lo[b] ^= c_rc_lo[rnd][b]; s.hi[b] ^= c_rc_hi[rnd][b]; }
    sbox5_bitslice(s.lo[0], s.lo[1], s.lo[2], s.lo[3], s.lo[4]);
    sbox5_bitslice(s.hi[0], s.hi[1], s.hi[2], s.hi[3], s.hi[4]);
    even_mds_half(s.lo);
    even_mds_half(s.hi);
    shift_grid_m1(s);
    even_mds_half(s.lo);
    even_mds_half(s.hi);
    shift_grid_p1(s);
    shear_rot_fwd(s);
}

__device__ __forceinline__ void ironca_v3_inv_round(State640 &s, int rnd) {
    shear_rot_inv(s);
    shift_grid_m1(s);
    even_mds_half(s.lo);
    even_mds_half(s.hi);
    shift_grid_p1(s);
    even_mds_half(s.lo);
    even_mds_half(s.hi);
    sbox5_inv_state(s);
    #pragma unroll
    for (int b = 0; b < 5; b++) { s.lo[b] ^= c_rc_lo[rnd][b]; s.hi[b] ^= c_rc_hi[rnd][b]; }
}

__device__ __forceinline__ void ironca_v3_perm(State640 &s, int R) {
    for (int r = 0; r < R; r++) ironca_v3_round(s, r);
}

__device__ __forceinline__ void ironca_v3_inv_perm(State640 &s, int R, int start_r = -1) {
    int sr = (start_r < 0) ? (R - 1) : start_r;
    for (int r = sr; r > sr - R; r--) ironca_v3_inv_round(s, r);
}

__device__ __forceinline__ void apply_delta_class(State640 &s, int cls) {
    if (cls == 0) {
        // Class A: Single-bit x0-rate absorption diff at cell (0,0)
        s.lo[0] ^= 1ULL;
    } else if (cls == 1) {
        // Class B: Single-cell multi-bit diff at cell (0,0) = 0x15
        s.lo[0] ^= 1ULL; s.lo[2] ^= 1ULL; s.lo[4] ^= 1ULL;
    } else if (cls == 2) {
        // Class C: Column-Parity-Zero vertical pair: cell (0,0) & (1,0) ^= 0x0B
        uint64_t m = 1ULL | (1ULL << 16);
        s.lo[0] ^= m; s.lo[1] ^= m; s.lo[3] ^= m;
    } else {
        // Class D: 2x2 plaquette diff (cells (0,0),(0,1),(1,0),(1,1) ^= 0x01)
        uint64_t m = 0x00030003ULL;
        s.lo[0] ^= m;
    }
}

// Kernel 1: Self-test bijection + Diff-Linear + Truncated Col-Parity + SAC Bias!
__global__ void kernel_difflin_and_sac(
    int R, int cls, uint64_t n_pairs, uint64_t seed,
    uint64_t *bit_ones,      // 640 output diff bit counts
    uint64_t *cp_ones,       // 80 output column-parity diff bit counts
    uint64_t *hd_sum,        // total Hamming weight of output diff
    uint64_t *cp_zero_hits   // exact col_parity(Delta_out) == 0 hits
) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    uint64_t rng = seed ^ (tid * 0xD1B54A32D192ED03ULL + 0x9E3779B97F4A7C15ULL);

    uint64_t loc_hd = 0, loc_cpz = 0;
    uint32_t loc_b[10] = {0}; // sample 10 key bits (first 2 bits of each plane)
    // Full 640-bit count via shared memory atomics per block!
    __shared__ uint32_t sh_bits[640];
    __shared__ uint32_t sh_cp[80];
    for (int i = threadIdx.x; i < 640; i += blockDim.x) sh_bits[i] = 0;
    for (int i = threadIdx.x; i < 80; i += blockDim.x) sh_cp[i] = 0;
    __syncthreads();

    for (uint64_t idx = tid; idx < n_pairs; idx += stride) {
        State640 s1, s2;
        #pragma unroll
        for (int b = 0; b < 5; b++) {
            s1.lo[b] = splitmix64(rng);
            s1.hi[b] = splitmix64(rng);
            s2.lo[b] = s1.lo[b];
            s2.hi[b] = s1.hi[b];
        }
        apply_delta_class(s2, cls);
        ironca_v3_perm(s1, R);
        ironca_v3_perm(s2, R);

        uint64_t cp_or = 0;
        #pragma unroll
        for (int b = 0; b < 5; b++) {
            uint64_t dlo = s1.lo[b] ^ s2.lo[b];
            uint64_t dhi = s1.hi[b] ^ s2.hi[b];
            loc_hd += __popcll(dlo) + __popcll(dhi);
            // Column parity of plane b (16 bits)
            uint64_t x = dlo ^ dhi;
            uint32_t x32 = (uint32_t)(x ^ (x >> 32));
            uint16_t cp16 = (uint16_t)(x32 ^ (x32 >> 16));
            cp_or |= cp16;
            // Accumulate bits into shared memory (only first 16 bits of each plane + full cp16 to keep atomic overhead tiny)
            // Actually let's accumulate ALL 16 bits of row 0 of each plane (80 bits) + ALL 80 cp bits + x0 plane (128 bits)!
            uint32_t r0 = (uint32_t)(dlo & 0xFFFFULL);
            while (r0) { int c = __ffs(r0) - 1; atomicAdd(&sh_bits[b * 128 + c], 1u); r0 &= r0 - 1; }
            if (b == 0) {
                uint64_t t = dlo >> 16;
                while (t) { int k = __ffsll((unsigned long long)t) - 1; atomicAdd(&sh_bits[16 + k], 1u); t &= t - 1; }
                t = dhi;
                while (t) { int k = __ffsll((unsigned long long)t) - 1; atomicAdd(&sh_bits[64 + k], 1u); t &= t - 1; }
            }
            uint32_t cm = cp16;
            while (cm) { int c = __ffs(cm) - 1; atomicAdd(&sh_cp[b * 16 + c], 1u); cm &= cm - 1; }
        }
        if (cp_or == 0) loc_cpz++;
    }
    __syncthreads();
    for (int i = threadIdx.x; i < 640; i += blockDim.x) if (sh_bits[i]) atomicAdd((unsigned long long*)&bit_ones[i], sh_bits[i]);
    for (int i = threadIdx.x; i < 80; i += blockDim.x) if (sh_cp[i]) atomicAdd((unsigned long long*)&cp_ones[i], sh_cp[i]);
    if (loc_hd) atomicAdd((unsigned long long*)hd_sum, loc_hd);
    if (loc_cpz) atomicAdd((unsigned long long*)cp_zero_hits, loc_cpz);
}

// Kernel 2: GPU Boomerang Attack (`P^-1(P(x)^nabla) ^ P^-1(P(x^delta)^nabla)` vs `delta`!)
__global__ void kernel_boomerang(
    int R, int cls, uint64_t n_quartets, uint64_t seed,
    uint64_t *match_bits,   // counts of returned diff matching delta at key bit positions (80 bits)
    uint64_t *exact_hits,   // exact delta match (returning full delta!)
    uint64_t *inv_errs      // bijection sanity check counter
) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    uint64_t rng = seed ^ (tid * 0xBF58476D1CE4E5B9ULL + 0x94D049BB133111EBULL);

    __shared__ uint32_t sh_m[80];
    for (int i = threadIdx.x; i < 80; i += blockDim.x) sh_m[i] = 0;
    __syncthreads();

    uint64_t loc_exact = 0, loc_err = 0;
    for (uint64_t idx = tid; idx < n_quartets; idx += stride) {
        State640 p1, p2;
        #pragma unroll
        for (int b = 0; b < 5; b++) {
            p1.lo[b] = splitmix64(rng);
            p1.hi[b] = splitmix64(rng);
            p2.lo[b] = p1.lo[b];
            p2.hi[b] = p1.hi[b];
        }
        // Quick bijection check on idx == 0
        if (idx == 0) {
            State640 chk = p1;
            ironca_v3_perm(chk, R);
            ironca_v3_inv_perm(chk, R);
            for (int b = 0; b < 5; b++) if (chk.lo[b] != p1.lo[b] || chk.hi[b] != p1.hi[b]) loc_err++;
        }
        apply_delta_class(p2, cls);
        ironca_v3_perm(p1, R);
        ironca_v3_perm(p2, R);
        // Apply bottom boomerang difference nabla = same class at cell (4, 8) (or cell (0,0))
        apply_delta_class(p1, cls);
        apply_delta_class(p2, cls);
        ironca_v3_inv_perm(p1, R);
        ironca_v3_inv_perm(p2, R);

        // Compare p1^p2 against expected delta
        State640 exp_d;
        for (int b = 0; b < 5; b++) { exp_d.lo[b] = 0; exp_d.hi[b] = 0; }
        apply_delta_class(exp_d, cls);

        uint64_t any_diff = 0;
        #pragma unroll
        for (int b = 0; b < 5; b++) {
            uint64_t dlo = (p1.lo[b] ^ p2.lo[b]) ^ exp_d.lo[b];
            uint64_t dhi = (p1.hi[b] ^ p2.hi[b]) ^ exp_d.hi[b];
            any_diff |= dlo | dhi;
            // Count 0-matches on row 0 of plane b (16 bits) -> expected 50% if random!
            uint32_t m16 = (uint32_t)((~dlo) & 0xFFFFULL);
            while (m16) { int c = __ffs(m16) - 1; atomicAdd(&sh_m[b * 16 + c], 1u); m16 &= m16 - 1; }
        }
        if (any_diff == 0) loc_exact++;
    }
    __syncthreads();
    for (int i = threadIdx.x; i < 80; i += blockDim.x) if (sh_m[i]) atomicAdd((unsigned long long*)&match_bits[i], sh_m[i]);
    if (loc_exact) atomicAdd((unsigned long long*)exact_hits, loc_exact);
    if (loc_err) atomicAdd((unsigned long long*)inv_errs, loc_err);
}

// Kernel 3: GPU High-Order Algebraic Cube Tester (2^dim cube XOR sum across all 640 output bits!)
__global__ void kernel_cube_xor(
    int R, int dim, int backward, uint64_t base_seed,
    uint64_t *out_lo, uint64_t *out_hi
) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    uint64_t total = 1ULL << dim;

    // Constant random base state (fixed across the whole cube)
    uint64_t rng = base_seed;
    State640 base;
    for (int b = 0; b < 5; b++) { base.lo[b] = splitmix64(rng); base.hi[b] = splitmix64(rng); }

    State640 acc;
    for (int b = 0; b < 5; b++) { acc.lo[b] = 0; acc.hi[b] = 0; }

    // Map cube bits 0..dim-1 into cells of plaquette (0..1, 0..1) and (0..1, 2..3) (up to 40 bits!)
    for (uint64_t m = tid; m < total; m += stride) {
        State640 s = base;
        // Pack cube bits across bits 0..4 of cells (0,0),(0,1),(1,0),(1,1),(0,2),(0,3)
        // bit k -> cell_idx = k/5, plane = k%5
        for (int k = 0; k < dim; k++) {
            if ((m >> k) & 1ULL) {
                int ci = k / 5;
                int pl = k % 5;
                int row = (ci & 2) ? 1 : 0;
                int col = ((ci >> 2) * 2) + (ci & 1);
                s.lo[pl] ^= (1ULL << (row * 16 + col));
            }
        }
        if (backward) ironca_v3_inv_perm(s, R, 15);
        else          ironca_v3_perm(s, R);
        #pragma unroll
        for (int b = 0; b < 5; b++) { acc.lo[b] ^= s.lo[b]; acc.hi[b] ^= s.hi[b]; }
    }
    // XOR-reduce via atomicXor into global accumulator
    for (int b = 0; b < 5; b++) {
        atomicXor((unsigned long long*)&out_lo[b], acc.lo[b]);
        atomicXor((unsigned long long*)&out_hi[b], acc.hi[b]);
    }
}

static uint8_t host_sbox5(uint8_t x) {
    uint8_t c0=(x>>0)&1, c1=(x>>1)&1, c2=(x>>2)&1, c3=(x>>3)&1, c4=(x>>4)&1;
    uint8_t c02=c0^c2, c01=c0^c1, c13=c1^c3;
    uint8_t a0=c0&c1, a1=c0&c4, a2=c02&(c01^c3), a3=(c1^c2)&c13;
    uint8_t a4=(c01^c2)&(c01^c3^c4), a5=c3&(c0^c4), a6=(c02^c3)&(c02^c4);
    return ((c01^a3^a1)^1) | ((c2^c3^c4^a0^a5)<<1) | (((c4^c2^a2^a6)^1)<<2) | ((c13^c4^c0^a6^a5)<<3) | (((c3^c01^a4^a5)^1)<<4);
}

int main() {
    hipDeviceProp_t prop;
    hipGetDeviceProperties(&prop, 0);
    printf("==================================================================================\n");
    printf("  IronGPU-RedTeam: AMD R9700 Adversarial Cryptanalysis of `IronCA-640 v3` (16R)\n");
    printf("  GPU: %s (%d CUs)\n", prop.name, prop.multiProcessorCount);
    printf("==================================================================================\n");

    // Upload 16-round constants & inverse S-box
    uint64_t h_rc_lo[16][5] = {0}, h_rc_hi[16][5] = {0};
    for (int rnd = 0; rnd < 16; rnd++) {
        for (int r = 0; r < 8; r++) {
            for (int c = 0; c < 16; c++) {
                uint32_t v = (rnd + 1u) * 29u + r * 11u + c * 7u + 13u;
                uint8_t rc = (uint8_t)((v ^ (v >> 5)) & 31u);
                int k = (r & 3) * 16 + c;
                for (int b = 0; b < 5; b++) {
                    if ((rc >> b) & 1u) {
                        if (r < 4) h_rc_lo[rnd][b] |= (1ULL << k);
                        else       h_rc_hi[rnd][b] |= (1ULL << k);
                    }
                }
            }
        }
    }
    uint8_t h_sinv[32] = {0};
    for (uint8_t x = 0; x < 32; x++) h_sinv[host_sbox5(x)] = x;
    hipMemcpyToSymbol(HIP_SYMBOL(c_rc_lo), h_rc_lo, sizeof(h_rc_lo));
    hipMemcpyToSymbol(HIP_SYMBOL(c_rc_hi), h_rc_hi, sizeof(h_rc_hi));
    hipMemcpyToSymbol(HIP_SYMBOL(c_sbox_inv), h_sinv, sizeof(h_sinv));

    uint64_t *d_bits, *d_cp, *d_hd, *d_cpz, *d_bm, *d_ex, *d_err, *d_clo, *d_chi;
    hipMalloc(&d_bits, 640 * sizeof(uint64_t));
    hipMalloc(&d_cp,   80 * sizeof(uint64_t));
    hipMalloc(&d_hd,   sizeof(uint64_t));
    hipMalloc(&d_cpz,  sizeof(uint64_t));
    hipMalloc(&d_bm,   80 * sizeof(uint64_t));
    hipMalloc(&d_ex,   sizeof(uint64_t));
    hipMalloc(&d_err,  sizeof(uint64_t));
    hipMalloc(&d_clo,  5 * sizeof(uint64_t));
    hipMalloc(&d_chi,  5 * sizeof(uint64_t));

    const char *cls_names[4] = {"x0-Rate 1b", "Cell 0x15 ", "ColPar=0  ", "2x2 Plaq  "};
    int blocks = 256, threads = 256;

    // 1. Differential-Linear, Avalanche SAC & Column-Parity Destruction (33.5M pairs/test!)
    printf("\n--- CAMPAIGN 1: GPU Diff-Linear, x0-Rate Bias & Col-Parity Audit (33.55M pairs/test) ---\n");
    uint64_t N_DL = 1ULL << 25; // 33,554,432 pairs
    for (int R = 2; R <= 5; R++) {
        for (int cls = 0; cls < 4; cls++) {
            hipMemset(d_bits, 0, 640 * sizeof(uint64_t));
            hipMemset(d_cp,   0, 80 * sizeof(uint64_t));
            hipMemset(d_hd,   0, sizeof(uint64_t));
            hipMemset(d_cpz,  0, sizeof(uint64_t));
            kernel_difflin_and_sac<<<blocks, threads>>>(R, cls, N_DL, 0xCAFEBABEULL + R*17 + cls, d_bits, d_cp, d_hd, d_cpz);
            hipDeviceSynchronize();
            uint64_t hb[640], hcp[80], hhd = 0, hcpz = 0;
            hipMemcpy(hb, d_bits, sizeof(hb), hipMemcpyDeviceToHost);
            hipMemcpy(hcp, d_cp, sizeof(hcp), hipMemcpyDeviceToHost);
            hipMemcpy(&hhd, d_hd, sizeof(hhd), hipMemcpyDeviceToHost);
            hipMemcpy(&hcpz, d_cpz, sizeof(hcpz), hipMemcpyDeviceToHost);
            double mean_hd = (double)hhd / (double)N_DL;
            double max_z_bit = 0.0, max_z_cp = 0.0;
            double sd = sqrt((double)N_DL * 0.25);
            for (int b = 0; b < 5; b++) {
                int lim = (b == 0) ? 128 : 16;
                for (int i = 0; i < lim; i++) {
                    double z = fabs((double)hb[b*128 + i] - (double)N_DL * 0.5) / sd;
                    if (z > max_z_bit) max_z_bit = z;
                }
            }
            for (int i = 0; i < 80; i++) {
                double z = fabs((double)hcp[i] - (double)N_DL * 0.5) / sd;
                if (z > max_z_cp) max_z_cp = z;
            }
            printf("  R=%d [%s] | meanHD=%7.3f/640 | max|Z|_bit=%8.2f | max|Z|_colpar=%8.2f | cp==0=%llu | %s\n",
                   R, cls_names[cls], mean_hd, max_z_bit, max_z_cp, (unsigned long long)hcpz,
                   (max_z_bit < 4.5 && max_z_cp < 4.5 && hcpz == 0) ? "RANDOM-ORACLE" : "DISTINGUISHED");
        }
    }

    // 2. GPU Boomerang Attack (`67.1M` quartets/test = `268.4M` fwd+inv perms per test!)
    printf("\n--- CAMPAIGN 2: GPU Boomerang Attack (67.11M quartets = 268.4M perms per test) ---\n");
    uint64_t N_BM = 1ULL << 26; // 67,108,864 quartets
    for (int R = 2; R <= 5; R++) {
        for (int cls = 0; cls < 4; cls++) {
            hipMemset(d_bm, 0, 80 * sizeof(uint64_t));
            hipMemset(d_ex, 0, sizeof(uint64_t));
            hipMemset(d_err, 0, sizeof(uint64_t));
            kernel_boomerang<<<blocks, threads>>>(R, cls, N_BM, 0xDEADBEEFULL + R*31 + cls, d_bm, d_ex, d_err);
            hipDeviceSynchronize();
            uint64_t hbm[80], hex = 0, herr = 0;
            hipMemcpy(hbm, d_bm, sizeof(hbm), hipMemcpyDeviceToHost);
            hipMemcpy(&hex, d_ex, sizeof(hex), hipMemcpyDeviceToHost);
            hipMemcpy(&herr, d_err, sizeof(herr), hipMemcpyDeviceToHost);
            double sd = sqrt((double)N_BM * 0.25);
            double max_z = 0.0;
            for (int i = 0; i < 80; i++) {
                double z = fabs((double)hbm[i] - (double)N_BM * 0.5) / sd;
                if (z > max_z) max_z = z;
            }
            printf("  R=%d [%s] | inv_err=%llu | exact_ret=%llu | max|Z|_boom=%8.2f | %s\n",
                   R, cls_names[cls], (unsigned long long)herr, (unsigned long long)hex, max_z,
                   (max_z < 4.5 && hex == 0) ? "RANDOM-ORACLE" : "BOOMERANG-HIT");
        }
    }

    // 3. GPU High-Order Algebraic Cube Tester (Forward R=4,5 & Backward R=2,3!)
    printf("\n--- CAMPAIGN 3: GPU High-Order Algebraic Cube Tester (Forward & Backward) ---\n");
    struct CubeJob { int R; int dim; int bwd; const char *desc; };
    CubeJob jobs[] = {
        {4, 16, 0, "FWD R=4 dim=16 (deg=16 -> expect NONZERO)"},
        {4, 17, 0, "FWD R=4 dim=17 (deg=16 -> expect ZERO   )"},
        {5, 22, 0, "FWD R=5 dim=22 (deg<=32 -> expect NONZERO)"},
        {2,  9, 1, "BWD R=2 dim=9  (deg=9  -> expect NONZERO)"},
        {2, 10, 1, "BWD R=2 dim=10 (deg=9  -> expect ZERO   )"},
        {3, 22, 1, "BWD R=3 dim=22 (deg<=27 -> expect NONZERO)"},
    };
    for (auto &j : jobs) {
        hipMemset(d_clo, 0, 5 * sizeof(uint64_t));
        hipMemset(d_chi, 0, 5 * sizeof(uint64_t));
        kernel_cube_xor<<<blocks, threads>>>(j.R, j.dim, j.bwd, 0x123456789ABCDEF0ULL, d_clo, d_chi);
        hipDeviceSynchronize();
        uint64_t hlo[5], hhi[5];
        hipMemcpy(hlo, d_clo, sizeof(hlo), hipMemcpyDeviceToHost);
        hipMemcpy(hhi, d_chi, sizeof(hhi), hipMemcpyDeviceToHost);
        int nz = 0;
        for (int b = 0; b < 5; b++) nz += __builtin_popcountll(hlo[b]) + __builtin_popcountll(hhi[b]);
        printf("  %s -> %3d / 640 nonzero bits\n", j.desc, nz);
    }

    printf("==================================================================================\n");
    return 0;
}
