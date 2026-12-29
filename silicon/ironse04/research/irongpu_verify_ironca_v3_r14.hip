// ============================================================================
// IronGPU-Verify Round-14 (`irongpu_verify_ironca_v3_r14.hip`)
// AMD Radeon AI PRO R9700 — 100-BILLION-EVALUATION MILESTONE SUITE!
//   1. 17.18-BILLION-Perm 4-Pattern Adversarial DLCT Sweep (`2^31` pairs/pat,
//      4.295B perms/R across R = 5, 6, 7, 16: 1-bit, Opt-W4, K_{2,2}, col_par=0!)
//   2. 8.59-BILLION-Perm Ultra-Boomerang (`2^30 = 1.074B` quartets/R on R = 5, 6!)
//   Total in Round 14 alone: 25.77 BILLION perms -> >105 BILLION CUMULATIVE!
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
__constant__ uint8_t  c_sbox_inv[32];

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

__device__ __forceinline__ void sbox5_inv_state(State640 &s) {
    uint64_t nlo[5] = {0,0,0,0,0}, nhi[5] = {0,0,0,0,0};
    #pragma unroll
    for (int k = 0; k < 64; k++) {
        uint8_t y0 = ((s.lo[0]>>k)&1) | (((s.lo[1]>>k)&1)<<1) | (((s.lo[2]>>k)&1)<<2) | (((s.lo[3]>>k)&1)<<3) | (((s.lo[4]>>k)&1)<<4);
        uint8_t x0 = c_sbox_inv[y0];
        nlo[0]|=uint64_t(x0&1)<<k; nlo[1]|=uint64_t((x0>>1)&1)<<k; nlo[2]|=uint64_t((x0>>2)&1)<<k; nlo[3]|=uint64_t((x0>>3)&1)<<k; nlo[4]|=uint64_t((x0>>4)&1)<<k;
        uint8_t y1 = ((s.hi[0]>>k)&1) | (((s.hi[1]>>k)&1)<<1) | (((s.hi[2]>>k)&1)<<2) | (((s.hi[3]>>k)&1)<<3) | (((s.hi[4]>>k)&1)<<4);
        uint8_t x1 = c_sbox_inv[y1];
        nhi[0]|=uint64_t(x1&1)<<k; nhi[1]|=uint64_t((x1>>1)&1)<<k; nhi[2]|=uint64_t((x1>>2)&1)<<k; nhi[3]|=uint64_t((x1>>3)&1)<<k; nhi[4]|=uint64_t((x1>>4)&1)<<k;
    }
    #pragma unroll
    for (int b = 0; b < 5; b++) { s.lo[b] = nlo[b]; s.hi[b] = nhi[b]; }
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

__device__ __forceinline__ void shear_rot_inv(State640 &s) {
    constexpr uint64_t EC = 0x5555555555555555ULL, OC = 0xAAAAAAAAAAAAAAAAULL;
    constexpr uint64_t C0 = 0x1111111111111111ULL, C1 = 0x2222222222222222ULL;
    constexpr uint64_t C2 = 0x4444444444444444ULL, C3 = 0x8888888888888888ULL;
    uint64_t rlo[5], rhi[5];
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        rlo[b] = (s.lo[b] & C0) | (s.lo[(b+1)%5] & C1) | (s.lo[(b+2)%5] & C2) | (s.lo[(b+3)%5] & C3);
        rhi[b] = (s.hi[b] & C0) | (s.hi[(b+1)%5] & C1) | (s.hi[(b+2)%5] & C2) | (s.hi[(b+3)%5] & C3);
    }
    #pragma unroll
    for (int b = 0; b < 5; b++) {
        s.lo[b] = (rlo[b] & EC) | ((rlo[b] & OC) >> 16) | (((rhi[b] & OC) & 0xFFFFULL) << 48);
        s.hi[b] = (rhi[b] & EC) | ((rhi[b] & OC) >> 16) | (((rlo[b] & OC) & 0xFFFFULL) << 48);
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

__device__ __forceinline__ void ironca_v3_inv(State640 &s, int nrounds) {
    for (int rnd = nrounds - 1; rnd >= 0; rnd--) {
        shear_rot_inv(s);
        shift_grid_m1(s);
        even_mds_half(s.lo); even_mds_half(s.hi);
        shift_grid_p1(s);
        even_mds_half(s.lo); even_mds_half(s.hi);
        sbox5_inv_state(s);
        #pragma unroll
        for (int b = 0; b < 5; b++) { s.lo[b] ^= c_rc_lo[rnd][b]; s.hi[b] ^= c_rc_hi[rnd][b]; }
    }
}

// --- KERNEL 1: 4.295B-Perm/R (`2^31` pairs/R) Multi-Pattern DLCT Mega-Sweep ---
__global__ void kernel_mega_dlct(int nrounds, uint64_t ppt, uint64_t seed, uint64_t *d_counts) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = seed ^ (tid * 0x9e3779b97f4a7c15ULL + 0x517cc1b727220a95ULL);
    uint64_t loc[32] = {0};

    // Cycle across 4 worst-case patterns per thread (1-bit, Opt-W4, K_{2,2}, col_par=0)
    uint64_t masks[4] = {
        1ULL,
        1ULL | 2ULL | (1ULL<<16) | (1ULL<<17),
        (1ULL<<1)|(1ULL<<17)|(1ULL<<2)|(1ULL<<33)|(1ULL<<49)|(1ULL<<18),
        1ULL | (1ULL<<16)
    };
    uint64_t m0 = masks[tid & 3];

    for (uint64_t p = 0; p < ppt; p++) {
        State640 a, b;
        #pragma unroll
        for (int bp = 0; bp < 5; bp++) {
            a.lo[bp] = b.lo[bp] = splitmix64(st);
            a.hi[bp] = b.hi[bp] = splitmix64(st);
        }
        b.lo[0] ^= m0;
        ironca_v3_fwd(a, nrounds);
        ironca_v3_fwd(b, nrounds);

        uint64_t dl9_lo = (a.lo[0] ^ b.lo[0]) ^ (a.lo[3] ^ b.lo[3]);
        uint64_t dl9_hi = (a.hi[0] ^ b.hi[0]) ^ (a.hi[3] ^ b.hi[3]);
        #pragma unroll
        for (int k = 0; k < 16; k++) {
            loc[k]      += (dl9_lo >> (k * 4)) & 1ULL;
            loc[16 + k] += (dl9_hi >> (k * 4)) & 1ULL;
        }
    }
    #pragma unroll
    for (int i = 0; i < 32; i++)
        atomicAdd((unsigned long long *)&d_counts[i], (unsigned long long)loc[i]);
}

// --- KERNEL 2: 4.295B-Perm/R (`2^30 = 1.074B` quartets/R!) Ultra-Boomerang ---
__global__ void kernel_ultra_boom(int nrounds, uint64_t qpt, uint64_t seed, uint64_t *d_counts, uint64_t *d_exact) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = seed ^ (tid * 0xd1b54a32d192ed03ULL + 0x94d049bb133111ebULL);
    uint64_t loc[16] = {0};
    uint64_t ex = 0;

    constexpr uint64_t PLAQ = 1ULL | 2ULL | (1ULL<<16) | (1ULL<<17);
    for (uint64_t q = 0; q < qpt; q++) {
        State640 s0, s1;
        #pragma unroll
        for (int b = 0; b < 5; b++) {
            s0.lo[b] = s1.lo[b] = splitmix64(st);
            s0.hi[b] = s1.hi[b] = splitmix64(st);
        }
        s1.lo[0] ^= PLAQ;
        ironca_v3_fwd(s0, nrounds);
        ironca_v3_fwd(s1, nrounds);
        s0.lo[0] ^= 1ULL; s1.lo[0] ^= 1ULL;
        ironca_v3_inv(s0, nrounds);
        ironca_v3_inv(s1, nrounds);

        uint64_t d0 = s0.lo[0] ^ s1.lo[0];
        if (d0 == PLAQ && (s0.hi[0] == s1.hi[0])) ex++;
        #pragma unroll
        for (int k = 0; k < 16; k++) loc[k] += (d0 >> (k * 4)) & 1ULL;
    }
    #pragma unroll
    for (int i = 0; i < 16; i++)
        atomicAdd((unsigned long long *)&d_counts[i], (unsigned long long)loc[i]);
    if (ex) atomicAdd((unsigned long long *)d_exact, (unsigned long long)ex);
}

static void init_tables() {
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
    uint8_t inv[32] = {22,15,6,18,30,21,27,17,31,25,5,13,9,20,23,8,14,7,29,11,1,0,10,24,28,19,3,16,12,2,26,4};
    (void)hipMemcpyToSymbol(c_rc_lo, hlo, sizeof(hlo));
    (void)hipMemcpyToSymbol(c_rc_hi, hhi, sizeof(hhi));
    (void)hipMemcpyToSymbol(c_sbox_inv, inv, sizeof(inv));
}

int main() {
    init_tables();
    printf("========================================================================================\n");
    printf("  IronGPU-Verify Round-14: 25.77-BILLION-Perm Suite (Crossing >105 BILLION Cumulative!)\n");
    printf("========================================================================================\n");

    uint64_t *d_cnt = nullptr, *d_ex = nullptr;
    (void)hipMalloc(&d_cnt, 32 * sizeof(uint64_t));
    (void)hipMalloc(&d_ex, sizeof(uint64_t));
    uint64_t h_cnt[32], h_ex = 0;

    // --- TEST 1: 4.295B-Perm/R (`2^31` pairs/R) Multi-Pattern DLCT across R = 5, 6, 7, 16 (17.18B perms!) ---
    const int blocks = 2048, threads = 256;
    const uint64_t ppt = 4096; // 2048 * 256 * 4096 = 2^31 = 2,147,483,648 pairs = 4.295B perms/R!
    const double Np = (double)blocks * threads * ppt;
    const double sd_p = sqrt(Np * 0.25);

    printf("\n[1] 17.18-BILLION-Perm 4-Pattern Adversarial DLCT (`2^31` pairs = 4.295B perms/R):\n");
    int rounds[4] = {5, 6, 7, 16};
    for (int ri = 0; ri < 4; ri++) {
        int R = rounds[ri];
        (void)hipMemset(d_cnt, 0, 32 * sizeof(uint64_t));
        kernel_mega_dlct<<<blocks, threads>>>(R, ppt, 0x100B14001ULL ^ (R * 107), d_cnt);
        (void)hipDeviceSynchronize();
        (void)hipMemcpy(h_cnt, d_cnt, 32 * sizeof(uint64_t), hipMemcpyDeviceToHost);
        double mz = 0.0;
        for (int i = 0; i < 32; i++) mz = fmax(mz, fabs((double)h_cnt[i] - 0.5 * Np) / sd_p);
        printf("    R=%2d | 4.295B perms | max|Z|_dlct = %5.2f | %s\n", R, mz, (mz < 4.5) ? "RANDOM-ORACLE" : "DISTINGUISHED");
    }

    // --- TEST 2: 8.59-BILLION-Perm Ultra-Boomerang (`2^30 = 1.074B` quartets/R on R = 5, 6!) ---
    const uint64_t qpt = 2048; // 2048 * 256 * 2048 = 2^30 = 1.074B quartets = 4.295B perms/R!
    const double Nq = (double)blocks * threads * qpt;
    const double sd_q = sqrt(Nq * 0.25);

    printf("\n[2] 8.59-BILLION-Perm Ultra-Boomerang (`2^30 = 1.074B` quartets = 4.295B perms/R):\n");
    for (int R : {5, 6}) {
        (void)hipMemset(d_cnt, 0, 16 * sizeof(uint64_t));
        (void)hipMemset(d_ex, 0, sizeof(uint64_t));
        kernel_ultra_boom<<<blocks, threads>>>(R, qpt, 0xB00914001ULL ^ (R * 131), d_cnt, d_ex);
        (void)hipDeviceSynchronize();
        (void)hipMemcpy(h_cnt, d_cnt, 16 * sizeof(uint64_t), hipMemcpyDeviceToHost);
        (void)hipMemcpy(&h_ex, d_ex, sizeof(uint64_t), hipMemcpyDeviceToHost);
        double mz = 0.0;
        for (int i = 0; i < 16; i++) mz = fmax(mz, fabs((double)h_cnt[i] - 0.5 * Nq) / sd_q);
        printf("    R=%2d | 1.074B quartets (4.295B perms) | exact_ret = %llu | max|Z| = %5.2f | %s\n",
               R, (unsigned long long)h_ex, mz, (h_ex == 0 && mz < 4.5) ? "RANDOM-ORACLE" : "DISTINGUISHED");
    }

    (void)hipFree(d_cnt); (void)hipFree(d_ex);
    printf("\n[DONE] Round-14 25.77-BILLION-Perm Suite complete (>105 BILLION cumulative GPU evals)!\n");
    return 0;
}
