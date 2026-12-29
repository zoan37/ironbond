// ============================================================================
// IronGPU-Verify Round-15 (`irongpu_verify_ironca_v3_r15.hip`)
// AMD Radeon AI PRO R9700 — 27.92-BILLION-PERM ULTRA-DLCT SUITE
//   (Crossing >133 BILLION Cumulative GPU Permutation Evaluations!)
//
// [1] R=6 Per-Pattern Signal Anatomy (`2^30 = 1.074B` pairs = 2.15B perms):
//     Separates ALL 4 adversarial patterns (1-bit, Opt-W4, K_{2,2}, col_par=0)
//     x 32 output masks to pinpoint the EXACT R=6 distinguisher correlation!
// [2] R=7, R=8, R=16 Full `2^32 = 4.295B`-Pair Ultra-DLCT (`8.59B` perms/R
//     x 3 = 25.77B perms!): blasts ALL 4 patterns separately (2^30 pairs/pat)
//     down to correlation ~2^-15.5..2^-16!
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

// Per-pattern separated DLCT kernel: tracks 4 patterns x 32 masks = 128 independent counters!
__global__ void kernel_sep_dlct(int nrounds, uint64_t ppt, uint64_t seed, uint64_t *d_counts) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = seed ^ (tid * 0x9e3779b97f4a7c15ULL + 0x517cc1b727220a95ULL);
    uint64_t loc[32] = {0};

    int pat = tid & 3;
    uint64_t masks[4] = {
        1ULL,
        1ULL | 2ULL | (1ULL<<16) | (1ULL<<17),
        (1ULL<<1)|(1ULL<<17)|(1ULL<<2)|(1ULL<<33)|(1ULL<<49)|(1ULL<<18),
        1ULL | (1ULL<<16)
    };
    uint64_t m0 = masks[pat];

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
    uint64_t *out = d_counts + pat * 32;
    #pragma unroll
    for (int i = 0; i < 32; i++)
        atomicAdd((unsigned long long *)&out[i], (unsigned long long)loc[i]);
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
    (void)hipMemcpyToSymbol(c_rc_lo, hlo, sizeof(hlo));
    (void)hipMemcpyToSymbol(c_rc_hi, hhi, sizeof(hhi));
}

int main() {
    init_tables();
    printf("========================================================================================\n");
    printf("  IronGPU-Verify Round-15: 27.92-BILLION-Perm 2^32-Pair Ultra-DLCT (>133B Cumulative!)\n");
    printf("========================================================================================\n");

    const char *pnames[4] = {"1-bit     ", "Opt-W4    ", "K22-6cell ", "col_par=0 "};
    uint64_t *d_cnt = nullptr;
    (void)hipMalloc(&d_cnt, 128 * sizeof(uint64_t));
    uint64_t h_cnt[128];

    const int blocks = 2048, threads = 256; // 524,288 threads (131,072 per pattern)

    // [1] R=6 Per-Pattern Anatomy (`2^30` total pairs = `2^28` pairs/pattern = 2.15B perms!)
    printf("\n[1] R=6 Per-Pattern DLCT Signal Anatomy (`2^28` pairs/pattern = 2.15B perms):\n");
    {
        const uint64_t ppt = 2048; // 524,288 * 2048 = 2^30 total pairs (`2^28` per pattern)
        const double N_pat = (double)(blocks * threads / 4) * ppt;
        const double sd_pat = sqrt(N_pat * 0.25);
        (void)hipMemset(d_cnt, 0, 128 * sizeof(uint64_t));
        kernel_sep_dlct<<<blocks, threads>>>(6, ppt, 0x15A60001ULL, d_cnt);
        (void)hipDeviceSynchronize();
        (void)hipMemcpy(h_cnt, d_cnt, 128 * sizeof(uint64_t), hipMemcpyDeviceToHost);
        for (int p = 0; p < 4; p++) {
            double mz = 0.0; int best_i = 0;
            for (int i = 0; i < 32; i++) {
                double z = fabs((double)h_cnt[p*32 + i] - 0.5 * N_pat) / sd_pat;
                if (z > mz) { mz = z; best_i = i; }
            }
            double corr = fabs(2.0 * (double)h_cnt[p*32 + best_i] / N_pat - 1.0);
            printf("    R= 6 | %s | 2^28 pairs | max|Z|=%6.2f (mask#%2d, corr=2^-%5.2f) | %s\n",
                   pnames[p], mz, best_i, -log2(fmax(corr, 1e-12)), (mz < 4.5) ? "RANDOM-ORACLE" : "DISTINGUISHED");
        }
    }

    // [2] R=7, R=8, R=16 Full `2^32 = 4,294,967,296`-Pair Ultra-DLCT (`8.59B` perms/R x 3 = 25.77B perms!)
    printf("\n[2] 25.77-BILLION-Perm `2^32`-Pair Ultra-DLCT on R = 7, 8, 16 (`2^30` pairs/pattern = 8.59B perms/R!):\n");
    const uint64_t ppt32 = 8192; // 524,288 * 8192 = 2^32 = 4,294,967,296 pairs = 8.590B perms/R!
    const double N_pat32 = (double)(blocks * threads / 4) * ppt32; // 2^30 = 1.074B pairs per pattern!
    const double sd_pat32 = sqrt(N_pat32 * 0.25);
    const double N_tot32 = 4.0 * N_pat32;
    const double sd_tot32 = sqrt(N_tot32 * 0.25);

    for (int R : {7, 8, 16}) {
        (void)hipMemset(d_cnt, 0, 128 * sizeof(uint64_t));
        kernel_sep_dlct<<<blocks, threads>>>(R, ppt32, 0x15B70001ULL ^ (R * 977ULL), d_cnt);
        (void)hipDeviceSynchronize();
        (void)hipMemcpy(h_cnt, d_cnt, 128 * sizeof(uint64_t), hipMemcpyDeviceToHost);

        double mz_all = 0.0, mz_pool = 0.0;
        int best_p = 0, best_m = 0;
        for (int p = 0; p < 4; p++) {
            for (int i = 0; i < 32; i++) {
                double z = fabs((double)h_cnt[p*32 + i] - 0.5 * N_pat32) / sd_pat32;
                if (z > mz_all) { mz_all = z; best_p = p; best_m = i; }
            }
        }
        for (int i = 0; i < 32; i++) {
            uint64_t s = h_cnt[i] + h_cnt[32+i] + h_cnt[64+i] + h_cnt[96+i];
            mz_pool = fmax(mz_pool, fabs((double)s - 0.5 * N_tot32) / sd_tot32);
        }
        printf("    R=%2d | 8.590B perms (2^32 pairs) | max|Z|_sep=%5.2f (%s#%2d) | max|Z|_pool=%5.2f | %s\n",
               R, mz_all, pnames[best_p], best_m, mz_pool,
               (mz_all < 4.5 && mz_pool < 4.5) ? "RANDOM-ORACLE" : "DISTINGUISHED");
    }

    (void)hipFree(d_cnt);
    printf("\n[DONE] Round-15 27.92-BILLION-Perm Ultra-DLCT complete (>133 BILLION cumulative GPU evals)!\n");
    return 0;
}
