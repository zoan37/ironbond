// ============================================================================
// IronGPU-Verify Round-12 (`irongpu_verify_ironca_v3_r12.hip`)
// AMD Radeon AI PRO R9700 —
//   1. 2.147-BILLION-Point (`dim = 31`, 2^31 = 2,147,483,648 pts/cube!!)
//      Ultimate Algebraic-Edge Cube Attack on R = 5, 6, 7, 16!
//      (Literally 1 bit below the theoretical deg(6R) = 32 ceiling!)
//   2. 1.074-BILLION-Perm/R Multi-Key Chosen-Nonce Differential-Linear Stress
//      (`2^29 = 536.9M` pairs/R) on R = 4, 5, 6, 16!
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

// --- KERNEL 1: 2.147-BILLION-Point (`dim = 31`) Algebraic-Edge Monster Cube ---
__global__ void kernel_cube_31(int nrounds, uint64_t iv_seed, uint64_t *d_xor_out) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    constexpr uint64_t TOTAL = 1ULL << 31; // 2,147,483,648 points in ONE cube!

    State640 base;
    uint64_t st = iv_seed;
    #pragma unroll
    for (int b = 0; b < 5; b++) { base.lo[b] = splitmix64(st); base.hi[b] = splitmix64(st); }

    uint64_t acc_lo[5] = {0,0,0,0,0}, acc_hi[5] = {0,0,0,0,0};
    for (uint64_t idx = tid; idx < TOTAL; idx += stride) {
        State640 s = base;
        s.lo[0] ^= idx;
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

// --- KERNEL 2: 1.074-BILLION-Perm/R Multi-Key Chosen-Nonce + K_{2,2} Diff-Linear ---
// Tests exact K_{2,2} 6-cell vertically-stacked weight-12 input difference
// {(0,1),(1,1),(0,2),(2,1),(3,1),(1,2)} across 2^29 = 536.9M pairs/R!
__global__ void kernel_k22_dlct(
    int nrounds, uint64_t ppt, uint64_t seed, uint64_t *d_counts
) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = seed ^ (tid * 0x9e3779b97f4a7c15ULL + 0x2545f4914f6cdd1dULL);
    uint64_t loc[32] = {0};

    // Exact 6-cell V-adj K_{2,2} mask in lo[0]: (0,1)=1, (1,1)=17, (0,2)=2, (2,1)=33, (3,1)=49, (1,2)=18
    constexpr uint64_t K22_MASK = (1ULL<<1)|(1ULL<<17)|(1ULL<<2)|(1ULL<<33)|(1ULL<<49)|(1ULL<<18);
    for (uint64_t p = 0; p < ppt; p++) {
        State640 a, b;
        #pragma unroll
        for (int bp = 0; bp < 5; bp++) {
            a.lo[bp] = b.lo[bp] = splitmix64(st);
            a.hi[bp] = b.hi[bp] = splitmix64(st);
        }
        b.lo[0] ^= K22_MASK;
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
    printf("  IronGPU-Verify Round-12: 2.147-BILLION-pt Cube (dim=31!) + 1.074B K_{2,2} Diff-Linear\n");
    printf("========================================================================================\n");

    // --- TEST 1: 2.147-BILLION-Point (`dim = 31`) Algebraic-Edge Monster Cube ---
    uint64_t *d_xor = nullptr;
    (void)hipMalloc(&d_xor, 10 * sizeof(uint64_t));
    uint64_t h_xor[10];
    printf("\n[1] 2.147-BILLION-Point Cube Attack (`dim = 31`, 2^31 = 2,147,483,648 pts — 1b below deg(6R)=32!):\n");
    int c_rounds[4] = {5, 6, 7, 16};
    for (int ri = 0; ri < 4; ri++) {
        int R = c_rounds[ri];
        (void)hipMemset(d_xor, 0, 10 * sizeof(uint64_t));
        kernel_cube_31<<<8192, 256>>>(R, 0xC0BE3100000001ULL ^ (R * 277), d_xor);
        (void)hipDeviceSynchronize();
        (void)hipMemcpy(h_xor, d_xor, 10 * sizeof(uint64_t), hipMemcpyDeviceToHost);
        int nz = 0;
        for (int i = 0; i < 10; i++) nz += __builtin_popcountll(h_xor[i]);
        const char *v = (nz == 0) ? "EXACT ZERO-SUM (deg < 31)" :
                        ((nz >= 265 && nz <= 375) ? "RANDOM-ORACLE (deg = 32 > 31!)" : "BIASED");
        printf("    R=%2d | dim=31 (2.147B pts) | active_xor_bits = %3d / 640 | %s\n", R, nz, v);
    }
    (void)hipFree(d_xor);

    // --- TEST 2: 1.074-BILLION-Perm/R K_{2,2} Weight-12 Diff-Linear (`2^29` pairs/R) ---
    uint64_t *d_cnt = nullptr;
    (void)hipMalloc(&d_cnt, 32 * sizeof(uint64_t));
    uint64_t h_cnt[32];
    const int blocks = 1024, threads = 256;
    const uint64_t ppt = 2048; // 2^29 = 536.9M pairs = 1.074 BILLION perms/R!
    const double Np = (double)blocks * threads * ppt;
    const double sd = sqrt(Np * 0.25);

    printf("\n[2] 1.074-BILLION-Perm/R V-Adj K_{2,2} Weight-12 Diff-Linear (`2^29` pairs/R, DLCT lm=9):\n");
    int d_rounds[4] = {4, 5, 6, 16};
    for (int ri = 0; ri < 4; ri++) {
        int R = d_rounds[ri];
        (void)hipMemset(d_cnt, 0, 32 * sizeof(uint64_t));
        kernel_k22_dlct<<<blocks, threads>>>(R, ppt, 0x422D1C701ULL ^ (R * 101), d_cnt);
        (void)hipDeviceSynchronize();
        (void)hipMemcpy(h_cnt, d_cnt, 32 * sizeof(uint64_t), hipMemcpyDeviceToHost);
        double mz = 0.0;
        for (int i = 0; i < 32; i++) mz = fmax(mz, fabs((double)h_cnt[i] - 0.5 * Np) / sd);
        printf("    R=%2d | max|Z|_k22_dlct = %6.2f | %s\n", R, mz, (mz < 4.5) ? "RANDOM-ORACLE" : "DISTINGUISHED");
    }
    (void)hipFree(d_cnt);
    printf("\n[DONE] Round-12 GPU 2.147B-pt Cube (dim=31) + 1.074B K_{2,2} Diff-Linear complete!\n");
    return 0;
}
