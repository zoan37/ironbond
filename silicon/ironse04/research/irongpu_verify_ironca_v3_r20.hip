// ============================================================================
// IronGPU-Verify Round-20 (`irongpu_verify_ironca_v3_r20.hip`)
// AMD Radeon AI PRO R9700 — 27.92-BILLION-PERM DOUBLE-MIXED SUITE
//   (Crossing >306 BILLION Cumulative Configured AMD R9700 GPU Evaluations)
//
// Uses double-mixed per-thread initialization `init_thread_rng(seed, tid)`
// across all kernels (does not prove disjointness; fixes R14/R15 Weyl-stride
// overlap).
//
// [1] 10.74-BILLION-Perm Backward Inverse (`P^-1`) DLCT Audit
//     (`2^30` pairs = 2.147B perms/R across discrete set R in {3, 4, 5, 6, 16};
//     exploits `S5^-1` deg=3 / AI=3 / DLCT=4 to map the backward DLCT wall)
// [2] 8.59-BILLION-Perm 8th-Order (`dim = 8`, 256-pt cube)
//     Higher-Order Differential Wall (`2^23 = 8.39M` random 256-pt cubes =
//     2.147B perms/R across discrete set R in {4, 5, 6, 16})
// [3] 8.59-BILLION-Perm Full-16R Synthetic Capacity-Tag Separation Audit
//     (`2^31` pairs = 4.295B perms x 2 synthetic HD=2 top-capacity diffs;
//     checks 128-bit rate output equality collisions & 32-bit rate bias)
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cmath>
#include <cstdlib>

#define HIP_CHECK(call) do { \
    hipError_t _e = (call); \
    if (_e != hipSuccess) { \
        fprintf(stderr, "HIP error %s at %s:%d: %s\n", #call, __FILE__, __LINE__, hipGetErrorString(_e)); \
        exit(1); \
    } \
} while (0)

__device__ __forceinline__ uint64_t splitmix64(uint64_t &x) {
    uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

__device__ __forceinline__ uint64_t init_thread_rng(uint64_t seed, uint64_t tid) {
    uint64_t tmp = seed ^ (tid * 0xbf58476d1ce4e5b9ULL + 0x94d049bb133111ebULL);
    uint64_t s1 = splitmix64(tmp);
    return splitmix64(s1);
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

// --- [1] Double-Mixed Backward Inverse (`P^-1`) DLCT Audit ---
__global__ void kernel_bwd_dlct(int nrounds, uint64_t ppt, uint64_t seed, uint64_t *d_counts) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = init_thread_rng(seed, tid);
    uint64_t loc[32] = {0};
    constexpr uint64_t COLPAR0 = 1ULL | (1ULL << 16);

    for (uint64_t p = 0; p < ppt; p++) {
        State640 a, b;
        #pragma unroll
        for (int bp = 0; bp < 5; bp++) {
            a.lo[bp] = b.lo[bp] = splitmix64(st);
            a.hi[bp] = b.hi[bp] = splitmix64(st);
        }
        b.lo[0] ^= COLPAR0;
        ironca_v3_inv(a, nrounds);
        ironca_v3_inv(b, nrounds);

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

// --- [2] Double-Mixed 8th-Order (`dim = 8`, 256-pt cube) Higher-Order Differential Wall ---
__global__ void kernel_8th_order_hod(int nrounds, uint64_t cpt, uint64_t seed, uint64_t *d_counts) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = init_thread_rng(seed, tid);
    uint64_t loc[32] = {0};

    for (uint64_t c = 0; c < cpt; c++) {
        State640 base;
        #pragma unroll
        for (int bp = 0; bp < 5; bp++) {
            base.lo[bp] = splitmix64(st);
            base.hi[bp] = splitmix64(st);
        }
        uint64_t sum_lo = 0, sum_hi = 0;
        // 8-bit cube across ALL 4 cells of Even plaquette (0,0) (2 bits/cell -> hits exact deg 8!)
        for (int m = 0; m < 256; m++) {
            State640 s = base;
            uint64_t m0 = ((uint64_t)(m & 1)) | ((uint64_t)((m >> 2) & 1) << 1)
                        | ((uint64_t)((m >> 4) & 1) << 16) | ((uint64_t)((m >> 6) & 1) << 17);
            uint64_t m1 = ((uint64_t)((m >> 1) & 1)) | ((uint64_t)((m >> 3) & 1) << 1)
                        | ((uint64_t)((m >> 5) & 1) << 16) | ((uint64_t)((m >> 7) & 1) << 17);
            s.lo[0] ^= m0; s.lo[1] ^= m1;
            ironca_v3_fwd(s, nrounds);
            sum_lo ^= s.lo[0];
            sum_hi ^= s.hi[0];
        }
        #pragma unroll
        for (int k = 0; k < 16; k++) {
            loc[k]      += (sum_lo >> (k * 4)) & 1ULL;
            loc[16 + k] += (sum_hi >> (k * 4)) & 1ULL;
        }
    }
    #pragma unroll
    for (int i = 0; i < 32; i++)
        atomicAdd((unsigned long long *)&d_counts[i], (unsigned long long)loc[i]);
}

// --- [3] Double-Mixed Full 16R Synthetic Capacity-Tag Separation (`4.295B` perms x 2 = 8.59B) ---
__global__ void kernel_tree_domain_sep(uint64_t ppt, uint64_t seed, uint64_t tag_diff, uint64_t *d_counts, uint64_t *d_coll) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = init_thread_rng(seed, tid);
    uint64_t loc[32] = {0}, coll = 0;

    for (uint64_t p = 0; p < ppt; p++) {
        State640 a, b;
        #pragma unroll
        for (int bp = 0; bp < 5; bp++) {
            a.lo[bp] = b.lo[bp] = splitmix64(st);
            a.hi[bp] = b.hi[bp] = splitmix64(st);
        }
        b.hi[4] ^= tag_diff; // Synthetic HD=2 top-capacity bit difference (raw permutation test)
        ironca_v3_fwd(a, 16);
        ironca_v3_fwd(b, 16);

        uint64_t d_lo = a.lo[0] ^ b.lo[0], d_hi = a.hi[0] ^ b.hi[0];
        if (d_lo == 0ULL && d_hi == 0ULL) coll++;
        #pragma unroll
        for (int k = 0; k < 16; k++) {
            loc[k]      += (d_lo >> (k * 4)) & 1ULL;
            loc[16 + k] += (d_hi >> (k * 4)) & 1ULL;
        }
    }
    #pragma unroll
    for (int i = 0; i < 32; i++)
        atomicAdd((unsigned long long *)&d_counts[i], (unsigned long long)loc[i]);
    if (coll) atomicAdd((unsigned long long *)d_coll, (unsigned long long)coll);
}

static void init_tables() {
    uint64_t hlo[16][5] = {}, hhi[16][5] = {};
    for (int rnd = 0; rnd < 16; rnd++)
        for (int r = 0; r < 8; r++)
            for (int c = 0; c < 16; c++) {
                int v = (rnd + 1) * 29 + r * 11 + c * 7 + 13;
                int rc = (v ^ (v >> 5)) & 31;
                for (int b = 0; b < 5; b++) if ((rc >> b) & 1) {
                    if (r < 4) hlo[rnd][b] |= 1ULL << (r * 16 + c);
                    else       hhi[rnd][b] |= 1ULL << ((r - 4) * 16 + c);
                }
            }
    uint8_t inv[32] = {22,15,6,18,30,21,27,17,31,25,5,13,9,20,23,8,14,7,29,11,1,0,10,24,28,19,3,16,12,2,26,4};
    HIP_CHECK(hipMemcpyToSymbol(c_rc_lo, hlo, sizeof(hlo)));
    HIP_CHECK(hipMemcpyToSymbol(c_rc_hi, hhi, sizeof(hhi)));
    HIP_CHECK(hipMemcpyToSymbol(c_sbox_inv, inv, sizeof(inv)));
}

int main() {
    init_tables();
    printf("========================================================================================\n");
    printf("  IronGPU-Verify Round-20: 27.92B-Perm Double-Mixed Suite (>306B Cumulative Configured)\n");
    printf("========================================================================================\n");

    uint64_t *d_cnt = nullptr, *d_coll = nullptr;
    HIP_CHECK(hipMalloc(&d_cnt, 32 * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_coll, sizeof(uint64_t)));
    uint64_t h_cnt[32] = {0}, h_coll = 0;
    const int blocks = 2048, threads = 256; // 524,288 threads

    // [1] 10.74B-Perm Backward Inverse (`P^-1`) DLCT (`2^30` pairs = 2.147B perms/R x 5)
    printf("\n[1] 10.74-BILLION-Perm Double-Mixed Backward Inverse (`P^-1`) DLCT (R in {3,4,5,6,16}):\n");
    {
        const uint64_t ppt = 2048; // 2^30 pairs = 2.147B perms/R!
        const double Np = (double)blocks * threads * ppt;
        const double sd = sqrt(Np * 0.25);
        for (int R : {3, 4, 5, 6, 16}) {
            HIP_CHECK(hipMemset(d_cnt, 0, 32 * sizeof(uint64_t)));
            kernel_bwd_dlct<<<blocks, threads>>>(R, ppt, 0x20010001ULL ^ (R * 1039ULL), d_cnt);
            HIP_CHECK(hipGetLastError());
            HIP_CHECK(hipDeviceSynchronize());
            HIP_CHECK(hipMemcpy(h_cnt, d_cnt, 32 * sizeof(uint64_t), hipMemcpyDeviceToHost));
            double mz = 0.0;
            for (int k = 0; k < 32; k++) mz = fmax(mz, fabs((double)h_cnt[k] - 0.5 * Np) / sd);
            printf("    R=%2d BWD | 2.147B inv-perms | max|Z|_bwd_dlct=%6.2f | %s\n",
                   R, mz, (mz < 4.5) ? "NO-DEVIATION" : "DISTINGUISHED");
        }
    }

    // [2] 8.59B-Perm 8th-Order (`dim = 8`, 256-pt cube) HOD Wall (`2^23 = 8.39M` cubes = 2.15B perms/R x 4)
    printf("\n[2] 8.59-BILLION-Perm Double-Mixed 8th-Order (`dim = 8`, 256-pt) HOD Wall (R in {4,5,6,16}):\n");
    {
        const uint64_t cpt = 16; // 524,288 * 16 = 2^23 = 8,388,608 random 256-pt cubes = 2.147B perms/R!
        const double Nc = (double)blocks * threads * cpt;
        const double sd = sqrt(Nc * 0.25);
        for (int R : {4, 5, 6, 16}) {
            HIP_CHECK(hipMemset(d_cnt, 0, 32 * sizeof(uint64_t)));
            kernel_8th_order_hod<<<blocks, threads>>>(R, cpt, 0x20020001ULL ^ (R * 821ULL), d_cnt);
            HIP_CHECK(hipGetLastError());
            HIP_CHECK(hipDeviceSynchronize());
            HIP_CHECK(hipMemcpy(h_cnt, d_cnt, 32 * sizeof(uint64_t), hipMemcpyDeviceToHost));
            double mz = 0.0;
            for (int k = 0; k < 32; k++) mz = fmax(mz, fabs((double)h_cnt[k] - 0.5 * Nc) / sd);
            printf("    R=%2d | 8.39M 8th-order cubes (2.147B perms) | max|Z|_hod8=%6.2f | %s\n",
                   R, mz, (mz < 4.5) ? "NO-DEVIATION" : "DISTINGUISHED");
        }
    }

    // [3] 8.59B-Perm Full 16R Synthetic Capacity-Tag Separation (`2^31` pairs = 4.295B perms x 2; 128b rate coll)
    printf("\n[3] 8.59-BILLION-Perm Double-Mixed Full-16R Synthetic Capacity-Tag Sep (128b rate coll):\n");
    {
        const uint64_t ppt = 4096; // 2^31 pairs = 4.295B perms each!
        const double Np = (double)blocks * threads * ppt;
        const double sd = sqrt(Np * 0.25);
        uint64_t diffs[2] = {3ULL << 62, 5ULL << 60}; // Synthetic HD=2 top-capacity tag pairs
        const char *lbls[2] = {"SynthTag0 (HD=2)", "SynthTag1 (HD=2)"};
        for (int t = 0; t < 2; t++) {
            HIP_CHECK(hipMemset(d_cnt, 0, 32 * sizeof(uint64_t)));
            HIP_CHECK(hipMemset(d_coll, 0, sizeof(uint64_t)));
            kernel_tree_domain_sep<<<blocks, threads>>>(ppt, 0x20030001ULL ^ (t * 997ULL), diffs[t], d_cnt, d_coll);
            HIP_CHECK(hipGetLastError());
            HIP_CHECK(hipDeviceSynchronize());
            HIP_CHECK(hipMemcpy(h_cnt, d_cnt, 32 * sizeof(uint64_t), hipMemcpyDeviceToHost));
            HIP_CHECK(hipMemcpy(&h_coll, d_coll, sizeof(uint64_t), hipMemcpyDeviceToHost));
            double mz = 0.0;
            for (int k = 0; k < 32; k++) mz = fmax(mz, fabs((double)h_cnt[k] - 0.5 * Np) / sd);
            printf("    R=16 | %s | 4.295B perms | coll=%llu | max|Z|=%5.2f | %s\n",
                   lbls[t], (unsigned long long)h_coll, mz, (h_coll == 0 && mz < 4.5) ? "NO-DEVIATION" : "DISTINGUISHED");
        }
    }

    HIP_CHECK(hipFree(d_cnt)); HIP_CHECK(hipFree(d_coll));
    printf("\n[DONE] Round-20 27.92-BILLION-Perm Double-Mixed Suite complete (>306B Cumulative Configured).\n");
    return 0;
}
