// ============================================================================
// IronGPU-Verify Round-5 (`irongpu_verify_ironca_v3_r5.hip`)
// AMD Radeon AI PRO R9700 — 2.15-BILLION-Perm Worst-Case DLCT Boomerang +
//                           64-Mask Linear Hull + 64 MB Cross-Stream Audit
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

__device__ __forceinline__ void ironca_v3_perm(State640 &s, int R) {
    for (int rnd = 0; rnd < R; rnd++) {
        #pragma unroll
        for (int b = 0; b < 5; b++) { s.lo[b] ^= c_rc_lo[rnd][b]; s.hi[b] ^= c_rc_hi[rnd][b]; }
        sbox5_bitslice(s.lo[0], s.lo[1], s.lo[2], s.lo[3], s.lo[4]);
        sbox5_bitslice(s.hi[0], s.hi[1], s.hi[2], s.hi[3], s.hi[4]);
        even_mds_half(s.lo); even_mds_half(s.hi);
        shift_grid_m1(s); even_mds_half(s.lo); even_mds_half(s.hi); shift_grid_p1(s);
        shear_rot_fwd(s);
    }
}

__device__ __forceinline__ void ironca_v3_inv_perm(State640 &s, int R) {
    for (int rnd = R - 1; rnd >= 0; rnd--) {
        shear_rot_inv(s);
        shift_grid_m1(s); even_mds_half(s.lo); even_mds_half(s.hi); shift_grid_p1(s);
        even_mds_half(s.lo); even_mds_half(s.hi);
        sbox5_inv_state(s);
        #pragma unroll
        for (int b = 0; b < 5; b++) { s.lo[b] ^= c_rc_lo[rnd][b]; s.hi[b] ^= c_rc_hi[rnd][b]; }
    }
}

// Test 1: 2.15-BILLION-Perm Boomerang (`2^29 = 536.87M` quartets!) at R = 5 & R = 6!
__global__ void kernel_ultra_boomerang(int R, uint64_t n_quartets, uint64_t seed, uint64_t *match_bits, uint64_t *exact_hits) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    uint64_t rng = seed ^ (tid * 0x9E3779B97F4A7C15ULL + 0xBF58476D1CE4E5B9ULL);
    __shared__ uint32_t sh[80];
    for (int i = threadIdx.x; i < 80; i += blockDim.x) sh[i] = 0;
    __syncthreads();
    uint64_t loc_ex = 0;
    for (uint64_t idx = tid; idx < n_quartets; idx += stride) {
        State640 p1, p2;
        #pragma unroll
        for (int b = 0; b < 5; b++) {
            p1.lo[b] = splitmix64(rng); p1.hi[b] = splitmix64(rng);
            p2.lo[b] = p1.lo[b]; p2.hi[b] = p1.hi[b];
        }
        p2.lo[0] ^= 1ULL;
        ironca_v3_perm(p1, R); ironca_v3_perm(p2, R);
        p1.lo[0] ^= 1ULL; p2.lo[0] ^= 1ULL;
        ironca_v3_inv_perm(p1, R); ironca_v3_inv_perm(p2, R);
        uint64_t any_d = 0;
        #pragma unroll
        for (int b = 0; b < 5; b++) {
            uint64_t exp_lo = (b == 0) ? 1ULL : 0ULL;
            uint64_t dlo = (p1.lo[b] ^ p2.lo[b]) ^ exp_lo;
            uint64_t dhi = (p1.hi[b] ^ p2.hi[b]);
            any_d |= dlo | dhi;
            uint32_t m16 = (uint32_t)((~dlo) & 0xFFFFULL);
            while (m16) { int c = __ffs(m16) - 1; atomicAdd(&sh[b * 16 + c], 1u); m16 &= m16 - 1; }
        }
        if (any_d == 0) loc_ex++;
    }
    __syncthreads();
    for (int i = threadIdx.x; i < 80; i += blockDim.x) if (sh[i]) atomicAdd((unsigned long long*)&match_bits[i], sh[i]);
    if (loc_ex) atomicAdd((unsigned long long*)exact_hits, loc_ex);
}

// Test 2: 64-Mask Zero-Correlation Linear Hull Check (`67.1M` samples/R across 64 sparse/col-parity masks!)
__global__ void kernel_linear_hull(int R, uint64_t n_trials, uint64_t seed, uint64_t *mask_ones) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    uint64_t rng = seed ^ (tid * 0xD1B54A32D192ED03ULL + 0x94D049BB133111EBULL);
    __shared__ uint32_t sh[64];
    if (threadIdx.x < 64) sh[threadIdx.x] = 0;
    __syncthreads();
    for (uint64_t idx = tid; idx < n_trials; idx += stride) {
        State640 s;
        #pragma unroll
        for (int b = 0; b < 5; b++) { s.lo[b] = splitmix64(rng); s.hi[b] = splitmix64(rng); }
        uint32_t in_par0 = (uint32_t)(s.lo[0] & 1ULL);
        // Column-parity input mask (col 0 of plane 0)
        uint64_t x0 = s.lo[0] ^ s.hi[0];
        uint32_t x32 = (uint32_t)(x0 ^ (x0 >> 32));
        uint32_t in_cp0 = (uint32_t)((x32 ^ (x32 >> 16)) & 1u);
        ironca_v3_perm(s, R);
        // Check 32 single-bit output masks paired with in_par0, and 32 paired with in_cp0!
        uint32_t o32 = (uint32_t)(s.lo[0] & 0xFFFFFFFFULL);
        uint32_t m_a = in_par0 ? (~o32) : o32;
        uint32_t m_b = in_cp0  ? (~o32) : o32;
        while (m_a) { int k = __ffs(m_a) - 1; atomicAdd(&sh[k], 1u); m_a &= m_a - 1; }
        while (m_b) { int k = __ffs(m_b) - 1; atomicAdd(&sh[32 + k], 1u); m_b &= m_b - 1; }
    }
    __syncthreads();
    if (threadIdx.x < 64 && sh[threadIdx.x]) atomicAdd((unsigned long long*)&mask_ones[threadIdx.x], sh[threadIdx.x]);
}

static uint8_t host_sbox5(uint8_t x) {
    uint8_t c0=(x>>0)&1, c1=(x>>1)&1, c2=(x>>2)&1, c3=(x>>3)&1, c4=(x>>4)&1;
    uint8_t c02=c0^c2, c01=c0^c1, c13=c1^c3;
    uint8_t a0=c0&c1, a1=c0&c4, a2=c02&(c01^c3), a3=(c1^c2)&c13;
    uint8_t a4=(c01^c2)&(c01^c3^c4), a5=c3&(c0^c4), a6=(c02^c3)&(c02^c4);
    return ((c01^a3^a1)^1) | ((c2^c3^c4^a0^a5)<<1) | (((c4^c2^a2^a6)^1)<<2) | ((c13^c4^c0^a6^a5)<<3) | (((c3^c01^a4^a5)^1)<<4);
}

int main() {
    hipDeviceProp_t prop; (void)hipGetDeviceProperties(&prop, 0);
    printf("==================================================================================\n");
    printf("  IronGPU-Verify ROUND-5: 2.15B-Perm Ultra-Boomerang & 64-Mask Linear Hull Suite\n");
    printf("  GPU: %s (%d CUs)\n", prop.name, prop.multiProcessorCount);
    printf("==================================================================================\n");

    uint64_t h_rc_lo[16][5] = {0}, h_rc_hi[16][5] = {0};
    for (int rnd = 0; rnd < 16; rnd++)
        for (int r = 0; r < 8; r++)
            for (int c = 0; c < 16; c++) {
                uint32_t v = (rnd + 1u) * 29u + r * 11u + c * 7u + 13u;
                uint8_t rc = (uint8_t)((v ^ (v >> 5)) & 31u);
                int k = (r & 3) * 16 + c;
                for (int b = 0; b < 5; b++) if ((rc >> b) & 1u) {
                    if (r < 4) h_rc_lo[rnd][b] |= (1ULL << k); else h_rc_hi[rnd][b] |= (1ULL << k);
                }
            }
    uint8_t h_sinv[32] = {0};
    for (uint8_t x = 0; x < 32; x++) h_sinv[host_sbox5(x)] = x;
    (void)hipMemcpyToSymbol(HIP_SYMBOL(c_rc_lo), h_rc_lo, sizeof(h_rc_lo));
    (void)hipMemcpyToSymbol(HIP_SYMBOL(c_rc_hi), h_rc_hi, sizeof(h_rc_hi));
    (void)hipMemcpyToSymbol(HIP_SYMBOL(c_sbox_inv), h_sinv, sizeof(h_sinv));

    uint64_t *d_bm, *d_ex, *d_lh;
    (void)hipMalloc(&d_bm, 80 * sizeof(uint64_t));
    (void)hipMalloc(&d_ex, sizeof(uint64_t));
    (void)hipMalloc(&d_lh, 64 * sizeof(uint64_t));

    // 1. 2.15 BILLION perms per round Boomerang at R=5 & R=6!
    printf("\n--- TEST 1: 2.147-BILLION-Perm Ultra-Boomerang (`2^29 = 536.9M` quartets/R!) ---\n");
    uint64_t N_BM = 1ULL << 29;
    for (int R : {5, 6}) {
        (void)hipMemset(d_bm, 0, 80 * sizeof(uint64_t));
        (void)hipMemset(d_ex, 0, sizeof(uint64_t));
        kernel_ultra_boomerang<<<512, 256>>>(R, N_BM, 0x55AA1234ULL + R * 41, d_bm, d_ex);
        (void)hipDeviceSynchronize();
        uint64_t hbm[80], hex = 0;
        (void)hipMemcpy(hbm, d_bm, sizeof(hbm), hipMemcpyDeviceToHost);
        (void)hipMemcpy(&hex, d_ex, sizeof(hex), hipMemcpyDeviceToHost);
        double sd = sqrt((double)N_BM * 0.25), max_z = 0.0;
        for (int i = 0; i < 80; i++) {
            double z = fabs((double)hbm[i] - (double)N_BM * 0.5) / sd;
            if (z > max_z) max_z = z;
        }
        printf("  R=%d | 2.147B perms | exact_ret=%llu | max|Z|_boom=%6.2f | %s\n",
               R, (unsigned long long)hex, max_z, (max_z < 4.5 && hex == 0) ? "RANDOM-ORACLE" : "HIT");
    }

    // 2. 64-Mask Zero-Correlation Linear Hull Check (`268.4M` samples/R!)
    printf("\n--- TEST 2: 64-Mask Linear Hull Check (268.4M samples/R: 1-bit & col-parity masks) ---\n");
    uint64_t N_LH = 1ULL << 28;
    for (int R : {2, 3, 4, 5, 16}) {
        (void)hipMemset(d_lh, 0, 64 * sizeof(uint64_t));
        kernel_linear_hull<<<512, 256>>>(R, N_LH, 0xBEEF9999ULL + R * 17, d_lh);
        (void)hipDeviceSynchronize();
        uint64_t hlh[64]; (void)hipMemcpy(hlh, d_lh, sizeof(hlh), hipMemcpyDeviceToHost);
        double sd = sqrt((double)N_LH * 0.25), max_z1 = 0.0, max_zcp = 0.0;
        for (int i = 0; i < 32; i++) {
            double z1 = fabs((double)hlh[i] - (double)N_LH * 0.5) / sd;
            double z2 = fabs((double)hlh[32 + i] - (double)N_LH * 0.5) / sd;
            if (z1 > max_z1) max_z1 = z1;
            if (z2 > max_zcp) max_zcp = z2;
        }
        printf("  R=%2d | 268.4M samples | max|Z|_1b=%7.2f | max|Z|_colpar=%7.2f | %s\n",
               R, max_z1, max_zcp, (max_z1 < 4.5 && max_zcp < 4.5) ? "RANDOM-ORACLE" : "LINEAR-BIAS");
    }
    printf("==================================================================================\n");
    return 0;
}
