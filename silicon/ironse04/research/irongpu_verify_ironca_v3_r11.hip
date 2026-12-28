// ============================================================================
// IronGPU-Verify Round-11 (`irongpu_verify_ironca_v3_r11.hip`)
// AMD Radeon AI PRO R9700 —
//   1. 1.074-BILLION-Point (`dim = 30`, 2^30 = 1,073,741,824 pts/cube!!)
//      Monster Cube Attack on R = 5, 6, 7, 16!
//   2. 1 GiB (`67.11M` blocks = `8.59 BILLION` bits!!) 16R Sponge Battery:
//      Monobit, 4-bit Poker, 8-bit Byte & 16-bit Bigram (65,536 bins!)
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

// --- KERNEL 1: 1.074-BILLION-Point (`dim = 30`) Monster Cube Attack ---
__global__ void kernel_cube_30(int nrounds, uint64_t iv_seed, uint64_t *d_xor_out) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    constexpr uint64_t TOTAL = 1ULL << 30; // 1,073,741,824 points in ONE cube!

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

// --- KERNEL 2: 1 GiB (`67.11M` blocks = `8.59 BILLION` bits!!) 16R Sponge Battery ---
__global__ void kernel_sponge_1gb(
    uint64_t blocks_per_thread, uint64_t *d_ones,
    uint64_t *d_poker16, uint64_t *d_byte256, uint64_t *d_bigram65k
) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    State640 s = {};
    uint64_t st = 0x1024B160000001ULL ^ (tid * 0x9e3779b97f4a7c15ULL);
    s.lo[0] = tid; s.hi[0] = splitmix64(st);
    s.lo[4] = 0x49524F4E43413147ULL; s.hi[4] = 0x494253504F4E4745ULL;

    uint64_t ones = 0;
    uint64_t pok[16] = {0};

    for (uint64_t blk = 0; blk < blocks_per_thread; blk++) {
        ironca_v3_fwd(s, 16);
        uint64_t w[2] = {s.lo[0], s.hi[0]};
        #pragma unroll
        for (int wi = 0; wi < 2; wi++) {
            uint64_t x = w[wi];
            ones += __popcll(x);
            #pragma unroll
            for (int n = 0; n < 16; n++) pok[(x >> (n * 4)) & 0xFULL]++;
            #pragma unroll
            for (int by = 0; by < 8; by++)
                atomicAdd((unsigned long long *)&d_byte256[(x >> (by * 8)) & 0xFFU], 1ULL);
            #pragma unroll
            for (int bg = 0; bg < 4; bg++)
                atomicAdd((unsigned long long *)&d_bigram65k[(x >> (bg * 16)) & 0xFFFFU], 1ULL);
        }
    }
    atomicAdd((unsigned long long *)d_ones, (unsigned long long)ones);
    for (int i = 0; i < 16; i++)
        atomicAdd((unsigned long long *)&d_poker16[i], (unsigned long long)pok[i]);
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
    printf("  IronGPU-Verify Round-11: 1.074-BILLION-pt Cube (dim=30) + 1 GiB (8.59B-bit) 16R Sponge\n");
    printf("========================================================================================\n");

    // --- TEST 1: 1.074-BILLION-Point (`dim = 30`) Monster Cube ---
    uint64_t *d_xor = nullptr;
    (void)hipMalloc(&d_xor, 10 * sizeof(uint64_t));
    uint64_t h_xor[10];
    printf("\n[1] 1.074-BILLION-Point Monster Cube Attack (`dim = 30`, 2^30 = 1,073,741,824 pts/cube):\n");
    int c_rounds[4] = {5, 6, 7, 16};
    for (int ri = 0; ri < 4; ri++) {
        int R = c_rounds[ri];
        (void)hipMemset(d_xor, 0, 10 * sizeof(uint64_t));
        kernel_cube_30<<<8192, 256>>>(R, 0xC0BE3000000001ULL ^ (R * 251), d_xor);
        (void)hipDeviceSynchronize();
        (void)hipMemcpy(h_xor, d_xor, 10 * sizeof(uint64_t), hipMemcpyDeviceToHost);
        int nz = 0;
        for (int i = 0; i < 10; i++) nz += __builtin_popcountll(h_xor[i]);
        const char *v = (nz == 0) ? "EXACT ZERO-SUM (deg < 30)" :
                        ((nz >= 265 && nz <= 375) ? "RANDOM-ORACLE (deg >= 30!)" : "BIASED");
        printf("    R=%2d | dim=30 (1.074B pts) | active_xor_bits = %3d / 640 | %s\n", R, nz, v);
    }
    (void)hipFree(d_xor);

    // --- TEST 2: 1 GiB (`67.11M` blocks = `8.59 BILLION` bits!!) 16R Sponge Battery ---
    uint64_t *d_ones = nullptr, *d_pok = nullptr, *d_by = nullptr, *d_bg = nullptr;
    (void)hipMalloc(&d_ones, sizeof(uint64_t));
    (void)hipMalloc(&d_pok, 16 * sizeof(uint64_t));
    (void)hipMalloc(&d_by, 256 * sizeof(uint64_t));
    (void)hipMalloc(&d_bg, 65536 * sizeof(uint64_t));
    (void)hipMemset(d_ones, 0, sizeof(uint64_t));
    (void)hipMemset(d_pok, 0, 16 * sizeof(uint64_t));
    (void)hipMemset(d_by, 0, 256 * sizeof(uint64_t));
    (void)hipMemset(d_bg, 0, 65536 * sizeof(uint64_t));

    // 1024 * 256 * 256 = 67,108,864 blocks x 16 bytes = 1,073,741,824 bytes (1.00 GiB = 8.59B bits!)
    kernel_sponge_1gb<<<1024, 256>>>(256, d_ones, d_pok, d_by, d_bg);
    (void)hipDeviceSynchronize();
    uint64_t h_ones = 0, h_pok[16], h_by[256];
    uint64_t *h_bg = new uint64_t[65536];
    (void)hipMemcpy(&h_ones, d_ones, sizeof(uint64_t), hipMemcpyDeviceToHost);
    (void)hipMemcpy(h_pok, d_pok, 16 * sizeof(uint64_t), hipMemcpyDeviceToHost);
    (void)hipMemcpy(h_by, d_by, 256 * sizeof(uint64_t), hipMemcpyDeviceToHost);
    (void)hipMemcpy(h_bg, d_bg, 65536 * sizeof(uint64_t), hipMemcpyDeviceToHost);

    const double total_bits = 67108864.0 * 128.0;
    const double z_mono = ((double)h_ones - 0.5 * total_bits) / sqrt(total_bits * 0.25);
    const double exp_pok = (total_bits / 4.0) / 16.0;
    double chi2_pok = 0.0;
    for (int i = 0; i < 16; i++) { double d = (double)h_pok[i] - exp_pok; chi2_pok += d * d / exp_pok; }
    const double exp_by = (total_bits / 8.0) / 256.0;
    double chi2_by = 0.0;
    for (int i = 0; i < 256; i++) { double d = (double)h_by[i] - exp_by; chi2_by += d * d / exp_by; }
    const double exp_bg = (total_bits / 16.0) / 65536.0;
    double chi2_bg = 0.0;
    for (int i = 0; i < 65536; i++) { double d = (double)h_bg[i] - exp_bg; chi2_bg += d * d / exp_bg; }
    const double z_bg = (chi2_bg - 65535.0) / sqrt(2.0 * 65535.0);

    printf("\n[2] 1.00 GiB (`8.590 BILLION` bits = 67.11M 16R sponge blocks) Giga-Keystream Battery:\n");
    printf("    Monobit (8.590B bits):         Z = %+6.3f  (|Z| < 3.5) | %s\n", z_mono, fabs(z_mono) < 3.5 ? "PASS" : "FAIL");
    printf("    4-Bit Poker (2.147B nibs):  chi2 = %6.2f  (df=15, exp 15.0) | %s\n", chi2_pok, chi2_pok < 32.8 ? "PASS" : "FAIL");
    printf("    8-Bit Byte (1.074B bytes):  chi2 = %6.2f  (df=255, exp 255.0) | %s\n", chi2_by, (chi2_by > 190 && chi2_by < 325) ? "PASS" : "FAIL");
    printf("    16-Bit Bigram (536.9M bg):  chi2 = %7.1f (Z = %+5.2f, df=65535) | %s\n", chi2_bg, z_bg, fabs(z_bg) < 3.5 ? "PASS" : "FAIL");

    delete[] h_bg;
    (void)hipFree(d_ones); (void)hipFree(d_pok); (void)hipFree(d_by); (void)hipFree(d_bg);
    printf("\n[DONE] Round-11 GPU 1.074B-pt Cube (dim=30) + 1.00 GiB Sponge complete!\n");
    return 0;
}
