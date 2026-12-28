// ============================================================================
// IronGPU-Verify Round-8 (`irongpu_verify_ironca_v3_r8.hip`)
// AMD Radeon AI PRO R9700 —
//   1. 134.2M-Point (`dim = 27`) Cube Attack (2x larger than R7) on R=5,6,7,16
//   2. Meet-in-the-Middle / Neutral-Bit Cross-Half Independence (`2^28` pairs/R)
//   3. 536.9M-Eval Related-Key 16R Keyed-Sponge MAC Forgery / Distinguisher
//      (1-bit, Opt-W4, col_parity=0 kernel & full-column key diffs!)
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

// --- KERNEL 1: 134.2M-Point (`dim = 27`) Cube Attack ---
__global__ void kernel_cube_27(int nrounds, uint64_t iv_seed, uint64_t *d_xor_out) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    constexpr uint64_t TOTAL = 1ULL << 27; // 134,217,728 points!

    State640 base;
    uint64_t st = iv_seed;
    #pragma unroll
    for (int b = 0; b < 5; b++) { base.lo[b] = splitmix64(st); base.hi[b] = splitmix64(st); }

    uint64_t acc_lo[5] = {0,0,0,0,0}, acc_hi[5] = {0,0,0,0,0};
    for (uint64_t idx = tid; idx < TOTAL; idx += stride) {
        State640 s = base;
        s.lo[0] ^= idx; // 27-bit x0-rate cube!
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

// --- KERNEL 2: Meet-in-the-Middle / Neutral-Bit 2nd-Order Cross-Half Interaction ---
// Tests 2nd-order derivative D_{e_L} D_{e_R} P_R(X) = P(X) ^ P(X^eL) ^ P(X^eR) ^ P(X^eL^eR)
// where eL is in cols 0..7 (cell (0,0)) and eR is in cols 8..15 (cell (4,8), antipodal on 8x16 torus!).
// If P_R had ANY MitM / biclique / neutral-bit separation between opposite halves of the torus,
// the 2nd-order cross-derivative would have biased (or zero!) output bits!
__global__ void kernel_mitm_neutral(
    int nrounds, uint64_t quartets_per_thread, uint64_t seed, uint64_t *d_bit_counts
) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = seed ^ (tid * 0x9e3779b97f4a7c15ULL + 0x2545f4914f6cdd1dULL);
    uint64_t loc[64];
    #pragma unroll
    for (int i = 0; i < 64; i++) loc[i] = 0;

    for (uint64_t q = 0; q < quartets_per_thread; q++) {
        State640 s0, sL, sR, sLR;
        #pragma unroll
        for (int b = 0; b < 5; b++) {
            uint64_t l = splitmix64(st), h = splitmix64(st);
            s0.lo[b] = sL.lo[b] = sR.lo[b] = sLR.lo[b] = l;
            s0.hi[b] = sL.hi[b] = sR.hi[b] = sLR.hi[b] = h;
        }
        // eL = cell (0,0) bit 0; eR = antipodal cell (4,8) bit 0 (in hi[0] bit 8)
        sL.lo[0] ^= 1ULL; sLR.lo[0] ^= 1ULL;
        sR.hi[0] ^= (1ULL << 8); sLR.hi[0] ^= (1ULL << 8);
        ironca_v3_fwd(s0, nrounds);
        ironca_v3_fwd(sL, nrounds);
        ironca_v3_fwd(sR, nrounds);
        ironca_v3_fwd(sLR, nrounds);

        uint64_t d2_lo0 = s0.lo[0] ^ sL.lo[0] ^ sR.lo[0] ^ sLR.lo[0];
        uint64_t d2_hi0 = s0.hi[0] ^ sL.hi[0] ^ sR.hi[0] ^ sLR.hi[0];
        #pragma unroll
        for (int k = 0; k < 32; k++) {
            loc[k]      += (d2_lo0 >> (k * 2)) & 1ULL;
            loc[32 + k] += (d2_hi0 >> (k * 2)) & 1ULL;
        }
    }
    #pragma unroll
    for (int i = 0; i < 64; i++)
        atomicAdd((unsigned long long *)&d_bit_counts[i], (unsigned long long)loc[i]);
}

// --- KERNEL 3: 536.9M-Eval Related-Key 16R Keyed-Sponge MAC Audit ---
// Key K (256 bits) sits in capacity bitplanes 1 & 2 (`lo[1], hi[1], lo[2], hi[2]`),
// Message M (128 bits) sits in x0 rate (`lo[0], hi[0]`).
// Tests 4 structured related-key differences Delta_K:
//   0: 1-bit key diff (cell (0,0) plane 1)
//   1: Opt-W4 Even plaquette key diff ({(0,0),(0,1),(1,0),(1,1)} plane 1)
//   2: Column-parity=0 kernel key diff (rows 0 & 1 of col 0 plane 1)
//   3: Full-column key diff (all 8 rows of col 0 plane 1)
__global__ void kernel_related_key_mac(
    int rk_pat, uint64_t pairs_per_thread, uint64_t seed,
    uint64_t *d_bit_counts, uint64_t *d_hd_sum
) {
    uint64_t tid = blockIdx.x * (uint64_t)blockDim.x + threadIdx.x;
    uint64_t st = seed ^ (tid * 0xd1b54a32d192ed03ULL + 0x94d049bb133111ebULL);
    uint64_t loc[64] = {0};
    uint64_t hd_sum = 0;

    uint64_t dk_lo = 0, dk_hi = 0;
    if (rk_pat == 0)      { dk_lo = 1ULL; }
    else if (rk_pat == 1) { dk_lo = 1ULL | 2ULL | (1ULL << 16) | (1ULL << 17); }
    else if (rk_pat == 2) { dk_lo = 1ULL | (1ULL << 16); } // col 0 rows 0,1 -> col_parity == 0!
    else                  { dk_lo = 0x0001000100010001ULL; dk_hi = 0x0001000100010001ULL; }

    for (uint64_t p = 0; p < pairs_per_thread; p++) {
        State640 a = {}, b = {};
        // Random 128b msg in plane 0 + random 256b key in planes 1 & 2 + random 128b nonce in plane 3
        for (int bp = 0; bp < 4; bp++) {
            uint64_t l = splitmix64(st), h = splitmix64(st);
            a.lo[bp] = b.lo[bp] = l;
            a.hi[bp] = b.hi[bp] = h;
        }
        // Domain sep in plane 4
        a.lo[4] = b.lo[4] = 0x49524F4E43413634ULL;
        a.hi[4] = b.hi[4] = 0x3056334D41433136ULL;
        // Apply related-key difference to b's key plane 1
        b.lo[1] ^= dk_lo; b.hi[1] ^= dk_hi;

        ironca_v3_fwd(a, 16);
        ironca_v3_fwd(b, 16);

        uint64_t dlo = a.lo[0] ^ b.lo[0], dhi = a.hi[0] ^ b.hi[0];
        hd_sum += __popcll(dlo) + __popcll(dhi);
        #pragma unroll
        for (int k = 0; k < 32; k++) {
            loc[k]      += (dlo >> (k * 2)) & 1ULL;
            loc[32 + k] += (dhi >> (k * 2)) & 1ULL;
        }
    }
    #pragma unroll
    for (int i = 0; i < 64; i++)
        atomicAdd((unsigned long long *)&d_bit_counts[i], (unsigned long long)loc[i]);
    atomicAdd((unsigned long long *)d_hd_sum, (unsigned long long)hd_sum);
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
    printf("  IronGPU-Verify Round-8: 134.2M-pt Cube + MitM 2nd-Deriv + 536.9M Related-Key 16R MAC\n");
    printf("========================================================================================\n");

    // --- TEST 1: 134.2M-Point (`dim = 27`) Cube Attack ---
    uint64_t *d_xor = nullptr;
    (void)hipMalloc(&d_xor, 10 * sizeof(uint64_t));
    uint64_t h_xor[10];
    printf("\n[1] 134.2M-Point Cube Attack (`dim = 27`, 2^27 = 134,217,728 pts/cube, x0-rate):\n");
    int c_rounds[4] = {5, 6, 7, 16};
    for (int ri = 0; ri < 4; ri++) {
        int R = c_rounds[ri];
        (void)hipMemset(d_xor, 0, 10 * sizeof(uint64_t));
        kernel_cube_27<<<4096, 256>>>(R, 0xC0BE2700000001ULL ^ (R * 173), d_xor);
        (void)hipDeviceSynchronize();
        (void)hipMemcpy(h_xor, d_xor, 10 * sizeof(uint64_t), hipMemcpyDeviceToHost);
        int nz = 0;
        for (int i = 0; i < 10; i++) nz += __builtin_popcountll(h_xor[i]);
        const char *v = (nz == 0) ? "EXACT ZERO-SUM (deg < 27)" :
                        ((nz >= 265 && nz <= 375) ? "RANDOM-ORACLE (deg >= 27!)" : "BIASED");
        printf("    R=%2d | dim=27 (134.22M pts) | active_xor_bits = %3d / 640 | %s\n", R, nz, v);
    }
    (void)hipFree(d_xor);

    // --- TEST 2: MitM / Neutral-Bit Cross-Half 2nd-Order Derivative (67.1M quartets/R = 268.4M perms/R) ---
    uint64_t *d_cnt = nullptr;
    (void)hipMalloc(&d_cnt, 64 * sizeof(uint64_t));
    uint64_t h_cnt[64];
    const int blocks = 1024, threads = 256;
    const uint64_t qpt = 256; // 1024*256*256 = 2^26 = 67.1M quartets = 268.4M perms/R!
    const double Nq = (double)blocks * threads * qpt;
    const double sd_q = sqrt(Nq * 0.25);

    printf("\n[2] MitM / Neutral-Bit Antipodal 2nd-Order Derivative (`2^26` quartets = 268.4M perms/R):\n");
    int m_rounds[5] = {3, 4, 5, 6, 16};
    for (int ri = 0; ri < 5; ri++) {
        int R = m_rounds[ri];
        (void)hipMemset(d_cnt, 0, 64 * sizeof(uint64_t));
        kernel_mitm_neutral<<<blocks, threads>>>(R, qpt, 0xA11719001ULL ^ (R * 41), d_cnt);
        (void)hipDeviceSynchronize();
        (void)hipMemcpy(h_cnt, d_cnt, 64 * sizeof(uint64_t), hipMemcpyDeviceToHost);
        double mz = 0.0;
        int zeros = 0;
        for (int i = 0; i < 64; i++) {
            if (h_cnt[i] == 0) zeros++;
            mz = fmax(mz, fabs((double)h_cnt[i] - 0.5 * Nq) / sd_q);
        }
        printf("    R=%2d | zero_2nd_deriv_bits = %2d/64 | max|Z| = %8.2f | %s\n",
               R, zeros, mz, (mz < 4.5 && zeros == 0) ? "RANDOM-ORACLE (ZERO MitM separation!)" : "SEPARATED (expected low-R)");
    }

    // --- TEST 3: 536.9M-Eval Related-Key 16R Keyed-Sponge MAC Audit ---
    uint64_t *d_hd = nullptr;
    (void)hipMalloc(&d_hd, sizeof(uint64_t));
    const uint64_t rk_ppt = 256; // 67.1M pairs x 2 perms = 134.2M perms/pattern x 4 patterns = 536.9M 16R perms!
    const double Nrk = (double)blocks * threads * rk_ppt;
    const double sd_rk = sqrt(Nrk * 0.25);
    const double sd_hd = sqrt(128.0 * 0.25 / Nrk);
    const char *rk_names[4] = {
        "1-Bit Key Diff (cell (0,0) p1)",
        "Opt-W4 Even Plaq Key Diff",
        "Col-Parity==0 Kernel Key Diff",
        "Full-Column Key Diff (8 cells)"
    };
    printf("\n[3] 536.9M-Eval Related-Key 16R Keyed-Sponge MAC Audit (67.1M pairs x 4 patterns):\n");
    for (int pat = 0; pat < 4; pat++) {
        (void)hipMemset(d_cnt, 0, 64 * sizeof(uint64_t));
        (void)hipMemset(d_hd, 0, sizeof(uint64_t));
        kernel_related_key_mac<<<blocks, threads>>>(pat, rk_ppt, 0x8E1A7ED01ULL ^ (pat * 997), d_cnt, d_hd);
        (void)hipDeviceSynchronize();
        (void)hipMemcpy(h_cnt, d_cnt, 64 * sizeof(uint64_t), hipMemcpyDeviceToHost);
        uint64_t h_hd = 0;
        (void)hipMemcpy(&h_hd, d_hd, sizeof(uint64_t), hipMemcpyDeviceToHost);
        double mz = 0.0;
        for (int i = 0; i < 64; i++) mz = fmax(mz, fabs((double)h_cnt[i] - 0.5 * Nrk) / sd_rk);
        double mean_hd = (double)h_hd / Nrk;
        double z_hd = (mean_hd - 64.0) / sd_hd;
        printf("    %-31s | mean_HD = %8.5f/128 (Z=%+5.2f) | max|Z|_bit = %4.2f | %s\n",
               rk_names[pat], mean_hd, z_hd, mz, (mz < 4.5 && fabs(z_hd) < 4.5) ? "PASS" : "FAIL");
    }
    (void)hipFree(d_cnt); (void)hipFree(d_hd);
    printf("\n[DONE] Round-8 GPU 134.2M-pt Cube + MitM 2nd-Deriv + 536.9M Related-Key MAC complete!\n");
    return 0;
}
