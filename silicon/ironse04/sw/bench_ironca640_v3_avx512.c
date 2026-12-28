/*
 * 8-Way AVX-512 (`vpternlogq`) Constant-Time `IronCA-640 v3` (16R) Benchmark!
 * Runs 8 independent 640-bit `IronCA-640 v3` permutations simultaneously in
 * ZMM registers (`10 x __m512i`), verified 100% bit-exact against KAT0..KAT2!
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <immintrin.h>
#include "ironca640_v3.h"

#ifdef __AVX512F__
typedef struct {
    __m512i lo[5];
    __m512i hi[5];
} ica3_avx512_t;

static __m512i g_rc_lo[16][5], g_rc_hi[16][5];

static void init_rc(void) {
    for (unsigned rnd = 0; rnd < 16u; rnd++) {
        uint64_t lo[5] = {0}, hi[5] = {0};
        for (unsigned r = 0; r < 8u; r++)
            for (unsigned c = 0; c < 16u; c++) {
                uint8_t rc = ica2_cell_rc(rnd, r, c);
                unsigned k = (r & 3u) * 16u + c;
                for (unsigned b = 0; b < 5u; b++)
                    if ((rc >> b) & 1u) { if (r < 4u) lo[b] |= (1ULL << k); else hi[b] |= (1ULL << k); }
            }
        for (int b = 0; b < 5; b++) {
            g_rc_lo[rnd][b] = _mm512_set1_epi64((long long)lo[b]);
            g_rc_hi[rnd][b] = _mm512_set1_epi64((long long)hi[b]);
        }
    }
}

static inline void avx_sbox5(__m512i p[5]) {
    __m512i c0 = p[0], c1 = p[1], c2 = p[2], c3 = p[3], c4 = p[4];
    __m512i c02 = _mm512_xor_si512(c0, c2);
    __m512i c01 = _mm512_xor_si512(c0, c1);
    __m512i c13 = _mm512_xor_si512(c1, c3);
    __m512i a0 = _mm512_and_si512(c0, c1);
    __m512i a1 = _mm512_and_si512(c0, c4);
    __m512i a2 = _mm512_and_si512(c02, _mm512_xor_si512(c01, c3));
    __m512i a3 = _mm512_and_si512(_mm512_xor_si512(c1, c2), c13);
    __m512i a4 = _mm512_and_si512(_mm512_xor_si512(c01, c2), _mm512_ternarylogic_epi64(c01, c3, c4, 0x96));
    __m512i a5 = _mm512_and_si512(c3, _mm512_xor_si512(c0, c4));
    __m512i a6 = _mm512_and_si512(_mm512_xor_si512(c02, c3), _mm512_xor_si512(c02, c4));
    /* vpternlogq 0x69 = ~(A ^ B ^ C), 0x96 = A ^ B ^ C! */
    p[0] = _mm512_ternarylogic_epi64(c01, a3, a1, 0x69);
    p[1] = _mm512_ternarylogic_epi64(_mm512_ternarylogic_epi64(c2, c3, c4, 0x96), a0, a5, 0x96);
    p[2] = _mm512_ternarylogic_epi64(_mm512_xor_si512(c4, c2), a2, a6, 0x69);
    p[3] = _mm512_ternarylogic_epi64(_mm512_ternarylogic_epi64(c13, c4, c0, 0x96), a6, a5, 0x96);
    p[4] = _mm512_ternarylogic_epi64(_mm512_xor_si512(c3, c01), a4, a5, 0x69);
}

static inline void avx_even_mds(__m512i p[5]) {
    const __m512i EC = _mm512_set1_epi64(0x5555555555555555LL);
    const __m512i ER = _mm512_set1_epi64(0x0000FFFF0000FFFFLL);
    __m512i u[5], q[5];
    for (int b = 0; b < 5; b++) {
        __m512i x = p[b];
        __m512i vt = _mm512_and_si512(_mm512_xor_si512(x, _mm512_srli_epi64(x, 16)), ER);
        __m512i vf = _mm512_or_si512(vt, _mm512_slli_epi64(vt, 16));
        u[b] = _mm512_or_si512(_mm512_slli_epi64(_mm512_and_si512(vf, EC), 1),
                               _mm512_and_si512(_mm512_srli_epi64(vf, 1), EC));
        __m512i ht = _mm512_and_si512(_mm512_xor_si512(x, _mm512_srli_epi64(x, 1)), EC);
        __m512i hf = _mm512_or_si512(ht, _mm512_slli_epi64(ht, 1));
        q[b] = _mm512_or_si512(_mm512_slli_epi64(_mm512_and_si512(hf, ER), 16),
                               _mm512_and_si512(_mm512_srli_epi64(hf, 16), ER));
    }
    __m512i o0 = _mm512_ternarylogic_epi64(p[0], u[4], _mm512_xor_si512(q[1], q[4]), 0x96);
    __m512i o1 = _mm512_ternarylogic_epi64(p[1], u[0], q[2], 0x96);
    __m512i o2 = _mm512_ternarylogic_epi64(p[2], _mm512_xor_si512(u[1], u[4]), _mm512_ternarylogic_epi64(q[1], q[3], q[4], 0x96), 0x96);
    __m512i o3 = _mm512_ternarylogic_epi64(p[3], u[2], _mm512_xor_si512(q[2], q[4]), 0x96);
    __m512i o4 = _mm512_ternarylogic_epi64(p[4], u[3], _mm512_xor_si512(q[0], q[3]), 0x96);
    p[0]=o0; p[1]=o1; p[2]=o2; p[3]=o3; p[4]=o4;
}

static void avx_permute16(ica3_avx512_t *s) {
    const __m512i EC = _mm512_set1_epi64(0x5555555555555555LL);
    const __m512i OC = _mm512_set1_epi64((long long)0xAAAAAAAAAAAAAAAAULL);
    const __m512i C0 = _mm512_set1_epi64(0x1111111111111111LL);
    const __m512i C1 = _mm512_set1_epi64(0x2222222222222222LL);
    const __m512i C2 = _mm512_set1_epi64(0x4444444444444444LL);
    const __m512i C3 = _mm512_set1_epi64((long long)0x8888888888888888ULL);
    const __m512i M7F = _mm512_set1_epi64(0x7FFF7FFF7FFF7FFFLL);
    const __m512i M01 = _mm512_set1_epi64(0x0001000100010001LL);
    const __m512i MFE = _mm512_set1_epi64((long long)0xFFFEFFFEFFFEFFFEULL);
    const __m512i MFF = _mm512_set1_epi64(0xFFFFLL);
    for (int rnd = 0; rnd < 16; rnd++) {
        for (int b = 0; b < 5; b++) {
            s->lo[b] = _mm512_xor_si512(s->lo[b], g_rc_lo[rnd][b]);
            s->hi[b] = _mm512_xor_si512(s->hi[b], g_rc_hi[rnd][b]);
        }
        avx_sbox5(s->lo); avx_sbox5(s->hi);
        avx_even_mds(s->lo); avx_even_mds(s->hi);
        for (int b = 0; b < 5; b++) {
            __m512i nlo = _mm512_or_si512(_mm512_srli_epi64(s->lo[b], 16), _mm512_slli_epi64(_mm512_and_si512(s->hi[b], MFF), 48));
            __m512i nhi = _mm512_or_si512(_mm512_srli_epi64(s->hi[b], 16), _mm512_slli_epi64(_mm512_and_si512(s->lo[b], MFF), 48));
            s->lo[b] = _mm512_or_si512(_mm512_and_si512(_mm512_srli_epi64(nlo, 1), M7F), _mm512_slli_epi64(_mm512_and_si512(nlo, M01), 15));
            s->hi[b] = _mm512_or_si512(_mm512_and_si512(_mm512_srli_epi64(nhi, 1), M7F), _mm512_slli_epi64(_mm512_and_si512(nhi, M01), 15));
        }
        avx_even_mds(s->lo); avx_even_mds(s->hi);
        __m512i slo[5], shi[5];
        for (int b = 0; b < 5; b++) {
            __m512i lo = _mm512_or_si512(_mm512_and_si512(_mm512_slli_epi64(s->lo[b], 1), MFE), _mm512_and_si512(_mm512_srli_epi64(s->lo[b], 15), M01));
            __m512i hi = _mm512_or_si512(_mm512_and_si512(_mm512_slli_epi64(s->hi[b], 1), MFE), _mm512_and_si512(_mm512_srli_epi64(s->hi[b], 15), M01));
            __m512i rlo = _mm512_or_si512(_mm512_slli_epi64(lo, 16), _mm512_srli_epi64(hi, 48));
            __m512i rhi = _mm512_or_si512(_mm512_slli_epi64(hi, 16), _mm512_srli_epi64(lo, 48));
            slo[b] = _mm512_ternarylogic_epi64(_mm512_and_si512(rlo, EC), _mm512_slli_epi64(_mm512_and_si512(rlo, OC), 16), _mm512_srli_epi64(_mm512_and_si512(rhi, OC), 48), 0xFE);
            shi[b] = _mm512_ternarylogic_epi64(_mm512_and_si512(rhi, EC), _mm512_slli_epi64(_mm512_and_si512(rhi, OC), 16), _mm512_srli_epi64(_mm512_and_si512(rlo, OC), 48), 0xFE);
        }
        for (int b = 0; b < 5; b++) {
            s->lo[b] = _mm512_or_si512(_mm512_or_si512(_mm512_and_si512(slo[b], C0), _mm512_and_si512(slo[(b+4)%5], C1)),
                                       _mm512_or_si512(_mm512_and_si512(slo[(b+3)%5], C2), _mm512_and_si512(slo[(b+2)%5], C3)));
            s->hi[b] = _mm512_or_si512(_mm512_or_si512(_mm512_and_si512(shi[b], C0), _mm512_and_si512(shi[(b+4)%5], C1)),
                                       _mm512_or_si512(_mm512_and_si512(shi[(b+3)%5], C2), _mm512_and_si512(shi[(b+2)%5], C3)));
        }
    }
}

int main(void) {
    init_rc();
    // Verify 8 lanes (incl. KAT0, KAT1, KAT2 + 5 random) 100% BIT-EXACT vs scalar reference!
    ironca640_v2_state_t refs[8];
    uint64_t lo_lanes[5][8], hi_lanes[5][8];
    memset(lo_lanes, 0, sizeof(lo_lanes)); memset(hi_lanes, 0, sizeof(hi_lanes));
    uint64_t rng = 0xCAFEBABE12345678ULL;
    for (int lane = 0; lane < 8; lane++) {
        memset(&refs[lane], 0, sizeof(refs[lane]));
        if (lane == 1) refs[lane].cell[0][0] = 1;
        else if (lane == 2) { for (unsigned i = 0; i < 128u; i++) refs[lane].cell[i>>4][i&15] = (uint8_t)((i*7u+3u)&31u); }
        else if (lane >= 3) {
            for (unsigned i = 0; i < 128u; i++) {
                rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
                refs[lane].cell[i>>4][i&15] = (uint8_t)(rng & 31u);
            }
        }
        for (unsigned r = 0; r < 8u; r++)
            for (unsigned c = 0; c < 16u; c++) {
                unsigned k = (r & 3u) * 16u + c;
                for (unsigned b = 0; b < 5u; b++)
                    if ((refs[lane].cell[r][c] >> b) & 1u) {
                        if (r < 4u) lo_lanes[b][lane] |= (1ULL << k); else hi_lanes[b][lane] |= (1ULL << k);
                    }
            }
        ironca640_v3_permute(&refs[lane], 16u);
    }
    ica3_avx512_t st;
    for (int b = 0; b < 5; b++) {
        st.lo[b] = _mm512_loadu_si512(lo_lanes[b]);
        st.hi[b] = _mm512_loadu_si512(hi_lanes[b]);
    }
    avx_permute16(&st);
    for (int b = 0; b < 5; b++) {
        _mm512_storeu_si512(lo_lanes[b], st.lo[b]);
        _mm512_storeu_si512(hi_lanes[b], st.hi[b]);
    }
    for (int lane = 0; lane < 8; lane++) {
        for (unsigned r = 0; r < 8u; r++)
            for (unsigned c = 0; c < 16u; c++) {
                unsigned k = (r & 3u) * 16u + c;
                uint8_t got = 0;
                for (unsigned b = 0; b < 5u; b++) {
                    uint64_t w = (r < 4u) ? lo_lanes[b][lane] : hi_lanes[b][lane];
                    got |= (uint8_t)(((w >> k) & 1ULL) << b);
                }
                if (got != refs[lane].cell[r][c]) { fprintf(stderr, "AVX512 MISMATCH lane %d!\n", lane); return 1; }
            }
    }
    printf("[PASS] 8-Way AVX-512 (`vpternlogq`) `IronCA-640 v3` (16R): 8/8 lanes (incl. KAT0..KAT2) 100%% BIT-EXACT!\n");

    // Benchmark 1,000,000 x 8 = 8,000,000 full 16R permutations!
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    const int N = 1000000;
    for (int i = 0; i < N; i++) avx_permute16(&st);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double sec = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) * 1e-9;
    double perms_s = (8.0 * N) / sec;
    _mm512_storeu_si512(lo_lanes[0], st.lo[0]);
    printf("[BENCH] Single-Core 8-Way AVX-512 16R: %.2fM perms/s | %.1f MB/s sponge rate (sink=%016llx)\n",
           perms_s / 1e6, (perms_s * 16.0) / 1e6, (unsigned long long)lo_lanes[0][0]);
    return 0;
}
#else
int main(void) { printf("No AVX-512F on this CPU\n"); return 0; }
#endif
