/*
 * ============================================================================
 * IronCA-640-v2-SIMD: 4-Way AVX-512 (`vpternlogq`) & 2-Way AVX2 Bitsliced
 *                     Vector Engine for Zero-Global-Wire `IronCA-640 v2`!
 * ============================================================================
 * Eliminates the per-round RC loop bottleneck with a precomputed `12 x 10`
 * bitplane RC table and executes 4 parallel 640-bit `IronCA-640 v2` states in
 * 10 `ZMM` registers (AVX-512) or 2 parallel states in 10 `YMM` registers (AVX2)
 * with ZERO lookup tables and ZERO cross-lane shuffles!
 * ============================================================================
 */
#ifndef IRONCA640_V2_SIMD_H
#define IRONCA640_V2_SIMD_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <immintrin.h>
#include "ironca640_v2.h"

#ifdef __cplusplus
extern "C" {
#endif

static uint64_t g_ica2_rc_lo[12][5];
static uint64_t g_ica2_rc_hi[12][5];
static int      g_ica2_rc_ready = 0;

static inline void ica2_simd_init_rc(void) {
    if (g_ica2_rc_ready) return;
    memset(g_ica2_rc_lo, 0, sizeof(g_ica2_rc_lo));
    memset(g_ica2_rc_hi, 0, sizeof(g_ica2_rc_hi));
    for (unsigned rnd = 0; rnd < 12u; rnd++) {
        for (unsigned r = 0; r < 8u; r++) {
            for (unsigned c = 0; c < 16u; c++) {
                uint8_t rc = ica2_cell_rc(rnd, r, c);
                unsigned idx = r * 16u + c;
                for (unsigned b = 0; b < 5u; b++) {
                    if ((rc >> b) & 1u) {
                        if (idx < 64u) g_ica2_rc_lo[rnd][b] |= (1ULL << idx);
                        else           g_ica2_rc_hi[rnd][b] |= (1ULL << (idx - 64u));
                    }
                }
            }
        }
    }
    g_ica2_rc_ready = 1;
}

#if defined(__AVX512F__)
/* 4-Way AVX-512 Parallel `IronCA-640 v2` (4 x 640-bit states = 2,560 bits simultaneously!) */
#define Z_XOR(a, b)      _mm512_xor_si512((a), (b))
#define Z_XOR3(a, b, c)  _mm512_ternarylogic_epi64((a), (b), (c), 0x96)
#define Z_XNOR3(a, b, c) _mm512_ternarylogic_epi64((a), (b), (c), 0x69)
#define Z_AND(a, b)      _mm512_and_si512((a), (b))
#define Z_OR(a, b)       _mm512_or_si512((a), (b))
#define Z_SHL(a, n)      _mm512_slli_epi64((a), (n))
#define Z_SHR(a, n)      _mm512_srli_epi64((a), (n))

static inline void ica2_avx512_sbox5(__m512i s[5]) {
    __m512i c0 = s[0], c1 = s[1], c2 = s[2], c3 = s[3], c4 = s[4];
    __m512i c02 = Z_XOR(c0, c2), c01 = Z_XOR(c0, c1), c13 = Z_XOR(c1, c3);
    __m512i a0 = Z_AND(c0, c1);
    __m512i a1 = Z_AND(c0, c4);
    __m512i a2 = Z_AND(c02, Z_XOR(c01, c3));
    __m512i a3 = Z_AND(Z_XOR(c1, c2), c13);
    __m512i a4 = Z_AND(Z_XOR(c01, c2), Z_XOR3(c01, c3, c4));
    __m512i a5 = Z_AND(c3, Z_XOR(c0, c4));
    __m512i a6 = Z_AND(Z_XOR(c02, c3), Z_XOR(c02, c4));
    s[0] = Z_XNOR3(c01, a3, a1);
    s[1] = Z_XOR3(Z_XOR3(c2, c3, c4), a0, a5);
    s[2] = Z_XNOR3(Z_XOR(c4, c2), a2, a6);
    s[3] = Z_XOR3(Z_XOR3(c13, c4, c0), a6, a5);
    s[4] = Z_XNOR3(Z_XOR(c3, c01), a4, a5);
}

static inline void ica2_avx512_even_mds(__m512i lo[5], __m512i hi[5]) {
    const __m512i EVEN_ROW = _mm512_set1_epi64((long long)0x0000FFFF0000FFFFULL);
    const __m512i EVEN_COL = _mm512_set1_epi64((long long)0x5555555555555555ULL);
    __m512i ul[5], uh[5], pl[5], ph[5];
    for (int b = 0; b < 5; b++) {
        __m512i vtl = Z_AND(Z_XOR(lo[b], Z_SHR(lo[b], 16)), EVEN_ROW);
        __m512i vth = Z_AND(Z_XOR(hi[b], Z_SHR(hi[b], 16)), EVEN_ROW);
        __m512i vfl = Z_OR(vtl, Z_SHL(vtl, 16));
        __m512i vfh = Z_OR(vth, Z_SHL(vth, 16));
        ul[b] = Z_OR(Z_SHL(Z_AND(vfl, EVEN_COL), 1), Z_AND(Z_SHR(vfl, 1), EVEN_COL));
        uh[b] = Z_OR(Z_SHL(Z_AND(vfh, EVEN_COL), 1), Z_AND(Z_SHR(vfh, 1), EVEN_COL));

        __m512i hll = Z_AND(Z_XOR(lo[b], Z_SHR(lo[b], 1)), EVEN_COL);
        __m512i hlh = Z_AND(Z_XOR(hi[b], Z_SHR(hi[b], 1)), EVEN_COL);
        __m512i hfl = Z_OR(hll, Z_SHL(hll, 1));
        __m512i hfh = Z_OR(hlh, Z_SHL(hlh, 1));
        pl[b] = Z_OR(Z_SHL(Z_AND(hfl, EVEN_ROW), 16), Z_AND(Z_SHR(hfl, 16), EVEN_ROW));
        ph[b] = Z_OR(Z_SHL(Z_AND(hfh, EVEN_ROW), 16), Z_AND(Z_SHR(hfh, 16), EVEN_ROW));
    }
    lo[0] = Z_XOR3(lo[0], ul[4], Z_XOR(pl[1], pl[4]));
    lo[1] = Z_XOR3(lo[1], ul[0], pl[2]);
    lo[2] = Z_XOR3(lo[2], Z_XOR(ul[1], ul[4]), Z_XOR3(pl[1], pl[3], pl[4]));
    lo[3] = Z_XOR3(lo[3], ul[2], Z_XOR(pl[2], pl[4]));
    lo[4] = Z_XOR3(lo[4], ul[3], Z_XOR(pl[0], pl[3]));

    hi[0] = Z_XOR3(hi[0], uh[4], Z_XOR(ph[1], ph[4]));
    hi[1] = Z_XOR3(hi[1], uh[0], ph[2]);
    hi[2] = Z_XOR3(hi[2], Z_XOR(uh[1], uh[4]), Z_XOR3(ph[1], ph[3], ph[4]));
    hi[3] = Z_XOR3(hi[3], uh[2], Z_XOR(ph[2], ph[4]));
    hi[4] = Z_XOR3(hi[4], uh[3], Z_XOR(ph[0], ph[3]));
}

static inline void ica2_permute_8x_avx512(uint64_t lo[5][8], uint64_t hi[5][8]) {
    ica2_simd_init_rc();
    __m512i vlo[5], vhi[5];
    for (int b = 0; b < 5; b++) {
        vlo[b] = _mm512_loadu_si512((const void *)lo[b]);
        vhi[b] = _mm512_loadu_si512((const void *)hi[b]);
    }
    const __m512i NOT_MSB16 = _mm512_set1_epi64((long long)~0x8000800080008000ULL);
    const __m512i LSB16     = _mm512_set1_epi64((long long)0x0001000100010001ULL);
    const __m512i NOT_LSB16 = _mm512_set1_epi64((long long)~0x0001000100010001ULL);
    const __m512i MSB16     = _mm512_set1_epi64((long long)0x8000800080008000ULL);

    for (unsigned rnd = 0; rnd < 12u; rnd++) {
        for (int b = 0; b < 5; b++) {
            vlo[b] = Z_XOR(vlo[b], _mm512_set1_epi64((long long)g_ica2_rc_lo[rnd][b]));
            vhi[b] = Z_XOR(vhi[b], _mm512_set1_epi64((long long)g_ica2_rc_hi[rnd][b]));
        }
        ica2_avx512_sbox5(vlo);
        ica2_avx512_sbox5(vhi);
        ica2_avx512_even_mds(vlo, vhi);
        for (int b = 0; b < 5; b++) {
            __m512i rlo = Z_OR(Z_SHR(vlo[b], 16), Z_SHL(vhi[b], 48));
            __m512i rhi = Z_OR(Z_SHR(vhi[b], 16), Z_SHL(vlo[b], 48));
            vlo[b] = Z_OR(Z_AND(Z_SHR(rlo, 1), NOT_MSB16), Z_SHL(Z_AND(rlo, LSB16), 15));
            vhi[b] = Z_OR(Z_AND(Z_SHR(rhi, 1), NOT_MSB16), Z_SHL(Z_AND(rhi, LSB16), 15));
        }
        ica2_avx512_even_mds(vlo, vhi);
        for (int b = 0; b < 5; b++) {
            __m512i clo = Z_OR(Z_AND(Z_SHL(vlo[b], 1), NOT_LSB16), Z_SHR(Z_AND(vlo[b], MSB16), 15));
            __m512i chi = Z_OR(Z_AND(Z_SHL(vhi[b], 1), NOT_LSB16), Z_SHR(Z_AND(vhi[b], MSB16), 15));
            vlo[b] = Z_OR(Z_SHL(clo, 16), Z_SHR(chi, 48));
            vhi[b] = Z_OR(Z_SHL(chi, 16), Z_SHR(clo, 48));
        }
    }
    for (int b = 0; b < 5; b++) {
        _mm512_storeu_si512((void *)lo[b], vlo[b]);
        _mm512_storeu_si512((void *)hi[b], vhi[b]);
    }
}
#endif /* __AVX512F__ */

#if defined(__AVX2__)
/* 2-Way AVX2 Parallel `IronCA-640 v2` (2 x 640-bit states = 1,280 bits simultaneously!) */
#define Y_XOR(a, b) _mm256_xor_si256((a), (b))
#define Y_AND(a, b) _mm256_and_si256((a), (b))
#define Y_OR(a, b)  _mm256_or_si256((a), (b))
#define Y_SHL(a, n) _mm256_slli_epi64((a), (n))
#define Y_SHR(a, n) _mm256_srli_epi64((a), (n))

static inline void ica2_avx2_sbox5(__m256i s[5]) {
    const __m256i ONES = _mm256_set1_epi64x(-1LL);
    __m256i c0 = s[0], c1 = s[1], c2 = s[2], c3 = s[3], c4 = s[4];
    __m256i c02 = Y_XOR(c0, c2), c01 = Y_XOR(c0, c1), c13 = Y_XOR(c1, c3);
    __m256i a0 = Y_AND(c0, c1), a1 = Y_AND(c0, c4);
    __m256i a2 = Y_AND(c02, Y_XOR(c01, c3)), a3 = Y_AND(Y_XOR(c1, c2), c13);
    __m256i a4 = Y_AND(Y_XOR(c01, c2), Y_XOR(Y_XOR(c01, c3), c4));
    __m256i a5 = Y_AND(c3, Y_XOR(c0, c4));
    __m256i a6 = Y_AND(Y_XOR(c02, c3), Y_XOR(c02, c4));
    s[0] = Y_XOR(ONES, Y_XOR(Y_XOR(c01, a3), a1));
    s[1] = Y_XOR(Y_XOR(Y_XOR(c2, c3), c4), Y_XOR(a0, a5));
    s[2] = Y_XOR(ONES, Y_XOR(Y_XOR(c4, c2), Y_XOR(a2, a6)));
    s[3] = Y_XOR(Y_XOR(Y_XOR(c13, c4), c0), Y_XOR(a6, a5));
    s[4] = Y_XOR(ONES, Y_XOR(Y_XOR(c3, c01), Y_XOR(a4, a5)));
}

static inline void ica2_avx2_even_mds(__m256i lo[5], __m256i hi[5]) {
    const __m256i EVEN_ROW = _mm256_set1_epi64x((long long)0x0000FFFF0000FFFFULL);
    const __m256i EVEN_COL = _mm256_set1_epi64x((long long)0x5555555555555555ULL);
    __m256i ul[5], uh[5], pl[5], ph[5];
    for (int b = 0; b < 5; b++) {
        __m256i vtl = Y_AND(Y_XOR(lo[b], Y_SHR(lo[b], 16)), EVEN_ROW);
        __m256i vth = Y_AND(Y_XOR(hi[b], Y_SHR(hi[b], 16)), EVEN_ROW);
        __m256i vfl = Y_OR(vtl, Y_SHL(vtl, 16)), vfh = Y_OR(vth, Y_SHL(vth, 16));
        ul[b] = Y_OR(Y_SHL(Y_AND(vfl, EVEN_COL), 1), Y_AND(Y_SHR(vfl, 1), EVEN_COL));
        uh[b] = Y_OR(Y_SHL(Y_AND(vfh, EVEN_COL), 1), Y_AND(Y_SHR(vfh, 1), EVEN_COL));
        __m256i hll = Y_AND(Y_XOR(lo[b], Y_SHR(lo[b], 1)), EVEN_COL);
        __m256i hlh = Y_AND(Y_XOR(hi[b], Y_SHR(hi[b], 1)), EVEN_COL);
        __m256i hfl = Y_OR(hll, Y_SHL(hll, 1)), hfh = Y_OR(hlh, Y_SHL(hlh, 1));
        pl[b] = Y_OR(Y_SHL(Y_AND(hfl, EVEN_ROW), 16), Y_AND(Y_SHR(hfl, 16), EVEN_ROW));
        ph[b] = Y_OR(Y_SHL(Y_AND(hfh, EVEN_ROW), 16), Y_AND(Y_SHR(hfh, 16), EVEN_ROW));
    }
    lo[0] = Y_XOR(lo[0], Y_XOR(ul[4], Y_XOR(pl[1], pl[4])));
    lo[1] = Y_XOR(lo[1], Y_XOR(ul[0], pl[2]));
    lo[2] = Y_XOR(lo[2], Y_XOR(Y_XOR(ul[1], ul[4]), Y_XOR(pl[1], Y_XOR(pl[3], pl[4]))));
    lo[3] = Y_XOR(lo[3], Y_XOR(ul[2], Y_XOR(pl[2], pl[4])));
    lo[4] = Y_XOR(lo[4], Y_XOR(ul[3], Y_XOR(pl[0], pl[3])));
    hi[0] = Y_XOR(hi[0], Y_XOR(uh[4], Y_XOR(ph[1], ph[4])));
    hi[1] = Y_XOR(hi[1], Y_XOR(uh[0], ph[2]));
    hi[2] = Y_XOR(hi[2], Y_XOR(Y_XOR(uh[1], uh[4]), Y_XOR(ph[1], Y_XOR(ph[3], ph[4]))));
    hi[3] = Y_XOR(hi[3], Y_XOR(uh[2], Y_XOR(ph[2], ph[4])));
    hi[4] = Y_XOR(hi[4], Y_XOR(uh[3], Y_XOR(ph[0], ph[3])));
}

static inline void ica2_permute_4x_avx2(uint64_t lo[5][4], uint64_t hi[5][4]) {
    ica2_simd_init_rc();
    const __m256i NOT_MSB16 = _mm256_set1_epi64x((long long)~0x8000800080008000ULL);
    const __m256i LSB16     = _mm256_set1_epi64x((long long)0x0001000100010001ULL);
    const __m256i NOT_LSB16 = _mm256_set1_epi64x((long long)~0x0001000100010001ULL);
    const __m256i MSB16     = _mm256_set1_epi64x((long long)0x8000800080008000ULL);
    __m256i vlo[5], vhi[5];
    for (int b = 0; b < 5; b++) {
        vlo[b] = _mm256_loadu_si256((const __m256i *)lo[b]);
        vhi[b] = _mm256_loadu_si256((const __m256i *)hi[b]);
    }
    for (unsigned rnd = 0; rnd < 12u; rnd++) {
        for (int b = 0; b < 5; b++) {
            vlo[b] = Y_XOR(vlo[b], _mm256_set1_epi64x((long long)g_ica2_rc_lo[rnd][b]));
            vhi[b] = Y_XOR(vhi[b], _mm256_set1_epi64x((long long)g_ica2_rc_hi[rnd][b]));
        }
        ica2_avx2_sbox5(vlo); ica2_avx2_sbox5(vhi);
        ica2_avx2_even_mds(vlo, vhi);
        for (int b = 0; b < 5; b++) {
            __m256i rlo = Y_OR(Y_SHR(vlo[b], 16), Y_SHL(vhi[b], 48));
            __m256i rhi = Y_OR(Y_SHR(vhi[b], 16), Y_SHL(vlo[b], 48));
            vlo[b] = Y_OR(Y_AND(Y_SHR(rlo, 1), NOT_MSB16), Y_SHL(Y_AND(rlo, LSB16), 15));
            vhi[b] = Y_OR(Y_AND(Y_SHR(rhi, 1), NOT_MSB16), Y_SHL(Y_AND(rhi, LSB16), 15));
        }
        ica2_avx2_even_mds(vlo, vhi);
        for (int b = 0; b < 5; b++) {
            __m256i clo = Y_OR(Y_AND(Y_SHL(vlo[b], 1), NOT_LSB16), Y_SHR(Y_AND(vlo[b], MSB16), 15));
            __m256i chi = Y_OR(Y_AND(Y_SHL(vhi[b], 1), NOT_LSB16), Y_SHR(Y_AND(vhi[b], MSB16), 15));
            vlo[b] = Y_OR(Y_SHL(clo, 16), Y_SHR(chi, 48));
            vhi[b] = Y_OR(Y_SHL(chi, 16), Y_SHR(clo, 48));
        }
    }
    for (int b = 0; b < 5; b++) {
        _mm256_storeu_si256((__m256i *)lo[b], vlo[b]);
        _mm256_storeu_si256((__m256i *)hi[b], vhi[b]);
    }
}
#endif /* __AVX2__ */

#ifdef __cplusplus
}
#endif
#endif /* IRONCA640_V2_SIMD_H */
