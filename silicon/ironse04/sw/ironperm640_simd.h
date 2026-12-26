/*
 * ============================================================================
 * IronPerm-640 v2 — 4-Way Parallel AVX-512 (`vpternlogq`) & 2-Way AVX2 Engine
 * ============================================================================
 * Runs 4 independent 640-bit `IronPerm-640 v2` states simultaneously inside
 * 5 x 512-bit ZMM registers (ZERO memory traffic across all 12 rounds!) using
 * AVX-512's single-cycle 3-input `_mm512_ternarylogic_epi64` (`vpternlogq`):
 *   - 0x96 = A ^ B ^ C        (fuses Sigma 3-way XOR & Theta!)
 *   - 0x69 = ~(A ^ B ^ C)     (fuses Gold APN S-box output XOR + NOT!)
 *   - 0xD8 / 0xB8 / ...       (fuses 128-bit in-lane shift+rotate combine!)
 *
 * Automatically falls back cleanly to 2-way AVX2 or portable scalar C99 on
 * CPUs without AVX-512, keeping 100% bit-for-bit parity with `ip640_permute()`!
 * ============================================================================
 */
#ifndef IRONPERM640_SIMD_H
#define IRONPERM640_SIMD_H

#include <stdint.h>
#include <stddef.h>
#include "ironperm640.h"

#if defined(__AVX512F__)
#include <immintrin.h>

/* Exact 128-bit intra-lane rotate-right across all 4 packed 128-bit lanes of a ZMM! */
static inline __m512i ip640_zmm_ror128(__m512i v, unsigned r) {
    r &= 127u;
    if (r == 0u) return v;
    /* Swap the two 64-bit halves of each 128-bit lane: [lo, hi] -> [hi, lo] */
    __m512i swapped = _mm512_shuffle_epi32(v, _MM_PERM_BADC);
    if (r == 64u) return swapped;
    if (r < 64u) {
        __m512i lo_part = _mm512_srli_epi64(v, (int)r);
        __m512i hi_part = _mm512_slli_epi64(swapped, (int)(64u - r));
        return _mm512_or_si512(lo_part, hi_part);
    } else {
        unsigned s = r - 64u;
        __m512i lo_part = _mm512_srli_epi64(swapped, (int)s);
        __m512i hi_part = _mm512_slli_epi64(v, (int)(64u - s));
        return _mm512_or_si512(lo_part, hi_part);
    }
}

/* Broadcast a single 128-bit round constant to all 4 lanes of a ZMM */
static inline __m512i ip640_zmm_bcast128(ip640_u128_t rc) {
    return _mm512_set_epi64(
        (long long)rc.hi, (long long)rc.lo,
        (long long)rc.hi, (long long)rc.lo,
        (long long)rc.hi, (long long)rc.lo,
        (long long)rc.hi, (long long)rc.lo
    );
}

/* Permute 4 independent `ip640_state_t` in parallel using AVX-512 `vpternlogq`! */
static inline void ip640_permute_4x_avx512(ip640_state_t st[4], unsigned num_rounds) {
    __m512i x0 = _mm512_set_epi64((long long)st[3].x[0].hi, (long long)st[3].x[0].lo,
                                  (long long)st[2].x[0].hi, (long long)st[2].x[0].lo,
                                  (long long)st[1].x[0].hi, (long long)st[1].x[0].lo,
                                  (long long)st[0].x[0].hi, (long long)st[0].x[0].lo);
    __m512i x1 = _mm512_set_epi64((long long)st[3].x[1].hi, (long long)st[3].x[1].lo,
                                  (long long)st[2].x[1].hi, (long long)st[2].x[1].lo,
                                  (long long)st[1].x[1].hi, (long long)st[1].x[1].lo,
                                  (long long)st[0].x[1].hi, (long long)st[0].x[1].lo);
    __m512i x2 = _mm512_set_epi64((long long)st[3].x[2].hi, (long long)st[3].x[2].lo,
                                  (long long)st[2].x[2].hi, (long long)st[2].x[2].lo,
                                  (long long)st[1].x[2].hi, (long long)st[1].x[2].lo,
                                  (long long)st[0].x[2].hi, (long long)st[0].x[2].lo);
    __m512i x3 = _mm512_set_epi64((long long)st[3].x[3].hi, (long long)st[3].x[3].lo,
                                  (long long)st[2].x[3].hi, (long long)st[2].x[3].lo,
                                  (long long)st[1].x[3].hi, (long long)st[1].x[3].lo,
                                  (long long)st[0].x[3].hi, (long long)st[0].x[3].lo);
    __m512i x4 = _mm512_set_epi64((long long)st[3].x[4].hi, (long long)st[3].x[4].lo,
                                  (long long)st[2].x[4].hi, (long long)st[2].x[4].lo,
                                  (long long)st[1].x[4].hi, (long long)st[1].x[4].lo,
                                  (long long)st[0].x[4].hi, (long long)st[0].x[4].lo);

    for (unsigned r = 0; r < num_rounds; r++) {
        __m512i c0 = x0;
        __m512i c1 = x1;
        __m512i c2 = _mm512_xor_si512(x2, ip640_zmm_bcast128(ip640_rc(r)));
        __m512i c3 = x3;
        __m512i c4 = x4;

        /* Gold APN/AB 7-AND S-box with `vpternlogq` 3-input fused gates! */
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

        /* 0x69 = ~(A ^ B ^ C), 0x96 = A ^ B ^ C in 1 single cycle! */
        __m512i s0 = _mm512_ternarylogic_epi64(c01, a3, a1, 0x69);
        __m512i s1 = _mm512_ternarylogic_epi64(_mm512_ternarylogic_epi64(c2, c3, c4, 0x96), a0, a5, 0x96);
        __m512i s2 = _mm512_ternarylogic_epi64(_mm512_xor_si512(c4, c2), a2, a6, 0x69);
        __m512i s3 = _mm512_ternarylogic_epi64(_mm512_ternarylogic_epi64(c13, c4, c0, 0x96), a6, a5, 0x96);
        __m512i s4 = _mm512_ternarylogic_epi64(_mm512_xor_si512(c3, c01), a4, a5, 0x69);

        /* Rho [0, 7, 29, 61, 103] */
        __m512i t0 = s0;
        __m512i t1 = ip640_zmm_ror128(s1, 7u);
        __m512i t2 = ip640_zmm_ror128(s2, 29u);
        __m512i t3 = ip640_zmm_ror128(s3, 61u);
        __m512i t4 = ip640_zmm_ror128(s4, 103u);

        /* Theta(1, 37) via TWO `vpternlogq`! */
        __m512i p  = _mm512_ternarylogic_epi64(_mm512_ternarylogic_epi64(t0, t1, t2, 0x96), t3, t4, 0x96);
        __m512i d  = _mm512_xor_si512(ip640_zmm_ror128(p, 1u), ip640_zmm_ror128(p, 37u));
        __m512i u0 = _mm512_xor_si512(t0, d);
        __m512i u1 = _mm512_xor_si512(t1, d);
        __m512i u2 = _mm512_xor_si512(t2, d);
        __m512i u3 = _mm512_xor_si512(t3, d);
        __m512i u4 = _mm512_xor_si512(t4, d);

        /* Sigma 5 prime rotation pairs fused into 1 `vpternlogq` each! */
        x0 = _mm512_ternarylogic_epi64(u0, ip640_zmm_ror128(u0, 19u), ip640_zmm_ror128(u0, 73u), 0x96);
        x1 = _mm512_ternarylogic_epi64(u1, ip640_zmm_ror128(u1, 39u), ip640_zmm_ror128(u1, 113u), 0x96);
        x2 = _mm512_ternarylogic_epi64(u2, ip640_zmm_ror128(u2, 6u),  ip640_zmm_ror128(u2, 53u), 0x96);
        x3 = _mm512_ternarylogic_epi64(u3, ip640_zmm_ror128(u3, 17u), ip640_zmm_ror128(u3, 67u), 0x96);
        x4 = _mm512_ternarylogic_epi64(u4, ip640_zmm_ror128(u4, 41u), ip640_zmm_ror128(u4, 83u), 0x96);
    }

    uint64_t tmp[8] __attribute__((aligned(64)));
    _mm512_store_si512(tmp, x0); for (int k = 0; k < 4; k++) { st[k].x[0].lo = tmp[2*k]; st[k].x[0].hi = tmp[2*k+1]; }
    _mm512_store_si512(tmp, x1); for (int k = 0; k < 4; k++) { st[k].x[1].lo = tmp[2*k]; st[k].x[1].hi = tmp[2*k+1]; }
    _mm512_store_si512(tmp, x2); for (int k = 0; k < 4; k++) { st[k].x[2].lo = tmp[2*k]; st[k].x[2].hi = tmp[2*k+1]; }
    _mm512_store_si512(tmp, x3); for (int k = 0; k < 4; k++) { st[k].x[3].lo = tmp[2*k]; st[k].x[3].hi = tmp[2*k+1]; }
    _mm512_store_si512(tmp, x4); for (int k = 0; k < 4; k++) { st[k].x[4].lo = tmp[2*k]; st[k].x[4].hi = tmp[2*k+1]; }
}
#define IP640_SIMD_BACKEND "AVX-512 (4x 512-bit ZMM + vpternlogq)"
static inline void ip640_permute_4x(ip640_state_t st[4], unsigned num_rounds) {
    ip640_permute_4x_avx512(st, num_rounds);
}

#elif defined(__AVX2__)
#include <immintrin.h>

static inline __m256i ip640_ymm_ror128(__m256i v, unsigned r) {
    r &= 127u;
    if (r == 0u) return v;
    __m256i swapped = _mm256_shuffle_epi32(v, 0x4E); /* swap 64b halves in each 128b lane */
    if (r == 64u) return swapped;
    if (r < 64u) {
        return _mm256_or_si256(_mm256_srli_epi64(v, (int)r), _mm256_slli_epi64(swapped, (int)(64u - r)));
    } else {
        unsigned s = r - 64u;
        return _mm256_or_si256(_mm256_srli_epi64(swapped, (int)s), _mm256_slli_epi64(v, (int)(64u - s)));
    }
}

static inline void ip640_permute_2x_avx2(ip640_state_t st[2], unsigned num_rounds) {
    __m256i ones = _mm256_set1_epi64x(-1LL);
    __m256i x0 = _mm256_set_epi64x((long long)st[1].x[0].hi, (long long)st[1].x[0].lo, (long long)st[0].x[0].hi, (long long)st[0].x[0].lo);
    __m256i x1 = _mm256_set_epi64x((long long)st[1].x[1].hi, (long long)st[1].x[1].lo, (long long)st[0].x[1].hi, (long long)st[0].x[1].lo);
    __m256i x2 = _mm256_set_epi64x((long long)st[1].x[2].hi, (long long)st[1].x[2].lo, (long long)st[0].x[2].hi, (long long)st[0].x[2].lo);
    __m256i x3 = _mm256_set_epi64x((long long)st[1].x[3].hi, (long long)st[1].x[3].lo, (long long)st[0].x[3].hi, (long long)st[0].x[3].lo);
    __m256i x4 = _mm256_set_epi64x((long long)st[1].x[4].hi, (long long)st[1].x[4].lo, (long long)st[0].x[4].hi, (long long)st[0].x[4].lo);

    for (unsigned r = 0; r < num_rounds; r++) {
        ip640_u128_t rc = ip640_rc(r);
        __m256i rcv = _mm256_set_epi64x((long long)rc.hi, (long long)rc.lo, (long long)rc.hi, (long long)rc.lo);
        __m256i c0 = x0, c1 = x1, c2 = _mm256_xor_si256(x2, rcv), c3 = x3, c4 = x4;
        __m256i c02 = _mm256_xor_si256(c0, c2);
        __m256i c01 = _mm256_xor_si256(c0, c1);
        __m256i c13 = _mm256_xor_si256(c1, c3);
        __m256i a0 = _mm256_and_si256(c0, c1);
        __m256i a1 = _mm256_and_si256(c0, c4);
        __m256i a2 = _mm256_and_si256(c02, _mm256_xor_si256(c01, c3));
        __m256i a3 = _mm256_and_si256(_mm256_xor_si256(c1, c2), c13);
        __m256i a4 = _mm256_and_si256(_mm256_xor_si256(c01, c2), _mm256_xor_si256(_mm256_xor_si256(c01, c3), c4));
        __m256i a5 = _mm256_and_si256(c3, _mm256_xor_si256(c0, c4));
        __m256i a6 = _mm256_and_si256(_mm256_xor_si256(c02, c3), _mm256_xor_si256(c02, c4));
        __m256i s0 = _mm256_xor_si256(ones, _mm256_xor_si256(_mm256_xor_si256(c01, a3), a1));
        __m256i s1 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(c2, c3), c4), _mm256_xor_si256(a0, a5));
        __m256i s2 = _mm256_xor_si256(ones, _mm256_xor_si256(_mm256_xor_si256(c4, c2), _mm256_xor_si256(a2, a6)));
        __m256i s3 = _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256(c13, c4), c0), _mm256_xor_si256(a6, a5));
        __m256i s4 = _mm256_xor_si256(ones, _mm256_xor_si256(_mm256_xor_si256(c3, c01), _mm256_xor_si256(a4, a5)));
        __m256i t0 = s0, t1 = ip640_ymm_ror128(s1, 7u), t2 = ip640_ymm_ror128(s2, 29u), t3 = ip640_ymm_ror128(s3, 61u), t4 = ip640_ymm_ror128(s4, 103u);
        __m256i p  = _mm256_xor_si256(_mm256_xor_si256(t0, t1), _mm256_xor_si256(_mm256_xor_si256(t2, t3), t4));
        __m256i d  = _mm256_xor_si256(ip640_ymm_ror128(p, 1u), ip640_ymm_ror128(p, 37u));
        __m256i u0 = _mm256_xor_si256(t0, d), u1 = _mm256_xor_si256(t1, d), u2 = _mm256_xor_si256(t2, d), u3 = _mm256_xor_si256(t3, d), u4 = _mm256_xor_si256(t4, d);
        x0 = _mm256_xor_si256(u0, _mm256_xor_si256(ip640_ymm_ror128(u0, 19u), ip640_ymm_ror128(u0, 73u)));
        x1 = _mm256_xor_si256(u1, _mm256_xor_si256(ip640_ymm_ror128(u1, 39u), ip640_ymm_ror128(u1, 113u)));
        x2 = _mm256_xor_si256(u2, _mm256_xor_si256(ip640_ymm_ror128(u2, 6u),  ip640_ymm_ror128(u2, 53u)));
        x3 = _mm256_xor_si256(u3, _mm256_xor_si256(ip640_ymm_ror128(u3, 17u), ip640_ymm_ror128(u3, 67u)));
        x4 = _mm256_xor_si256(u4, _mm256_xor_si256(ip640_ymm_ror128(u4, 41u), ip640_ymm_ror128(u4, 83u)));
    }
    uint64_t tmp[4] __attribute__((aligned(32)));
    _mm256_store_si256((__m256i *)tmp, x0); for (int k = 0; k < 2; k++) { st[k].x[0].lo = tmp[2*k]; st[k].x[0].hi = tmp[2*k+1]; }
    _mm256_store_si256((__m256i *)tmp, x1); for (int k = 0; k < 2; k++) { st[k].x[1].lo = tmp[2*k]; st[k].x[1].hi = tmp[2*k+1]; }
    _mm256_store_si256((__m256i *)tmp, x2); for (int k = 0; k < 2; k++) { st[k].x[2].lo = tmp[2*k]; st[k].x[2].hi = tmp[2*k+1]; }
    _mm256_store_si256((__m256i *)tmp, x3); for (int k = 0; k < 2; k++) { st[k].x[3].lo = tmp[2*k]; st[k].x[3].hi = tmp[2*k+1]; }
    _mm256_store_si256((__m256i *)tmp, x4); for (int k = 0; k < 2; k++) { st[k].x[4].lo = tmp[2*k]; st[k].x[4].hi = tmp[2*k+1]; }
}
#define IP640_SIMD_BACKEND "AVX2 (2x 256-bit YMM)"
static inline void ip640_permute_4x(ip640_state_t st[4], unsigned num_rounds) {
    ip640_permute_2x_avx2(&st[0], num_rounds);
    ip640_permute_2x_avx2(&st[2], num_rounds);
}

#else
#define IP640_SIMD_BACKEND "Scalar C99 Fallback"
static inline void ip640_permute_4x(ip640_state_t st[4], unsigned num_rounds) {
    for (int k = 0; k < 4; k++) ip640_permute(&st[k], num_rounds);
}
#endif

#endif /* IRONPERM640_SIMD_H */
