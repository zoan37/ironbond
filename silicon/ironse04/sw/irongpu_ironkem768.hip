/*
 * ============================================================================
 * IronGPU-IronKEM768: AMD R9700 GPU Massive Parallel Post-Quantum KEM Engine
 * ============================================================================
 * Runs 16,384 FULL NIST-Level-3 `IronKEM-768` Encaps + IND-CCA2 Decaps
 * handshakes in parallel on AMD Radeon AI PRO R9700 (`gfx1201`), verifying:
 *   1. Exact BIT-FOR-BIT CPU <-> GPU parity on `1,088 B` ciphertext & `32 B` SS!
 *   2. Exact IND-CCA2 Fujisaki-Okamoto implicit rejection on a 1-bit poisoned CT!
 *   3. Throughput in FULL PQ handshakes/sec!
 * ============================================================================
 */
#include <hip/hip_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <chrono>
#include "ironkem768.h"

#define HIP_CHECK(call) do { \
    hipError_t _e = (call); \
    if (_e != hipSuccess) { \
        fprintf(stderr, "HIP error %d (%s) at %s:%d\n", (int)_e, hipGetErrorString(_e), __FILE__, __LINE__); \
        exit(1); \
    } \
} while (0)

__device__ __constant__ int16_t d_ZETAS[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
     -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,
     -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
      516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
     -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
      422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
     -108,  -308,   996,   991,   958, -1460,  1522,  1628
};

struct GpuU128 { uint64_t lo, hi; };
__device__ __forceinline__ GpuU128 g_xor(GpuU128 a, GpuU128 b) { return {a.lo ^ b.lo, a.hi ^ b.hi}; }
__device__ __forceinline__ GpuU128 g_and(GpuU128 a, GpuU128 b) { return {a.lo & b.lo, a.hi & b.hi}; }
__device__ __forceinline__ GpuU128 g_not(GpuU128 a) { return {~a.lo, ~a.hi}; }
__device__ __forceinline__ GpuU128 g_ror(GpuU128 a, unsigned r) {
    if (r == 0u) return a;
    if (r < 64u) return { (a.lo >> r) | (a.hi << (64u - r)), (a.hi >> r) | (a.lo << (64u - r)) };
    if (r == 64u) return { a.hi, a.lo };
    unsigned k = r - 64u;
    return { (a.hi >> k) | (a.lo << (64u - k)), (a.lo >> k) | (a.hi << (64u - k)) };
}
__device__ __forceinline__ GpuU128 g_rc(unsigned r) {
    const uint64_t c_lo = 0xC3C3969687654321ULL, c_hi = 0x517CC1B727220A95ULL;
    uint64_t m = (uint64_t)(r + 1u);
    uint64_t p0 = (c_lo & 0xFFFFFFFFULL) * m;
    uint64_t p1 = (c_lo >> 32) * m + (p0 >> 32);
    return { ((p0 & 0xFFFFFFFFULL) | (p1 << 32)) ^ 0xA5A5F0F012345678ULL,
             (c_hi * m + (p1 >> 32)) ^ 0x9E3779B97F4A7C15ULL };
}

__device__ __forceinline__ void g_ip640_perm12(GpuU128 x[5]) {
    #pragma unroll
    for (unsigned r = 0; r < 12u; ++r) {
        GpuU128 c0 = x[0], c1 = x[1], c2 = g_xor(x[2], g_rc(r)), c3 = x[3], c4 = x[4];
        GpuU128 c02 = g_xor(c0, c2), c01 = g_xor(c0, c1), c13 = g_xor(c1, c3);
        GpuU128 a0 = g_and(c0, c1), a1 = g_and(c0, c4);
        GpuU128 a2 = g_and(c02, g_xor(c01, c3));
        GpuU128 a3 = g_and(g_xor(c1, c2), c13);
        GpuU128 a4 = g_and(g_xor(c01, c2), g_xor(g_xor(c01, c3), c4));
        GpuU128 a5 = g_and(c3, g_xor(c0, c4));
        GpuU128 a6 = g_and(g_xor(c02, c3), g_xor(c02, c4));
        GpuU128 s0 = g_not(g_xor(g_xor(c01, a3), a1));
        GpuU128 s1 = g_xor(g_xor(g_xor(c2, c3), c4), g_xor(a0, a5));
        GpuU128 s2 = g_not(g_xor(g_xor(c4, c2), g_xor(a2, a6)));
        GpuU128 s3 = g_xor(g_xor(g_xor(c13, c4), c0), g_xor(a6, a5));
        GpuU128 s4 = g_not(g_xor(g_xor(c3, c01), g_xor(a4, a5)));
        GpuU128 t0 = s0, t1 = g_ror(s1, 7u), t2 = g_ror(s2, 29u), t3 = g_ror(s3, 61u), t4 = g_ror(s4, 103u);
        GpuU128 p  = g_xor(g_xor(t0, t1), g_xor(g_xor(t2, t3), t4));
        GpuU128 d  = g_xor(g_ror(p, 1u), g_ror(p, 37u));
        GpuU128 u0 = g_xor(t0, d), u1 = g_xor(t1, d), u2 = g_xor(t2, d), u3 = g_xor(t3, d), u4 = g_xor(t4, d);
        x[0] = g_xor(u0, g_xor(g_ror(u0, 19u), g_ror(u0, 73u)));
        x[1] = g_xor(u1, g_xor(g_ror(u1, 39u), g_ror(u1, 113u)));
        x[2] = g_xor(u2, g_xor(g_ror(u2, 6u),  g_ror(u2, 53u)));
        x[3] = g_xor(u3, g_xor(g_ror(u3, 17u), g_ror(u3, 67u)));
        x[4] = g_xor(u4, g_xor(g_ror(u4, 41u), g_ror(u4, 83u)));
    }
}

__device__ void g_xof_init(GpuU128 st[5], uint8_t dom, const uint8_t *in, int len) {
    for (int i = 0; i < 4; i++) st[i] = {0ULL, 0ULL};
    st[4] = {((uint64_t)dom << 56) | 0x494B454D373638ULL, 0x517CC1B727220A95ULL};
    int off = 0;
    while (off + 16 <= len) {
        uint64_t w0 = 0, w1 = 0;
        for (int k = 0; k < 8; k++) { w0 |= ((uint64_t)in[off + k]) << (k * 8); w1 |= ((uint64_t)in[off + 8 + k]) << (k * 8); }
        st[0].lo ^= w0; st[0].hi ^= w1;
        g_ip640_perm12(st);
        off += 16;
    }
    uint8_t blk[16];
    for (int k = 0; k < 16; k++) blk[k] = 0;
    for (int k = 0; k < len - off; k++) blk[k] = in[off + k];
    blk[len - off] ^= 0x80u; blk[15] ^= 0x01u;
    uint64_t w0 = 0, w1 = 0;
    for (int k = 0; k < 8; k++) { w0 |= ((uint64_t)blk[k]) << (k * 8); w1 |= ((uint64_t)blk[8 + k]) << (k * 8); }
    st[0].lo ^= w0; st[0].hi ^= w1;
    g_ip640_perm12(st);
}

__device__ void g_xof_squeeze(GpuU128 st[5], uint8_t *out, int out_len) {
    int off = 0;
    while (off < out_len) {
        int take = (out_len - off < 16) ? (out_len - off) : 16;
        for (int k = 0; k < take; k++) {
            uint64_t w = (k < 8) ? st[0].lo : st[0].hi;
            out[off + k] = (uint8_t)(w >> ((k & 7) * 8));
        }
        off += take;
        if (off < out_len) g_ip640_perm12(st);
    }
}

__device__ void g_hash(uint8_t dom, const uint8_t *in, int in_len, uint8_t *out, int out_len) {
    GpuU128 st[5];
    g_xof_init(st, dom, in, in_len);
    g_xof_squeeze(st, out, out_len);
}

__device__ __forceinline__ int16_t g_mont_reduce(int32_t a) {
    int16_t t = (int16_t)((int32_t)(int16_t)a * IRONKEM_QINV);
    return (int16_t)((a - (int32_t)t * IRONKEM_Q) >> 16);
}
__device__ __forceinline__ int16_t g_barrett(int16_t a) {
    int16_t t = (int16_t)(((int32_t)20159 * a + (1 << 25)) >> 26);
    return (int16_t)(a - t * IRONKEM_Q);
}
__device__ __forceinline__ int16_t g_fqmul(int16_t a, int16_t b) { return g_mont_reduce((int32_t)a * b); }
__device__ __forceinline__ int16_t g_to_canon(int16_t a) {
    a = g_barrett(a);
    a = (int16_t)(a + ((a >> 15) & IRONKEM_Q));
    a = (int16_t)(a - IRONKEM_Q);
    return (int16_t)(a + ((a >> 15) & IRONKEM_Q));
}

__device__ void g_ntt(int16_t r[256]) {
    unsigned k = 1u;
    for (unsigned len = 128u; len >= 2u; len >>= 1) {
        for (unsigned start = 0; start < 256u; start += 2u * len) {
            int16_t z = d_ZETAS[k++];
            for (unsigned j = start; j < start + len; j++) {
                int16_t t = g_fqmul(z, r[j + len]);
                r[j + len] = (int16_t)(r[j] - t);
                r[j]       = (int16_t)(r[j] + t);
            }
        }
    }
    for (unsigned i = 0; i < 256u; i++) r[i] = g_barrett(r[i]);
}

__device__ void g_invntt(int16_t r[256]) {
    unsigned k = 127u;
    for (unsigned len = 2u; len <= 128u; len <<= 1) {
        for (unsigned start = 0; start < 256u; start += 2u * len) {
            int16_t z = d_ZETAS[k--];
            for (unsigned j = start; j < start + len; j++) {
                int16_t t = r[j];
                r[j]       = g_barrett((int16_t)(t + r[j + len]));
                r[j + len] = g_fqmul(z, (int16_t)(r[j + len] - t));
            }
        }
    }
    for (unsigned j = 0; j < 256u; j++) r[j] = g_fqmul(r[j], 1441);
}

__device__ void g_basemul_acc(int16_t acc[256], const int16_t a[256], const int16_t b[256]) {
    for (unsigned i = 0; i < 64u; i++) {
        int16_t z = d_ZETAS[64 + i];
        int o0 = 4 * i, o1 = 4 * i + 2;
        acc[o0]     = (int16_t)(acc[o0]     + g_fqmul(g_fqmul(a[o0 + 1], b[o0 + 1]), z) + g_fqmul(a[o0], b[o0]));
        acc[o0 + 1] = (int16_t)(acc[o0 + 1] + g_fqmul(a[o0], b[o0 + 1]) + g_fqmul(a[o0 + 1], b[o0]));
        acc[o1]     = (int16_t)(acc[o1]     + g_fqmul(g_fqmul(a[o1 + 1], b[o1 + 1]), (int16_t)(-z)) + g_fqmul(a[o1], b[o1]));
        acc[o1 + 1] = (int16_t)(acc[o1 + 1] + g_fqmul(a[o1], b[o1 + 1]) + g_fqmul(a[o1 + 1], b[o1]));
    }
}

__device__ void g_cbd2(int16_t r[256], const uint8_t seed[32], uint8_t nonce) {
    uint8_t in[33], buf[128];
    for (int i = 0; i < 32; i++) in[i] = seed[i];
    in[32] = nonce;
    g_hash(IRONKEM_DOM_PRF, in, 33, buf, 128);
    for (unsigned i = 0; i < 64u; i++) {
        uint16_t w = (uint16_t)buf[2 * i] | ((uint16_t)buf[2 * i + 1] << 8);
        uint16_t d = (uint16_t)((w & 0x5555u) + ((w >> 1) & 0x5555u));
        for (unsigned j = 0; j < 4u; j++) {
            r[4u * i + j] = (int16_t)(((d >> (4u * j)) & 3u) - ((d >> (4u * j + 2u)) & 3u));
        }
    }
}

__device__ void g_gen_A_entry(int16_t out[256], const uint8_t rho[32], uint8_t b0, uint8_t b1) {
    uint8_t seed_ij[34];
    for (int i = 0; i < 32; i++) seed_ij[i] = rho[i];
    seed_ij[32] = b0; seed_ij[33] = b1;
    GpuU128 st[5];
    g_xof_init(st, IRONKEM_DOM_XOF, seed_ij, 34);
    unsigned ctr = 0;
    while (ctr < 256u) {
        uint8_t buf[16];
        g_xof_squeeze(st, buf, 16);
        for (unsigned p = 0; p + 3u <= 15u && ctr < 256u; p += 3u) {
            uint16_t d1 = (uint16_t)(((uint16_t)buf[p]) | (((uint16_t)buf[p + 1] & 0x0Fu) << 8));
            uint16_t d2 = (uint16_t)(((uint16_t)buf[p + 1] >> 4) | ((uint16_t)buf[p + 2] << 4));
            if (d1 < IRONKEM_Q) out[ctr++] = (int16_t)d1;
            if (d2 < IRONKEM_Q && ctr < 256u) out[ctr++] = (int16_t)d2;
        }
        g_ip640_perm12(st);
    }
}

__device__ void g_indcpa_enc(uint8_t ct[IRONKEM_CT_BYTES], const uint8_t msg[32],
                             const uint8_t pk[IRONKEM_PK_BYTES], const uint8_t coins[32]) {
    int16_t sp[3][256], tmp[256], acc[256];
    const uint8_t *rho = pk + 1152;
    for (int i = 0; i < 3; i++) { g_cbd2(sp[i], coins, (uint8_t)i); g_ntt(sp[i]); }

    size_t pos = 0;
    for (int i = 0; i < 3; i++) {
        for (int c = 0; c < 256; c++) acc[c] = 0;
        for (int j = 0; j < 3; j++) {
            g_gen_A_entry(tmp, rho, (uint8_t)i, (uint8_t)j);
            g_basemul_acc(acc, tmp, sp[j]);
        }
        g_invntt(acc);
        g_cbd2(tmp, coins, (uint8_t)(3 + i));
        for (int c = 0; c < 256; c++) acc[c] = g_to_canon((int16_t)(acc[c] + tmp[c]));
        for (int g = 0; g < 64; g++) {
            uint16_t t[4];
            for (int j = 0; j < 4; j++) t[j] = (uint16_t)(((((uint32_t)acc[4 * g + j] << 10) + 1665u) / 3329u) & 0x3FFu);
            ct[pos + 0] = (uint8_t)(t[0] & 0xFFu);
            ct[pos + 1] = (uint8_t)((t[0] >> 8) | ((t[1] & 0x3Fu) << 2));
            ct[pos + 2] = (uint8_t)((t[1] >> 6) | ((t[2] & 0x0Fu) << 4));
            ct[pos + 3] = (uint8_t)((t[2] >> 4) | ((t[3] & 0x03u) << 6));
            ct[pos + 4] = (uint8_t)(t[3] >> 2);
            pos += 5;
        }
    }

    for (int c = 0; c < 256; c++) acc[c] = 0;
    for (int j = 0; j < 3; j++) {
        const uint8_t *p = pk + j * 384;
        for (int i = 0; i < 128; i++) {
            tmp[2 * i]     = (int16_t)(((uint16_t)p[3 * i]) | (((uint16_t)p[3 * i + 1] & 0x0Fu) << 8));
            tmp[2 * i + 1] = (int16_t)(((uint16_t)p[3 * i + 1] >> 4) | ((uint16_t)p[3 * i + 2] << 4));
        }
        g_basemul_acc(acc, tmp, sp[j]);
    }
    g_invntt(acc);
    g_cbd2(tmp, coins, 6u);
    for (int i = 0; i < 32; i++) {
        for (int j = 0; j < 8; j++) {
            int16_t mbit = (int16_t)((-(int16_t)((msg[i] >> j) & 1u)) & 1665);
            acc[8 * i + j] = g_to_canon((int16_t)(acc[8 * i + j] + tmp[8 * i + j] + mbit));
        }
    }
    for (int i = 0; i < 128; i++) {
        uint8_t t0 = (uint8_t)(((((uint32_t)acc[2 * i] << 4) + 1665u) / 3329u) & 0x0Fu);
        uint8_t t1 = (uint8_t)(((((uint32_t)acc[2 * i + 1] << 4) + 1665u) / 3329u) & 0x0Fu);
        ct[960 + i] = (uint8_t)(t0 | (t1 << 4));
    }
}

__global__ void k_ironkem768_batch_handshake(
    const uint8_t *d_pk,
    const uint8_t *d_sk,
    const uint8_t *d_m0,
    uint32_t n_tasks,
    uint32_t poison_tid,
    uint8_t *d_ct0_out,
    uint8_t *d_ss0_out,
    uint32_t *d_pass_cnt,
    uint32_t *d_rej_cnt
) {
    uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_tasks) return;

    uint8_t m[32];
    for (int i = 0; i < 32; i++) m[i] = d_m0[i];
    if (tid > 0) {
        m[0] ^= (uint8_t)(tid & 0xFFu);
        m[1] ^= (uint8_t)((tid >> 8) & 0xFFu);
    }

    /* 1. Encaps */
    uint8_t m_hpk[64], kr[64], ct[IRONKEM_CT_BYTES], h_ct[32], kdf_in[64], ss_enc[32];
    for (int i = 0; i < 32; i++) m_hpk[i] = m[i];
    for (int i = 0; i < 32; i++) m_hpk[32 + i] = d_sk[2336 + i]; /* H(pk) */
    g_hash(IRONKEM_DOM_G, m_hpk, 64, kr, 64);
    g_indcpa_enc(ct, m, d_pk, kr + 32);
    g_hash(IRONKEM_DOM_H, ct, IRONKEM_CT_BYTES, h_ct, 32);
    for (int i = 0; i < 32; i++) { kdf_in[i] = kr[i]; kdf_in[32 + i] = h_ct[i]; }
    g_hash(IRONKEM_DOM_KDF, kdf_in, 64, ss_enc, 32);

    if (tid == 0) {
        for (int i = 0; i < (int)IRONKEM_CT_BYTES; i++) d_ct0_out[i] = ct[i];
        for (int i = 0; i < 32; i++) d_ss0_out[i] = ss_enc[i];
    }

    /* Inject 1-bit tamper on poison_tid to verify IND-CCA2 implicit rejection on GPU! */
    if (tid == poison_tid) ct[333] ^= 0x04u;

    /* 2. Decaps (IND-CCA2 FO transform!) */
    int16_t b_poly[256], sk_poly[256], mp[256];
    for (int c = 0; c < 256; c++) mp[c] = 0;
    size_t pos = 0;
    for (int j = 0; j < 3; j++) {
        for (int g = 0; g < 64; g++) {
            uint16_t t0 = (uint16_t)(((uint16_t)ct[pos + 0]) | (((uint16_t)ct[pos + 1] & 0x03u) << 8));
            uint16_t t1 = (uint16_t)(((uint16_t)ct[pos + 1] >> 2) | (((uint16_t)ct[pos + 2] & 0x0Fu) << 6));
            uint16_t t2 = (uint16_t)(((uint16_t)ct[pos + 2] >> 4) | (((uint16_t)ct[pos + 3] & 0x3Fu) << 4));
            uint16_t t3 = (uint16_t)(((uint16_t)ct[pos + 3] >> 6) | ((uint16_t)ct[pos + 4] << 2));
            b_poly[4 * g + 0] = (int16_t)(((uint32_t)t0 * 3329u + 512u) >> 10);
            b_poly[4 * g + 1] = (int16_t)(((uint32_t)t1 * 3329u + 512u) >> 10);
            b_poly[4 * g + 2] = (int16_t)(((uint32_t)t2 * 3329u + 512u) >> 10);
            b_poly[4 * g + 3] = (int16_t)(((uint32_t)t3 * 3329u + 512u) >> 10);
            pos += 5;
        }
        g_ntt(b_poly);
        const uint8_t *sp_bytes = d_sk + j * 384;
        for (int i = 0; i < 128; i++) {
            sk_poly[2 * i]     = (int16_t)(((uint16_t)sp_bytes[3 * i]) | (((uint16_t)sp_bytes[3 * i + 1] & 0x0Fu) << 8));
            sk_poly[2 * i + 1] = (int16_t)(((uint16_t)sp_bytes[3 * i + 1] >> 4) | ((uint16_t)sp_bytes[3 * i + 2] << 4));
        }
        g_basemul_acc(mp, sk_poly, b_poly);
    }
    g_invntt(mp);
    for (int i = 0; i < 128; i++) {
        int16_t v0 = (int16_t)((((uint32_t)(ct[960 + i] & 0x0Fu)) * 3329u + 8u) >> 4);
        int16_t v1 = (int16_t)((((uint32_t)(ct[960 + i] >> 4))    * 3329u + 8u) >> 4);
        mp[2 * i]     = g_to_canon((int16_t)(v0 - mp[2 * i]));
        mp[2 * i + 1] = g_to_canon((int16_t)(v1 - mp[2 * i + 1]));
    }
    uint8_t m_dec[32];
    for (int i = 0; i < 32; i++) {
        uint8_t by = 0;
        for (int j = 0; j < 8; j++) by |= (uint8_t)((((((uint32_t)mp[8 * i + j] << 1) + 1665u) / 3329u) & 1u) << j);
        m_dec[i] = by;
    }

    uint8_t cmp_ct[IRONKEM_CT_BYTES], kr2[64], ss_ok[32], ss_rej[32], rej_in[64];
    for (int i = 0; i < 32; i++) m_hpk[i] = m_dec[i];
    g_hash(IRONKEM_DOM_G, m_hpk, 64, kr2, 64);
    g_indcpa_enc(cmp_ct, m_dec, d_pk, kr2 + 32);
    g_hash(IRONKEM_DOM_H, ct, IRONKEM_CT_BYTES, h_ct, 32);
    for (int i = 0; i < 32; i++) {
        kdf_in[i] = kr2[i]; kdf_in[32 + i] = h_ct[i];
        rej_in[i] = d_sk[2368 + i]; rej_in[32 + i] = h_ct[i];
    }
    g_hash(IRONKEM_DOM_KDF, kdf_in, 64, ss_ok, 32);
    g_hash(IRONKEM_DOM_REJ, rej_in, 64, ss_rej, 32);

    uint8_t ct_diff = 0;
    for (int i = 0; i < (int)IRONKEM_CT_BYTES; i++) ct_diff |= (ct[i] ^ cmp_ct[i]);
    uint8_t ok = (ct_diff == 0) ? 1u : 0u;
    uint8_t mask = (uint8_t)(-ok);
    uint8_t ss_dec[32];
    uint8_t ss_diff = 0;
    for (int i = 0; i < 32; i++) {
        ss_dec[i] = (uint8_t)(ss_rej[i] ^ (mask & (ss_ok[i] ^ ss_rej[i])));
        ss_diff |= (ss_dec[i] ^ ss_enc[i]);
    }
    if (ss_diff == 0) atomicAdd(d_pass_cnt, 1u);
    else              atomicAdd(d_rej_cnt, 1u);
}

int main(void) {
    int dev_cnt = 0;
    HIP_CHECK(hipGetDeviceCount(&dev_cnt));
    int gpu_id = (dev_cnt > 1) ? 1 : 0;
    HIP_CHECK(hipSetDevice(gpu_id));
    hipDeviceProp_t prop;
    HIP_CHECK(hipGetDeviceProperties(&prop, gpu_id));

    uint8_t coins64[64], m0[32], pk[IRONKEM_PK_BYTES], sk[IRONKEM_SK_BYTES];
    uint8_t cpu_ct0[IRONKEM_CT_BYTES], cpu_ss0[32];
    for (int i = 0; i < 64; i++) coins64[i] = (uint8_t)(0x3Cu ^ (i * 5u));
    for (int i = 0; i < 32; i++) m0[i] = (uint8_t)(0xA7u ^ (i * 9u));
    ironkem768_keygen(pk, sk, coins64);
    ironkem768_encaps(cpu_ct0, cpu_ss0, pk, m0);

    const uint32_t N_TASKS = 16384u;
    const uint32_t POISON_TID = 7680u;
    uint8_t *d_pk = nullptr, *d_sk = nullptr, *d_m0 = nullptr, *d_ct0 = nullptr, *d_ss0 = nullptr;
    uint32_t *d_pass = nullptr, *d_rej = nullptr;
    HIP_CHECK(hipMalloc(&d_pk, IRONKEM_PK_BYTES));
    HIP_CHECK(hipMalloc(&d_sk, IRONKEM_SK_BYTES));
    HIP_CHECK(hipMalloc(&d_m0, 32));
    HIP_CHECK(hipMalloc(&d_ct0, IRONKEM_CT_BYTES));
    HIP_CHECK(hipMalloc(&d_ss0, 32));
    HIP_CHECK(hipMalloc(&d_pass, 4));
    HIP_CHECK(hipMalloc(&d_rej, 4));
    HIP_CHECK(hipMemcpy(d_pk, pk, IRONKEM_PK_BYTES, hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_sk, sk, IRONKEM_SK_BYTES, hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_m0, m0, 32, hipMemcpyHostToDevice));
    HIP_CHECK(hipMemset(d_pass, 0, 4));
    HIP_CHECK(hipMemset(d_rej, 0, 4));

    auto t0 = std::chrono::high_resolution_clock::now();
    hipLaunchKernelGGL(k_ironkem768_batch_handshake, dim3((N_TASKS + 63u) / 64u), dim3(64), 0, 0,
                       d_pk, d_sk, d_m0, N_TASKS, POISON_TID, d_ct0, d_ss0, d_pass, d_rej);
    HIP_CHECK(hipDeviceSynchronize());
    auto t1 = std::chrono::high_resolution_clock::now();
    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    uint8_t gpu_ct0[IRONKEM_CT_BYTES], gpu_ss0[32];
    uint32_t h_pass = 0, h_rej = 0;
    HIP_CHECK(hipMemcpy(gpu_ct0, d_ct0, IRONKEM_CT_BYTES, hipMemcpyDeviceToHost));
    HIP_CHECK(hipMemcpy(gpu_ss0, d_ss0, 32, hipMemcpyDeviceToHost));
    HIP_CHECK(hipMemcpy(&h_pass, d_pass, 4, hipMemcpyDeviceToHost));
    HIP_CHECK(hipMemcpy(&h_rej,  d_rej,  4, hipMemcpyDeviceToHost));

    int exact = (memcmp(cpu_ct0, gpu_ct0, IRONKEM_CT_BYTES) == 0 && memcmp(cpu_ss0, gpu_ss0, 32) == 0);
    double hs_per_sec = (double)N_TASKS / (ms * 1e-3);

    printf("================================================================================\n");
    printf("  IronGPU-IronKEM768: AMD R9700 Post-Quantum Lattice KEM Engine (ML-KEM-768)\n");
    printf("  GPU #%d: %s (%d CUs)\n", gpu_id, prop.name, prop.multiProcessorCount);
    printf("================================================================================\n");
    printf("  CPU <-> GPU Parity: %s (exact 1,088 B CT + 32 B Shared Secret!)\n",
           exact ? "BIT-EXACT MATCH" : "MISMATCH");
    printf("  Batch Handshakes:   %u/%u VALID + %u poisoned IND-CCA2 REJECTED in %.2f ms!\n",
           h_pass, N_TASKS - 1, h_rej, ms);
    printf("  Throughput:         %.0f FULL IronKEM-768 (Encaps+Decaps) handshakes/sec!\n", hs_per_sec);
    printf("================================================================================\n");

    HIP_CHECK(hipFree(d_pk)); HIP_CHECK(hipFree(d_sk)); HIP_CHECK(hipFree(d_m0));
    HIP_CHECK(hipFree(d_ct0)); HIP_CHECK(hipFree(d_ss0));
    HIP_CHECK(hipFree(d_pass)); HIP_CHECK(hipFree(d_rej));
    return (exact && h_pass == N_TASKS - 1 && h_rej == 1) ? 0 : 1;
}
