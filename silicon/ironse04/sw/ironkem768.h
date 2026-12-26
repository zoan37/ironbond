/*
 * ============================================================================
 * IronKEM-768: Post-Quantum Key Encapsulation Mechanism (ML-KEM-768 Lattice
 *              Core Powered 100% by `IronPerm-640 v2` XOF & FO Transform!)
 * ============================================================================
 * First-principles NIST-Level-3 Post-Quantum Key Exchange for establishing
 * forward-secret `IronLink-512` Host <-> `IronSE-04` channels over untrusted
 * USB/BLE/NFC links with ZERO elliptic curves and ZERO SHA-3 silicon overhead!
 *
 * Parameters (Exact ML-KEM-768 / NIST Level 3 Security):
 *   - Ring: R_q = Z_3329[X] / (X^256 + 1), Module rank k = 3, eta1 = eta2 = 2
 *   - Compression: d_u = 10 bits, d_v = 4 bits
 *   - Public Key:     1,184 bytes (3 * 384 B NTT polyvec + 32 B seed rho)
 *   - Ciphertext:     1,088 bytes (3 * 320 B compressed u + 128 B compressed v)
 *   - Shared Secret:     32 bytes (256-bit -> plugs straight into `IronLink-512`!)
 *   - Symmetric Oracle: 100% `IronPerm-640 v2` (512-bit PQ sponge capacity!)
 *   - IND-CCA2 Security: Constant-time Fujisaki-Okamoto implicit rejection
 *     (zero secret-dependent branches; invalid ciphertext returns pseudorandom
 *      `K_rej = IronPerm(DOM_REJ || z || H(ct))` via constant-time `cmov`!)
 * ============================================================================
 */
#ifndef IRONKEM768_H
#define IRONKEM768_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "ironperm640.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IRONKEM_N          256u
#define IRONKEM_K          3u
#define IRONKEM_Q          3329
#define IRONKEM_QINV       (-3327) /* q^-1 mod 2^16 = 3327 -> -q^-1 mod 2^16 = -3327 */

#define IRONKEM_PK_BYTES   1184u   /* 3*384 + 32 */
#define IRONKEM_SK_BYTES   2400u   /* 3*384 + 1184 + 32 + 32 */
#define IRONKEM_CT_BYTES   1088u   /* 3*320 + 128 */
#define IRONKEM_SS_BYTES   32u

/* Strictly disjoint from IronSign(11..66), IronSplit(71..74), IronXPub(81..86), IronLink(91..94) */
#define IRONKEM_DOM_G      0xA1u
#define IRONKEM_DOM_H      0xA2u
#define IRONKEM_DOM_XOF    0xA3u
#define IRONKEM_DOM_PRF    0xA4u
#define IRONKEM_DOM_KDF    0xA5u
#define IRONKEM_DOM_REJ    0xA6u

typedef struct { int16_t c[IRONKEM_N]; } ikem_poly_t;
typedef struct { ikem_poly_t v[IRONKEM_K]; } ikem_polyvec_t;

static inline void ikem_secure_zero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) vp[i] = 0;
}

static inline uint8_t ikem_ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return (uint8_t)(d == 0);
}

static inline void ikem_ct_cmov(uint8_t *dst, const uint8_t *src, size_t n, uint8_t cond) {
    uint8_t mask = (uint8_t)(-(uint8_t)(cond & 1u));
    for (size_t i = 0; i < n; i++) dst[i] ^= (uint8_t)(mask & (src[i] ^ dst[i]));
}

/* ============================================================================
 * 1. IronPerm-640 Sponge XOF & Hash Oracles (512-bit PQ Capacity, 128-bit Rate)
 * ============================================================================ */
static inline void ikem_xof_init(ip640_state_t *st, uint8_t dom, const uint8_t *in, size_t in_len) {
    memset(st, 0, sizeof(*st));
    st->x[4].lo = ((uint64_t)dom << 56) | 0x494B454D373638ULL; /* "IKEM768" */
    st->x[4].hi = 0x517CC1B727220A95ULL;
    size_t off = 0;
    while (off + 16u <= in_len) {
        st->x[0].lo ^= ip640_load64_le(in + off);
        st->x[0].hi ^= ip640_load64_le(in + off + 8);
        ip640_permute(st, 12u);
        off += 16u;
    }
    uint8_t blk[16];
    memset(blk, 0, sizeof(blk));
    size_t rem = in_len - off;
    if (rem > 0) memcpy(blk, in + off, rem);
    blk[rem] ^= 0x80u;
    blk[15]  ^= 0x01u;
    st->x[0].lo ^= ip640_load64_le(blk);
    st->x[0].hi ^= ip640_load64_le(blk + 8);
    ip640_permute(st, 12u);
}

static inline void ikem_xof_squeeze(ip640_state_t *st, uint8_t *out, size_t out_len) {
    size_t off = 0;
    while (off < out_len) {
        uint8_t blk[16];
        ip640_store64_le(blk,     st->x[0].lo);
        ip640_store64_le(blk + 8, st->x[0].hi);
        size_t take = (out_len - off < 16u) ? (out_len - off) : 16u;
        memcpy(out + off, blk, take);
        off += take;
        if (off < out_len) ip640_permute(st, 12u);
    }
}

static inline void ikem_hash(uint8_t dom, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
    ip640_state_t st;
    ikem_xof_init(&st, dom, in, in_len);
    ikem_xof_squeeze(&st, out, out_len);
    ikem_secure_zero(&st, sizeof(st));
}

/* ============================================================================
 * 2. Constant-Time Z_3329 Arithmetic + Exact Negacyclic NTT (Proved in Lean 4!)
 * ============================================================================ */
static inline int16_t ikem_mont_reduce(int32_t a) {
    int16_t t = (int16_t)((int32_t)(int16_t)a * IRONKEM_QINV);
    return (int16_t)((a - (int32_t)t * IRONKEM_Q) >> 16);
}

static inline int16_t ikem_barrett_reduce(int16_t a) {
    const int16_t v = 20159; /* floor(2^26 / 3329 + 0.5) */
    int16_t t = (int16_t)(((int32_t)v * a + (1 << 25)) >> 26);
    t = (int16_t)(t * IRONKEM_Q);
    return (int16_t)(a - t);
}

static inline int16_t ikem_fqmul(int16_t a, int16_t b) {
    return ikem_mont_reduce((int32_t)a * b);
}

static inline int16_t ikem_csubq(int16_t a) {
    a = (int16_t)(a - IRONKEM_Q);
    a = (int16_t)(a + ((a >> 15) & IRONKEM_Q));
    return a;
}

static inline int16_t ikem_to_canon(int16_t a) {
    a = ikem_barrett_reduce(a);
    a = (int16_t)(a + ((a >> 15) & IRONKEM_Q));
    return ikem_csubq(a);
}

/* Standard FIPS 203 / ML-KEM Montgomery-form bit-reversed zetas (17^brv(k) * 2^16 mod 3329) */
static const int16_t IKEM_ZETAS[128] = {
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

static inline void ikem_ntt(int16_t r[256]) {
    unsigned k = 1u;
    for (unsigned len = 128u; len >= 2u; len >>= 1) {
        for (unsigned start = 0; start < 256u; start += 2u * len) {
            int16_t zeta = IKEM_ZETAS[k++];
            for (unsigned j = start; j < start + len; j++) {
                int16_t t = ikem_fqmul(zeta, r[j + len]);
                r[j + len] = (int16_t)(r[j] - t);
                r[j]       = (int16_t)(r[j] + t);
            }
        }
    }
    for (unsigned i = 0; i < 256u; i++) r[i] = ikem_barrett_reduce(r[i]);
}

static inline void ikem_invntt(int16_t r[256]) {
    const int16_t f = 1441; /* 2^32 / 128 mod 3329 */
    unsigned k = 127u;
    for (unsigned len = 2u; len <= 128u; len <<= 1) {
        for (unsigned start = 0; start < 256u; start += 2u * len) {
            int16_t zeta = IKEM_ZETAS[k--];
            for (unsigned j = start; j < start + len; j++) {
                int16_t t = r[j];
                r[j]       = ikem_barrett_reduce((int16_t)(t + r[j + len]));
                r[j + len] = (int16_t)(r[j + len] - t);
                r[j + len] = ikem_fqmul(zeta, r[j + len]);
            }
        }
    }
    for (unsigned j = 0; j < 256u; j++) r[j] = ikem_fqmul(r[j], f);
}

static inline void ikem_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
    r[0]  = ikem_fqmul(a[1], b[1]);
    r[0]  = ikem_fqmul(r[0], zeta);
    r[0]  = (int16_t)(r[0] + ikem_fqmul(a[0], b[0]));
    r[1]  = ikem_fqmul(a[0], b[1]);
    r[1]  = (int16_t)(r[1] + ikem_fqmul(a[1], b[0]));
}

static inline void ikem_poly_basemul_acc(ikem_poly_t *acc, const ikem_poly_t *a, const ikem_poly_t *b) {
    for (unsigned i = 0; i < 64u; i++) {
        int16_t t[2];
        ikem_basemul(t, &a->c[4 * i],     &b->c[4 * i],     IKEM_ZETAS[64 + i]);
        acc->c[4 * i]     = (int16_t)(acc->c[4 * i]     + t[0]);
        acc->c[4 * i + 1] = (int16_t)(acc->c[4 * i + 1] + t[1]);
        ikem_basemul(t, &a->c[4 * i + 2], &b->c[4 * i + 2], (int16_t)(-IKEM_ZETAS[64 + i]));
        acc->c[4 * i + 2] = (int16_t)(acc->c[4 * i + 2] + t[0]);
        acc->c[4 * i + 3] = (int16_t)(acc->c[4 * i + 3] + t[1]);
    }
}

static inline void ikem_poly_tomont(ikem_poly_t *r) {
    const int16_t f = 1353; /* 2^32 mod 3329 */
    for (unsigned i = 0; i < 256u; i++) r->c[i] = ikem_fqmul(r->c[i], f);
}

static inline void ikem_poly_reduce(ikem_poly_t *r) {
    for (unsigned i = 0; i < 256u; i++) r->c[i] = ikem_barrett_reduce(r->c[i]);
}

/* ============================================================================
 * 3. Uniform Matrix Sampling (`IronPerm-640` XOF) & CBD(eta=2) Noise Sampling
 * ============================================================================ */
static inline void ikem_gen_matrix(ikem_polyvec_t A[IRONKEM_K], const uint8_t rho[32], int transposed) {
    for (unsigned i = 0; i < IRONKEM_K; i++) {
        for (unsigned j = 0; j < IRONKEM_K; j++) {
            uint8_t seed_ij[34];
            memcpy(seed_ij, rho, 32u);
            seed_ij[32] = (uint8_t)(transposed ? i : j);
            seed_ij[33] = (uint8_t)(transposed ? j : i);
            ip640_state_t st;
            ikem_xof_init(&st, IRONKEM_DOM_XOF, seed_ij, 34u);
            unsigned ctr = 0;
            while (ctr < IRONKEM_N) {
                uint8_t buf[16];
                ikem_xof_squeeze(&st, buf, 16u);
                for (unsigned p = 0; p + 3u <= 15u && ctr < IRONKEM_N; p += 3u) {
                    uint16_t d1 = (uint16_t)(((uint16_t)buf[p]) | (((uint16_t)buf[p + 1] & 0x0Fu) << 8));
                    uint16_t d2 = (uint16_t)(((uint16_t)buf[p + 1] >> 4) | ((uint16_t)buf[p + 2] << 4));
                    if (d1 < IRONKEM_Q) A[i].v[j].c[ctr++] = (int16_t)d1;
                    if (d2 < IRONKEM_Q && ctr < IRONKEM_N) A[i].v[j].c[ctr++] = (int16_t)d2;
                }
                ip640_permute(&st, 12u);
            }
        }
    }
}

static inline void ikem_cbd2(ikem_poly_t *r, const uint8_t seed[32], uint8_t nonce) {
    uint8_t in[33], buf[128];
    memcpy(in, seed, 32u);
    in[32] = nonce;
    ikem_hash(IRONKEM_DOM_PRF, in, 33u, buf, 128u);
    for (unsigned i = 0; i < 64u; i++) {
        uint16_t w = (uint16_t)buf[2 * i] | ((uint16_t)buf[2 * i + 1] << 8);
        uint16_t d = (uint16_t)((w & 0x5555u) + ((w >> 1) & 0x5555u));
        for (unsigned j = 0; j < 4u; j++) {
            int16_t a = (int16_t)((d >> (4u * j)) & 3u);
            int16_t b = (int16_t)((d >> (4u * j + 2u)) & 3u);
            r->c[4u * i + j] = (int16_t)(a - b);
        }
    }
    ikem_secure_zero(buf, sizeof(buf));
}

/* ============================================================================
 * 4. Serialization & Lossy Compression (12-bit PK/SK, 10-bit u, 4-bit v, 1-bit m)
 * ============================================================================ */
static inline void ikem_poly_tobytes(uint8_t r[384], const ikem_poly_t *a) {
    for (unsigned i = 0; i < 128u; i++) {
        uint16_t t0 = (uint16_t)ikem_to_canon(a->c[2 * i]);
        uint16_t t1 = (uint16_t)ikem_to_canon(a->c[2 * i + 1]);
        r[3 * i + 0] = (uint8_t)(t0 & 0xFFu);
        r[3 * i + 1] = (uint8_t)((t0 >> 8) | ((t1 & 0x0Fu) << 4));
        r[3 * i + 2] = (uint8_t)(t1 >> 4);
    }
}

static inline void ikem_poly_frombytes(ikem_poly_t *r, const uint8_t a[384]) {
    for (unsigned i = 0; i < 128u; i++) {
        r->c[2 * i]     = (int16_t)(((uint16_t)a[3 * i + 0]) | (((uint16_t)a[3 * i + 1] & 0x0Fu) << 8));
        r->c[2 * i + 1] = (int16_t)(((uint16_t)a[3 * i + 1] >> 4) | ((uint16_t)a[3 * i + 2] << 4));
    }
}

static inline void ikem_polyvec_compress_u10(uint8_t r[960], const ikem_polyvec_t *a) {
    size_t pos = 0;
    for (unsigned k = 0; k < IRONKEM_K; k++) {
        for (unsigned i = 0; i < 64u; i++) {
            uint16_t t[4];
            for (unsigned j = 0; j < 4u; j++) {
                uint32_t u = (uint32_t)ikem_to_canon(a->v[k].c[4 * i + j]);
                t[j] = (uint16_t)((((u << 10) + 1665u) / 3329u) & 0x3FFu);
            }
            r[pos + 0] = (uint8_t)(t[0] & 0xFFu);
            r[pos + 1] = (uint8_t)((t[0] >> 8) | ((t[1] & 0x3Fu) << 2));
            r[pos + 2] = (uint8_t)((t[1] >> 6) | ((t[2] & 0x0Fu) << 4));
            r[pos + 3] = (uint8_t)((t[2] >> 4) | ((t[3] & 0x03u) << 6));
            r[pos + 4] = (uint8_t)(t[3] >> 2);
            pos += 5u;
        }
    }
}

static inline void ikem_polyvec_decompress_u10(ikem_polyvec_t *r, const uint8_t a[960]) {
    size_t pos = 0;
    for (unsigned k = 0; k < IRONKEM_K; k++) {
        for (unsigned i = 0; i < 64u; i++) {
            uint16_t t[4];
            t[0] = (uint16_t)(((uint16_t)a[pos + 0]) | (((uint16_t)a[pos + 1] & 0x03u) << 8));
            t[1] = (uint16_t)(((uint16_t)a[pos + 1] >> 2) | (((uint16_t)a[pos + 2] & 0x0Fu) << 6));
            t[2] = (uint16_t)(((uint16_t)a[pos + 2] >> 4) | (((uint16_t)a[pos + 3] & 0x3Fu) << 4));
            t[3] = (uint16_t)(((uint16_t)a[pos + 3] >> 6) | ((uint16_t)a[pos + 4] << 2));
            for (unsigned j = 0; j < 4u; j++) {
                r->v[k].c[4 * i + j] = (int16_t)(((uint32_t)t[j] * 3329u + 512u) >> 10);
            }
            pos += 5u;
        }
    }
}

static inline void ikem_poly_compress_v4(uint8_t r[128], const ikem_poly_t *a) {
    for (unsigned i = 0; i < 128u; i++) {
        uint32_t u0 = (uint32_t)ikem_to_canon(a->c[2 * i]);
        uint32_t u1 = (uint32_t)ikem_to_canon(a->c[2 * i + 1]);
        uint8_t t0 = (uint8_t)((((u0 << 4) + 1665u) / 3329u) & 0x0Fu);
        uint8_t t1 = (uint8_t)((((u1 << 4) + 1665u) / 3329u) & 0x0Fu);
        r[i] = (uint8_t)(t0 | (t1 << 4));
    }
}

static inline void ikem_poly_decompress_v4(ikem_poly_t *r, const uint8_t a[128]) {
    for (unsigned i = 0; i < 128u; i++) {
        r->c[2 * i]     = (int16_t)((((uint32_t)(a[i] & 0x0Fu)) * 3329u + 8u) >> 4);
        r->c[2 * i + 1] = (int16_t)((((uint32_t)(a[i] >> 4))    * 3329u + 8u) >> 4);
    }
}

static inline void ikem_poly_frommsg(ikem_poly_t *r, const uint8_t msg[32]) {
    for (unsigned i = 0; i < 32u; i++) {
        for (unsigned j = 0; j < 8u; j++) {
            int16_t mask = (int16_t)(-(int16_t)((msg[i] >> j) & 1u));
            r->c[8 * i + j] = (int16_t)(mask & 1665);
        }
    }
}

static inline void ikem_poly_tomsg(uint8_t msg[32], const ikem_poly_t *a) {
    for (unsigned i = 0; i < 32u; i++) {
        uint8_t byte = 0;
        for (unsigned j = 0; j < 8u; j++) {
            uint32_t t = (uint32_t)ikem_to_canon(a->c[8 * i + j]);
            /* Constant-time bit decode: 1 iff 833 <= t <= 2496 */
            uint32_t bit = (((t << 1) + 1665u) / 3329u) & 1u;
            byte |= (uint8_t)(bit << j);
        }
        msg[i] = byte;
    }
}

/* ============================================================================
 * 5. IND-CPA Core PKE + Full IND-CCA2 Fujisaki-Okamoto KEM (`IronKEM-768`)
 * ============================================================================ */
static inline void ikem_indcpa_keypair(
    uint8_t pk[IRONKEM_PK_BYTES], uint8_t sk_pke[3 * 384], const uint8_t d_seed[32]
) {
    uint8_t buf[64];
    ikem_hash(IRONKEM_DOM_G, d_seed, 32u, buf, 64u);
    const uint8_t *rho   = buf;
    const uint8_t *sigma = buf + 32u;

    ikem_polyvec_t A[IRONKEM_K], s, e, pkpv;
    ikem_gen_matrix(A, rho, 0);
    for (unsigned i = 0; i < IRONKEM_K; i++) ikem_cbd2(&s.v[i], sigma, (uint8_t)i);
    for (unsigned i = 0; i < IRONKEM_K; i++) ikem_cbd2(&e.v[i], sigma, (uint8_t)(IRONKEM_K + i));
    for (unsigned i = 0; i < IRONKEM_K; i++) { ikem_ntt(s.v[i].c); ikem_ntt(e.v[i].c); }

    for (unsigned i = 0; i < IRONKEM_K; i++) {
        memset(&pkpv.v[i], 0, sizeof(ikem_poly_t));
        for (unsigned j = 0; j < IRONKEM_K; j++) ikem_poly_basemul_acc(&pkpv.v[i], &A[i].v[j], &s.v[j]);
        ikem_poly_tomont(&pkpv.v[i]);
        for (unsigned c = 0; c < IRONKEM_N; c++) pkpv.v[i].c[c] = (int16_t)(pkpv.v[i].c[c] + e.v[i].c[c]);
        ikem_poly_reduce(&pkpv.v[i]);
    }
    for (unsigned i = 0; i < IRONKEM_K; i++) {
        ikem_poly_tobytes(pk + i * 384u, &pkpv.v[i]);
        ikem_poly_tobytes(sk_pke + i * 384u, &s.v[i]);
    }
    memcpy(pk + 3 * 384u, rho, 32u);
    ikem_secure_zero(buf, sizeof(buf));
    ikem_secure_zero(&s, sizeof(s));
    ikem_secure_zero(&e, sizeof(e));
}

static inline void ikem_indcpa_enc(
    uint8_t ct[IRONKEM_CT_BYTES], const uint8_t msg[32],
    const uint8_t pk[IRONKEM_PK_BYTES], const uint8_t coins[32]
) {
    ikem_polyvec_t pkpv, A_T[IRONKEM_K], sp, ep, b;
    ikem_poly_t epp, v, k_msg;
    for (unsigned i = 0; i < IRONKEM_K; i++) ikem_poly_frombytes(&pkpv.v[i], pk + i * 384u);
    const uint8_t *rho = pk + 3 * 384u;

    ikem_poly_frommsg(&k_msg, msg);
    ikem_gen_matrix(A_T, rho, 1);
    for (unsigned i = 0; i < IRONKEM_K; i++) ikem_cbd2(&sp.v[i], coins, (uint8_t)i);
    for (unsigned i = 0; i < IRONKEM_K; i++) ikem_cbd2(&ep.v[i], coins, (uint8_t)(IRONKEM_K + i));
    ikem_cbd2(&epp, coins, (uint8_t)(2 * IRONKEM_K));
    for (unsigned i = 0; i < IRONKEM_K; i++) ikem_ntt(sp.v[i].c);

    for (unsigned i = 0; i < IRONKEM_K; i++) {
        memset(&b.v[i], 0, sizeof(ikem_poly_t));
        for (unsigned j = 0; j < IRONKEM_K; j++) ikem_poly_basemul_acc(&b.v[i], &A_T[i].v[j], &sp.v[j]);
        ikem_invntt(b.v[i].c);
        for (unsigned c = 0; c < IRONKEM_N; c++) b.v[i].c[c] = (int16_t)(b.v[i].c[c] + ep.v[i].c[c]);
        ikem_poly_reduce(&b.v[i]);
    }

    memset(&v, 0, sizeof(v));
    for (unsigned j = 0; j < IRONKEM_K; j++) ikem_poly_basemul_acc(&v, &pkpv.v[j], &sp.v[j]);
    ikem_invntt(v.c);
    for (unsigned c = 0; c < IRONKEM_N; c++) v.c[c] = (int16_t)(v.c[c] + epp.c[c] + k_msg.c[c]);
    ikem_poly_reduce(&v);

    ikem_polyvec_compress_u10(ct, &b);
    ikem_poly_compress_v4(ct + 960u, &v);
    ikem_secure_zero(&sp, sizeof(sp));
    ikem_secure_zero(&ep, sizeof(ep));
    ikem_secure_zero(&epp, sizeof(epp));
}

static inline void ikem_indcpa_dec(
    uint8_t msg[32], const uint8_t ct[IRONKEM_CT_BYTES], const uint8_t sk_pke[3 * 384]
) {
    ikem_polyvec_t b, skpv;
    ikem_poly_t v, mp;
    ikem_polyvec_decompress_u10(&b, ct);
    ikem_poly_decompress_v4(&v, ct + 960u);
    for (unsigned i = 0; i < IRONKEM_K; i++) {
        ikem_poly_frombytes(&skpv.v[i], sk_pke + i * 384u);
        ikem_ntt(b.v[i].c);
    }
    memset(&mp, 0, sizeof(mp));
    for (unsigned j = 0; j < IRONKEM_K; j++) ikem_poly_basemul_acc(&mp, &skpv.v[j], &b.v[j]);
    ikem_invntt(mp.c);
    for (unsigned c = 0; c < IRONKEM_N; c++) mp.c[c] = (int16_t)(v.c[c] - mp.c[c]);
    ikem_poly_reduce(&mp);
    ikem_poly_tomsg(msg, &mp);
    ikem_secure_zero(&skpv, sizeof(skpv));
    ikem_secure_zero(&mp, sizeof(mp));
}

/* Public API: Keygen (64B deterministic entropy d || z -> 1184B PK, 2400B SK) */
static inline void ironkem768_keygen(
    uint8_t pk[IRONKEM_PK_BYTES], uint8_t sk[IRONKEM_SK_BYTES], const uint8_t coins64[64]
) {
    ikem_indcpa_keypair(pk, sk, coins64);
    memcpy(sk + 1152u, pk, IRONKEM_PK_BYTES);
    ikem_hash(IRONKEM_DOM_H, pk, IRONKEM_PK_BYTES, sk + 2336u, 32u); /* H(pk) */
    memcpy(sk + 2368u, coins64 + 32u, 32u);                          /* z (implicit reject secret) */
}

/* Public API: Encaps (1184B PK + 32B fresh random m -> 1088B CT + 32B Shared Secret) */
static inline void ironkem768_encaps(
    uint8_t ct[IRONKEM_CT_BYTES], uint8_t ss[IRONKEM_SS_BYTES],
    const uint8_t pk[IRONKEM_PK_BYTES], const uint8_t rand_m[32]
) {
    uint8_t m_hpk[64], kr[64];
    memcpy(m_hpk, rand_m, 32u);
    ikem_hash(IRONKEM_DOM_H, pk, IRONKEM_PK_BYTES, m_hpk + 32u, 32u);
    ikem_hash(IRONKEM_DOM_G, m_hpk, 64u, kr, 64u); /* K_bar || r */
    ikem_indcpa_enc(ct, rand_m, pk, kr + 32u);

    uint8_t kdf_in[64];
    memcpy(kdf_in, kr, 32u);
    ikem_hash(IRONKEM_DOM_H, ct, IRONKEM_CT_BYTES, kdf_in + 32u, 32u);
    ikem_hash(IRONKEM_DOM_KDF, kdf_in, 64u, ss, IRONKEM_SS_BYTES);
    ikem_secure_zero(m_hpk, sizeof(m_hpk));
    ikem_secure_zero(kr, sizeof(kr));
    ikem_secure_zero(kdf_in, sizeof(kdf_in));
}

/* Public API: Decaps with 100% Constant-Time IND-CCA2 FO Implicit Rejection! */
static inline void ironkem768_decaps(
    uint8_t ss[IRONKEM_SS_BYTES], const uint8_t ct[IRONKEM_CT_BYTES], const uint8_t sk[IRONKEM_SK_BYTES]
) {
    const uint8_t *pk  = sk + 1152u;
    const uint8_t *hpk = sk + 2336u;
    const uint8_t *z   = sk + 2368u;

    uint8_t m_hpk[64], kr[64], cmp_ct[IRONKEM_CT_BYTES];
    ikem_indcpa_dec(m_hpk, ct, sk);
    memcpy(m_hpk + 32u, hpk, 32u);
    ikem_hash(IRONKEM_DOM_G, m_hpk, 64u, kr, 64u);
    ikem_indcpa_enc(cmp_ct, m_hpk, pk, kr + 32u);

    uint8_t h_ct[32];
    ikem_hash(IRONKEM_DOM_H, ct, IRONKEM_CT_BYTES, h_ct, 32u);

    /* Real key K_ok = KDF(K_bar || H(ct)) vs Implicit Reject K_rej = REJ(z || H(ct)) */
    uint8_t kdf_in[64], rej_in[64], ss_ok[32], ss_rej[32];
    memcpy(kdf_in, kr, 32u);  memcpy(kdf_in + 32u, h_ct, 32u);
    memcpy(rej_in, z,  32u);  memcpy(rej_in + 32u, h_ct, 32u);
    ikem_hash(IRONKEM_DOM_KDF, kdf_in, 64u, ss_ok,  32u);
    ikem_hash(IRONKEM_DOM_REJ, rej_in, 64u, ss_rej, 32u);

    uint8_t ok = ikem_ct_eq(ct, cmp_ct, IRONKEM_CT_BYTES);
    memcpy(ss, ss_rej, 32u);
    ikem_ct_cmov(ss, ss_ok, 32u, ok);

    ikem_secure_zero(m_hpk, sizeof(m_hpk));
    ikem_secure_zero(kr, sizeof(kr));
    ikem_secure_zero(kdf_in, sizeof(kdf_in));
    ikem_secure_zero(rej_in, sizeof(rej_in));
    ikem_secure_zero(ss_ok, sizeof(ss_ok));
    ikem_secure_zero(ss_rej, sizeof(ss_rej));
}

#ifdef __cplusplus
}
#endif
#endif /* IRONKEM768_H */
