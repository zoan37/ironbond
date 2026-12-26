/*
 * ============================================================================
 * IronCA-640 v2 Sponge SDK: Post-Quantum Hash (`IronCA-Hash-512`),
 *                           XOF (`IronCA-XOF`), & Duplex AEAD (`IronCA-AEAD`)
 * ============================================================================
 * Software companion to our taped-out `sky130B` 130nm `IronCA-640 v2` chip
 * (`820 x 820 um`, 0 DRC 3-way, 0 LVS, 79.4 MHz Fmax, ZERO global wires!).
 *   - 640-bit state = 128-bit (16 B) rate + 512-bit (64 B) PQ sponge capacity
 *   - 12 rounds of Double-Margolus GF(2^5)-MDS (`>= 192 bits` Diff & Lin!)
 *   - 100% constant-time bitsliced `5 x 128b` execution (ZERO lookup tables!)
 * ============================================================================
 */
#ifndef IRONCA640_V2_SPONGE_H
#define IRONCA640_V2_SPONGE_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "ironca640_v2.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t lo[5];
    uint64_t hi[5];
} ica2_sponge_t;

static inline uint64_t ica2_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}
static inline void ica2_st64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static inline void ica2_permute_bs12(ica2_sponge_t *s) {
    static uint64_t rc_lo[12][5], rc_hi[12][5];
    static int rc_init = 0;
    if (!rc_init) {
        memset(rc_lo, 0, sizeof(rc_lo));
        memset(rc_hi, 0, sizeof(rc_hi));
        for (unsigned rnd = 0; rnd < 12u; rnd++) {
            for (unsigned r = 0; r < 8u; r++) {
                for (unsigned c = 0; c < 16u; c++) {
                    uint8_t rc = ica2_cell_rc(rnd, r, c);
                    unsigned idx = r * 16u + c;
                    for (unsigned b = 0; b < 5u; b++) {
                        if ((rc >> b) & 1u) {
                            if (idx < 64u) rc_lo[rnd][b] |= (1ULL << idx);
                            else           rc_hi[rnd][b] |= (1ULL << (idx - 64u));
                        }
                    }
                }
            }
        }
        rc_init = 1;
    }
    for (unsigned rnd = 0; rnd < 12u; rnd++) {
        for (int b = 0; b < 5; b++) { s->lo[b] ^= rc_lo[rnd][b]; s->hi[b] ^= rc_hi[rnd][b]; }

        /* 7-AND Gold APN S-box across all 128 cells in parallel */
        for (int half = 0; half < 2; half++) {
            uint64_t c0 = half ? s->hi[0] : s->lo[0];
            uint64_t c1 = half ? s->hi[1] : s->lo[1];
            uint64_t c2 = half ? s->hi[2] : s->lo[2];
            uint64_t c3 = half ? s->hi[3] : s->lo[3];
            uint64_t c4 = half ? s->hi[4] : s->lo[4];
            uint64_t c02 = c0 ^ c2, c01 = c0 ^ c1, c13 = c1 ^ c3;
            uint64_t a0 = c0 & c1, a1 = c0 & c4;
            uint64_t a2 = c02 & (c01 ^ c3), a3 = (c1 ^ c2) & c13;
            uint64_t a4 = (c01 ^ c2) & (c01 ^ c3 ^ c4), a5 = c3 & (c0 ^ c4);
            uint64_t a6 = (c02 ^ c3) & (c02 ^ c4);
            uint64_t s0 = ~(c01 ^ a3 ^ a1);
            uint64_t s1 = c2 ^ c3 ^ c4 ^ a0 ^ a5;
            uint64_t s2 = ~(c4 ^ c2 ^ a2 ^ a6);
            uint64_t s3 = c13 ^ c4 ^ c0 ^ a6 ^ a5;
            uint64_t s4 = ~(c3 ^ c01 ^ a4 ^ a5);
            if (half) { s->hi[0]=s0; s->hi[1]=s1; s->hi[2]=s2; s->hi[3]=s3; s->hi[4]=s4; }
            else      { s->lo[0]=s0; s->lo[1]=s1; s->lo[2]=s2; s->lo[3]=s3; s->lo[4]=s4; }
        }

        /* Double-Margolus 2x2 Involutory H(1,2,16,18) MDS (Even -> Odd) */
        const uint64_t EVEN_ROW = 0x0000FFFF0000FFFFULL;
        const uint64_t EVEN_COL = 0x5555555555555555ULL;
        for (int pass = 0; pass < 2; pass++) {
            uint64_t ul[5], uh[5], pl[5], ph[5];
            for (int b = 0; b < 5; b++) {
                uint64_t lo = s->lo[b], hi = s->hi[b];
                uint64_t vtl = (lo ^ (lo >> 16)) & EVEN_ROW, vth = (hi ^ (hi >> 16)) & EVEN_ROW;
                uint64_t vfl = vtl | (vtl << 16), vfh = vth | (vth << 16);
                ul[b] = ((vfl & EVEN_COL) << 1) | ((vfl >> 1) & EVEN_COL);
                uh[b] = ((vfh & EVEN_COL) << 1) | ((vfh >> 1) & EVEN_COL);
                uint64_t hll = (lo ^ (lo >> 1)) & EVEN_COL, hlh = (hi ^ (hi >> 1)) & EVEN_COL;
                uint64_t hfl = hll | (hll << 1), hfh = hlh | (hlh << 1);
                pl[b] = ((hfl & EVEN_ROW) << 16) | ((hfl >> 16) & EVEN_ROW);
                ph[b] = ((hfh & EVEN_ROW) << 16) | ((hfh >> 16) & EVEN_ROW);
            }
            uint64_t m2l[5]  = { ul[4], ul[0], ul[1]^ul[4], ul[2], ul[3] };
            uint64_t m2h[5]  = { uh[4], uh[0], uh[1]^uh[4], uh[2], uh[3] };
            uint64_t m16l[5] = { pl[1]^pl[4], pl[2], pl[1]^pl[3]^pl[4], pl[2]^pl[4], pl[0]^pl[3] };
            uint64_t m16h[5] = { ph[1]^ph[4], ph[2], ph[1]^ph[3]^ph[4], ph[2]^ph[4], ph[0]^ph[3] };
            for (int b = 0; b < 5; b++) { s->lo[b] ^= m2l[b] ^ m16l[b]; s->hi[b] ^= m2h[b] ^ m16h[b]; }
            if (pass == 0) {
                for (int b = 0; b < 5; b++) {
                    uint64_t rlo = (s->lo[b] >> 16) | (s->hi[b] << 48);
                    uint64_t rhi = (s->hi[b] >> 16) | (s->lo[b] << 48);
                    s->lo[b] = ((rlo >> 1) & ~0x8000800080008000ULL) | ((rlo & 0x0001000100010001ULL) << 15);
                    s->hi[b] = ((rhi >> 1) & ~0x8000800080008000ULL) | ((rhi & 0x0001000100010001ULL) << 15);
                }
            } else {
                for (int b = 0; b < 5; b++) {
                    uint64_t clo = ((s->lo[b] << 1) & ~0x0001000100010001ULL) | ((s->lo[b] & 0x8000800080008000ULL) >> 15);
                    uint64_t chi = ((s->hi[b] << 1) & ~0x0001000100010001ULL) | ((s->hi[b] & 0x8000800080008000ULL) >> 15);
                    s->lo[b] = (clo << 16) | (chi >> 48);
                    s->hi[b] = (chi << 16) | (clo >> 48);
                }
            }
        }
    }
}

/* IronCA-Hash-512 (256-bit PQ collision resistance, 512-bit preimage resistance) */
static inline void ironca_hash512(uint8_t out[64], const uint8_t *msg, size_t len) {
    ica2_sponge_t st;
    memset(&st, 0, sizeof(st));
    st.hi[4] = 0x49524F4E43413248ULL; /* "IRONCA2H" */
    st.lo[4] = 0x3531322D76320001ULL;
    ica2_permute_bs12(&st);

    while (len >= 16u) {
        st.lo[0] ^= ica2_le64(msg);
        st.hi[0] ^= ica2_le64(msg + 8);
        ica2_permute_bs12(&st);
        msg += 16u; len -= 16u;
    }
    uint8_t pad[16]; memset(pad, 0, sizeof(pad));
    if (len > 0u) memcpy(pad, msg, len);
    pad[len] = 0x80u;
    st.lo[0] ^= ica2_le64(pad);
    st.hi[0] ^= ica2_le64(pad + 8);
    st.lo[4] ^= 1ULL;
    ica2_permute_bs12(&st);

    for (int i = 0; i < 4; i++) {
        ica2_st64(out + i * 16,     st.lo[0]);
        ica2_st64(out + i * 16 + 8, st.hi[0]);
        if (i < 3) ica2_permute_bs12(&st);
    }
}

/* IronCA-AEAD-512: 256-bit Key, 128-bit Nonce, 512-bit PQ Capacity, 256-bit Tag */
static inline void ironca_aead_encrypt(const uint8_t key[32], const uint8_t nonce[16],
                                       const uint8_t *ad, size_t ad_len,
                                       const uint8_t *pt, size_t pt_len,
                                       uint8_t *ct, uint8_t tag[32]) {
    ica2_sponge_t st;
    memset(&st, 0, sizeof(st));
    st.lo[1] = ica2_le64(key +  0); st.hi[1] = ica2_le64(key +  8);
    st.lo[2] = ica2_le64(key + 16); st.hi[2] = ica2_le64(key + 24);
    st.lo[3] = ica2_le64(nonce + 0); st.hi[3] = ica2_le64(nonce + 8);
    st.hi[4] = 0x49524F4E43413241ULL; /* "IRONCA2A" */
    ica2_permute_bs12(&st);

    while (ad_len >= 16u) {
        st.lo[0] ^= ica2_le64(ad); st.hi[0] ^= ica2_le64(ad + 8);
        ica2_permute_bs12(&st); ad += 16u; ad_len -= 16u;
    }
    uint8_t pad[16]; memset(pad, 0, sizeof(pad));
    if (ad_len > 0u) memcpy(pad, ad, ad_len);
    pad[ad_len] = 0x80u;
    st.lo[0] ^= ica2_le64(pad); st.hi[0] ^= ica2_le64(pad + 8);
    st.lo[4] ^= 0x02ULL;
    ica2_permute_bs12(&st);

    while (pt_len >= 16u) {
        st.lo[0] ^= ica2_le64(pt); st.hi[0] ^= ica2_le64(pt + 8);
        ica2_st64(ct, st.lo[0]); ica2_st64(ct + 8, st.hi[0]);
        ica2_permute_bs12(&st); pt += 16u; ct += 16u; pt_len -= 16u;
    }
    uint8_t ks[16]; ica2_st64(ks, st.lo[0]); ica2_st64(ks + 8, st.hi[0]);
    for (size_t i = 0; i < pt_len; i++) ct[i] = (uint8_t)(pt[i] ^ ks[i]);
    memset(pad, 0, sizeof(pad));
    if (pt_len > 0u) memcpy(pad, pt, pt_len);
    pad[pt_len] = 0x80u;
    st.lo[0] ^= ica2_le64(pad); st.hi[0] ^= ica2_le64(pad + 8);

    /* Key-committing finalization */
    st.lo[1] ^= ica2_le64(key +  0); st.hi[1] ^= ica2_le64(key +  8);
    st.lo[2] ^= ica2_le64(key + 16); st.hi[2] ^= ica2_le64(key + 24);
    st.lo[4] ^= 0x04ULL;
    ica2_permute_bs12(&st);
    ica2_st64(tag +  0, st.lo[0]); ica2_st64(tag +  8, st.hi[0]);
    ica2_permute_bs12(&st);
    ica2_st64(tag + 16, st.lo[0]); ica2_st64(tag + 24, st.hi[0]);
}

static inline int ironca_aead_decrypt(const uint8_t key[32], const uint8_t nonce[16],
                                      const uint8_t *ad, size_t ad_len,
                                      const uint8_t *ct, size_t ct_len,
                                      const uint8_t tag[32], uint8_t *pt) {
    ica2_sponge_t st;
    memset(&st, 0, sizeof(st));
    st.lo[1] = ica2_le64(key +  0); st.hi[1] = ica2_le64(key +  8);
    st.lo[2] = ica2_le64(key + 16); st.hi[2] = ica2_le64(key + 24);
    st.lo[3] = ica2_le64(nonce + 0); st.hi[3] = ica2_le64(nonce + 8);
    st.hi[4] = 0x49524F4E43413241ULL;
    ica2_permute_bs12(&st);

    while (ad_len >= 16u) {
        st.lo[0] ^= ica2_le64(ad); st.hi[0] ^= ica2_le64(ad + 8);
        ica2_permute_bs12(&st); ad += 16u; ad_len -= 16u;
    }
    uint8_t pad[16]; memset(pad, 0, sizeof(pad));
    if (ad_len > 0u) memcpy(pad, ad, ad_len);
    pad[ad_len] = 0x80u;
    st.lo[0] ^= ica2_le64(pad); st.hi[0] ^= ica2_le64(pad + 8);
    st.lo[4] ^= 0x02ULL;
    ica2_permute_bs12(&st);

    size_t orig_len = ct_len;
    uint8_t *pt_base = pt;
    while (ct_len >= 16u) {
        uint64_t c0 = ica2_le64(ct), c1 = ica2_le64(ct + 8);
        ica2_st64(pt, st.lo[0] ^ c0); ica2_st64(pt + 8, st.hi[0] ^ c1);
        st.lo[0] = c0; st.hi[0] = c1;
        ica2_permute_bs12(&st); ct += 16u; pt += 16u; ct_len -= 16u;
    }
    uint8_t ks[16]; ica2_st64(ks, st.lo[0]); ica2_st64(ks + 8, st.hi[0]);
    for (size_t i = 0; i < ct_len; i++) pt[i] = (uint8_t)(ct[i] ^ ks[i]);
    memset(pad, 0, sizeof(pad));
    if (ct_len > 0u) memcpy(pad, pt, ct_len);
    pad[ct_len] = 0x80u;
    st.lo[0] ^= ica2_le64(pad); st.hi[0] ^= ica2_le64(pad + 8);

    st.lo[1] ^= ica2_le64(key +  0); st.hi[1] ^= ica2_le64(key +  8);
    st.lo[2] ^= ica2_le64(key + 16); st.hi[2] ^= ica2_le64(key + 24);
    st.lo[4] ^= 0x04ULL;
    ica2_permute_bs12(&st);
    uint8_t exp_tag[32];
    ica2_st64(exp_tag +  0, st.lo[0]); ica2_st64(exp_tag +  8, st.hi[0]);
    ica2_permute_bs12(&st);
    ica2_st64(exp_tag + 16, st.lo[0]); ica2_st64(exp_tag + 24, st.hi[0]);

    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(tag[i] ^ exp_tag[i]);
    if (diff != 0) {
        volatile uint8_t *vp = (volatile uint8_t *)pt_base;
        for (size_t i = 0; i < orig_len; i++) vp[i] = 0;
        return 0;
    }
    return 1;
}

#ifdef __cplusplus
}
#endif
#endif /* IRONCA640_V2_SPONGE_H */
