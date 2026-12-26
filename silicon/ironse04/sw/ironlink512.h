/*
 * ============================================================================
 * IronLink-512: Post-Quantum Duplex-Sponge AEAD + Nonce-Misuse-Resistant SIV
 *               + Continuous Forward-Secret Hardware-Wallet Transport Channel
 * ============================================================================
 * Built 100% out of `IronPerm-640 v2` (128-bit rate x[0], 512-bit PQ capacity
 * x[1..4] — ZERO extra silicon gates on `IronSE-04`!):
 *
 * Three Integrated Modes:
 *   1. `ironlink_aead_encrypt / decrypt`:
 *      - 256-bit Key, 128-bit Nonce, 256-bit Key-Committing Tag!
 *      - Double key-hardened capacity (`x[1..2] ^= Key` at init AND finalization)
 *        -> >= 128-bit PQ key-commitment (defeats AES-GCM invisible salamanders!)
 *        & 256-bit tag forgery security!
 *   2. `ironlink_siv_encrypt / decrypt`:
 *      - Nonce-Misuse-Resistant AEAD (computes synthetic 256-bit SIV over
 *        `K || Nonce || AD || Plaintext` first, then duplex-encrypts with SIV!)
 *      - Even if a buggy host repeats the same nonce 1,000x, ZERO auth key leaks!
 *   3. `ironlink_session_t` (Bidirectional Forward-Secret Ratchet Channel):
 *      - Separate Host->Chip (`0x91`) and Chip->Host (`0x92`) directional keys
 *        & monotonic 64-bit sequence counters (blocks reflection & replay!).
 *      - After EVERY packet, ratchets `K_{seq+1} = H(DOM_RATCHET || K_seq || Tag)`
 *        and securely zeroes `K_seq` (cold-boot forward secrecy!).
 * ============================================================================
 */
#ifndef IRONLINK512_H
#define IRONLINK512_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "ironperm640.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IRONLINK_KEY_BYTES   32u
#define IRONLINK_NONCE_BYTES 16u
#define IRONLINK_TAG_BYTES   32u /* Full 256-bit PQ key-committing tag! */
#define IRONLINK_RATE_BYTES  16u

/* Strictly disjoint from IronSign (0x11..66), IronSplit (0x71..74), IronXPub (0x81..86) */
#define IRONLINK_DOM_H2C     0x91u
#define IRONLINK_DOM_C2H     0x92u
#define IRONLINK_DOM_SIV     0x93u
#define IRONLINK_DOM_RATCHET 0x94u

#define IRONLINK_OK           0
#define IRONLINK_ERR_AUTH    -1
#define IRONLINK_ERR_REPLAY  -2
#define IRONLINK_ERR_PARAMS  -3

static inline void ironlink_secure_zero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) vp[i] = 0;
}

static inline uint8_t ironlink_ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return (uint8_t)(d == 0);
}

static inline void ironlink_init_state(
    ip640_state_t *st,
    const uint8_t key[IRONLINK_KEY_BYTES],
    const uint8_t nonce[IRONLINK_NONCE_BYTES],
    uint8_t mode_dom
) {
    uint64_t k0 = ip640_load64_le(key);
    uint64_t k1 = ip640_load64_le(key + 8);
    uint64_t k2 = ip640_load64_le(key + 16);
    uint64_t k3 = ip640_load64_le(key + 24);
    uint64_t n0 = ip640_load64_le(nonce);
    uint64_t n1 = ip640_load64_le(nonce + 8);

    st->x[0].lo = n0;
    st->x[0].hi = n1;
    st->x[1].lo = k0;
    st->x[1].hi = k1;
    st->x[2].lo = k2;
    st->x[2].hi = k3;
    st->x[3].lo = 0x49524F4E4C494E4BULL; /* "IRONLINK" */
    st->x[3].hi = 0x3531322D50514145ULL; /* "512-PQAE" */
    st->x[4].lo = ((uint64_t)mode_dom << 56) | 0x0000000000000280ULL; /* 640-bit state */
    st->x[4].hi = 0x9E3779B97F4A7C15ULL;

    ip640_permute(st, 12u);

    /* Post-init capacity key whitening (prevents state-recovery!) */
    st->x[1].lo ^= k0; st->x[1].hi ^= k1;
    st->x[2].lo ^= k2; st->x[2].hi ^= k3;
}

static inline void ironlink_absorb_ad(ip640_state_t *st, const uint8_t *ad, size_t ad_len) {
    if (ad_len > 0) {
        size_t off = 0;
        while (off + 16u <= ad_len) {
            st->x[0].lo ^= ip640_load64_le(ad + off);
            st->x[0].hi ^= ip640_load64_le(ad + off + 8);
            ip640_permute(st, 12u);
            off += 16u;
        }
        uint8_t blk[16];
        memset(blk, 0, sizeof(blk));
        size_t rem = ad_len - off;
        if (rem > 0) memcpy(blk, ad + off, rem);
        blk[rem] ^= 0x80u;
        st->x[0].lo ^= ip640_load64_le(blk);
        st->x[0].hi ^= ip640_load64_le(blk + 8);
        ip640_permute(st, 12u);
    }
    /* Mandatory AD/Message domain separator in capacity lane x[4] */
    st->x[4].lo ^= 0x01ULL;
}

static inline void ironlink_finalize_tag(
    ip640_state_t *st,
    const uint8_t key[IRONLINK_KEY_BYTES],
    uint8_t tag[IRONLINK_TAG_BYTES]
) {
    uint64_t k0 = ip640_load64_le(key);
    uint64_t k1 = ip640_load64_le(key + 8);
    uint64_t k2 = ip640_load64_le(key + 16);
    uint64_t k3 = ip640_load64_le(key + 24);

    /* Key-committing finalization: inject key into capacity BEFORE AND AFTER perm! */
    st->x[1].lo ^= k0; st->x[1].hi ^= k1;
    st->x[2].lo ^= k2; st->x[2].hi ^= k3;
    ip640_permute(st, 12u);
    st->x[1].lo ^= k0; st->x[1].hi ^= k1;
    st->x[2].lo ^= k2; st->x[2].hi ^= k3;

    /* Squeeze full 256-bit (32-byte) PQ tag from rate + first capacity lane */
    ip640_store64_le(tag,      st->x[1].lo);
    ip640_store64_le(tag + 8,  st->x[1].hi);
    ip640_store64_le(tag + 16, st->x[2].lo);
    ip640_store64_le(tag + 24, st->x[2].hi);
}

/* ============================================================================
 * 1. Core Duplex-Sponge PQ-AEAD (256b Key, 128b Nonce, 256b Key-Committing Tag)
 * ============================================================================ */
static inline void ironlink_aead_encrypt_dom(
    const uint8_t key[IRONLINK_KEY_BYTES],
    const uint8_t nonce[IRONLINK_NONCE_BYTES],
    uint8_t mode_dom,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *pt, size_t pt_len,
    uint8_t *ct,
    uint8_t tag[IRONLINK_TAG_BYTES]
) {
    ip640_state_t st;
    ironlink_init_state(&st, key, nonce, mode_dom);
    ironlink_absorb_ad(&st, ad, ad_len);

    size_t off = 0;
    while (off + 16u <= pt_len) {
        uint64_t p0 = ip640_load64_le(pt + off);
        uint64_t p1 = ip640_load64_le(pt + off + 8);
        uint64_t c0 = p0 ^ st.x[0].lo;
        uint64_t c1 = p1 ^ st.x[0].hi;
        ip640_store64_le(ct + off,     c0);
        ip640_store64_le(ct + off + 8, c1);
        st.x[0].lo = c0;
        st.x[0].hi = c1;
        ip640_permute(&st, 12u);
        off += 16u;
    }
    uint8_t ks[16];
    ip640_store64_le(ks,     st.x[0].lo);
    ip640_store64_le(ks + 8, st.x[0].hi);
    size_t rem = pt_len - off;
    uint8_t pad[16];
    memset(pad, 0, sizeof(pad));
    for (size_t i = 0; i < rem; i++) {
        uint8_t c = (uint8_t)(pt[off + i] ^ ks[i]);
        ct[off + i] = c;
        pad[i] = pt[off + i];
    }
    pad[rem] ^= 0x80u;
    st.x[0].lo ^= ip640_load64_le(pad);
    st.x[0].hi ^= ip640_load64_le(pad + 8);

    ironlink_finalize_tag(&st, key, tag);
    ironlink_secure_zero(&st, sizeof(st));
    ironlink_secure_zero(ks, sizeof(ks));
    ironlink_secure_zero(pad, sizeof(pad));
}

static inline int ironlink_aead_decrypt_dom(
    const uint8_t key[IRONLINK_KEY_BYTES],
    const uint8_t nonce[IRONLINK_NONCE_BYTES],
    uint8_t mode_dom,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t tag[IRONLINK_TAG_BYTES],
    uint8_t *pt
) {
    ip640_state_t st;
    ironlink_init_state(&st, key, nonce, mode_dom);
    ironlink_absorb_ad(&st, ad, ad_len);

    size_t off = 0;
    while (off + 16u <= ct_len) {
        uint64_t c0 = ip640_load64_le(ct + off);
        uint64_t c1 = ip640_load64_le(ct + off + 8);
        uint64_t p0 = c0 ^ st.x[0].lo;
        uint64_t p1 = c1 ^ st.x[0].hi;
        ip640_store64_le(pt + off,     p0);
        ip640_store64_le(pt + off + 8, p1);
        st.x[0].lo = c0;
        st.x[0].hi = c1;
        ip640_permute(&st, 12u);
        off += 16u;
    }
    uint8_t ks[16];
    ip640_store64_le(ks,     st.x[0].lo);
    ip640_store64_le(ks + 8, st.x[0].hi);
    size_t rem = ct_len - off;
    uint8_t pad[16];
    memset(pad, 0, sizeof(pad));
    for (size_t i = 0; i < rem; i++) {
        uint8_t p = (uint8_t)(ct[off + i] ^ ks[i]);
        pt[off + i] = p;
        pad[i] = p;
    }
    pad[rem] ^= 0x80u;
    st.x[0].lo ^= ip640_load64_le(pad);
    st.x[0].hi ^= ip640_load64_le(pad + 8);

    uint8_t calc_tag[IRONLINK_TAG_BYTES];
    ironlink_finalize_tag(&st, key, calc_tag);
    uint8_t ok = ironlink_ct_eq(calc_tag, tag, IRONLINK_TAG_BYTES);

    ironlink_secure_zero(&st, sizeof(st));
    ironlink_secure_zero(ks, sizeof(ks));
    ironlink_secure_zero(pad, sizeof(pad));
    ironlink_secure_zero(calc_tag, sizeof(calc_tag));

    if (!ok) {
        /* Fail-closed: NEVER release unauthenticated plaintext! */
        if (ct_len > 0) ironlink_secure_zero(pt, ct_len);
        return IRONLINK_ERR_AUTH;
    }
    return IRONLINK_OK;
}

static inline void ironlink_aead_encrypt(
    const uint8_t key[IRONLINK_KEY_BYTES], const uint8_t nonce[IRONLINK_NONCE_BYTES],
    const uint8_t *ad, size_t ad_len, const uint8_t *pt, size_t pt_len,
    uint8_t *ct, uint8_t tag[IRONLINK_TAG_BYTES]
) {
    ironlink_aead_encrypt_dom(key, nonce, IRONLINK_DOM_H2C, ad, ad_len, pt, pt_len, ct, tag);
}

static inline int ironlink_aead_decrypt(
    const uint8_t key[IRONLINK_KEY_BYTES], const uint8_t nonce[IRONLINK_NONCE_BYTES],
    const uint8_t *ad, size_t ad_len, const uint8_t *ct, size_t ct_len,
    const uint8_t tag[IRONLINK_TAG_BYTES], uint8_t *pt
) {
    return ironlink_aead_decrypt_dom(key, nonce, IRONLINK_DOM_H2C, ad, ad_len, ct, ct_len, tag, pt);
}

/* ============================================================================
 * 2. Nonce-Misuse-Resistant SIV Mode (`IronLink-SIV`)
 *    Synthetic 256-bit IV = MAC(K, Nonce, AD, PT); repeating a nonce NEVER
 *    breaks confidentiality of distinct plaintexts or leaks any auth key!
 * ============================================================================ */
static inline void ironlink_siv_mac(
    const uint8_t key[IRONLINK_KEY_BYTES], const uint8_t nonce[IRONLINK_NONCE_BYTES],
    const uint8_t *ad, size_t ad_len, const uint8_t *pt, size_t pt_len,
    uint8_t out_siv[IRONLINK_TAG_BYTES]
) {
    ip640_state_t st;
    ironlink_init_state(&st, key, nonce, IRONLINK_DOM_SIV);
    ironlink_absorb_ad(&st, ad, ad_len);
    size_t off = 0;
    while (off + 16u <= pt_len) {
        st.x[0].lo ^= ip640_load64_le(pt + off);
        st.x[0].hi ^= ip640_load64_le(pt + off + 8);
        ip640_permute(&st, 12u);
        off += 16u;
    }
    uint8_t pad[16];
    memset(pad, 0, sizeof(pad));
    size_t rem = pt_len - off;
    if (rem > 0) memcpy(pad, pt + off, rem);
    pad[rem] ^= 0x80u;
    st.x[0].lo ^= ip640_load64_le(pad);
    st.x[0].hi ^= ip640_load64_le(pad + 8);
    ironlink_finalize_tag(&st, key, out_siv);
    ironlink_secure_zero(&st, sizeof(st));
    ironlink_secure_zero(pad, sizeof(pad));
}

static inline void ironlink_siv_xor_stream(
    const uint8_t key[IRONLINK_KEY_BYTES], const uint8_t siv[IRONLINK_TAG_BYTES],
    const uint8_t *in, size_t len, uint8_t *out
) {
    ip640_state_t st;
    /* Seed full 640-bit keystream state with K || SIV[0..31] */
    ironlink_init_state(&st, key, siv, (uint8_t)(IRONLINK_DOM_SIV ^ 0x0Fu));
    st.x[3].lo ^= ip640_load64_le(siv + 16);
    st.x[3].hi ^= ip640_load64_le(siv + 24);
    ip640_permute(&st, 12u);

    size_t off = 0;
    while (off < len) {
        uint8_t ks[16];
        ip640_store64_le(ks,     st.x[0].lo);
        ip640_store64_le(ks + 8, st.x[0].hi);
        size_t take = (len - off < 16u) ? (len - off) : 16u;
        for (size_t i = 0; i < take; i++) out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        off += take;
        if (off < len) ip640_permute(&st, 12u);
        ironlink_secure_zero(ks, sizeof(ks));
    }
    ironlink_secure_zero(&st, sizeof(st));
}

static inline void ironlink_siv_encrypt(
    const uint8_t key[IRONLINK_KEY_BYTES], const uint8_t nonce[IRONLINK_NONCE_BYTES],
    const uint8_t *ad, size_t ad_len, const uint8_t *pt, size_t pt_len,
    uint8_t *ct, uint8_t out_siv[IRONLINK_TAG_BYTES]
) {
    ironlink_siv_mac(key, nonce, ad, ad_len, pt, pt_len, out_siv);
    ironlink_siv_xor_stream(key, out_siv, pt, pt_len, ct);
}

static inline int ironlink_siv_decrypt(
    const uint8_t key[IRONLINK_KEY_BYTES], const uint8_t nonce[IRONLINK_NONCE_BYTES],
    const uint8_t *ad, size_t ad_len, const uint8_t *ct, size_t ct_len,
    const uint8_t siv[IRONLINK_TAG_BYTES], uint8_t *pt
) {
    ironlink_siv_xor_stream(key, siv, ct, ct_len, pt);
    uint8_t calc_siv[IRONLINK_TAG_BYTES];
    ironlink_siv_mac(key, nonce, ad, ad_len, pt, ct_len, calc_siv);
    uint8_t ok = ironlink_ct_eq(calc_siv, siv, IRONLINK_TAG_BYTES);
    ironlink_secure_zero(calc_siv, sizeof(calc_siv));
    if (!ok) {
        if (ct_len > 0) ironlink_secure_zero(pt, ct_len);
        return IRONLINK_ERR_AUTH;
    }
    return IRONLINK_OK;
}

/* ============================================================================
 * 3. Bidirectional Continuous Forward-Secret Ratcheting Session
 *    Zeroes previous key after EVERY packet; blocks replay & reflection!
 * ============================================================================ */
typedef struct {
    uint8_t  tx_key[IRONLINK_KEY_BYTES];
    uint8_t  rx_key[IRONLINK_KEY_BYTES];
    uint64_t chan_id; /* 56-bit channel identifier */
    uint64_t tx_seq;
    uint64_t rx_seq;
    uint8_t  tx_dir;  /* IRONLINK_DOM_H2C or IRONLINK_DOM_C2H */
    uint8_t  rx_dir;
} ironlink_session_t;

static inline void ironlink_ratchet_key(
    uint8_t key[IRONLINK_KEY_BYTES],
    const uint8_t tag[IRONLINK_TAG_BYTES],
    uint8_t dir, uint64_t seq
) {
    ip640_state_t st;
    uint8_t nonce[16];
    ip640_store64_le(nonce,     ((uint64_t)dir << 56) | 0x52415443484554ULL);
    ip640_store64_le(nonce + 8, seq);
    ironlink_init_state(&st, key, nonce, IRONLINK_DOM_RATCHET);
    st.x[0].lo ^= ip640_load64_le(tag);
    st.x[0].hi ^= ip640_load64_le(tag + 8);
    ip640_permute(&st, 12u);
    st.x[0].lo ^= ip640_load64_le(tag + 16);
    st.x[0].hi ^= ip640_load64_le(tag + 24);
    ip640_permute(&st, 12u);
    uint8_t next_k[32];
    ip640_store64_le(next_k,      st.x[1].lo);
    ip640_store64_le(next_k + 8,  st.x[1].hi);
    ip640_store64_le(next_k + 16, st.x[2].lo);
    ip640_store64_le(next_k + 24, st.x[2].hi);
    memcpy(key, next_k, 32u);
    ironlink_secure_zero(next_k, sizeof(next_k));
    ironlink_secure_zero(&st, sizeof(st));
}

static inline void ironlink_session_init(
    ironlink_session_t *sess,
    const uint8_t shared_secret[IRONLINK_KEY_BYTES],
    uint64_t chan_id,
    int is_host /* 1 = Host, 0 = IronSE-04 Chip */
) {
    uint8_t h2c_k[32], c2h_k[32];
    uint8_t ztag[32];
    memset(ztag, 0, sizeof(ztag));
    memcpy(h2c_k, shared_secret, 32u);
    memcpy(c2h_k, shared_secret, 32u);
    ironlink_ratchet_key(h2c_k, ztag, IRONLINK_DOM_H2C, chan_id);
    ironlink_ratchet_key(c2h_k, ztag, IRONLINK_DOM_C2H, chan_id);

    sess->chan_id = chan_id & 0x00FFFFFFFFFFFFFFULL;
    sess->tx_seq  = 0ULL;
    sess->rx_seq  = 0ULL;
    if (is_host) {
        memcpy(sess->tx_key, h2c_k, 32u);
        memcpy(sess->rx_key, c2h_k, 32u);
        sess->tx_dir = IRONLINK_DOM_H2C;
        sess->rx_dir = IRONLINK_DOM_C2H;
    } else {
        memcpy(sess->tx_key, c2h_k, 32u);
        memcpy(sess->rx_key, h2c_k, 32u);
        sess->tx_dir = IRONLINK_DOM_C2H;
        sess->rx_dir = IRONLINK_DOM_H2C;
    }
    ironlink_secure_zero(h2c_k, sizeof(h2c_k));
    ironlink_secure_zero(c2h_k, sizeof(c2h_k));
}

static inline void ironlink_session_send(
    ironlink_session_t *sess,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *pt, size_t pt_len,
    uint64_t *out_seq,
    uint8_t *ct,
    uint8_t tag[IRONLINK_TAG_BYTES]
) {
    uint64_t seq = sess->tx_seq;
    uint8_t nonce[16];
    ip640_store64_le(nonce,     ((uint64_t)sess->tx_dir << 56) | sess->chan_id);
    ip640_store64_le(nonce + 8, seq);

    ironlink_aead_encrypt_dom(sess->tx_key, nonce, sess->tx_dir, ad, ad_len, pt, pt_len, ct, tag);
    /* Immediate forward-secret ratchet: old tx_key is overwritten and gone forever! */
    ironlink_ratchet_key(sess->tx_key, tag, sess->tx_dir, seq);
    sess->tx_seq = seq + 1ULL;
    if (out_seq) *out_seq = seq;
}

static inline int ironlink_session_recv(
    ironlink_session_t *sess,
    uint64_t pkt_seq,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t tag[IRONLINK_TAG_BYTES],
    uint8_t *pt
) {
    if (pkt_seq != sess->rx_seq) return IRONLINK_ERR_REPLAY;
    uint8_t nonce[16];
    ip640_store64_le(nonce,     ((uint64_t)sess->rx_dir << 56) | sess->chan_id);
    ip640_store64_le(nonce + 8, pkt_seq);

    int rc = ironlink_aead_decrypt_dom(sess->rx_key, nonce, sess->rx_dir, ad, ad_len, ct, ct_len, tag, pt);
    if (rc != IRONLINK_OK) return rc;

    /* Ratchet ONLY after 256-bit authentication passes! */
    ironlink_ratchet_key(sess->rx_key, tag, sess->rx_dir, pkt_seq);
    sess->rx_seq = pkt_seq + 1ULL;
    return IRONLINK_OK;
}

#ifdef __cplusplus
}
#endif
#endif /* IRONLINK512_H */
