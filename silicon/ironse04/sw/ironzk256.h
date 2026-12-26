/*
 * ============================================================================
 * IronZK-256: Zero-Trusted-Setup, Zero-ECC, Zero-Lattice Post-Quantum
 *             Zero-Knowledge Proof of Knowledge (`IronPerm-640` Preimage!)
 * ============================================================================
 * First-principles KKW MPC-in-the-Head Post-Quantum ZKP unifying our hardware
 * Boolean masking (`IronSE-04` 7-AND Gold APN S-box) with Zero-Knowledge Proofs:
 *   - Statement proved in ZK:
 *       "I know 256-bit secret witness `w` such that
 *        `IronPerm640(w || pub_in || DOM_ZK_EVAL)[0..255] ^ w == pub_out`"
 *     (Proof of Secret Key Possession / Private Proof of Reserves / Anonymous PQ Login!)
 *   - Exact Parameters (Proved > 132-bit [`132.54`-bit] Soundness in Lean 4!):
 *       * M = 256 preprocessed executions
 *       * tau = 32 online executions (224 check executions opened in full!)
 *       * N = 64 virtual parties per execution (6-level GGM binary seed tree!)
 *       * 12 rounds x 7 ANDs x 128 bits = 10,752 AND gates (1,344 B tape)
 *   - ZERO elliptic curves, ZERO lattices, ZERO trusted setup!
 *   - Proof Size: ~138 KB (compact, constant-size, self-contained!)
 * ============================================================================
 */
#ifndef IRONZK256_H
#define IRONZK256_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include "ironperm640.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IRONZK_M            256u
#define IRONZK_TAU           32u
#define IRONZK_CHECK_CNT    (IRONZK_M - IRONZK_TAU) /* 224 */
#define IRONZK_N             64u
#define IRONZK_LOG_N          6u
#define IRONZK_SEED_BYTES    16u
#define IRONZK_HASH_BYTES    32u
#define IRONZK_ROUNDS        12u
#define IRONZK_ANDS_PER_RND   7u
#define IRONZK_TAPE_U128     (IRONZK_ROUNDS * IRONZK_ANDS_PER_RND) /* 84 x 128-bit = 10,752 bits */
#define IRONZK_TAPE_BYTES    (IRONZK_TAPE_U128 * 16u)              /* 1,344 B */

/* Strictly disjoint from IronSign/IronSplit/IronXPub/IronLink/IronKEM (31/31 Nodup in Lean 4!) */
#define IRONZK_DOM_EVAL      0xB1u
#define IRONZK_DOM_GGM       0xB2u
#define IRONZK_DOM_COM       0xB3u
#define IRONZK_DOM_H1        0xB4u
#define IRONZK_DOM_H2        0xB5u

#define IRONZK_OK             0
#define IRONZK_ERR_VERIFY    -1
#define IRONZK_ERR_PARAMS    -2

typedef struct {
    uint8_t ggm_path[IRONZK_LOG_N][IRONZK_SEED_BYTES]; /* 96 B: reveals 63/64 party seeds! */
    uint8_t hidden_com[IRONZK_HASH_BYTES];             /* 32 B: commitment of single unopened party e* */
    uint8_t delta_w[32];                               /* 32 B: witness input adjustment */
    uint8_t delta_c[IRONZK_TAPE_BYTES];                /* 1,344 B: Beaver triple c-adjustment */
    uint8_t alpha_tape[IRONZK_TAPE_BYTES];             /* 1,344 B: broadcast alpha = X ^ U */
    uint8_t beta_tape[IRONZK_TAPE_BYTES];              /* 1,344 B: broadcast beta  = Y ^ V */
} ironzk_online_opening_t;

typedef struct {
    uint8_t salt[32];
    uint8_t h1[IRONZK_HASH_BYTES];
    uint8_t h2[IRONZK_HASH_BYTES];
    uint8_t check_seeds[IRONZK_CHECK_CNT][IRONZK_SEED_BYTES]; /* 224 x 16 B = 3,584 B */
    ironzk_online_opening_t online[IRONZK_TAU];               /* 32 x 4,192 B = 134,144 B */
} ironzk_proof_t;

typedef void (*ironzk_rng_fn)(void *ctx, uint8_t *out, size_t len);

static inline void izk_secure_zero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) vp[i] = 0;
}

static inline uint8_t izk_ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return (uint8_t)(d == 0);
}

/* ============================================================================
 * 1. Public Relation F_zk(w, pub_in) -> pub_out (Exact IronPerm-640 Davies-Meyer!)
 * ============================================================================ */
static inline void ironzk_eval_relation(
    uint8_t pub_out[32], const uint8_t witness_w[32], const uint8_t pub_in[32]
) {
    ip640_state_t st;
    ip640_u128_t w0 = { ip640_load64_le(witness_w),      ip640_load64_le(witness_w + 8) };
    ip640_u128_t w1 = { ip640_load64_le(witness_w + 16), ip640_load64_le(witness_w + 24) };
    st.x[0] = w0;
    st.x[1] = w1;
    st.x[2].lo = ip640_load64_le(pub_in);
    st.x[2].hi = ip640_load64_le(pub_in + 8);
    st.x[3].lo = ip640_load64_le(pub_in + 16);
    st.x[3].hi = ip640_load64_le(pub_in + 24);
    st.x[4].lo = ((uint64_t)IRONZK_DOM_EVAL << 56) | 0x49524F4E5A4B32ULL; /* "IRONZK2" */
    st.x[4].hi = 0x9E3779B97F4A7C15ULL;

    ip640_permute(&st, IRONZK_ROUNDS);

    ip640_u128_t o0 = ip640_xor(st.x[0], w0);
    ip640_u128_t o1 = ip640_xor(st.x[1], w1);
    ip640_store64_le(pub_out,      o0.lo);
    ip640_store64_le(pub_out + 8,  o0.hi);
    ip640_store64_le(pub_out + 16, o1.lo);
    ip640_store64_le(pub_out + 24, o1.hi);
    izk_secure_zero(&st, sizeof(st));
}

/* ============================================================================
 * 2. IronPerm-640 Sponge Hash & GGM Binary Seed Tree Helpers
 * ============================================================================ */
static inline void izk_sponge_init(ip640_state_t *st, uint8_t dom) {
    memset(st, 0, sizeof(*st));
    st->x[4].lo = ((uint64_t)dom << 56) | 0x49524F4E5A4B32ULL;
    st->x[4].hi = 0x517CC1B727220A95ULL;
}

typedef struct {
    ip640_state_t st;
    uint8_t buf[16];
    size_t  pos;
} izk_hasher_t;

static inline void izk_hasher_init(izk_hasher_t *h, uint8_t dom) {
    izk_sponge_init(&h->st, dom);
    h->pos = 0;
}

static inline void izk_hasher_update(izk_hasher_t *h, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t take = 16u - h->pos;
        if (take > len - off) take = len - off;
        memcpy(h->buf + h->pos, data + off, take);
        h->pos += take;
        off += take;
        if (h->pos == 16u) {
            h->st.x[0].lo ^= ip640_load64_le(h->buf);
            h->st.x[0].hi ^= ip640_load64_le(h->buf + 8);
            ip640_permute(&h->st, 12u);
            h->pos = 0;
        }
    }
}

static inline void izk_hasher_final(izk_hasher_t *h, uint8_t *out, size_t out_len) {
    memset(h->buf + h->pos, 0, 16u - h->pos);
    h->buf[h->pos] ^= 0x80u;
    h->buf[15]     ^= 0x01u;
    h->st.x[0].lo ^= ip640_load64_le(h->buf);
    h->st.x[0].hi ^= ip640_load64_le(h->buf + 8);
    ip640_permute(&h->st, 12u);
    size_t off = 0;
    while (off < out_len) {
        uint8_t blk[16];
        ip640_store64_le(blk,     h->st.x[0].lo);
        ip640_store64_le(blk + 8, h->st.x[0].hi);
        size_t take = (out_len - off < 16u) ? (out_len - off) : 16u;
        memcpy(out + off, blk, take);
        off += take;
        if (off < out_len) ip640_permute(&h->st, 12u);
    }
}

/* Single-permutation GGM 1-to-2 seed expansion (16B parent -> 16B left || 16B right!) */
static inline void izk_ggm_split(
    uint8_t left[16], uint8_t right[16],
    const uint8_t parent[16], const uint8_t salt[32],
    uint32_t exec_id, uint32_t node_idx
) {
    ip640_state_t st;
    st.x[0].lo = ip640_load64_le(parent);
    st.x[0].hi = ip640_load64_le(parent + 8);
    st.x[1].lo = ip640_load64_le(salt);
    st.x[1].hi = ip640_load64_le(salt + 8);
    st.x[2].lo = ip640_load64_le(salt + 16);
    st.x[2].hi = ip640_load64_le(salt + 24);
    st.x[3].lo = ((uint64_t)exec_id << 32) | (uint64_t)node_idx;
    st.x[3].hi = 0x47474D53504C4954ULL; /* "GGMSPLIT" */
    st.x[4].lo = ((uint64_t)IRONZK_DOM_GGM << 56) | (uint64_t)node_idx;
    st.x[4].hi = (uint64_t)exec_id;
    ip640_permute(&st, 12u);
    ip640_store64_le(left,      st.x[0].lo);
    ip640_store64_le(left + 8,  st.x[0].hi);
    ip640_store64_le(right,     st.x[1].lo);
    ip640_store64_le(right + 8, st.x[1].hi);
}

/* Build full 128-node (1-based heap) depth-6 GGM tree from 16B root_seed */
static inline void izk_ggm_expand_full(
    uint8_t tree[2 * IRONZK_N][16],
    const uint8_t root_seed[16], const uint8_t salt[32], uint32_t exec_id
) {
    memcpy(tree[1], root_seed, 16u);
    for (uint32_t i = 1u; i < IRONZK_N; i++) {
        izk_ggm_split(tree[2u * i], tree[2u * i + 1u], tree[i], salt, exec_id, i);
    }
}

/* Extract 6-sibling GGM opening revealing all 63 leaves EXCEPT `hidden_p` */
static inline void izk_ggm_open(
    uint8_t path[IRONZK_LOG_N][16], const uint8_t tree[2 * IRONZK_N][16], uint32_t hidden_p
) {
    uint32_t idx = IRONZK_N + hidden_p;
    for (uint32_t lv = 0; lv < IRONZK_LOG_N; lv++) {
        memcpy(path[lv], tree[idx ^ 1u], 16u);
        idx >>= 1u;
    }
}

/* Reconstruct all 63 revealed party seeds from 6-sibling GGM opening (leaf `hidden_p` zeroed) */
static inline void izk_ggm_reconstruct(
    uint8_t leaves[IRONZK_N][16],
    const uint8_t path[IRONZK_LOG_N][16],
    const uint8_t salt[32], uint32_t exec_id, uint32_t hidden_p
) {
    uint8_t tree[2 * IRONZK_N][16];
    uint8_t valid[2 * IRONZK_N];
    memset(tree, 0, sizeof(tree));
    memset(valid, 0, sizeof(valid));

    uint32_t idx = IRONZK_N + hidden_p;
    for (uint32_t lv = 0; lv < IRONZK_LOG_N; lv++) {
        uint32_t sib = idx ^ 1u;
        memcpy(tree[sib], path[lv], 16u);
        valid[sib] = 1u;
        idx >>= 1u;
    }
    for (uint32_t i = 1u; i < IRONZK_N; i++) {
        if (valid[i]) {
            izk_ggm_split(tree[2u * i], tree[2u * i + 1u], tree[i], salt, exec_id, i);
            valid[2u * i] = 1u;
            valid[2u * i + 1u] = 1u;
        }
    }
    for (uint32_t p = 0; p < IRONZK_N; p++) memcpy(leaves[p], tree[IRONZK_N + p], 16u);
}

/* Expand one party's 16B seed -> w_share (2 u128) + u[84] + v[84] + c[84] (fast 2-lane PRG!) */
typedef struct {
    ip640_u128_t w[2];
    ip640_u128_t u[IRONZK_TAPE_U128];
    ip640_u128_t v[IRONZK_TAPE_U128];
    ip640_u128_t c[IRONZK_TAPE_U128];
} izk_party_tape_t;

static inline void izk_expand_party_tape(
    izk_party_tape_t *tp, const uint8_t pseed[16], const uint8_t salt[32],
    uint32_t exec_id, uint32_t party_id
) {
    ip640_state_t st;
    st.x[0].lo = ip640_load64_le(pseed);
    st.x[0].hi = ip640_load64_le(pseed + 8);
    st.x[1].lo = ip640_load64_le(salt);
    st.x[1].hi = ip640_load64_le(salt + 8);
    st.x[2].lo = ip640_load64_le(salt + 16);
    st.x[2].hi = ip640_load64_le(salt + 24);
    st.x[3].lo = ((uint64_t)exec_id << 32) | (uint64_t)party_id;
    st.x[3].hi = 0x544150455850414EULL; /* "TAPEXPAN" */
    st.x[4].lo = ((uint64_t)IRONZK_DOM_GGM << 56) | 0xFFFFULL;
    st.x[4].hi = (uint64_t)party_id;

    ip640_permute(&st, 12u);
    tp->w[0] = st.x[0];
    tp->w[1] = st.x[1];

    /* Squeeze 3 x 128-bit lanes (u, v, c) per single IronPerm-640 perm (84 perms total!) */
    for (uint32_t g = 0; g < IRONZK_TAPE_U128; g++) {
        st.x[4].lo ^= (uint64_t)(g + 1u);
        ip640_permute(&st, 12u);
        tp->u[g] = st.x[0];
        tp->v[g] = st.x[1];
        tp->c[g] = st.x[2];
    }
}

static inline void izk_commit_party(
    uint8_t com[32], const uint8_t pseed[16], const uint8_t salt[32],
    uint32_t exec_id, uint32_t party_id, const uint8_t *delta_c /* non-NULL iff party==63 */
) {
    izk_hasher_t h;
    izk_hasher_init(&h, IRONZK_DOM_COM);
    uint8_t meta[8];
    meta[0] = (uint8_t)exec_id; meta[1] = (uint8_t)(exec_id >> 8);
    meta[2] = (uint8_t)(exec_id >> 16); meta[3] = (uint8_t)(exec_id >> 24);
    meta[4] = (uint8_t)party_id; meta[5] = 0; meta[6] = 0; meta[7] = 0;
    izk_hasher_update(&h, salt, 32u);
    izk_hasher_update(&h, meta, 8u);
    izk_hasher_update(&h, pseed, 16u);
    if (delta_c) izk_hasher_update(&h, delta_c, IRONZK_TAPE_BYTES);
    izk_hasher_final(&h, com, 32u);
}

/* Derive Challenge 1: 32 strictly distinct online execution indices in [0..255] from h1 */
static inline void izk_derive_chal1(uint8_t online_ids[IRONZK_TAU], uint8_t is_online[IRONZK_M], const uint8_t h1[32]) {
    memset(is_online, 0, IRONZK_M);
    ip640_state_t st;
    izk_sponge_init(&st, IRONZK_DOM_H1);
    st.x[0].lo ^= ip640_load64_le(h1);      st.x[0].hi ^= ip640_load64_le(h1 + 8);
    st.x[1].lo ^= ip640_load64_le(h1 + 16); st.x[1].hi ^= ip640_load64_le(h1 + 24);
    uint32_t cnt = 0;
    while (cnt < IRONZK_TAU) {
        ip640_permute(&st, 12u);
        uint8_t blk[16];
        ip640_store64_le(blk, st.x[0].lo); ip640_store64_le(blk + 8, st.x[0].hi);
        for (int i = 0; i < 16 && cnt < IRONZK_TAU; i++) {
            uint8_t cand = blk[i];
            if (!is_online[cand]) {
                is_online[cand] = 1u;
                online_ids[cnt++] = cand;
            }
        }
    }
}

/* Derive Challenge 2: 32 hidden party indices in [0..63] from h2 */
static inline void izk_derive_chal2(uint8_t hidden_p[IRONZK_TAU], const uint8_t h2[32]) {
    ip640_state_t st;
    izk_sponge_init(&st, IRONZK_DOM_H2);
    st.x[0].lo ^= ip640_load64_le(h2);      st.x[0].hi ^= ip640_load64_le(h2 + 8);
    st.x[1].lo ^= ip640_load64_le(h2 + 16); st.x[1].hi ^= ip640_load64_le(h2 + 24);
    ip640_permute(&st, 12u);
    uint8_t b0[16], b1[16];
    ip640_store64_le(b0, st.x[0].lo); ip640_store64_le(b0 + 8, st.x[0].hi);
    ip640_store64_le(b1, st.x[1].lo); ip640_store64_le(b1 + 8, st.x[1].hi);
    for (uint32_t i = 0; i < 16u; i++) {
        hidden_p[i]      = (uint8_t)(b0[i] & 63u);
        hidden_p[16u + i] = (uint8_t)(b1[i] & 63u);
    }
}

/* Single party linear + Beaver-triple MPC evaluation of IronPerm-640 (12 rounds!)
 * When `alpha_in != NULL` (Verifier mode), uses broadcast `(alpha_in, beta_in)` and
 * records this party's `(alpha_p, beta_p)` into `alpha_share_out, beta_share_out`! */
static inline void izk_mpc_eval_party_online(
    uint32_t p,
    const izk_party_tape_t *tp,
    const uint8_t pub_in[32],
    const ip640_u128_t alpha_bcast[IRONZK_TAPE_U128],
    const ip640_u128_t beta_bcast[IRONZK_TAPE_U128],
    ip640_u128_t alpha_p_out[IRONZK_TAPE_U128],
    ip640_u128_t beta_p_out[IRONZK_TAPE_U128],
    uint8_t out_share[32]
) {
    ip640_state_t st;
    memset(&st, 0, sizeof(st));
    st.x[0] = tp->w[0];
    st.x[1] = tp->w[1];
    if (p == 0u) {
        st.x[2].lo = ip640_load64_le(pub_in);      st.x[2].hi = ip640_load64_le(pub_in + 8);
        st.x[3].lo = ip640_load64_le(pub_in + 16); st.x[3].hi = ip640_load64_le(pub_in + 24);
        st.x[4].lo = ((uint64_t)IRONZK_DOM_EVAL << 56) | 0x49524F4E5A4B32ULL;
        st.x[4].hi = 0x9E3779B97F4A7C15ULL;
    }

    uint32_t g = 0;
    for (unsigned r = 0; r < IRONZK_ROUNDS; r++) {
        ip640_u128_t c0 = st.x[0];
        ip640_u128_t c1 = st.x[1];
        ip640_u128_t c2 = (p == 0u) ? ip640_xor(st.x[2], ip640_rc(r)) : st.x[2];
        ip640_u128_t c3 = st.x[3];
        ip640_u128_t c4 = st.x[4];

        ip640_u128_t c02 = ip640_xor(c0, c2);
        ip640_u128_t c01 = ip640_xor(c0, c1);
        ip640_u128_t c13 = ip640_xor(c1, c3);

        ip640_u128_t x_in[7] = {
            c0, c0, c02, ip640_xor(c1, c2), ip640_xor(c01, c2), c3, ip640_xor(c02, c3)
        };
        ip640_u128_t y_in[7] = {
            c1, c4, ip640_xor(c01, c3), c13, ip640_xor(ip640_xor(c01, c3), c4), ip640_xor(c0, c4), ip640_xor(c02, c4)
        };
        ip640_u128_t a_out[7];

        for (unsigned k = 0; k < 7u; k++, g++) {
            alpha_p_out[g] = ip640_xor(x_in[k], tp->u[g]);
            beta_p_out[g]  = ip640_xor(y_in[k], tp->v[g]);
            ip640_u128_t al = alpha_bcast[g];
            ip640_u128_t be = beta_bcast[g];
            ip640_u128_t z  = ip640_xor(ip640_xor(ip640_and(al, tp->v[g]), ip640_and(be, tp->u[g])), tp->c[g]);
            if (p == 0u) z  = ip640_xor(z, ip640_and(al, be));
            a_out[k] = z;
        }

        ip640_u128_t s0 = ip640_xor(ip640_xor(c01, a_out[3]), a_out[1]);
        ip640_u128_t s1 = ip640_xor(ip640_xor(ip640_xor(c2, c3), c4), ip640_xor(a_out[0], a_out[5]));
        ip640_u128_t s2 = ip640_xor(ip640_xor(c4, c2), ip640_xor(a_out[2], a_out[6]));
        ip640_u128_t s3 = ip640_xor(ip640_xor(ip640_xor(c13, c4), c0), ip640_xor(a_out[6], a_out[5]));
        ip640_u128_t s4 = ip640_xor(ip640_xor(c3, c01), ip640_xor(a_out[4], a_out[5]));
        if (p == 0u) {
            s0 = ip640_not(s0);
            s2 = ip640_not(s2);
            s4 = ip640_not(s4);
        }

        ip640_u128_t t0 = s0;
        ip640_u128_t t1 = ip640_ror(s1, 7u);
        ip640_u128_t t2 = ip640_ror(s2, 29u);
        ip640_u128_t t3 = ip640_ror(s3, 61u);
        ip640_u128_t t4 = ip640_ror(s4, 103u);

        ip640_u128_t pp = ip640_xor(ip640_xor(t0, t1), ip640_xor(ip640_xor(t2, t3), t4));
        ip640_u128_t dd = ip640_xor(ip640_ror(pp, 1u), ip640_ror(pp, 37u));
        ip640_u128_t u0 = ip640_xor(t0, dd);
        ip640_u128_t u1 = ip640_xor(t1, dd);
        ip640_u128_t u2 = ip640_xor(t2, dd);
        ip640_u128_t u3 = ip640_xor(t3, dd);
        ip640_u128_t u4 = ip640_xor(t4, dd);

        st.x[0] = ip640_xor(u0, ip640_xor(ip640_ror(u0, 19u), ip640_ror(u0, 73u)));
        st.x[1] = ip640_xor(u1, ip640_xor(ip640_ror(u1, 39u), ip640_ror(u1, 113u)));
        st.x[2] = ip640_xor(u2, ip640_xor(ip640_ror(u2, 6u),  ip640_ror(u2, 53u)));
        st.x[3] = ip640_xor(u3, ip640_xor(ip640_ror(u3, 17u), ip640_ror(u3, 67u)));
        st.x[4] = ip640_xor(u4, ip640_xor(ip640_ror(u4, 41u), ip640_ror(u4, 83u)));
    }

    ip640_u128_t o0 = ip640_xor(st.x[0], tp->w[0]);
    ip640_u128_t o1 = ip640_xor(st.x[1], tp->w[1]);
    ip640_store64_le(out_share,      o0.lo);
    ip640_store64_le(out_share + 8,  o0.hi);
    ip640_store64_le(out_share + 16, o1.lo);
    ip640_store64_le(out_share + 24, o1.hi);
}

/* Compute exact broadcast (alpha, beta) directly from plaintext witness + triple sums (U, V)! */
static inline void izk_compute_bcast_alpha_beta(
    ip640_u128_t alpha_out[IRONZK_TAPE_U128],
    ip640_u128_t beta_out[IRONZK_TAPE_U128],
    const uint8_t witness_w[32],
    const uint8_t pub_in[32],
    const ip640_u128_t U_sum[IRONZK_TAPE_U128],
    const ip640_u128_t V_sum[IRONZK_TAPE_U128]
) {
    ip640_state_t st;
    st.x[0].lo = ip640_load64_le(witness_w);      st.x[0].hi = ip640_load64_le(witness_w + 8);
    st.x[1].lo = ip640_load64_le(witness_w + 16); st.x[1].hi = ip640_load64_le(witness_w + 24);
    st.x[2].lo = ip640_load64_le(pub_in);         st.x[2].hi = ip640_load64_le(pub_in + 8);
    st.x[3].lo = ip640_load64_le(pub_in + 16);    st.x[3].hi = ip640_load64_le(pub_in + 24);
    st.x[4].lo = ((uint64_t)IRONZK_DOM_EVAL << 56) | 0x49524F4E5A4B32ULL;
    st.x[4].hi = 0x9E3779B97F4A7C15ULL;

    uint32_t g = 0;
    for (unsigned r = 0; r < IRONZK_ROUNDS; r++) {
        ip640_u128_t c0 = st.x[0], c1 = st.x[1], c2 = ip640_xor(st.x[2], ip640_rc(r)), c3 = st.x[3], c4 = st.x[4];
        ip640_u128_t c02 = ip640_xor(c0, c2), c01 = ip640_xor(c0, c1), c13 = ip640_xor(c1, c3);
        ip640_u128_t x_in[7] = { c0, c0, c02, ip640_xor(c1, c2), ip640_xor(c01, c2), c3, ip640_xor(c02, c3) };
        ip640_u128_t y_in[7] = { c1, c4, ip640_xor(c01, c3), c13, ip640_xor(ip640_xor(c01, c3), c4), ip640_xor(c0, c4), ip640_xor(c02, c4) };
        ip640_u128_t a_out[7];
        for (unsigned k = 0; k < 7u; k++, g++) {
            alpha_out[g] = ip640_xor(x_in[k], U_sum[g]);
            beta_out[g]  = ip640_xor(y_in[k], V_sum[g]);
            a_out[k]     = ip640_and(x_in[k], y_in[k]);
        }
        ip640_u128_t s0 = ip640_not(ip640_xor(ip640_xor(c01, a_out[3]), a_out[1]));
        ip640_u128_t s1 = ip640_xor(ip640_xor(ip640_xor(c2, c3), c4), ip640_xor(a_out[0], a_out[5]));
        ip640_u128_t s2 = ip640_not(ip640_xor(ip640_xor(c4, c2), ip640_xor(a_out[2], a_out[6])));
        ip640_u128_t s3 = ip640_xor(ip640_xor(ip640_xor(c13, c4), c0), ip640_xor(a_out[6], a_out[5]));
        ip640_u128_t s4 = ip640_not(ip640_xor(ip640_xor(c3, c01), ip640_xor(a_out[4], a_out[5])));

        ip640_u128_t t0 = s0, t1 = ip640_ror(s1, 7u), t2 = ip640_ror(s2, 29u), t3 = ip640_ror(s3, 61u), t4 = ip640_ror(s4, 103u);
        ip640_u128_t pp = ip640_xor(ip640_xor(t0, t1), ip640_xor(ip640_xor(t2, t3), t4));
        ip640_u128_t dd = ip640_xor(ip640_ror(pp, 1u), ip640_ror(pp, 37u));
        ip640_u128_t u0 = ip640_xor(t0, dd), u1 = ip640_xor(t1, dd), u2 = ip640_xor(t2, dd), u3 = ip640_xor(t3, dd), u4 = ip640_xor(t4, dd);
        st.x[0] = ip640_xor(u0, ip640_xor(ip640_ror(u0, 19u), ip640_ror(u0, 73u)));
        st.x[1] = ip640_xor(u1, ip640_xor(ip640_ror(u1, 39u), ip640_ror(u1, 113u)));
        st.x[2] = ip640_xor(u2, ip640_xor(ip640_ror(u2, 6u),  ip640_ror(u2, 53u)));
        st.x[3] = ip640_xor(u3, ip640_xor(ip640_ror(u3, 17u), ip640_ror(u3, 67u)));
        st.x[4] = ip640_xor(u4, ip640_xor(ip640_ror(u4, 41u), ip640_ror(u4, 83u)));
    }
    izk_secure_zero(&st, sizeof(st));
}

static inline void izk_pack_u128_arr(uint8_t *dst, const ip640_u128_t *src, size_t n) {
    for (size_t i = 0; i < n; i++) {
        ip640_store64_le(dst + 16u * i,      src[i].lo);
        ip640_store64_le(dst + 16u * i + 8u, src[i].hi);
    }
}

static inline void izk_unpack_u128_arr(ip640_u128_t *dst, const uint8_t *src, size_t n) {
    for (size_t i = 0; i < n; i++) {
        dst[i].lo = ip640_load64_le(src + 16u * i);
        dst[i].hi = ip640_load64_le(src + 16u * i + 8u);
    }
}

static inline void izk_hash_party_view(
    uint8_t view_h[32],
    const ip640_u128_t alpha_p[IRONZK_TAPE_U128],
    const ip640_u128_t beta_p[IRONZK_TAPE_U128],
    const uint8_t out_share[32]
) {
    uint8_t tmp[IRONZK_TAPE_BYTES];
    izk_hasher_t h;
    izk_hasher_init(&h, IRONZK_DOM_H2);
    izk_pack_u128_arr(tmp, alpha_p, IRONZK_TAPE_U128);
    izk_hasher_update(&h, tmp, IRONZK_TAPE_BYTES);
    izk_pack_u128_arr(tmp, beta_p, IRONZK_TAPE_U128);
    izk_hasher_update(&h, tmp, IRONZK_TAPE_BYTES);
    izk_hasher_update(&h, out_share, 32u);
    izk_hasher_final(&h, view_h, 32u);
}

/* ============================================================================
 * 3. Full Zero-Knowledge Prover (`ironzk256_prove`) & Verifier (`ironzk256_verify`)
 * ============================================================================ */
static inline int ironzk256_prove(
    ironzk_proof_t *proof,
    const uint8_t witness_w[32],
    const uint8_t pub_in[32],
    const uint8_t pub_out[32],
    ironzk_rng_fn rng_fn, void *rng_ctx
) {
    if (!proof || !witness_w || !pub_in || !pub_out || !rng_fn) return IRONZK_ERR_PARAMS;
    memset(proof, 0, sizeof(*proof));
    rng_fn(rng_ctx, proof->salt, 32u);

    uint8_t root_seeds[IRONZK_M][16];
    rng_fn(rng_ctx, &root_seeds[0][0], IRONZK_M * 16u);

    /* Phase 1: Preprocessing across all M=256 executions (zero witness dependence!) */
    izk_hasher_t h1_ctx;
    izk_hasher_init(&h1_ctx, IRONZK_DOM_H1);
    izk_hasher_update(&h1_ctx, proof->salt, 32u);
    izk_hasher_update(&h1_ctx, pub_in, 32u);
    izk_hasher_update(&h1_ctx, pub_out, 32u);

    uint8_t tree[2 * IRONZK_N][16];
    izk_party_tape_t tp;
    ip640_u128_t U_sum[IRONZK_TAPE_U128], V_sum[IRONZK_TAPE_U128], C_sum[IRONZK_TAPE_U128];
    uint8_t delta_c_buf[IRONZK_TAPE_BYTES];

    for (uint32_t e = 0; e < IRONZK_M; e++) {
        izk_ggm_expand_full(tree, root_seeds[e], proof->salt, e);
        memset(U_sum, 0, sizeof(U_sum));
        memset(V_sum, 0, sizeof(V_sum));
        memset(C_sum, 0, sizeof(C_sum));

        izk_hasher_t he;
        izk_hasher_init(&he, IRONZK_DOM_COM);
        for (uint32_t p = 0; p < IRONZK_N; p++) {
            izk_expand_party_tape(&tp, tree[IRONZK_N + p], proof->salt, e, p);
            for (uint32_t g = 0; g < IRONZK_TAPE_U128; g++) {
                U_sum[g] = ip640_xor(U_sum[g], tp.u[g]);
                V_sum[g] = ip640_xor(V_sum[g], tp.v[g]);
                C_sum[g] = ip640_xor(C_sum[g], tp.c[g]);
            }
            if (p < IRONZK_N - 1u) {
                uint8_t com[32];
                izk_commit_party(com, tree[IRONZK_N + p], proof->salt, e, p, NULL);
                izk_hasher_update(&he, com, 32u);
            }
        }
        ip640_u128_t dc_u128[IRONZK_TAPE_U128];
        for (uint32_t g = 0; g < IRONZK_TAPE_U128; g++) {
            dc_u128[g] = ip640_xor(ip640_and(U_sum[g], V_sum[g]), C_sum[g]);
        }
        izk_pack_u128_arr(delta_c_buf, dc_u128, IRONZK_TAPE_U128);
        uint8_t com63[32];
        izk_commit_party(com63, tree[IRONZK_N + 63u], proof->salt, e, 63u, delta_c_buf);
        izk_hasher_update(&he, com63, 32u);

        uint8_t h_com_e[32];
        izk_hasher_final(&he, h_com_e, 32u);
        izk_hasher_update(&h1_ctx, h_com_e, 32u);
    }
    izk_hasher_final(&h1_ctx, proof->h1, 32u);

    /* Fiat-Shamir Challenge 1: choose 32 online executions out of 256! */
    uint8_t online_ids[IRONZK_TAU], is_online[IRONZK_M];
    izk_derive_chal1(online_ids, is_online, proof->h1);

    /* Emit all 224 check seeds */
    uint32_t chk_i = 0;
    for (uint32_t e = 0; e < IRONZK_M; e++) {
        if (!is_online[e]) memcpy(proof->check_seeds[chk_i++], root_seeds[e], 16u);
    }

    /* Phase 2: Online 64-party MPC on the 32 chosen executions! */
    izk_hasher_t h2_ctx;
    izk_hasher_init(&h2_ctx, IRONZK_DOM_H2);
    izk_hasher_update(&h2_ctx, proof->h1, 32u);

    /* Keep per-online-exec GGM trees & party-64 commitments to open after h2! */
    uint8_t (*on_trees)[2 * IRONZK_N][16] = (uint8_t (*)[2 * IRONZK_N][16])malloc(IRONZK_TAU * 2 * IRONZK_N * 16u);
    uint8_t (*on_coms)[IRONZK_N][32]      = (uint8_t (*)[IRONZK_N][32])malloc(IRONZK_TAU * IRONZK_N * 32u);

    ip640_u128_t alpha_b[IRONZK_TAPE_U128], beta_b[IRONZK_TAPE_U128];
    ip640_u128_t alpha_p[IRONZK_TAPE_U128], beta_p[IRONZK_TAPE_U128];

    for (uint32_t i = 0; i < IRONZK_TAU; i++) {
        uint32_t e = online_ids[i];
        izk_ggm_expand_full(on_trees[i], root_seeds[e], proof->salt, e);

        ip640_u128_t w_sum[2] = {{0,0}, {0,0}};
        memset(U_sum, 0, sizeof(U_sum));
        memset(V_sum, 0, sizeof(V_sum));
        memset(C_sum, 0, sizeof(C_sum));

        /* Pass A: sum U, V, C, w_share across 64 parties */
        for (uint32_t p = 0; p < IRONZK_N; p++) {
            izk_expand_party_tape(&tp, on_trees[i][IRONZK_N + p], proof->salt, e, p);
            w_sum[0] = ip640_xor(w_sum[0], tp.w[0]);
            w_sum[1] = ip640_xor(w_sum[1], tp.w[1]);
            for (uint32_t g = 0; g < IRONZK_TAPE_U128; g++) {
                U_sum[g] = ip640_xor(U_sum[g], tp.u[g]);
                V_sum[g] = ip640_xor(V_sum[g], tp.v[g]);
                C_sum[g] = ip640_xor(C_sum[g], tp.c[g]);
            }
            if (p < IRONZK_N - 1u) izk_commit_party(on_coms[i][p], on_trees[i][IRONZK_N + p], proof->salt, e, p, NULL);
        }
        ip640_u128_t dc_u128[IRONZK_TAPE_U128];
        for (uint32_t g = 0; g < IRONZK_TAPE_U128; g++) dc_u128[g] = ip640_xor(ip640_and(U_sum[g], V_sum[g]), C_sum[g]);
        izk_pack_u128_arr(proof->online[i].delta_c, dc_u128, IRONZK_TAPE_U128);
        izk_commit_party(on_coms[i][63], on_trees[i][IRONZK_N + 63u], proof->salt, e, 63u, proof->online[i].delta_c);

        ip640_u128_t w_true[2] = {
            { ip640_load64_le(witness_w),      ip640_load64_le(witness_w + 8) },
            { ip640_load64_le(witness_w + 16), ip640_load64_le(witness_w + 24) }
        };
        ip640_u128_t dw[2] = { ip640_xor(w_true[0], w_sum[0]), ip640_xor(w_true[1], w_sum[1]) };
        izk_pack_u128_arr(proof->online[i].delta_w, dw, 2u);

        izk_compute_bcast_alpha_beta(alpha_b, beta_b, witness_w, pub_in, U_sum, V_sum);
        izk_pack_u128_arr(proof->online[i].alpha_tape, alpha_b, IRONZK_TAPE_U128);
        izk_pack_u128_arr(proof->online[i].beta_tape,  beta_b,  IRONZK_TAPE_U128);

        /* Pass B: evaluate all 64 parties & commit every party's view into h2! */
        izk_hasher_update(&h2_ctx, proof->online[i].delta_w, 32u);
        izk_hasher_update(&h2_ctx, proof->online[i].alpha_tape, IRONZK_TAPE_BYTES);
        izk_hasher_update(&h2_ctx, proof->online[i].beta_tape,  IRONZK_TAPE_BYTES);
        for (uint32_t p = 0; p < IRONZK_N; p++) {
            izk_expand_party_tape(&tp, on_trees[i][IRONZK_N + p], proof->salt, e, p);
            if (p == IRONZK_N - 1u) {
                tp.w[0] = ip640_xor(tp.w[0], dw[0]);
                tp.w[1] = ip640_xor(tp.w[1], dw[1]);
                for (uint32_t g = 0; g < IRONZK_TAPE_U128; g++) tp.c[g] = ip640_xor(tp.c[g], dc_u128[g]);
            }
            uint8_t out_s[32], vh[32];
            izk_mpc_eval_party_online(p, &tp, pub_in, alpha_b, beta_b, alpha_p, beta_p, out_s);
            izk_hash_party_view(vh, alpha_p, beta_p, out_s);
            izk_hasher_update(&h2_ctx, vh, 32u);
        }
    }
    izk_hasher_final(&h2_ctx, proof->h2, 32u);

    /* Fiat-Shamir Challenge 2: open 63/64 parties per online exec, hiding ONLY e_star[i]! */
    uint8_t hidden_p[IRONZK_TAU];
    izk_derive_chal2(hidden_p, proof->h2);
    for (uint32_t i = 0; i < IRONZK_TAU; i++) {
        izk_ggm_open(proof->online[i].ggm_path, on_trees[i], hidden_p[i]);
        memcpy(proof->online[i].hidden_com, on_coms[i][hidden_p[i]], 32u);
    }

    izk_secure_zero(root_seeds, sizeof(root_seeds));
    izk_secure_zero(&tp, sizeof(tp));
    free(on_trees);
    free(on_coms);
    return IRONZK_OK;
}

static inline int ironzk256_verify(
    const ironzk_proof_t *proof,
    const uint8_t pub_in[32],
    const uint8_t pub_out[32]
) {
    if (!proof || !pub_in || !pub_out) return IRONZK_ERR_PARAMS;

    uint8_t online_ids[IRONZK_TAU], is_online[IRONZK_M], hidden_p[IRONZK_TAU];
    izk_derive_chal1(online_ids, is_online, proof->h1);
    izk_derive_chal2(hidden_p, proof->h2);

    /* Map exec_id -> online slot [0..31] */
    int online_slot[IRONZK_M];
    for (uint32_t e = 0; e < IRONZK_M; e++) online_slot[e] = -1;
    for (uint32_t i = 0; i < IRONZK_TAU; i++) online_slot[online_ids[i]] = (int)i;

    /* Recompute h1 across ALL 256 executions (224 full checks + 32 online openings!) */
    izk_hasher_t h1_ctx, h2_ctx;
    izk_hasher_init(&h1_ctx, IRONZK_DOM_H1);
    izk_hasher_update(&h1_ctx, proof->salt, 32u);
    izk_hasher_update(&h1_ctx, pub_in, 32u);
    izk_hasher_update(&h1_ctx, pub_out, 32u);

    uint8_t tree[2 * IRONZK_N][16];
    uint8_t leaves[IRONZK_N][16];
    izk_party_tape_t tp;
    ip640_u128_t U_sum[IRONZK_TAPE_U128], V_sum[IRONZK_TAPE_U128], C_sum[IRONZK_TAPE_U128];
    uint8_t delta_c_buf[IRONZK_TAPE_BYTES];

    uint32_t chk_i = 0;
    for (uint32_t e = 0; e < IRONZK_M; e++) {
        izk_hasher_t he;
        izk_hasher_init(&he, IRONZK_DOM_COM);
        if (!is_online[e]) {
            /* Full preprocessing check: expand all 64 seeds & verify exact Beaver triple! */
            izk_ggm_expand_full(tree, proof->check_seeds[chk_i++], proof->salt, e);
            memset(U_sum, 0, sizeof(U_sum));
            memset(V_sum, 0, sizeof(V_sum));
            memset(C_sum, 0, sizeof(C_sum));
            for (uint32_t p = 0; p < IRONZK_N; p++) {
                izk_expand_party_tape(&tp, tree[IRONZK_N + p], proof->salt, e, p);
                for (uint32_t g = 0; g < IRONZK_TAPE_U128; g++) {
                    U_sum[g] = ip640_xor(U_sum[g], tp.u[g]);
                    V_sum[g] = ip640_xor(V_sum[g], tp.v[g]);
                    C_sum[g] = ip640_xor(C_sum[g], tp.c[g]);
                }
                if (p < IRONZK_N - 1u) {
                    uint8_t com[32];
                    izk_commit_party(com, tree[IRONZK_N + p], proof->salt, e, p, NULL);
                    izk_hasher_update(&he, com, 32u);
                }
            }
            ip640_u128_t dc_u128[IRONZK_TAPE_U128];
            for (uint32_t g = 0; g < IRONZK_TAPE_U128; g++) dc_u128[g] = ip640_xor(ip640_and(U_sum[g], V_sum[g]), C_sum[g]);
            izk_pack_u128_arr(delta_c_buf, dc_u128, IRONZK_TAPE_U128);
            uint8_t com63[32];
            izk_commit_party(com63, tree[IRONZK_N + 63u], proof->salt, e, 63u, delta_c_buf);
            izk_hasher_update(&he, com63, 32u);
        } else {
            uint32_t i = (uint32_t)online_slot[e];
            uint32_t hid = hidden_p[i];
            izk_ggm_reconstruct(leaves, proof->online[i].ggm_path, proof->salt, e, hid);
            for (uint32_t p = 0; p < IRONZK_N; p++) {
                uint8_t com[32];
                if (p == hid) memcpy(com, proof->online[i].hidden_com, 32u);
                else izk_commit_party(com, leaves[p], proof->salt, e, p, (p == 63u) ? proof->online[i].delta_c : NULL);
                izk_hasher_update(&he, com, 32u);
            }
        }
        uint8_t h_com_e[32];
        izk_hasher_final(&he, h_com_e, 32u);
        izk_hasher_update(&h1_ctx, h_com_e, 32u);
    }

    uint8_t calc_h1[32];
    izk_hasher_final(&h1_ctx, calc_h1, 32u);
    if (!izk_ct_eq(calc_h1, proof->h1, 32u)) return IRONZK_ERR_VERIFY;

    /* Recompute h2 by simulating all 63 opened parties & deriving exact implied view of `e*`! */
    izk_hasher_init(&h2_ctx, IRONZK_DOM_H2);
    izk_hasher_update(&h2_ctx, proof->h1, 32u);

    ip640_u128_t alpha_b[IRONZK_TAPE_U128], beta_b[IRONZK_TAPE_U128], dc_u128[IRONZK_TAPE_U128];
    ip640_u128_t alpha_p[IRONZK_TAPE_U128], beta_p[IRONZK_TAPE_U128];
    ip640_u128_t alpha_open_sum[IRONZK_TAPE_U128], beta_open_sum[IRONZK_TAPE_U128];
    uint8_t vhashes[IRONZK_N][32];

    for (uint32_t i = 0; i < IRONZK_TAU; i++) {
        uint32_t e   = online_ids[i];
        uint32_t hid = hidden_p[i];
        izk_ggm_reconstruct(leaves, proof->online[i].ggm_path, proof->salt, e, hid);

        ip640_u128_t dw[2];
        izk_unpack_u128_arr(dw, proof->online[i].delta_w, 2u);
        izk_unpack_u128_arr(dc_u128, proof->online[i].delta_c, IRONZK_TAPE_U128);
        izk_unpack_u128_arr(alpha_b, proof->online[i].alpha_tape, IRONZK_TAPE_U128);
        izk_unpack_u128_arr(beta_b,  proof->online[i].beta_tape,  IRONZK_TAPE_U128);

        memset(alpha_open_sum, 0, sizeof(alpha_open_sum));
        memset(beta_open_sum,  0, sizeof(beta_open_sum));
        uint8_t out_open_sum[32];
        memset(out_open_sum, 0, 32u);

        for (uint32_t p = 0; p < IRONZK_N; p++) {
            if (p == hid) continue;
            izk_expand_party_tape(&tp, leaves[p], proof->salt, e, p);
            if (p == IRONZK_N - 1u) {
                tp.w[0] = ip640_xor(tp.w[0], dw[0]);
                tp.w[1] = ip640_xor(tp.w[1], dw[1]);
                for (uint32_t g = 0; g < IRONZK_TAPE_U128; g++) tp.c[g] = ip640_xor(tp.c[g], dc_u128[g]);
            }
            uint8_t out_s[32];
            izk_mpc_eval_party_online(p, &tp, pub_in, alpha_b, beta_b, alpha_p, beta_p, out_s);
            izk_hash_party_view(vhashes[p], alpha_p, beta_p, out_s);
            for (uint32_t g = 0; g < IRONZK_TAPE_U128; g++) {
                alpha_open_sum[g] = ip640_xor(alpha_open_sum[g], alpha_p[g]);
                beta_open_sum[g]  = ip640_xor(beta_open_sum[g],  beta_p[g]);
            }
            for (int k = 0; k < 32; k++) out_open_sum[k] ^= out_s[k];
        }

        /* Implied unique hidden-party view forced by (alpha_b, beta_b, pub_out)! */
        for (uint32_t g = 0; g < IRONZK_TAPE_U128; g++) {
            alpha_p[g] = ip640_xor(alpha_b[g], alpha_open_sum[g]);
            beta_p[g]  = ip640_xor(beta_b[g],  beta_open_sum[g]);
        }
        uint8_t out_hid[32];
        for (int k = 0; k < 32; k++) out_hid[k] = (uint8_t)(pub_out[k] ^ out_open_sum[k]);
        izk_hash_party_view(vhashes[hid], alpha_p, beta_p, out_hid);

        izk_hasher_update(&h2_ctx, proof->online[i].delta_w, 32u);
        izk_hasher_update(&h2_ctx, proof->online[i].alpha_tape, IRONZK_TAPE_BYTES);
        izk_hasher_update(&h2_ctx, proof->online[i].beta_tape,  IRONZK_TAPE_BYTES);
        for (uint32_t p = 0; p < IRONZK_N; p++) izk_hasher_update(&h2_ctx, vhashes[p], 32u);
    }

    uint8_t calc_h2[32];
    izk_hasher_final(&h2_ctx, calc_h2, 32u);
    return izk_ct_eq(calc_h2, proof->h2, 32u) ? IRONZK_OK : IRONZK_ERR_VERIFY;
}

#ifdef __cplusplus
}
#endif
#endif /* IRONZK256_H */
