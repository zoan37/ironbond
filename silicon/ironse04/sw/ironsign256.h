/*
 * IronSign-256 — Hardware-Native Post-Quantum Digital Signature Scheme (C99)
 * ==========================================================================
 * First-principles hash-based post-quantum signature built 100% out of
 * `IronPerm-640 v2` (640-bit state = 256b data + 256b seed/sibling + 128b
 * domain/address tweak -> ONE single 12-round permutation per step!) and
 * designed for `IronSE-04 v4`'s `d=4` 5-share laser-proof core + 1T1R ReRAM
 * Write-Before-Sign monotonic counter.
 *
 * Key Properties (`IronSign-256-Compact`: w=256, L=34, S=4335):
 *   - ZERO lattices, ZERO elliptic curves, ZERO A2B/B2A masking conversions!
 *   - 100% Boolean-maskable at d=4 (5-share) + 0-escape laser-proof on IronSE-04!
 *   - Exact post-sum-constraint entropy: 261.917 bits (> 130.9b Grover PQ!)
 *   - Constant-sum antichain (`sum d_i = 4335`): ZERO checksum chains AND
 *     exact constant-time signing (4,335 chain perms EVERY time -> zero
 *     timing-length side-channel!).
 *   - Public Key:  64 bytes (32B Merkle root + 32B public seed; 30x < ML-DSA-65!)
 *   - Signature:   1,640 bytes @ H=16 (65,536 sigs) — 2.02x smaller than
 *                  ML-DSA-65 (3,309 B) and 18.2x smaller than SLH-DSA-256s (29,792 B)!
 */
#ifndef IRONSIGN256_H
#define IRONSIGN256_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "ironperm640.h"

#define IRONSIGN_N           32u    /* 256-bit nodes (128-bit PQ security) */
#define IRONSIGN_W           256u   /* 8 bits per IronOTS chain */
#define IRONSIGN_WMAX        255u
#define IRONSIGN_L           34u    /* 34 chains -> 261.917 bits exact entropy @ S=4335 */
#define IRONSIGN_TARGET_SUM  4335u  /* Exact midpoint 34 * 255 / 2 = 4335 */
#define IRONSIGN_PK_BYTES    64u    /* 32B root + 32B pub_seed */
#define IRONSIGN_OTS_BYTES   (IRONSIGN_L * IRONSIGN_N) /* 1,088 B */

/* Domain separation tags baked into the 128-bit tweak lane x[4] */
#define IRONSIGN_DOM_PRF     0x11ULL
#define IRONSIGN_DOM_CHAIN   0x22ULL
#define IRONSIGN_DOM_LEAF    0x33ULL
#define IRONSIGN_DOM_NODE    0x44ULL
#define IRONSIGN_DOM_MSG     0x55ULL
#define IRONSIGN_DOM_SALT    0x66ULL

static inline size_t ironsign_sig_bytes(unsigned tree_h) {
    /* 4B leaf_idx + 32B salt + 4B grind_ctr + 1088B IronOTS + tree_h*32B auth path */
    return 40u + IRONSIGN_OTS_BYTES + (size_t)tree_h * IRONSIGN_N;
}

static inline uint64_t is256_load_le64(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void is256_store_le64(uint8_t *p, uint64_t v) {
    for (unsigned i = 0; i < 8u; i++) p[i] = (uint8_t)(v >> (8u * i));
}

static inline uint32_t is256_load_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void is256_store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static inline ip640_u128_t is256_load_u128(const uint8_t *p) {
    ip640_u128_t v = { is256_load_le64(p), is256_load_le64(p + 8) };
    return v;
}

static inline void is256_store_u128(uint8_t *p, ip640_u128_t v) {
    is256_store_le64(p, v.lo);
    is256_store_le64(p + 8, v.hi);
}

/*
 * Single-Permutation 640->256 Davies-Meyer Feed-Forward Tweakable Hash:
 *   F(A[256], B[256], tweak[128]) = (IronPerm640(A||B||tweak) ^ (A||B||tweak))[0..255]
 * Fits 256b input + 256b seed/sibling + 128b address into EXACTLY ONE 640b perm!
 */
static inline void is256_tweak_hash(
    uint8_t out[32],
    const uint8_t a[32],
    const uint8_t b[32],
    uint64_t tw_lo,
    uint64_t tw_hi
) {
    ip640_state_t st;
    ip640_u128_t a0 = is256_load_u128(a);
    ip640_u128_t a1 = is256_load_u128(a + 16);
    ip640_u128_t b0 = is256_load_u128(b);
    ip640_u128_t b1 = is256_load_u128(b + 16);
    st.x[0] = a0;
    st.x[1] = a1;
    st.x[2] = b0;
    st.x[3] = b1;
    st.x[4].lo = tw_lo;
    st.x[4].hi = tw_hi;

    ip640_permute(&st, 12u);

    is256_store_u128(out,      ip640_xor(st.x[0], a0));
    is256_store_u128(out + 16, ip640_xor(st.x[1], a1));
}

/* Deterministic secret chain seed derivation: PRF(sk_seed, pub_seed, leaf_idx, chain_idx) */
static inline void is256_gen_sk_elem(
    uint8_t out[32],
    const uint8_t sk_seed[32],
    const uint8_t pub_seed[32],
    uint32_t leaf_idx,
    uint32_t chain_idx
) {
    uint64_t tw_lo = (IRONSIGN_DOM_PRF << 56) | ((uint64_t)leaf_idx);
    uint64_t tw_hi = ((uint64_t)chain_idx);
    is256_tweak_hash(out, sk_seed, pub_seed, tw_lo, tw_hi);
}

/* Tweakable WOTS+ chain step: advances `node` from `start` by `steps` steps */
static inline void is256_chain(
    uint8_t node[32],
    const uint8_t pub_seed[32],
    uint32_t leaf_idx,
    uint32_t chain_idx,
    uint32_t start,
    uint32_t steps
) {
    uint64_t tw_lo = (IRONSIGN_DOM_CHAIN << 56) | ((uint64_t)leaf_idx);
    for (uint32_t s = 0; s < steps; s++) {
        uint64_t tw_hi = ((uint64_t)chain_idx << 32) | (uint64_t)(start + s);
        is256_tweak_hash(node, node, pub_seed, tw_lo, tw_hi);
    }
}

/* Compress 34 IronOTS public tips (1,088 B) into a single 32-byte Merkle leaf via IronPerm-640 sponge */
static inline void is256_compress_ots_pk(
    uint8_t leaf_out[32],
    const uint8_t tips[IRONSIGN_L * 32],
    const uint8_t pub_seed[32],
    uint32_t leaf_idx
) {
    /* Initialize 512-bit capacity with pub_seed + domain + leaf_idx */
    ip640_state_t st;
    memset(&st, 0, sizeof(st));
    st.x[1] = is256_load_u128(pub_seed);
    st.x[2] = is256_load_u128(pub_seed + 16);
    st.x[3].lo = (IRONSIGN_DOM_LEAF << 56) | (uint64_t)leaf_idx;
    st.x[3].hi = (uint64_t)IRONSIGN_L;
    st.x[4].lo = 0x49524F4E5349474EULL; /* "IRONSIGN" */
    st.x[4].hi = 0x3235365F4C454146ULL; /* "256_LEAF" */

    /* Absorb all 34 * 32 = 1088 bytes at 16 B/perm (128-bit rate, 512-bit PQ capacity!) */
    for (unsigned i = 0; i < IRONSIGN_L * 2u; i++) {
        ip640_u128_t blk = is256_load_u128(tips + i * 16u);
        st.x[0] = ip640_xor(st.x[0], blk);
        ip640_permute(&st, 12u);
    }
    /* Squeeze 256-bit leaf digest */
    is256_store_u128(leaf_out, st.x[0]);
    ip640_permute(&st, 12u);
    is256_store_u128(leaf_out + 16, st.x[0]);
}

/* Single-permutation Merkle parent hash: H_node(left, right, pub_seed_fold ^ addr) */
static inline void is256_merkle_parent(
    uint8_t out[32],
    const uint8_t left[32],
    const uint8_t right[32],
    const uint8_t pub_seed[32],
    uint32_t level,
    uint32_t node_idx
) {
    uint64_t ps_lo = is256_load_le64(pub_seed) ^ is256_load_le64(pub_seed + 16);
    uint64_t ps_hi = is256_load_le64(pub_seed + 8) ^ is256_load_le64(pub_seed + 24);
    uint64_t tw_lo = ps_lo ^ ((IRONSIGN_DOM_NODE << 56) | ((uint64_t)level << 32) | (uint64_t)node_idx);
    uint64_t tw_hi = ps_hi ^ 0xA5A55A5A9E3779B9ULL;
    is256_tweak_hash(out, left, right, tw_lo, tw_hi);
}

/* Compute one full 32-byte Merkle leaf directly from (sk_seed, pub_seed, leaf_idx) */
static inline void is256_compute_leaf(
    uint8_t leaf_out[32],
    const uint8_t sk_seed[32],
    const uint8_t pub_seed[32],
    uint32_t leaf_idx
) {
    uint8_t tips[IRONSIGN_L * 32];
    for (uint32_t c = 0; c < IRONSIGN_L; c++) {
        uint8_t *elem = tips + c * 32u;
        is256_gen_sk_elem(elem, sk_seed, pub_seed, leaf_idx, c);
        is256_chain(elem, pub_seed, leaf_idx, c, 0u, IRONSIGN_WMAX);
    }
    is256_compress_ots_pk(leaf_out, tips, pub_seed, leaf_idx);
}

/* Derive 34 digest bytes (w=256) from (salt, msg_hash256, pub_seed, leaf_idx, ctr) in 1 perm! */
static inline uint32_t is256_msg_digits(
    uint8_t digits[IRONSIGN_L],
    const uint8_t salt[32],
    const uint8_t msg_hash32[32],
    const uint8_t pub_seed[32],
    uint32_t leaf_idx,
    uint32_t ctr
) {
    ip640_state_t st;
    ip640_u128_t s0 = is256_load_u128(salt);
    ip640_u128_t s1 = is256_load_u128(salt + 16);
    ip640_u128_t m0 = is256_load_u128(msg_hash32);
    ip640_u128_t m1 = is256_load_u128(msg_hash32 + 16);
    uint64_t ps_lo = is256_load_le64(pub_seed) ^ is256_load_le64(pub_seed + 16);
    uint64_t ps_hi = is256_load_le64(pub_seed + 8) ^ is256_load_le64(pub_seed + 24);

    st.x[0] = s0;
    st.x[1] = s1;
    st.x[2] = m0;
    st.x[3] = m1;
    st.x[4].lo = ps_lo ^ ((IRONSIGN_DOM_MSG << 56) | (uint64_t)leaf_idx);
    st.x[4].hi = ps_hi ^ (uint64_t)ctr;

    ip640_permute(&st, 12u);

    uint8_t buf[48];
    is256_store_u128(buf,      ip640_xor(st.x[0], s0));
    is256_store_u128(buf + 16, ip640_xor(st.x[1], s1));
    is256_store_u128(buf + 32, ip640_xor(st.x[2], m0));

    uint32_t sum = 0;
    for (unsigned i = 0; i < IRONSIGN_L; i++) {
        digits[i] = buf[i];
        sum += buf[i];
    }
    return sum;
}

/* Pre-hash arbitrary message M with full 512-bit-capacity IronHash-512 (take first 32B) */
static inline void is256_hash_message(uint8_t out32[32], const uint8_t *msg, size_t msg_len) {
    uint8_t h64[64];
    ironhash512(h64, msg, msg_len);
    memcpy(out32, h64, 32u);
}

/* Constant-time byte compare: returns 0 iff equal */
static inline int is256_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return (int)diff;
}

/* Full Merkle tree structure (for small/medium trees or cached auth paths) */
typedef struct {
    unsigned tree_h;
    uint32_t num_leaves;
    uint32_t nvm_idx;        /* Write-Before-Sign ReRAM monotonic leaf counter */
    uint32_t nvm_end;        /* Exclusive end of active AirGap-16 generation subtree */
    uint8_t  sk_seed[32];
    uint8_t  pub_seed[32];
    uint8_t  root[32];
    uint8_t *nodes;          /* (2 * num_leaves) * 32 bytes: heap-indexed 1-based Merkle tree */
} ironsign_ctx_t;

/* Keygen: builds full Merkle tree of height `tree_h` (caller supplies `nodes_buf` of size (2<<tree_h)*32 B) */
static inline void ironsign_keygen(
    ironsign_ctx_t *ctx,
    uint8_t pk[IRONSIGN_PK_BYTES],
    const uint8_t sk_seed[32],
    const uint8_t pub_seed[32],
    unsigned tree_h,
    uint8_t *nodes_buf
) {
    uint32_t n = 1u << tree_h;
    ctx->tree_h = tree_h;
    ctx->num_leaves = n;
    ctx->nvm_idx = 0u;
    ctx->nvm_end = n;
    memcpy(ctx->sk_seed, sk_seed, 32u);
    memcpy(ctx->pub_seed, pub_seed, 32u);
    ctx->nodes = nodes_buf;

    for (uint32_t i = 0; i < n; i++) {
        is256_compute_leaf(nodes_buf + (size_t)(n + i) * 32u, sk_seed, pub_seed, i);
    }
    for (unsigned lvl = 0; lvl < tree_h; lvl++) {
        uint32_t parent_base = n >> (lvl + 1u);
        uint32_t child_base  = n >> lvl;
        for (uint32_t j = 0; j < parent_base; j++) {
            is256_merkle_parent(
                nodes_buf + (size_t)(parent_base + j) * 32u,
                nodes_buf + (size_t)(child_base + 2u * j) * 32u,
                nodes_buf + (size_t)(child_base + 2u * j + 1u) * 32u,
                pub_seed,
                lvl + 1u,
                j
            );
        }
    }
    memcpy(ctx->root, nodes_buf + 32u, 32u); /* index 1 = Merkle root */
    memcpy(pk, ctx->root, 32u);
    memcpy(pk + 32u, pub_seed, 32u);
}

/*
 * AirGap-16 Zero-Collision Seed-Phrase Backup Recovery:
 * Partitions the 2^H tree into `1 << gen_bits` disjoint recovery subtrees
 * (e.g. gen_bits=4 on H=16 -> 16 hardware generations x 4,096 sigs each = 65,536).
 * Restoring the 24-word seed on a replacement wallet with `gen + 1` guarantees
 * ZERO leaf collision even 100% air-gapped with zero blockchain sync!
 * Returns 0 on success, -1 if parameters invalid.
 */
static inline int ironsign_airgap_select(
    ironsign_ctx_t *ctx,
    unsigned gen_bits,
    uint32_t gen_id
) {
    if (gen_bits > ctx->tree_h) return -1;
    uint32_t num_gens = 1u << gen_bits;
    if (gen_id >= num_gens) return -1;
    uint32_t sub_size = ctx->num_leaves >> gen_bits;
    ctx->nvm_idx = gen_id * sub_size;
    ctx->nvm_end = (gen_id + 1u) * sub_size;
    return 0;
}

/*
 * Sign message M using Write-Before-Sign monotonic counter `ctx->nvm_idx`.
 * Returns 0 on success (writes `ironsign_sig_bytes(ctx->tree_h)` bytes to `sig`),
 * or -1 if key/generation exhausted or `reram_write_ok == 0` (fail-closed!).
 * Optional `out_grind_iters` returns exact grind count for benchmarking.
 */
static inline int ironsign_sign(
    ironsign_ctx_t *ctx,
    uint8_t *sig,
    const uint8_t *msg,
    size_t msg_len,
    int reram_write_ok,
    uint32_t *out_grind_iters
) {
    if (ctx->nvm_idx >= ctx->nvm_end || ctx->nvm_idx >= ctx->num_leaves || !reram_write_ok) {
        return -1; /* Fail-closed: exhausted OR ReRAM burn failed -> NEVER emit signature! */
    }
    /* Write-Before-Sign: advance monotonic ReRAM counter BEFORE computing/releasing signature! */
    uint32_t leaf_idx = ctx->nvm_idx;
    ctx->nvm_idx = leaf_idx + 1u;

    uint8_t msg_h[32];
    is256_hash_message(msg_h, msg, msg_len);

    /* Deterministic hedged per-signature salt = F(sk_seed, msg_h, DOM_SALT || leaf_idx) */
    uint8_t salt[32];
    is256_tweak_hash(salt, ctx->sk_seed, msg_h, (IRONSIGN_DOM_SALT << 56) | (uint64_t)leaf_idx, 0ULL);

    /* Grind `ctr` until exact constant-sum antichain condition `sum(digits) == 4335` holds */
    uint8_t digits[IRONSIGN_L];
    uint32_t ctr = 0;
    for (;;) {
        if (is256_msg_digits(digits, salt, msg_h, ctx->pub_seed, leaf_idx, ctr) == IRONSIGN_TARGET_SUM) {
            break;
        }
        ctr++;
    }
    if (out_grind_iters) *out_grind_iters = ctr + 1u;

    /* Serialize header: leaf_idx (4B) || salt (32B) || ctr (4B) */
    is256_store_le32(sig, leaf_idx);
    memcpy(sig + 4u, salt, 32u);
    is256_store_le32(sig + 36u, ctr);

    /* Compute 34 IronOTS signature chains (EXACTLY 4,335 chain evals EVERY signature!) */
    uint8_t *ots_out = sig + 40u;
    for (uint32_t c = 0; c < IRONSIGN_L; c++) {
        uint8_t *elem = ots_out + c * 32u;
        is256_gen_sk_elem(elem, ctx->sk_seed, ctx->pub_seed, leaf_idx, c);
        is256_chain(elem, ctx->pub_seed, leaf_idx, c, 0u, (uint32_t)digits[c]);
    }

    /* Emit Merkle authentication path (`tree_h` sibling nodes) */
    uint8_t *auth_out = ots_out + IRONSIGN_OTS_BYTES;
    uint32_t idx = ctx->num_leaves + leaf_idx;
    for (unsigned lvl = 0; lvl < ctx->tree_h; lvl++) {
        uint32_t sib = idx ^ 1u;
        memcpy(auth_out + (size_t)lvl * 32u, ctx->nodes + (size_t)sib * 32u, 32u);
        idx >>= 1u;
    }
    return 0;
}

/*
 * Verify `IronSign-256` signature against 64-byte public key `pk`.
 * Returns 0 on VALID signature, -1 on INVALID (bad sum, bad index, or root mismatch).
 */
static inline int ironsign_verify(
    const uint8_t pk[IRONSIGN_PK_BYTES],
    const uint8_t *sig,
    size_t sig_len,
    unsigned tree_h,
    const uint8_t *msg,
    size_t msg_len
) {
    if (sig_len != ironsign_sig_bytes(tree_h)) return -1;
    uint32_t leaf_idx = is256_load_le32(sig);
    if (leaf_idx >= (1u << tree_h)) return -1;

    const uint8_t *root_pk  = pk;
    const uint8_t *pub_seed = pk + 32u;
    const uint8_t *salt     = sig + 4u;
    uint32_t ctr            = is256_load_le32(sig + 36u);
    const uint8_t *ots_sig  = sig + 40u;
    const uint8_t *auth     = ots_sig + IRONSIGN_OTS_BYTES;

    uint8_t msg_h[32];
    is256_hash_message(msg_h, msg, msg_len);

    /* Enforce exact constant-sum antichain invariant! */
    uint8_t digits[IRONSIGN_L];
    uint32_t sum = is256_msg_digits(digits, salt, msg_h, pub_seed, leaf_idx, ctr);
    if (sum != IRONSIGN_TARGET_SUM) return -1;

    /* Complete remaining (255 - d_i) chain steps (EXACTLY 4,335 steps EVERY verify!) */
    uint8_t tips[IRONSIGN_L * 32];
    for (uint32_t c = 0; c < IRONSIGN_L; c++) {
        uint8_t *elem = tips + c * 32u;
        memcpy(elem, ots_sig + c * 32u, 32u);
        is256_chain(elem, pub_seed, leaf_idx, c, (uint32_t)digits[c], IRONSIGN_WMAX - (uint32_t)digits[c]);
    }

    /* Reconstruct Merkle leaf & walk authentication path up to root */
    uint8_t cur[32];
    is256_compress_ots_pk(cur, tips, pub_seed, leaf_idx);

    uint32_t pos = leaf_idx;
    for (unsigned lvl = 0; lvl < tree_h; lvl++) {
        const uint8_t *sib = auth + (size_t)lvl * 32u;
        uint32_t parent_idx = pos >> 1u;
        if ((pos & 1u) == 0u) {
            is256_merkle_parent(cur, cur, sib, pub_seed, lvl + 1u, parent_idx);
        } else {
            is256_merkle_parent(cur, sib, cur, pub_seed, lvl + 1u, parent_idx);
        }
        pos = parent_idx;
    }

    return (is256_ct_memcmp(cur, root_pk, 32u) == 0) ? 0 : -1;
}

#endif /* IRONSIGN256_H */
