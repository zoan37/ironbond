#include "slh_dsa.h"

#include <string.h>

#include "consteq.h"
#include "ct.h"
#include "hmac.h"
#include "hw/zeroize.h"
#include "sha2.h"

// SLH-DSA-SHA2-128s parameters (NIST FIPS 205 Table 2)
#define N SLH128S_N  // 16
#define H 63
#define D 7
#define HP 9         // H / D
#define A 12
#define K 14
#define W 16
#define LEN1 32      // 2 * N
#define LEN2 3
#define WOTS_LEN 35  // LEN1 + LEN2
#define M_LEN 30

// Compressed ADRS (ADRS^c, 22 bytes) for SHA2 parameter sets (FIPS 205 Sec 11.2.1):
//   [0]      layer (1B)
//   [1..8]   tree (8B BE)
//   [9]      type (1B)
//   [10..13] keypair (4B BE)
//   [14..17] chain / tree_height (4B BE)
//   [18..21] hash / tree_index (4B BE)
#define ADRS_LEN 22

enum {
    ADRS_WOTS_HASH = 0,
    ADRS_WOTS_PK = 1,
    ADRS_TREE = 2,
    ADRS_FORS_TREE = 3,
    ADRS_FORS_ROOTS = 4,
    ADRS_WOTS_PRF = 5,
    ADRS_FORS_PRF = 6,
};

static inline void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static inline void put_be64(uint8_t *p, uint64_t v)
{
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)v);
}

static inline void adrs_set_layer(uint8_t a[ADRS_LEN], uint32_t layer)
{
    a[0] = (uint8_t)layer;
}

static inline void adrs_set_tree(uint8_t a[ADRS_LEN], uint64_t tree)
{
    put_be64(a + 1, tree);
}

static inline void adrs_set_type_clear(uint8_t a[ADRS_LEN], uint8_t type)
{
    a[9] = type;
    memset(a + 10, 0, 12);
}

static inline void adrs_set_keypair(uint8_t a[ADRS_LEN], uint32_t kp)
{
    put_be32(a + 10, kp);
}

static inline void adrs_copy_keypair(uint8_t dst[ADRS_LEN], const uint8_t src[ADRS_LEN])
{
    memcpy(dst + 10, src + 10, 4);
}

static inline void adrs_set_chain(uint8_t a[ADRS_LEN], uint32_t c)
{
    put_be32(a + 14, c);
}

static inline void adrs_set_tree_height(uint8_t a[ADRS_LEN], uint32_t h)
{
    put_be32(a + 14, h);
}

static inline void adrs_set_hash(uint8_t a[ADRS_LEN], uint32_t h)
{
    put_be32(a + 18, h);
}

static inline void adrs_set_tree_index(uint8_t a[ADRS_LEN], uint32_t idx)
{
    put_be32(a + 18, idx);
}

// Pre-absorbed SHA-256 state for (PK.seed || 0x00^48), one full 64-byte block.
typedef struct {
    SHA256_CTX pk_ctx;
    uint8_t pk_seed[N];
} slh_ctx_t;

static void slh_ctx_init(slh_ctx_t *ctx, const uint8_t pk_seed[N])
{
    uint8_t block[64];
    memset(block, 0, sizeof(block));
    memcpy(block, pk_seed, N);
    memcpy(ctx->pk_seed, pk_seed, N);
    sha256_Init(&ctx->pk_ctx);
    sha256_Update(&ctx->pk_ctx, block, sizeof(block));
}

// T_l / F / H / PRF all share: Trunc_16(SHA-256(PK.seed || 0^48 || ADRS^c || data)).
static void thash(const slh_ctx_t *ctx, const uint8_t adrs[ADRS_LEN], const uint8_t *in, size_t in_len, uint8_t out[N])
{
    SHA256_CTX c = ctx->pk_ctx;
    uint8_t digest[32];
    sha256_Update(&c, adrs, ADRS_LEN);
    sha256_Update(&c, in, in_len);
    sha256_Final(&c, digest);
    memcpy(out, digest, N);
    hw_zeroize(digest, sizeof(digest));
}

static void thash2(const slh_ctx_t *ctx, const uint8_t adrs[ADRS_LEN], const uint8_t left[N], const uint8_t right[N],
                   uint8_t out[N])
{
    SHA256_CTX c = ctx->pk_ctx;
    uint8_t digest[32];
    sha256_Update(&c, adrs, ADRS_LEN);
    sha256_Update(&c, left, N);
    sha256_Update(&c, right, N);
    sha256_Final(&c, digest);
    memcpy(out, digest, N);
    hw_zeroize(digest, sizeof(digest));
}

// PRF_msg(SK.prf, opt_rand, pre || msg) = Trunc_16(HMAC-SHA-256(SK.prf, opt_rand || pre || msg))
static void prf_msg(const uint8_t sk_prf[N], const uint8_t opt_rand[N], const uint8_t *pre, size_t pre_len,
                    const uint8_t *msg, size_t msg_len, uint8_t out[N])
{
    HMAC_SHA256_CTX h;
    uint8_t mac[32];
    hmac_sha256_Init(&h, sk_prf, N);
    hmac_sha256_Update(&h, opt_rand, N);
    if (pre_len)
        hmac_sha256_Update(&h, pre, (uint32_t)pre_len);
    if (msg_len)
        hmac_sha256_Update(&h, msg, (uint32_t)msg_len);
    hmac_sha256_Final(&h, mac);
    memcpy(out, mac, N);
    hw_zeroize(&h, sizeof(h));
    hw_zeroize(mac, sizeof(mac));
}

// H_msg(R, PK.seed, PK.root, pre || msg) = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || pre || msg), 30)
static void h_msg(const uint8_t r[N], const uint8_t pk_seed[N], const uint8_t pk_root[N], const uint8_t *pre,
                  size_t pre_len, const uint8_t *msg, size_t msg_len, uint8_t out[M_LEN])
{
    SHA256_CTX c;
    uint8_t inner[32], mgf_in[N + N + 32 + 4], digest[32];
    sha256_Init(&c);
    sha256_Update(&c, r, N);
    sha256_Update(&c, pk_seed, N);
    sha256_Update(&c, pk_root, N);
    if (pre_len)
        sha256_Update(&c, pre, pre_len);
    if (msg_len)
        sha256_Update(&c, msg, msg_len);
    sha256_Final(&c, inner);

    // M_LEN = 30 <= 32, so MGF1 needs only counter = 0.
    memcpy(mgf_in, r, N);
    memcpy(mgf_in + N, pk_seed, N);
    memcpy(mgf_in + 2 * N, inner, 32);
    memset(mgf_in + 2 * N + 32, 0, 4);
    sha256_Raw(mgf_in, sizeof(mgf_in), digest);
    memcpy(out, digest, M_LEN);
}

// ---- WOTS+ (FIPS 205 Sec 5) -------------------------------------------------

static void wots_chain(const slh_ctx_t *ctx, uint8_t adrs[ADRS_LEN], uint8_t buf[N], uint32_t start, uint32_t steps)
{
    for (uint32_t j = start; j < start + steps; j++) {
        adrs_set_hash(adrs, j);
        thash(ctx, adrs, buf, N, buf);
    }
}

static void wots_msg_steps(const uint8_t msg[N], uint8_t steps[WOTS_LEN])
{
    uint32_t csum = 0;
    for (int i = 0; i < N; i++) {
        uint8_t hi = (uint8_t)(msg[i] >> 4);
        uint8_t lo = (uint8_t)(msg[i] & 0x0F);
        steps[2 * i] = hi;
        steps[2 * i + 1] = lo;
        csum += (uint32_t)(15 - hi) + (uint32_t)(15 - lo);
    }
    // len2 = 3 nibbles of csum (FIPS 205 Alg 7: csum <<= 4, base_2^4 of 2-byte BE)
    steps[LEN1 + 0] = (uint8_t)((csum >> 8) & 0x0F);
    steps[LEN1 + 1] = (uint8_t)((csum >> 4) & 0x0F);
    steps[LEN1 + 2] = (uint8_t)(csum & 0x0F);
}

static void wots_pk_gen(const slh_ctx_t *ctx, const uint8_t sk_seed[N], const uint8_t adrs_in[ADRS_LEN], uint8_t pk[N])
{
    uint8_t adrs[ADRS_LEN], sk_adrs[ADRS_LEN], tmp[WOTS_LEN * N];
    memcpy(adrs, adrs_in, ADRS_LEN);
    memcpy(sk_adrs, adrs_in, ADRS_LEN);
    adrs_set_type_clear(sk_adrs, ADRS_WOTS_PRF);
    adrs_copy_keypair(sk_adrs, adrs);

    for (uint32_t i = 0; i < WOTS_LEN; i++) {
        adrs_set_chain(sk_adrs, i);
        thash(ctx, sk_adrs, sk_seed, N, tmp + i * N);
        adrs_set_chain(adrs, i);
        wots_chain(ctx, adrs, tmp + i * N, 0, W - 1);
    }
    adrs_set_type_clear(adrs, ADRS_WOTS_PK);
    adrs_copy_keypair(adrs, adrs_in);
    thash(ctx, adrs, tmp, sizeof(tmp), pk);
    hw_zeroize(tmp, sizeof(tmp));
}

static void wots_sign(const slh_ctx_t *ctx, const uint8_t sk_seed[N], const uint8_t adrs_in[ADRS_LEN],
                      const uint8_t msg[N], uint8_t sig[WOTS_LEN * N])
{
    uint8_t steps[WOTS_LEN], adrs[ADRS_LEN], sk_adrs[ADRS_LEN];
    wots_msg_steps(msg, steps);
    memcpy(adrs, adrs_in, ADRS_LEN);
    memcpy(sk_adrs, adrs_in, ADRS_LEN);
    adrs_set_type_clear(sk_adrs, ADRS_WOTS_PRF);
    adrs_copy_keypair(sk_adrs, adrs);

    for (uint32_t i = 0; i < WOTS_LEN; i++) {
        adrs_set_chain(sk_adrs, i);
        thash(ctx, sk_adrs, sk_seed, N, sig + i * N);
        adrs_set_chain(adrs, i);
        wots_chain(ctx, adrs, sig + i * N, 0, steps[i]);
    }
}

static void wots_pk_from_sig(const slh_ctx_t *ctx, const uint8_t sig[WOTS_LEN * N], const uint8_t msg[N],
                             const uint8_t adrs_in[ADRS_LEN], uint8_t pk[N])
{
    uint8_t steps[WOTS_LEN], adrs[ADRS_LEN], tmp[WOTS_LEN * N];
    wots_msg_steps(msg, steps);
    memcpy(adrs, adrs_in, ADRS_LEN);

    for (uint32_t i = 0; i < WOTS_LEN; i++) {
        memcpy(tmp + i * N, sig + i * N, N);
        adrs_set_chain(adrs, i);
        wots_chain(ctx, adrs, tmp + i * N, steps[i], (uint32_t)(W - 1 - steps[i]));
    }
    adrs_set_type_clear(adrs, ADRS_WOTS_PK);
    adrs_copy_keypair(adrs, adrs_in);
    thash(ctx, adrs, tmp, sizeof(tmp), pk);
}

// ---- XMSS single-pass treehash (FIPS 205 Sec 6) -----------------------------
// Computes the root of the XMSS tree (height HP = 9) and, if auth != NULL,
// captures the authentication path for leaf_idx in the same single pass.

static void xmss_treehash(const slh_ctx_t *ctx, const uint8_t sk_seed[N], uint32_t layer, uint64_t tree,
                          uint32_t leaf_idx, uint8_t root[N], uint8_t auth[HP * N])
{
    uint8_t stack[(HP + 1) * N];
    uint8_t heights[HP + 1];
    int top = 0;

    uint8_t wots_adrs[ADRS_LEN], tree_adrs[ADRS_LEN];
    memset(wots_adrs, 0, ADRS_LEN);
    adrs_set_layer(wots_adrs, layer);
    adrs_set_tree(wots_adrs, tree);
    memcpy(tree_adrs, wots_adrs, ADRS_LEN);
    adrs_set_type_clear(tree_adrs, ADRS_TREE);

    for (uint32_t idx = 0; idx < (1u << HP); idx++) {
        uint8_t node[N];
        adrs_set_type_clear(wots_adrs, ADRS_WOTS_HASH);
        adrs_set_keypair(wots_adrs, idx);
        wots_pk_gen(ctx, sk_seed, wots_adrs, node);

        uint32_t h = 0;
        uint32_t cur = idx;
        for (;;) {
            if (auth && h < HP && cur == ((leaf_idx >> h) ^ 1u))
                memcpy(auth + h * N, node, N);
            if (top > 0 && heights[top - 1] == h) {
                top--;
                cur >>= 1;
                h++;
                adrs_set_tree_height(tree_adrs, h);
                adrs_set_tree_index(tree_adrs, cur);
                thash2(ctx, tree_adrs, stack + top * N, node, node);
            } else {
                memcpy(stack + top * N, node, N);
                heights[top] = (uint8_t)h;
                top++;
                break;
            }
        }
        hw_zeroize(node, sizeof(node));
    }
    memcpy(root, stack, N);
    hw_zeroize(stack, sizeof(stack));
}

static void xmss_pk_from_sig(const slh_ctx_t *ctx, uint32_t leaf_idx, const uint8_t sig[WOTS_LEN * N + HP * N],
                             const uint8_t msg[N], uint32_t layer, uint64_t tree, uint8_t root[N])
{
    uint8_t adrs[ADRS_LEN], node[N];
    memset(adrs, 0, ADRS_LEN);
    adrs_set_layer(adrs, layer);
    adrs_set_tree(adrs, tree);
    adrs_set_type_clear(adrs, ADRS_WOTS_HASH);
    adrs_set_keypair(adrs, leaf_idx);
    wots_pk_from_sig(ctx, sig, msg, adrs, node);

    adrs_set_type_clear(adrs, ADRS_TREE);
    const uint8_t *auth = sig + WOTS_LEN * N;
    uint32_t idx = leaf_idx;
    for (uint32_t h = 0; h < HP; h++) {
        uint32_t is_right = idx & 1u;
        idx >>= 1;
        adrs_set_tree_height(adrs, h + 1);
        adrs_set_tree_index(adrs, idx);
        if (is_right)
            thash2(ctx, adrs, auth + h * N, node, node);
        else
            thash2(ctx, adrs, node, auth + h * N, node);
    }
    memcpy(root, node, N);
}

// ---- FORS (FIPS 205 Sec 8) --------------------------------------------------

static void fors_indices(const uint8_t md[21], uint32_t idx[K])
{
    for (int i = 0; i < K; i += 2) {
        int p = (i / 2) * 3;
        idx[i] = ((uint32_t)md[p] << 4) | (uint32_t)(md[p + 1] >> 4);
        idx[i + 1] = ((uint32_t)(md[p + 1] & 0x0F) << 8) | (uint32_t)md[p + 2];
    }
}

static void fors_sign_and_pk(const slh_ctx_t *ctx, const uint8_t sk_seed[N], const uint8_t md[21], uint64_t tree,
                             uint32_t keypair, uint8_t sig[K * (1 + A) * N], uint8_t pk[N])
{
    uint32_t indices[K];
    fors_indices(md, indices);

    uint8_t roots[K * N];
    uint8_t stack[(A + 1) * N];
    uint8_t heights[A + 1];

    uint8_t adrs[ADRS_LEN], sk_adrs[ADRS_LEN];
    memset(adrs, 0, ADRS_LEN);
    adrs_set_tree(adrs, tree);
    adrs_set_type_clear(adrs, ADRS_FORS_TREE);
    adrs_set_keypair(adrs, keypair);

    memcpy(sk_adrs, adrs, ADRS_LEN);
    adrs_set_type_clear(sk_adrs, ADRS_FORS_PRF);
    adrs_set_keypair(sk_adrs, keypair);

    for (uint32_t i = 0; i < K; i++) {
        uint8_t *tree_sig = sig + i * (1 + A) * N;
        uint8_t *auth = tree_sig + N;
        uint32_t target = indices[i];
        uint32_t base = i << A;
        int top = 0;

        for (uint32_t j = 0; j < (1u << A); j++) {
            uint8_t sk_val[N], node[N];
            adrs_set_tree_index(sk_adrs, base + j);
            thash(ctx, sk_adrs, sk_seed, N, sk_val);
            if (j == target)
                memcpy(tree_sig, sk_val, N);
            adrs_set_tree_height(adrs, 0);
            adrs_set_tree_index(adrs, base + j);
            thash(ctx, adrs, sk_val, N, node);
            hw_zeroize(sk_val, sizeof(sk_val));

            uint32_t h = 0;
            uint32_t cur = j;
            for (;;) {
                if (h < A && cur == ((target >> h) ^ 1u))
                    memcpy(auth + h * N, node, N);
                if (top > 0 && heights[top - 1] == h) {
                    top--;
                    cur >>= 1;
                    h++;
                    adrs_set_tree_height(adrs, h);
                    adrs_set_tree_index(adrs, (base >> h) + cur);
                    thash2(ctx, adrs, stack + top * N, node, node);
                } else {
                    memcpy(stack + top * N, node, N);
                    heights[top] = (uint8_t)h;
                    top++;
                    break;
                }
            }
            hw_zeroize(node, sizeof(node));
        }
        memcpy(roots + i * N, stack, N);
    }

    adrs_set_type_clear(adrs, ADRS_FORS_ROOTS);
    adrs_set_keypair(adrs, keypair);
    thash(ctx, adrs, roots, sizeof(roots), pk);
    hw_zeroize(stack, sizeof(stack));
    hw_zeroize(roots, sizeof(roots));
}

static void fors_pk_from_sig(const slh_ctx_t *ctx, const uint8_t sig[K * (1 + A) * N], const uint8_t md[21],
                             uint64_t tree, uint32_t keypair, uint8_t pk[N])
{
    uint32_t indices[K];
    fors_indices(md, indices);

    uint8_t roots[K * N], adrs[ADRS_LEN];
    memset(adrs, 0, ADRS_LEN);
    adrs_set_tree(adrs, tree);
    adrs_set_type_clear(adrs, ADRS_FORS_TREE);
    adrs_set_keypair(adrs, keypair);

    for (uint32_t i = 0; i < K; i++) {
        const uint8_t *tree_sig = sig + i * (1 + A) * N;
        const uint8_t *auth = tree_sig + N;
        uint32_t idx = indices[i];
        uint32_t base = i << A;
        uint8_t node[N];

        adrs_set_tree_height(adrs, 0);
        adrs_set_tree_index(adrs, base + idx);
        thash(ctx, adrs, tree_sig, N, node);

        for (uint32_t h = 0; h < A; h++) {
            uint32_t is_right = idx & 1u;
            idx >>= 1;
            adrs_set_tree_height(adrs, h + 1);
            adrs_set_tree_index(adrs, (base >> (h + 1)) + idx);
            if (is_right)
                thash2(ctx, adrs, auth + h * N, node, node);
            else
                thash2(ctx, adrs, node, auth + h * N, node);
        }
        memcpy(roots + i * N, node, N);
    }

    adrs_set_type_clear(adrs, ADRS_FORS_ROOTS);
    adrs_set_keypair(adrs, keypair);
    thash(ctx, adrs, roots, sizeof(roots), pk);
}

// ---- Digest split (FIPS 205 Sec 9.2) ----------------------------------------

static void split_digest(const uint8_t digest[M_LEN], uint64_t *idx_tree, uint32_t *idx_leaf)
{
    // digest[0..20]: FORS md (21 bytes)
    // digest[21..27]: tmp_idx_tree (7 bytes BE) mod 2^54
    uint64_t t = 0;
    for (int i = 0; i < 7; i++)
        t = (t << 8) | digest[21 + i];
    *idx_tree = t & (((uint64_t)1 << (H - HP)) - 1);

    // digest[28..29]: tmp_idx_leaf (2 bytes BE) mod 2^9
    uint32_t l = ((uint32_t)digest[28] << 8) | digest[29];
    *idx_leaf = l & ((1u << HP) - 1);
}

// ---- Public API -------------------------------------------------------------

void slh128s_keygen_internal(uint8_t pk[SLH128S_PK_BYTES], uint8_t sk[SLH128S_SK_BYTES],
                             const uint8_t sk_seed[SLH128S_N], const uint8_t sk_prf[SLH128S_N],
                             const uint8_t pk_seed[SLH128S_N])
{
    slh_ctx_t ctx;
    slh_ctx_init(&ctx, pk_seed);

    uint8_t root[N];
    xmss_treehash(&ctx, sk_seed, D - 1, 0, 0, root, NULL);

    memcpy(pk, pk_seed, N);
    memcpy(pk + N, root, N);
    memcpy(sk, sk_seed, N);
    memcpy(sk + N, sk_prf, N);
    memcpy(sk + 2 * N, pk_seed, N);
    memcpy(sk + 3 * N, root, N);
    hw_zeroize(&ctx, sizeof(ctx));
    hw_zeroize(root, sizeof(root));
}

static void slh128s_sign_core(uint8_t sig[SLH128S_SIG_BYTES], const uint8_t *pre, size_t pre_len, const uint8_t *msg,
                              size_t msg_len, const uint8_t sk[SLH128S_SK_BYTES], const uint8_t addrnd[SLH128S_N])
{
    const uint8_t *sk_seed = sk;
    const uint8_t *sk_prf = sk + N;
    const uint8_t *pk_seed = sk + 2 * N;
    const uint8_t *pk_root = sk + 3 * N;

    slh_ctx_t ctx;
    slh_ctx_init(&ctx, pk_seed);

    const uint8_t *opt_rand = addrnd ? addrnd : pk_seed;
    uint8_t *r = sig;
    prf_msg(sk_prf, opt_rand, pre, pre_len, msg, msg_len, r);
    // R is transmitted in the signature; indices derived from H_msg(R, PK, M) are public.
    ct_declassify(r, N);

    uint8_t digest[M_LEN];
    h_msg(r, pk_seed, pk_root, pre, pre_len, msg, msg_len, digest);

    uint64_t idx_tree = 0;
    uint32_t idx_leaf = 0;
    split_digest(digest, &idx_tree, &idx_leaf);

    uint8_t *fors_sig = sig + N;
    uint8_t cur_root[N];
    fors_sign_and_pk(&ctx, sk_seed, digest, idx_tree, idx_leaf, fors_sig, cur_root);
    ct_declassify(cur_root, N);

    uint8_t *ht_sig = fors_sig + K * (1 + A) * N;
    for (uint32_t layer = 0; layer < D; layer++) {
        uint8_t *layer_sig = ht_sig + layer * (WOTS_LEN + HP) * N;
        uint8_t wots_adrs[ADRS_LEN];
        memset(wots_adrs, 0, ADRS_LEN);
        adrs_set_layer(wots_adrs, layer);
        adrs_set_tree(wots_adrs, idx_tree);
        adrs_set_type_clear(wots_adrs, ADRS_WOTS_HASH);
        adrs_set_keypair(wots_adrs, idx_leaf);

        wots_sign(&ctx, sk_seed, wots_adrs, cur_root, layer_sig);
        xmss_treehash(&ctx, sk_seed, layer, idx_tree, idx_leaf, cur_root, layer_sig + WOTS_LEN * N);
        ct_declassify(cur_root, N);

        idx_leaf = (uint32_t)(idx_tree & ((1u << HP) - 1));
        idx_tree >>= HP;
    }

    hw_zeroize(&ctx, sizeof(ctx));
    hw_zeroize(cur_root, sizeof(cur_root));
}

static bool slh128s_verify_core(const uint8_t sig[SLH128S_SIG_BYTES], const uint8_t *pre, size_t pre_len,
                                const uint8_t *msg, size_t msg_len, const uint8_t pk[SLH128S_PK_BYTES])
{
    const uint8_t *pk_seed = pk;
    const uint8_t *pk_root = pk + N;

    slh_ctx_t ctx;
    slh_ctx_init(&ctx, pk_seed);

    const uint8_t *r = sig;
    uint8_t digest[M_LEN];
    h_msg(r, pk_seed, pk_root, pre, pre_len, msg, msg_len, digest);

    uint64_t idx_tree = 0;
    uint32_t idx_leaf = 0;
    split_digest(digest, &idx_tree, &idx_leaf);

    const uint8_t *fors_sig = sig + N;
    uint8_t cur_root[N];
    fors_pk_from_sig(&ctx, fors_sig, digest, idx_tree, idx_leaf, cur_root);

    const uint8_t *ht_sig = fors_sig + K * (1 + A) * N;
    for (uint32_t layer = 0; layer < D; layer++) {
        const uint8_t *layer_sig = ht_sig + layer * (WOTS_LEN + HP) * N;
        xmss_pk_from_sig(&ctx, idx_leaf, layer_sig, cur_root, layer, idx_tree, cur_root);
        idx_leaf = (uint32_t)(idx_tree & ((1u << HP) - 1));
        idx_tree >>= HP;
    }

    return consteq(cur_root, pk_root, N);
}

void slh128s_sign_internal(uint8_t sig[SLH128S_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                           const uint8_t sk[SLH128S_SK_BYTES], const uint8_t addrnd[SLH128S_N])
{
    slh128s_sign_core(sig, NULL, 0, msg, msg_len, sk, addrnd);
}

bool slh128s_verify_internal(const uint8_t sig[SLH128S_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                             const uint8_t pk[SLH128S_PK_BYTES])
{
    return slh128s_verify_core(sig, NULL, 0, msg, msg_len, pk);
}

int slh128s_sign(uint8_t sig[SLH128S_SIG_BYTES], const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                 const uint8_t sk[SLH128S_SK_BYTES], const uint8_t addrnd[SLH128S_N])
{
    if (ctx_len > 255)
        return -1;
    uint8_t pre[2 + 255];
    pre[0] = 0x00;
    pre[1] = (uint8_t)ctx_len;
    if (ctx_len)
        memcpy(pre + 2, ctx, ctx_len);
    slh128s_sign_core(sig, pre, 2 + ctx_len, msg, msg_len, sk, addrnd);
    return 0;
}

bool slh128s_verify(const uint8_t sig[SLH128S_SIG_BYTES], const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                    size_t ctx_len, const uint8_t pk[SLH128S_PK_BYTES])
{
    if (ctx_len > 255)
        return false;
    uint8_t pre[2 + 255];
    pre[0] = 0x00;
    pre[1] = (uint8_t)ctx_len;
    if (ctx_len)
        memcpy(pre + 2, ctx, ctx_len);
    return slh128s_verify_core(sig, pre, 2 + ctx_len, msg, msg_len, pk);
}
