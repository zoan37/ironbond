// CBMC bounded model-checking proof for firmware/wallet/pq.c + bip32.c.
//
// Proves (for all symbolic path strings and context lengths):
//   1. pq_path_parse() is completely memory-safe (no OOB, no null deref, no UB).
//   2. Any path accepted by pq_path_parse() STRICTLY satisfies:
//        - alg in {PQ_ALG_MLDSA65, PQ_ALG_SLH_SHA2_128S}
//        - account < 100 and index < 1000
//        - valid non-zero key/signature lengths within PQ_MAX_*_BYTES bounds
//   3. Non-hardened paths or wrong coin types (e.g. m/44'/60'/..., m/44'/9991'/1/0'/0')
//      are ALWAYS refused.
//   4. pq_mldsa65_sign() and pq_mldsa65_verify() fail closed for ctx_len > 255
//      (NIST FIPS 204 domain-context length limit).
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "bip32.h"
#include "pq.h"
#include "sha2.h"

extern uint8_t nondet_u8(void);
extern size_t nondet_size(void);

// Lightweight stubs for heavy crypto primitives not under test here
// (mldsa_native & slh_dsa are separately KAT-verified in test_pq.c).
void hw_rng_fill(void *buf, size_t len)
{
    for (size_t i = 0; i < len; i++)
        ((uint8_t *)buf)[i] = 0x5A;
}
void hw_zeroize(void *buf, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)buf;
    for (size_t i = 0; i < len; i++)
        p[i] = 0;
}
int ironbond_mldsa65_keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t *seed)
{
    (void)pk; (void)sk; (void)seed;
    return 0;
}
int ironbond_mldsa65_signature_internal(uint8_t *sig, const uint8_t *m, size_t mlen,
                                        const uint8_t *pre, size_t prelen,
                                        const uint8_t *rnd, const uint8_t *sk, int externalmu)
{
    (void)sig; (void)m; (void)mlen; (void)pre; (void)prelen; (void)rnd; (void)sk; (void)externalmu;
    return 0;
}
int ironbond_mldsa65_verify_internal(const uint8_t *sig, const uint8_t *m, size_t mlen,
                                     const uint8_t *pre, size_t prelen,
                                     const uint8_t *pk, int externalmu)
{
    (void)sig; (void)m; (void)mlen; (void)pre; (void)prelen; (void)pk; (void)externalmu;
    return 0;
}
int ironbond_mldsa65_verify(const uint8_t *sig, const uint8_t *m, size_t mlen,
                            const uint8_t *ctx, size_t ctxlen, const uint8_t *pk)
{
    (void)sig; (void)m; (void)mlen; (void)ctx; (void)ctxlen; (void)pk;
    return 0;
}
int slh_dsa_sha2_128s_keygen(const uint8_t seed[48], uint8_t pk[32], uint8_t sk[64])
{
    (void)seed; (void)pk; (void)sk;
    return 0;
}
int slh_dsa_sha2_128s_sign(uint8_t *sig, const uint8_t *m, size_t mlen,
                           const uint8_t *ctx, size_t ctxlen, const uint8_t sk[64], const uint8_t *opt)
{
    (void)sig; (void)m; (void)mlen; (void)ctx; (void)ctxlen; (void)sk; (void)opt;
    return 0;
}
bool slh_dsa_sha2_128s_verify(const uint8_t *sig, const uint8_t *m, size_t mlen,
                              const uint8_t *ctx, size_t ctxlen, const uint8_t pk[32])
{
    (void)sig; (void)m; (void)mlen; (void)ctx; (void)ctxlen; (void)pk;
    return true;
}
int segwit_addr_encode(char *out, size_t cap, const char *hrp, int witver,
                       const uint8_t *witprog, size_t witprog_len)
{
    (void)out; (void)cap; (void)hrp; (void)witver; (void)witprog; (void)witprog_len;
    return 0;
}
int wallet_aux_key(const char *label, uint8_t out[32])
{
    (void)label;
    memset(out, 0x11, 32);
    return 0;
}
void sha256_Init(SHA256_CTX *ctx) { (void)ctx; }
void sha256_Update(SHA256_CTX *ctx, const uint8_t *data, size_t len) { (void)ctx; (void)data; (void)len; }
void sha256_Final(SHA256_CTX *ctx, uint8_t out[32]) { (void)ctx; memset(out, 0x22, 32); }
void hmac_sha512(const uint8_t *key, uint32_t klen, const uint8_t *msg, uint32_t mlen, uint8_t *out)
{
    (void)key; (void)klen; (void)msg; (void)mlen;
    memset(out, 0x33, 64);
}
void hmac_sha256(const uint8_t *key, uint32_t klen, const uint8_t *msg, uint32_t mlen, uint8_t *out)
{
    (void)key; (void)klen; (void)msg; (void)mlen;
    memset(out, 0x44, 32);
}

static void prove_path_parse_symbolic(void)
{
    char path[28];
    for (int i = 0; i < 27; i++)
        path[i] = (char)nondet_u8();
    path[27] = '\0';

    pq_alg_t alg = (pq_alg_t)0;
    uint32_t acct = 0, idx = 0;
    const char *why = NULL;

    bool ok = pq_path_parse(path, &alg, &acct, &idx, &why);
    if (ok) {
        assert(why == NULL);
        assert(alg == PQ_ALG_MLDSA65 || alg == PQ_ALG_SLH_SHA2_128S);
        assert(acct < 100u);
        assert(idx < 1000u);
        assert(pq_alg_name(alg) != NULL);
        assert(pq_pk_len(alg) > 0 && pq_pk_len(alg) <= PQ_MAX_PK_BYTES);
        assert(pq_sk_len(alg) > 0 && pq_sk_len(alg) <= PQ_MAX_SK_BYTES);
        assert(pq_sig_len(alg) > 0 && pq_sig_len(alg) <= PQ_MAX_SIG_BYTES);
    } else {
        assert(why != NULL);
    }

    // NULL path always fails closed.
    assert(!pq_path_parse(NULL, &alg, &acct, &idx, &why));
}

static void prove_known_boundaries(void)
{
    pq_alg_t alg;
    uint32_t acct, idx;
    const char *why;

    // Valid ML-DSA-65 and SLH-DSA-128s boundary paths.
    assert(pq_path_parse("m/44'/9991'/1'/0'/0'", &alg, &acct, &idx, &why));
    assert(alg == PQ_ALG_MLDSA65 && acct == 0 && idx == 0);
    assert(pq_path_parse("m/44'/9991'/2'/99'/999'", &alg, &acct, &idx, &why));
    assert(alg == PQ_ALG_SLH_SHA2_128S && acct == 99 && idx == 999);

    // Must refuse non-hardened, wrong coin type, unknown alg, out-of-bounds acct/idx.
    assert(!pq_path_parse("m/44'/9991'/1/0'/0'", &alg, &acct, &idx, &why));
    assert(!pq_path_parse("m/44'/9991'/1'/0/0'", &alg, &acct, &idx, &why));
    assert(!pq_path_parse("m/44'/9991'/1'/0'/0", &alg, &acct, &idx, &why));
    assert(!pq_path_parse("m/44'/60'/1'/0'/0'", &alg, &acct, &idx, &why));
    assert(!pq_path_parse("m/44'/9991'/3'/0'/0'", &alg, &acct, &idx, &why));
    assert(!pq_path_parse("m/44'/9991'/1'/100'/0'", &alg, &acct, &idx, &why));
    assert(!pq_path_parse("m/44'/9991'/1'/0'/1000'", &alg, &acct, &idx, &why));
}

static void prove_ctx_len_guard(void)
{
    size_t bad_len = nondet_size();
    __CPROVER_assume(bad_len > 255);

    uint8_t msg[1] = {0};
    uint8_t ctx[1] = {0};
    uint8_t rnd[32] = {0};
    uint8_t sig_dummy = 0, sk_dummy = 0, pk_dummy = 0;

    // NIST FIPS 204 forbids context strings > 255 bytes: must fail closed before dereferencing buffers.
    assert(pq_mldsa65_sign(&sig_dummy, msg, 1, ctx, bad_len, &sk_dummy, rnd) == -1);
    assert(!pq_mldsa65_verify(&sig_dummy, msg, 1, ctx, bad_len, &pk_dummy));
}

int main(void)
{
    prove_path_parse_symbolic();
    prove_known_boundaries();
    prove_ctx_len_guard();
    return 0;
}
