#include "secp.h"

#include <stddef.h>
#include <string.h>

#include "hw/rng.h"
#include "hw/zeroize.h"
#include "ct.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_recovery.h"
#include "secp256k1_schnorrsig.h"
#include "sha2.h"

static secp256k1_context *ctx;

const secp256k1_context *secp_ctx(void)
{
    if (!ctx) {
        uint8_t seed[32];
#ifdef IRONBOND_CTIME_TEST
        ctx = secp256k1_context_create(SECP256K1_CONTEXT_DECLASSIFY);  // lets libsecp mark its public outputs
#else
        ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
#endif
        hw_rng_fill(seed, sizeof(seed));
        if (!secp256k1_context_randomize(ctx, seed)) {
            secp256k1_context_destroy(ctx);
            ctx = NULL;
        }
        hw_zeroize(seed, sizeof(seed));
    }
    return ctx;
}

// Every signature is verified TWICE independently against a Hamming-distant
// 32-bit sentinel before it leaves: a glitch during signing (a skipped
// instruction in the nonce or scalar arithmetic) can produce a Bellcore faulty
// signature that leaks the private key, and a second single glitch (or R0 flip)
// must not be able to wave that bad signature past a single post-sign check.
#define SECP_CHECK_OK  0x5A3CC3A5u
#define SECP_CHECK_BAD (~SECP_CHECK_OK)
static volatile const uint32_t k_secp_ok = SECP_CHECK_OK, k_secp_ok_inv = ~SECP_CHECK_OK;

__attribute__((noinline)) static uint32_t check_ecdsa_once(const secp256k1_context *c, const uint8_t digest[32],
                                                           const uint8_t priv[32], const uint8_t rs[64], int recid)
{
    secp256k1_pubkey pub, rec;
    secp256k1_ecdsa_signature sig;
    secp256k1_ecdsa_recoverable_signature rsig;
    uint8_t a[33], b[33];
    size_t la = 33, lb = 33;
    int ok = secp256k1_ec_pubkey_create(c, &pub, priv);
    ct_declassify(&ok, sizeof(ok));
    ct_declassify(&pub, sizeof(pub));  // public key
    ok = ok && secp256k1_ecdsa_signature_parse_compact(c, &sig, rs) && secp256k1_ecdsa_verify(c, &sig, digest, &pub);
    if (ok && recid >= 0)  // and the recovery id names this key
        ok = secp256k1_ecdsa_recoverable_signature_parse_compact(c, &rsig, rs, recid) &&
             secp256k1_ecdsa_recover(c, &rec, &rsig, digest) &&
             secp256k1_ec_pubkey_serialize(c, a, &la, &pub, SECP256K1_EC_COMPRESSED) &&
             secp256k1_ec_pubkey_serialize(c, b, &lb, &rec, SECP256K1_EC_COMPRESSED) && !memcmp(a, b, 33);
    return ok == 1 ? SECP_CHECK_OK : SECP_CHECK_BAD;
}

static uint32_t check_ecdsa(const secp256k1_context *c, const uint8_t digest[32], const uint8_t priv[32],
                            const uint8_t rs[64], int recid)
{
    volatile uint32_t r1 = check_ecdsa_once(c, digest, priv, rs, recid);
    if (r1 != k_secp_ok)
        return SECP_CHECK_BAD;
    volatile uint32_t r2 = check_ecdsa_once(c, digest, priv, rs, recid);
    if (~r2 != k_secp_ok_inv)
        return SECP_CHECK_BAD;
    return ((r1 ^ k_secp_ok) | (~r2 ^ k_secp_ok_inv)) ? SECP_CHECK_BAD : (r1 & r2);
}

int secp_sign_recoverable(const uint8_t digest[32], const uint8_t priv[32], uint8_t r[32], uint8_t s[32], int *recid)
{
    const secp256k1_context *c = secp_ctx();
    if (!c)
        return -1;
    secp256k1_ecdsa_recoverable_signature sig;
    uint8_t rs[64];
    int ok = secp256k1_ecdsa_sign_recoverable(c, &sig, digest, priv, NULL, NULL);
    ct_declassify(&ok, sizeof(ok));  // fails only for an invalid key: not a secret
    if (!ok)
        return -1;
    secp256k1_ecdsa_recoverable_signature_serialize_compact(c, rs, recid, &sig);
    ct_declassify(rs, sizeof(rs));  // the signature is public output
    ct_declassify(recid, sizeof(*recid));
    volatile uint32_t chk1 = check_ecdsa(c, digest, priv, rs, *recid);
    volatile uint32_t chk2 = check_ecdsa_once(c, digest, priv, rs, *recid);
    int ret = -1;
    if (chk1 == k_secp_ok && ~chk2 == k_secp_ok_inv) {
        memcpy(r, rs, 32);
        memcpy(s, rs + 32, 32);
        ret = 0;
    }
    hw_zeroize(rs, sizeof(rs));
    hw_zeroize(&sig, sizeof(sig));
    return ret;
}

int secp_sign_low_r(const uint8_t digest[32], const uint8_t priv[32], uint8_t r[32], uint8_t s[32])
{
    const secp256k1_context *c = secp_ctx();
    secp256k1_ecdsa_signature sig;
    uint8_t rs[64], extra[32] = {0};
    int ret = -1;
    for (uint32_t counter = 0; c && counter < 256; counter++) {
        extra[0] = (uint8_t)counter, extra[1] = (uint8_t)(counter >> 8);
        int ok = secp256k1_ecdsa_sign(c, &sig, digest, priv, secp256k1_nonce_function_rfc6979, counter ? extra : NULL);
        ct_declassify(&ok, sizeof(ok));
        if (!ok)
            break;
        secp256k1_ecdsa_signature_serialize_compact(c, rs, &sig);
        ct_declassify(rs, sizeof(rs));  // the signature is public output
        if (rs[0] < 0x80) {
            volatile uint32_t chk1 = check_ecdsa(c, digest, priv, rs, -1);
            volatile uint32_t chk2 = check_ecdsa_once(c, digest, priv, rs, -1);
            if (chk1 == k_secp_ok && ~chk2 == k_secp_ok_inv) {
                memcpy(r, rs, 32);
                memcpy(s, rs + 32, 32);
                ret = 0;
            }
            break;
        }
    }
    hw_zeroize(rs, sizeof(rs));
    return ret;
}

int secp_pubkey33(const uint8_t priv[32], uint8_t out[33])
{
    const secp256k1_context *c = secp_ctx();
    if (!c)
        return -1;
    secp256k1_pubkey pub;
    size_t len = 33;
    int ok = secp256k1_ec_pubkey_create(c, &pub, priv);
    ct_declassify(&ok, sizeof(ok));
    if (!ok)
        return -1;
    ct_declassify(&pub, sizeof(pub));  // a public key is public
    return secp256k1_ec_pubkey_serialize(c, out, &len, &pub, SECP256K1_EC_COMPRESSED) && len == 33 ? 0 : -1;
}

// BIP340-style tagged hash: SHA256(SHA256(tag) || SHA256(tag) || a || b).
static void tagged_hash(const char *tag, const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32])
{
    uint8_t th[32];
    SHA256_CTX h;
    sha256_Raw((const uint8_t *)tag, strlen(tag), th);
    sha256_Init(&h);
    sha256_Update(&h, th, 32);
    sha256_Update(&h, th, 32);
    sha256_Update(&h, a, alen);
    if (blen)
        sha256_Update(&h, b, blen);
    sha256_Final(&h, out);
    hw_zeroize(&h, sizeof(h));
}

void secp_ae_host_commit(const uint8_t host_data[32], uint8_t commit[32])
{
    tagged_hash("s2c/ecdsa/data", host_data, 32, NULL, 0, commit);
}

// k0 and R0 for a commitment: the first valid RFC 6979 nonce, as zkp does.
static int ae_original_nonce(const uint8_t digest[32], const uint8_t priv[32], const uint8_t commit[32], uint8_t k0[32],
                             uint8_t r0[33])
{
    const secp256k1_context *c = secp_ctx();
    if (!c)
        return -1;
    for (unsigned count = 0; count < 8; count++) {
        if (!secp256k1_nonce_function_rfc6979(k0, digest, priv, NULL, (void *)commit, count))
            break;
        int valid = secp256k1_ec_seckey_verify(c, k0);
        ct_declassify(&valid, sizeof(valid));  // invalid with probability ~2^-128
        if (valid)
            return secp_pubkey33(k0, r0);
    }
    hw_zeroize(k0, 32);
    return -1;
}

int secp_ae_signer_commit(const uint8_t digest[32], const uint8_t priv[32], const uint8_t commit[32], uint8_t r0[33])
{
    uint8_t k0[32];
    int ret = ae_original_nonce(digest, priv, commit, k0, r0);
    hw_zeroize(k0, sizeof(k0));
    return ret;
}

// Hands libsecp256k1 the precomputed nonce once; any retry fails the signature.
static int fixed_nonce(unsigned char *nonce32, const unsigned char *msg32, const unsigned char *key32,
                       const unsigned char *algo16, void *data, unsigned int counter)
{
    (void)msg32, (void)key32, (void)algo16;
    if (counter != 0)
        return 0;
    memcpy(nonce32, data, 32);
    return 1;
}

int secp_ae_sign(const uint8_t digest[32], const uint8_t priv[32], const uint8_t host_data[32], uint8_t r[32], uint8_t s[32],
                 int *recid)
{
    const secp256k1_context *c = secp_ctx();
    uint8_t commit[32], k[32], r0[33], tweak[32], rs[64];
    secp256k1_ecdsa_recoverable_signature sig;
    int ret = -1;
    secp_ae_host_commit(host_data, commit);
    if (!c || ae_original_nonce(digest, priv, commit, k, r0))
        goto out;
    tagged_hash("s2c/ecdsa/point", r0, 33, host_data, 32, tweak);
    int ok = secp256k1_ec_seckey_tweak_add(c, k, tweak);  // k = k0 + tweak
    ct_declassify(&ok, sizeof(ok));
    if (!ok)
        goto out;
    ok = secp256k1_ecdsa_sign_recoverable(c, &sig, digest, priv, fixed_nonce, k);
    ct_declassify(&ok, sizeof(ok));
    if (!ok)
        goto out;
    secp256k1_ecdsa_recoverable_signature_serialize_compact(c, rs, recid, &sig);
    ct_declassify(rs, sizeof(rs));
    ct_declassify(recid, sizeof(*recid));
    volatile uint32_t chk1 = check_ecdsa(c, digest, priv, rs, *recid);
    volatile uint32_t chk2 = check_ecdsa_once(c, digest, priv, rs, *recid);
    if (chk1 == k_secp_ok && ~chk2 == k_secp_ok_inv) {
        memcpy(r, rs, 32);
        memcpy(s, rs + 32, 32);
        ret = 0;
    }
out:
    hw_zeroize(k, sizeof(k));
    hw_zeroize(tweak, sizeof(tweak));
    hw_zeroize(rs, sizeof(rs));
    hw_zeroize(&sig, sizeof(sig));
    return ret;
}

// Keypair for priv with the BIP86 tweak applied, plus the internal x-only key.
static int taproot_keypair(const secp256k1_context *c, const uint8_t priv[32], secp256k1_keypair *kp,
                           uint8_t internal[32])
{
    secp256k1_xonly_pubkey p;
    uint8_t tweak[32];
    int ok = secp256k1_keypair_create(c, kp, priv);
    ct_declassify(&ok, sizeof(ok));
    if (!ok)
        return -1;
    secp256k1_keypair_xonly_pub(c, &p, NULL, kp);
    ct_declassify(&p, sizeof(p));  // public key
    secp256k1_xonly_pubkey_serialize(c, internal, &p);
    tagged_hash("TapTweak", internal, 32, NULL, 0, tweak);
    ok = secp256k1_keypair_xonly_tweak_add(c, kp, tweak);
    ct_declassify(&ok, sizeof(ok));
    return ok ? 0 : -1;
}

int secp_taproot_keys(const uint8_t priv[32], uint8_t internal[32], uint8_t output[32])
{
    const secp256k1_context *c = secp_ctx();
    secp256k1_keypair kp;
    secp256k1_xonly_pubkey q;
    int ret = -1;
    if (c && taproot_keypair(c, priv, &kp, internal) == 0 && secp256k1_keypair_xonly_pub(c, &q, NULL, &kp)) {
        ct_declassify(&q, sizeof(q));
        secp256k1_xonly_pubkey_serialize(c, output, &q);
        ret = 0;
    }
    hw_zeroize(&kp, sizeof(kp));
    return ret;
}

__attribute__((noinline)) static uint32_t check_schnorr_once(const secp256k1_context *c, const uint8_t sig[64],
                                                             const uint8_t msg[32], const secp256k1_keypair *kp)
{
    secp256k1_xonly_pubkey q;
    int ok = secp256k1_keypair_xonly_pub(c, &q, NULL, kp);
    ct_declassify(&ok, sizeof(ok));
    ct_declassify(&q, sizeof(q));
    ok = ok && secp256k1_schnorrsig_verify(c, sig, msg, 32, &q);
    return ok == 1 ? SECP_CHECK_OK : SECP_CHECK_BAD;
}

static uint32_t check_schnorr(const secp256k1_context *c, const uint8_t sig[64], const uint8_t msg[32],
                              const secp256k1_keypair *kp)
{
    volatile uint32_t r1 = check_schnorr_once(c, sig, msg, kp);
    if (r1 != k_secp_ok)
        return SECP_CHECK_BAD;
    volatile uint32_t r2 = check_schnorr_once(c, sig, msg, kp);
    if (~r2 != k_secp_ok_inv)
        return SECP_CHECK_BAD;
    return ((r1 ^ k_secp_ok) | (~r2 ^ k_secp_ok_inv)) ? SECP_CHECK_BAD : (r1 & r2);
}

int secp_taproot_sign(const uint8_t priv[32], const uint8_t msg[32], const uint8_t aux[32], uint8_t sig[64])
{
    const secp256k1_context *c = secp_ctx();
    secp256k1_keypair kp;
    uint8_t internal[32], tmp[64];
    int ret = -1;
    if (c && taproot_keypair(c, priv, &kp, internal) == 0) {
        int ok = secp256k1_schnorrsig_sign32(c, tmp, msg, &kp, aux);
        ct_declassify(&ok, sizeof(ok));
        ct_declassify(tmp, sizeof(tmp));  // the signature is public output
        if (ok) {
            volatile uint32_t chk1 = check_schnorr(c, tmp, msg, &kp);
            volatile uint32_t chk2 = check_schnorr_once(c, tmp, msg, &kp);
            if (chk1 == k_secp_ok && ~chk2 == k_secp_ok_inv) {
                memcpy(sig, tmp, 64);
                ret = 0;
            }
        }
    }
    hw_zeroize(tmp, sizeof(tmp));
    hw_zeroize(&kp, sizeof(kp));
    return ret;
}
