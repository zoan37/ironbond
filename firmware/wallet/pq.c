#include "pq.h"

#include <stdio.h>
#include <string.h>

#include "bech32.h"
#include "bip32.h"
#include "ct.h"
#include "hw/rng.h"
#include "hw/zeroize.h"
#include "sha2.h"
#include "wallet.h"

static const uint32_t PQ_COIN_TYPE = 9991;  // Ironbond PQ coin type (all-hardened)
static volatile uint32_t slh_kat_state = 0; // 0 = untested, PQ_CHECK_OK = passed, PQ_CHECK_BAD = failed
static volatile uint32_t slh_kat_inv = 0;   // ~PQ_CHECK_OK only when passed

int pq_slh_selftest_status(void)
{
    uint32_t st = slh_kat_state;
    uint32_t inv = slh_kat_inv;
    if (st == PQ_CHECK_OK && inv == ~PQ_CHECK_OK)
        return 1;
    if (st == 0u && inv == 0u)
        return 0;
    return -1;
}

bool pq_slh_selftest_passed(void)
{
    return pq_slh_selftest_status() == 1;
}

int pq_slh_selftest(void)
{
    uint32_t st = slh_kat_state;
    uint32_t inv = slh_kat_inv;
    if (st == PQ_CHECK_OK && inv == ~PQ_CHECK_OK)
        return 0;
    if (st == PQ_CHECK_BAD)
        return -1;
    // NIST FIPS 205 (SLH-DSA-SHA2-128s) ACVP KeyGen KAT. Run lazily on first SLH-DSA
    // operation (rather than every power-on) so boot stays < 1 s while still failing closed
    // before any SLH-DSA key generation or signature.
    static const uint8_t slh_skseed[16] = {
        0x10, 0x10, 0xa0, 0x4f, 0xbd, 0xbb, 0xe3, 0x31, 0xef, 0x54, 0xe5, 0x2b, 0x4e, 0x58, 0xbc, 0xb0};
    static const uint8_t slh_skprf[16] = {
        0x0a, 0x73, 0x34, 0xac, 0x59, 0x98, 0xaf, 0x38, 0x6c, 0xd1, 0x55, 0xd9, 0x89, 0xd6, 0x24, 0x6c};
    static const uint8_t slh_pkseed[16] = {
        0x50, 0xdb, 0x57, 0xe8, 0xf0, 0x3f, 0x02, 0xb7, 0xc6, 0x70, 0xe4, 0x61, 0x1f, 0x07, 0xc8, 0xcf};
    static const uint8_t expect_slh_pk[32] = {
        0x50, 0xdb, 0x57, 0xe8, 0xf0, 0x3f, 0x02, 0xb7, 0xc6, 0x70, 0xe4, 0x61, 0x1f, 0x07, 0xc8, 0xcf,
        0x3c, 0x91, 0xe9, 0x3c, 0xd3, 0xe8, 0x58, 0x63, 0x12, 0x33, 0x74, 0x65, 0xd6, 0x4b, 0x20, 0x56};
    uint8_t spk[SLH128S_PK_BYTES], ssk[SLH128S_SK_BYTES];
    slh128s_keygen_internal(spk, ssk, slh_skseed, slh_skprf, slh_pkseed);
    bool ok = memcmp(spk, expect_slh_pk, sizeof(spk)) == 0;
    hw_zeroize(spk, sizeof(spk));
    hw_zeroize(ssk, sizeof(ssk));
    slh_kat_state = ok ? PQ_CHECK_OK : PQ_CHECK_BAD;
    slh_kat_inv = ok ? ~PQ_CHECK_OK : ~PQ_CHECK_BAD;
    return ok ? 0 : -1;
}

const char *pq_alg_name(pq_alg_t alg)
{
    switch (alg) {
    case PQ_ALG_MLDSA65:
        return "ML-DSA-65";
    case PQ_ALG_SLH_SHA2_128S:
        return "SLH-DSA-128s";
    default:
        return NULL;
    }
}

size_t pq_pk_len(pq_alg_t alg)
{
    switch (alg) {
    case PQ_ALG_MLDSA65:
        return PQ_MLDSA65_PK_BYTES;
    case PQ_ALG_SLH_SHA2_128S:
        return PQ_SLH128S_PK_BYTES;
    default:
        return 0;
    }
}

size_t pq_sk_len(pq_alg_t alg)
{
    switch (alg) {
    case PQ_ALG_MLDSA65:
        return PQ_MLDSA65_SK_BYTES;
    case PQ_ALG_SLH_SHA2_128S:
        return PQ_SLH128S_SK_BYTES;
    default:
        return 0;
    }
}

size_t pq_sig_len(pq_alg_t alg)
{
    switch (alg) {
    case PQ_ALG_MLDSA65:
        return PQ_MLDSA65_SIG_BYTES;
    case PQ_ALG_SLH_SHA2_128S:
        return PQ_SLH128S_SIG_BYTES;
    default:
        return 0;
    }
}

bool pq_path_parse(const char *path, pq_alg_t *alg, uint32_t *account, uint32_t *index, const char **why)
{
    uint32_t p[BIP32_MAX_DEPTH];
    size_t n = 0;
    const uint32_t H = BIP32_HARDENED;
    if (why)
        *why = NULL;
    if (!path || bip32_parse_path(path, p, BIP32_MAX_DEPTH, &n) != 0 || n != 5) {
        if (why)
            *why = "PQ path must be m/44'/9991'/<1|2>'/<account>'/<index>'";
        return false;
    }
    if (p[0] != (44 | H) || p[1] != (PQ_COIN_TYPE | H)) {
        if (why)
            *why = "PQ path must start with m/44'/9991'";
        return false;
    }
    if ((p[2] & H) == 0 || (p[3] & H) == 0 || (p[4] & H) == 0) {
        if (why)
            *why = "Every PQ path component must be hardened";
        return false;
    }
    uint32_t a = p[2] & ~H, acct = p[3] & ~H, idx = p[4] & ~H;
    if (a != PQ_ALG_MLDSA65 && a != PQ_ALG_SLH_SHA2_128S) {
        if (why)
            *why = "Unsupported PQ algorithm (use 1=ML-DSA-65, 2=SLH-DSA-128s)";
        return false;
    }
    if (acct >= 100 || idx >= 1000) {
        if (why)
            *why = "PQ account (<100) or index (<1000) out of bounds";
        return false;
    }
    if (alg)
        *alg = (pq_alg_t)a;
    if (account)
        *account = acct;
    if (index)
        *index = idx;
    return true;
}

int pq_mldsa65_keygen(const uint8_t seed[32], uint8_t pk[PQ_MLDSA65_PK_BYTES], uint8_t sk[PQ_MLDSA65_SK_BYTES])
{
    return ironbond_mldsa65_keypair_internal(pk, sk, seed);
}

int pq_mldsa65_sign_internal(uint8_t sig[PQ_MLDSA65_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                             const uint8_t sk[PQ_MLDSA65_SK_BYTES], const uint8_t rnd[32])
{
    uint8_t hedge[32];
    const uint8_t *use_rnd = rnd;
    if (!use_rnd) {
        hw_rng_fill(hedge, sizeof(hedge));
        use_rnd = hedge;
    }
    int rc = ironbond_mldsa65_signature_internal(sig, msg, msg_len, NULL, 0, use_rnd, sk, 0);
    hw_zeroize(hedge, sizeof(hedge));
    return rc;
}

int pq_mldsa65_sign(uint8_t sig[PQ_MLDSA65_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                    const uint8_t *ctx, size_t ctx_len, const uint8_t sk[PQ_MLDSA65_SK_BYTES],
                    const uint8_t rnd[32])
{
    if (ctx_len > 255)
        return -1;
    uint8_t pre[2 + 255];
    pre[0] = 0x00;
    pre[1] = (uint8_t)ctx_len;
    if (ctx_len)
        memcpy(pre + 2, ctx, ctx_len);

    uint8_t hedge[32];
    const uint8_t *use_rnd = rnd;
    if (!use_rnd) {
        hw_rng_fill(hedge, sizeof(hedge));
        use_rnd = hedge;
    }
    int rc = ironbond_mldsa65_signature_internal(sig, msg, msg_len, pre, 2 + ctx_len, use_rnd, sk, 0);
    hw_zeroize(hedge, sizeof(hedge));
    return rc;
}

bool pq_mldsa65_verify_internal(const uint8_t sig[PQ_MLDSA65_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                                const uint8_t pk[PQ_MLDSA65_PK_BYTES])
{
    return ironbond_mldsa65_verify_internal(sig, msg, msg_len, NULL, 0, pk, 0) == 0;
}

bool pq_mldsa65_verify(const uint8_t sig[PQ_MLDSA65_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                       const uint8_t *ctx, size_t ctx_len, const uint8_t pk[PQ_MLDSA65_PK_BYTES])
{
    if (ctx_len > 255)
        return false;
    return ironbond_mldsa65_verify(sig, msg, msg_len, ctx, ctx_len, pk) == 0;
}

void pq_pubkey_hash(pq_alg_t alg, const uint8_t *pk, size_t pk_len, uint8_t hash[32])
{
    SHA256_CTX c;
    uint8_t a = (uint8_t)alg;
    sha256_Init(&c);
    sha256_Update(&c, &a, 1);
    sha256_Update(&c, pk, pk_len);
    sha256_Final(&c, hash);
}

int pq_format_address(pq_alg_t alg, const uint8_t *pk, size_t pk_len, char *out, size_t cap)
{
    if (!pq_alg_name(alg) || pk_len != pq_pk_len(alg))
        return -1;
    uint8_t hash[32];
    pq_pubkey_hash(alg, pk, pk_len, hash);
    // Witness version = alg (1 or 2 -> Bech32m checksum), 32-byte quantum-safe commitment.
    return segwit_addr_encode(out, cap, "ibpq", (int)alg, hash, sizeof(hash));
}

int pq_derive_keypair(const char *path, pq_alg_t *alg_out,
                      uint8_t *pk, size_t pk_cap, size_t *pk_len,
                      uint8_t *sk, size_t sk_cap, size_t *sk_len,
                      char *addr, size_t addr_cap,
                      uint8_t key_hash[32], const char **why)
{
    uint8_t raw_seed[SLH128S_SEED_BYTES];  // 48 bytes covers both ML-DSA (32) and SLH-DSA (48)
    // Keep 6 KB temporary PQ keypair buffers in HW_SECRET_BSS (SRAM2, RDP1-blocked from SWD
    // and auto-erased on reset) instead of the SRAM3 stack; also avoids ESP32 stack overflow.
    static HW_SECRET_BSS uint8_t local_pk[PQ_MAX_PK_BYTES];
    static HW_SECRET_BSS uint8_t local_sk[PQ_MAX_SK_BYTES];
    pq_alg_t alg = 0;
    uint32_t acct = 0, idx = 0;
    int rc = -1;

    // Clear all caller metadata up front so early failures never leave stale outputs.
    if (alg_out)
        *alg_out = 0;
    if (pk_len)
        *pk_len = 0;
    if (sk_len)
        *sk_len = 0;
    if (addr && addr_cap > 0)
        addr[0] = 0;
    if (key_hash)
        memset(key_hash, 0, 32);

    if (!pq_path_parse(path, &alg, &acct, &idx, why))
        goto fail;

    size_t plen = pq_pk_len(alg), slen = pq_sk_len(alg);
    if ((pk && pk_cap < plen) || (sk && sk_cap < slen)) {
        if (why)
            *why = "PQ output buffer too small";
        goto fail;
    }

    char canon[48];
    snprintf(canon, sizeof(canon), "m/44'/9991'/%u'/%u'/%u'", (unsigned)alg, (unsigned)acct, (unsigned)idx);

    size_t need = (alg == PQ_ALG_MLDSA65) ? 32 : SLH128S_SEED_BYTES;
    if (wallet_derive_pq_seed(canon, raw_seed, need, why) != 0)
        goto fail;

    uint8_t *use_pk = pk ? pk : local_pk;
    uint8_t *use_sk = sk ? sk : local_sk;

    if (alg == PQ_ALG_MLDSA65) {
        rc = pq_mldsa65_keygen(raw_seed, use_pk, use_sk);
    } else if (alg == PQ_ALG_SLH_SHA2_128S) {
        if (pq_slh_selftest() != 0) {
            rc = -1;
        } else {
            // PK.seed is public (emitted in PK); SK.seed and SK.prf remain secret.
            ct_declassify(raw_seed + 32, SLH128S_N);
            slh128s_keygen_internal(use_pk, use_sk, raw_seed, raw_seed + 16, raw_seed + 32);
            ct_declassify(use_pk, SLH128S_PK_BYTES);
            rc = 0;
        }
    }

    hw_zeroize(raw_seed, sizeof(raw_seed));
    if (rc != 0) {
        if (why)
            *why = "PQ key generation failed";
        goto fail;
    }

    ct_declassify(use_pk, plen);
    if (addr && addr_cap > 0) {
        if (pq_format_address(alg, use_pk, plen, addr, addr_cap) != 0) {
            if (why)
                *why = "Address encoding failed";
            goto fail;
        }
    }
    if (key_hash)
        pq_pubkey_hash(alg, use_pk, plen, key_hash);
    if (alg_out)
        *alg_out = alg;
    if (pk_len)
        *pk_len = plen;
    if (sk_len)
        *sk_len = slen;

    hw_zeroize(local_pk, sizeof(local_pk));
    hw_zeroize(local_sk, sizeof(local_sk));
    return 0;

fail:
    hw_zeroize(raw_seed, sizeof(raw_seed));
    hw_zeroize(local_pk, sizeof(local_pk));
    hw_zeroize(local_sk, sizeof(local_sk));
    if (sk && sk_cap)
        hw_zeroize(sk, sk_cap);
    if (pk && pk_cap)
        hw_zeroize(pk, pk_cap);
    if (key_hash)
        memset(key_hash, 0, 32);
    if (addr && addr_cap > 0)
        addr[0] = 0;
    if (alg_out)
        *alg_out = 0;
    if (pk_len)
        *pk_len = 0;
    if (sk_len)
        *sk_len = 0;
    return -1;
}

int pq_sign(pq_alg_t alg, uint8_t *sig, size_t *sig_len, const uint8_t *msg, size_t msg_len,
            const uint8_t *ctx, size_t ctx_len, const uint8_t *sk, const uint8_t *rnd)
{
    if (alg == PQ_ALG_MLDSA65) {
        int rc = pq_mldsa65_sign(sig, msg, msg_len, ctx, ctx_len, sk, rnd);
        if (rc == 0 && sig_len)
            *sig_len = PQ_MLDSA65_SIG_BYTES;
        return rc;
    }
    if (alg == PQ_ALG_SLH_SHA2_128S) {
        if (pq_slh_selftest() != 0)
            return -1;
        uint8_t hedge[SLH128S_N];
        const uint8_t *use_rnd = rnd;
        if (!use_rnd) {
            hw_rng_fill(hedge, sizeof(hedge));
            use_rnd = hedge;
        }
        int rc = slh128s_sign(sig, msg, msg_len, ctx, ctx_len, sk, use_rnd);
        hw_zeroize(hedge, sizeof(hedge));
        if (rc == 0 && sig_len)
            *sig_len = PQ_SLH128S_SIG_BYTES;
        return rc;
    }
    return -1;
}

bool pq_verify(pq_alg_t alg, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len,
               const uint8_t *ctx, size_t ctx_len, const uint8_t *pk, size_t pk_len)
{
    if (sig_len != pq_sig_len(alg) || pk_len != pq_pk_len(alg))
        return false;
    if (alg == PQ_ALG_MLDSA65)
        return pq_mldsa65_verify(sig, msg, msg_len, ctx, ctx_len, pk);
    if (alg == PQ_ALG_SLH_SHA2_128S)
        return slh128s_verify(sig, msg, msg_len, ctx, ctx_len, pk);
    return false;
}

__attribute__((noinline)) static uint32_t pq_verify_once(pq_alg_t alg, const uint8_t *sig, size_t sig_len,
                                                         const uint8_t *msg, size_t msg_len,
                                                         const uint8_t *ctx, size_t ctx_len,
                                                         const uint8_t *pk, size_t pk_len)
{
    return pq_verify(alg, sig, sig_len, msg, msg_len, ctx, ctx_len, pk, pk_len) ? PQ_CHECK_OK : PQ_CHECK_BAD;
}

uint32_t pq_verify_checked(pq_alg_t alg, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len,
                           const uint8_t *ctx, size_t ctx_len, const uint8_t *pk, size_t pk_len)
{
    volatile uint32_t r1 = pq_verify_once(alg, sig, sig_len, msg, msg_len, ctx, ctx_len, pk, pk_len);
    volatile uint32_t rc = PQ_CHECK_BAD;
    volatile uint32_t r2 = PQ_CHECK_BAD;
    r2 = pq_verify_once(alg, sig, sig_len, msg, msg_len, ctx, ctx_len, pk, pk_len);
    if (r1 == PQ_CHECK_OK && r2 == PQ_CHECK_OK) {
        if (r1 == PQ_CHECK_OK && r2 == PQ_CHECK_OK)
            rc = PQ_CHECK_OK;
    }
    uint32_t out = rc;
    if (out == PQ_CHECK_OK && (r1 != PQ_CHECK_OK || r2 != PQ_CHECK_OK))
        out = PQ_CHECK_BAD;
    return out;
}

// ---- Clear-signing structured PQ intents ------------------------------------

// Strictly printable single-line ASCII (0x20..0x7E) with no leading, trailing,
// or consecutive spaces. Combined with byte-exact wrapping (is_address == 2 in
// review.c), every distinct accepted message renders visually distinctly.
static bool printable_text(const uint8_t *s, size_t n)
{
    if (n == 0 || s[0] == ' ' || s[n - 1] == ' ')
        return false;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = s[i];
        if (c < 0x20 || c > 0x7E)
            return false;
        if (c == ' ' && i > 0 && s[i - 1] == ' ')
            return false;
    }
    return true;
}

static bool safe_chain(const char *s, size_t max_len)
{
    if (!s || !s[0])
        return false;
    size_t n = strlen(s);
    if (n > max_len || s[0] == ' ' || s[n - 1] == ' ')
        return false;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c < 0x20 || c > 0x7E || c == '|' || c == '=')
            return false;
        if (c == ' ' && i > 0 && s[i - 1] == ' ')
            return false;
    }
    return true;
}

static bool safe_token(const char *s, size_t max_len)
{
    if (!s || !s[0])
        return false;
    size_t n = strlen(s);
    if (n > max_len)
        return false;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c <= 0x20 || c > 0x7E || c == '|' || c == '=')
            return false;
    }
    return true;
}

static bool valid_amount(const char *s)
{
    if (!s || !s[0] || strlen(s) > 32)
        return false;
    int dots = 0, digits = 0;
    for (size_t i = 0; s[i]; i++) {
        if (s[i] >= '0' && s[i] <= '9')
            digits++;
        else if (s[i] == '.' && dots == 0)
            dots++;
        else
            return false;
    }
    return digits > 0;
}

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void hex_encode(const uint8_t *in, size_t n, char *out)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = hex[in[i] >> 4];
        out[2 * i + 1] = hex[in[i] & 0x0F];
    }
    out[2 * n] = 0;
}

// Recompute exact IBFW Format 2 fw_signing_hash() on-device from the canonical
// 68-byte header prefix (magic|format|sig_mask=0|reserved=0|version|size|payload_hash|build_id)
// followed by 16384 - 68 zero bytes (sigs, pq_sigs, pad).
static void fw_prefix_signing_hash(const uint8_t prefix[PQ_FW_HEADER_PREFIX_LEN], uint8_t out[32])
{
    static const char tag[] = "ironbond/fw/v2";
    uint8_t th[32], zeros[64];
    memset(zeros, 0, sizeof(zeros));
    sha256_Raw((const uint8_t *)tag, sizeof(tag) - 1, th);

    SHA256_CTX c;
    sha256_Init(&c);
    sha256_Update(&c, th, 32);
    sha256_Update(&c, th, 32);
    sha256_Update(&c, prefix, PQ_FW_HEADER_PREFIX_LEN);
    size_t rem = 16384 - PQ_FW_HEADER_PREFIX_LEN;
    while (rem > 0) {
        size_t chunk = rem < sizeof(zeros) ? rem : sizeof(zeros);
        sha256_Update(&c, zeros, chunk);
        rem -= chunk;
    }
    sha256_Final(&c, out);
}

int pq_build_intent(const pq_request_t *req, intent_t *intent,
                    uint8_t *out_payload, size_t payload_cap, size_t *out_payload_len,
                    const char **out_ctx, const char **why)
{
    const char *aname = pq_alg_name(req->alg);
    pq_alg_t path_alg = 0;
    if (!aname) {
        *why = "Unsupported PQ algorithm";
        return -1;
    }
    if (!pq_path_parse(req->path, &path_alg, NULL, NULL, why))
        return -1;
    if (path_alg != req->alg) {
        *why = "PQ path does not match algorithm";
        return -1;
    }
    if (!safe_token(req->signer_addr, PQ_ADDR_MAX - 1) || strncmp(req->signer_addr, "ibpq1", 5) != 0) {
        *why = "Missing signing PQ address";
        return -1;
    }

    char badge[32];
    snprintf(badge, sizeof(badge), "PQ %s", aname);

    if (req->kind == PQ_INTENT_MESSAGE) {
        if (!req->msg || req->msg_len == 0 || req->msg_len > PQ_MSG_MAX_LEN) {
            *why = "PQ message must be 1..111 printable ASCII characters";
            return -1;
        }
        if (!printable_text(req->msg, req->msg_len)) {
            *why = "Refusing to blind-sign non-printable or control characters";
            return -1;
        }
        // Refuse bare hex hashes (>= 40 hex chars, optional 0x prefix): looks like an opaque hash.
        {
            size_t h0 = (req->msg_len >= 2 && req->msg[0] == '0' && (req->msg[1] == 'x' || req->msg[1] == 'X')) ? 2 : 0;
            size_t hlen = req->msg_len - h0;
            if (hlen >= 40) {
                bool all_hex = true;
                for (size_t i = h0; i < req->msg_len; i++) {
                    uint8_t c = req->msg[i];
                    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                        all_hex = false;
                        break;
                    }
                }
                if (all_hex) {
                    *why = "Refusing to blind-sign raw hex hash as a PQ message";
                    return -1;
                }
            }
        }
        if (req->msg_len > payload_cap) {
            *why = "PQ message exceeds buffer";
            return -1;
        }
        memcpy(out_payload, req->msg, req->msg_len);
        *out_payload_len = req->msg_len;
        *out_ctx = "ironbond/pq-msg/v1";

        char text[PQ_MSG_MAX_LEN + 1];
        memcpy(text, req->msg, req->msg_len);
        text[req->msg_len] = 0;

        intent_init(intent, badge, 0x00D4FF, "Sign PQ message");
        intent->risk = RISK_WARN;
        snprintf(intent->warning, sizeof(intent->warning), "Free-form PQ message: confirm every character before signing.");
        intent_add(intent, "From", req->signer_addr, 1);
        intent_add(intent, "Path", req->path, 0);
        intent_add(intent, "Message", text, 2);  // 2 = byte-exact wrap (never swallows spaces)
        return intent->overflow ? (*why = "PQ message review overflow", -1) : 0;
    }

    if (req->kind == PQ_INTENT_VAULT_TX) {
        if (!safe_chain(req->chain, 24) || !safe_token(req->vault, 80) || !safe_token(req->to, 80) ||
            !safe_token(req->asset, 16) || !valid_amount(req->amount)) {
            *why = "Invalid PQ vault transfer fields";
            return -1;
        }
        // Versioned canonical vault authorization binding chain + verifying vault contract + transfer + nonce.
        int n = snprintf((char *)out_payload, payload_cap,
                         "v=1|chain=%s|vault=%s|to=%s|asset=%s|amount=%s|nonce=%llu",
                         req->chain, req->vault, req->to, req->asset, req->amount,
                         (unsigned long long)req->nonce);
        if (n <= 0 || (size_t)n >= payload_cap) {
            *why = "PQ vault payload too large";
            return -1;
        }
        *out_payload_len = (size_t)n;
        *out_ctx = "ironbond/pq-vault/v1";

        char amt_line[56], nonce_line[32];
        snprintf(amt_line, sizeof(amt_line), "%s %s", req->amount, req->asset);
        snprintf(nonce_line, sizeof(nonce_line), "%llu", (unsigned long long)req->nonce);

        intent_init(intent, badge, 0x00D4FF, "PQ Vault Send");
        intent_add(intent, "From", req->signer_addr, 1);
        intent_add(intent, "Path", req->path, 0);
        intent_add(intent, "Network", req->chain, 0);
        intent_add(intent, "Vault", req->vault, 1);
        intent_add(intent, "Amount", amt_line, 0);
        intent_add(intent, "To", req->to, 1);
        intent_add(intent, "Nonce", nonce_line, 0);
        return intent->overflow ? (*why = "PQ vault review overflow", -1) : 0;
    }

    if (req->kind == PQ_INTENT_FW_RELEASE) {
        if (req->alg != PQ_ALG_MLDSA65) {
            *why = "Firmware release signing uses ML-DSA-65";
            return -1;
        }
        if (!req->msg || req->msg_len != PQ_FW_HEADER_PREFIX_LEN || payload_cap < 32) {
            *why = "Firmware signing requires the 68-byte canonical IBFW v2 header prefix";
            return -1;
        }
        const uint8_t *hdr = req->msg;
        uint32_t ver = read_le32(hdr + 8);
        uint32_t psize = read_le32(hdr + 12);
        if (memcmp(hdr, "IBFW", 4) != 0 || hdr[4] != 2 || hdr[5] != 0 || hdr[6] != 0 || hdr[7] != 0 ||
            ver == 0 || (ver >> 24) != 0 || psize == 0) {
            *why = "Invalid canonical IBFW v2 firmware header prefix";
            return -1;
        }
        // Compute fw_signing_hash() on-device so displayed metadata is cryptographically bound to the signature.
        fw_prefix_signing_hash(hdr, out_payload);
        *out_payload_len = 32;
        *out_ctx = "ironbond/fw/v2";

        char ver_s[24], size_s[24], phash_s[65], commit_s[41];
        snprintf(ver_s, sizeof(ver_s), "%u.%u.%u", (unsigned)((ver >> 16) & 0xFF),
                 (unsigned)((ver >> 8) & 0xFF), (unsigned)(ver & 0xFF));
        snprintf(size_s, sizeof(size_s), "%u bytes", (unsigned)psize);
        hex_encode(hdr + 16, 32, phash_s);
        hex_encode(hdr + 48, 20, commit_s);

        intent_init(intent, "FW RELEASE", 0xFF8800, "Sign Firmware (PQ)");
        intent->risk = RISK_DANGER;
        snprintf(intent->warning, sizeof(intent->warning),
                 "Authorizing an Ironbond firmware release. Verify the full commit and payload SHA-256 against your reproducible build.");
        intent_add(intent, "Signer", req->signer_addr, 1);
        intent_add(intent, "Path", req->path, 0);
        intent_add(intent, "Version", ver_s, 0);
        intent_add(intent, "Payload size", size_s, 0);
        intent_add(intent, "Commit", commit_s, 1);
        intent_add(intent, "Payload SHA-256", phash_s, 1);
        return intent->overflow ? (*why = "Firmware review overflow", -1) : 0;
    }

    *why = "Unknown PQ signing kind: refusing to blind-sign";
    return -1;
}
