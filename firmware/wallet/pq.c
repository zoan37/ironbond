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

int pq_derive_keypair(const char *path, pq_alg_t *alg_out, uint8_t *pk, size_t *pk_len,
                      uint8_t *sk, size_t *sk_len, char *addr, size_t addr_cap,
                      uint8_t key_hash[32], const char **why)
{
    pq_alg_t alg;
    uint32_t acct = 0, idx = 0;
    if (!pq_path_parse(path, &alg, &acct, &idx, why))
        return -1;

    char canon[48];
    snprintf(canon, sizeof(canon), "m/44'/9991'/%u'/%u'/%u'", (unsigned)alg, (unsigned)acct, (unsigned)idx);

    uint8_t raw_seed[SLH128S_SEED_BYTES];  // 48 bytes covers both ML-DSA (32) and SLH-DSA (48)
    size_t need = (alg == PQ_ALG_MLDSA65) ? 32 : SLH128S_SEED_BYTES;
    if (wallet_derive_pq_seed(canon, raw_seed, need, why) != 0) {
        hw_zeroize(raw_seed, sizeof(raw_seed));
        return -1;
    }

    uint8_t local_pk[PQ_MAX_PK_BYTES];
    uint8_t local_sk[PQ_MAX_SK_BYTES];
    uint8_t *use_pk = pk ? pk : local_pk;
    uint8_t *use_sk = sk ? sk : local_sk;
    int rc = -1;

    if (alg == PQ_ALG_MLDSA65) {
        rc = pq_mldsa65_keygen(raw_seed, use_pk, use_sk);
    } else if (alg == PQ_ALG_SLH_SHA2_128S) {
        // PK.seed is public (emitted in PK); SK.seed and SK.prf remain secret.
        ct_declassify(raw_seed + 32, SLH128S_N);
        slh128s_keygen_internal(use_pk, use_sk, raw_seed, raw_seed + 16, raw_seed + 32);
        ct_declassify(use_pk, SLH128S_PK_BYTES);
        rc = 0;
    }

    hw_zeroize(raw_seed, sizeof(raw_seed));
    if (rc != 0) {
        hw_zeroize(local_sk, sizeof(local_sk));
        if (sk)
            hw_zeroize(sk, pq_sk_len(alg));
        if (why)
            *why = "PQ key generation failed";
        return -1;
    }

    size_t plen = pq_pk_len(alg);
    ct_declassify(use_pk, plen);
    if (alg_out)
        *alg_out = alg;
    if (pk_len)
        *pk_len = plen;
    if (sk_len)
        *sk_len = pq_sk_len(alg);
    if (key_hash)
        pq_pubkey_hash(alg, use_pk, plen, key_hash);
    if (addr && addr_cap > 0) {
        if (pq_format_address(alg, use_pk, plen, addr, addr_cap) != 0) {
            hw_zeroize(local_sk, sizeof(local_sk));
            if (why)
                *why = "Address encoding failed";
            return -1;
        }
    }

    hw_zeroize(local_pk, sizeof(local_pk));
    hw_zeroize(local_sk, sizeof(local_sk));
    return 0;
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

// ---- Clear-signing structured PQ intents ------------------------------------

static bool printable_text(const uint8_t *s, size_t n)
{
    if (n == 0)
        return false;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = s[i];
        if ((c < 0x20 || c > 0x7E) && c != '\n' && c != '\t')
            return false;
    }
    return true;
}

static bool safe_field(const char *s, size_t max_len)
{
    if (!s || !s[0])
        return false;
    size_t n = strlen(s);
    if (n > max_len)
        return false;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c < 0x20 || c > 0x7E || c == '|')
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

int pq_build_intent(const pq_request_t *req, intent_t *intent,
                    uint8_t *out_payload, size_t payload_cap, size_t *out_payload_len,
                    const char **out_ctx, const char **why)
{
    const char *aname = pq_alg_name(req->alg);
    if (!aname) {
        *why = "Unsupported PQ algorithm";
        return -1;
    }
    if (!pq_path_parse(req->path, NULL, NULL, NULL, why))
        return -1;

    char badge[32];
    snprintf(badge, sizeof(badge), "PQ %s", aname);

    if (req->kind == PQ_INTENT_MESSAGE) {
        if (!req->msg || req->msg_len == 0 || req->msg_len > 512) {
            *why = "PQ message must be 1..512 bytes";
            return -1;
        }
        if (!printable_text(req->msg, req->msg_len)) {
            *why = "Refusing to blind-sign non-printable PQ bytes";
            return -1;
        }
        if (req->msg_len > payload_cap) {
            *why = "PQ message exceeds buffer";
            return -1;
        }
        memcpy(out_payload, req->msg, req->msg_len);
        *out_payload_len = req->msg_len;
        *out_ctx = "ironbond/pq-msg/v1";

        char preview[128];
        size_t show = req->msg_len < sizeof(preview) - 1 ? req->msg_len : sizeof(preview) - 4;
        memcpy(preview, req->msg, show);
        if (show < req->msg_len) {
            memcpy(preview + show, "...", 3);
            preview[show + 3] = 0;
        } else {
            preview[show] = 0;
        }
        intent_init(intent, badge, 0x00D4FF, "Sign PQ message");
        intent_add(intent, "Algorithm", aname, 0);
        intent_add(intent, "Path", req->path, 0);
        intent_add(intent, "Message", preview, 1);
        return 0;
    }

    if (req->kind == PQ_INTENT_VAULT_TX) {
        if (!safe_field(req->chain, 24) || !safe_field(req->to, 80) || !safe_field(req->asset, 16) ||
            !valid_amount(req->amount)) {
            *why = "Invalid PQ vault transfer fields";
            return -1;
        }
        // Canonical, unambiguous pipe-delimited vault transfer string (fields forbid '|').
        int n = snprintf((char *)out_payload, payload_cap, "chain=%s|to=%s|asset=%s|amount=%s|nonce=%llu",
                         req->chain, req->to, req->asset, req->amount, (unsigned long long)req->nonce);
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
        intent_add(intent, "Network", req->chain, 0);
        intent_add(intent, "Amount", amt_line, 1);
        intent_add(intent, "To", req->to, 1);
        intent_add(intent, "Nonce", nonce_line, 0);
        intent_add(intent, "Scheme", aname, 0);
        return 0;
    }

    if (req->kind == PQ_INTENT_FW_RELEASE) {
        if (req->alg != PQ_ALG_MLDSA65) {
            *why = "Firmware release signing uses ML-DSA-65";
            return -1;
        }
        if (!req->msg || req->msg_len != 32 || payload_cap < 32) {
            *why = "Firmware signing requires a 32-byte header digest";
            return -1;
        }
        memcpy(out_payload, req->msg, 32);
        *out_payload_len = 32;
        *out_ctx = "ironbond/fw/v2";

        char ver_s[24], hash_s[32], commit_s[24];
        snprintf(ver_s, sizeof(ver_s), "%u.%u.%u", (unsigned)((req->fw_version >> 16) & 0xFF),
                 (unsigned)((req->fw_version >> 8) & 0xFF), (unsigned)(req->fw_version & 0xFF));
        for (int i = 0; i < 8; i++)
            snprintf(hash_s + 2 * i, 3, "%02x", req->msg[i]);
        strcat(hash_s, "...");
        if (req->fw_commit) {
            for (int i = 0; i < 6; i++)
                snprintf(commit_s + 2 * i, 3, "%02x", req->fw_commit[i]);
        } else {
            snprintf(commit_s, sizeof(commit_s), "(none)");
        }

        intent_init(intent, "FW RELEASE", 0xFF8800, "Sign Firmware (PQ)");
        intent->risk = RISK_DANGER;
        intent_add(intent, "Version", ver_s, 1);
        intent_add(intent, "Commit", commit_s, 0);
        intent_add(intent, "Digest", hash_s, 1);
        intent_add(intent, "Scheme", aname, 0);
        return 0;
    }

    *why = "Unknown PQ signing kind: refusing to blind-sign";
    return -1;
}
