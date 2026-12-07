// Post-quantum crypto tests:
//   - Official NIST FIPS 204 (ML-DSA-65) ACVP vectors (KeyGen, external + internal SigGen, Verify)
//   - Official NIST FIPS 205 (SLH-DSA-SHA2-128s) ACVP vectors (KeyGen, external + internal SigGen, Verify)
//   - Deterministic BIP39 -> HKDF -> PQ keypair derivation, Bech32m ibpq1... addresses, passphrase isolation
//   - Hedged signing, tamper rejection, and structured clear-signing intent validation / blind-sign refusal
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "hw/rng.h"
#include "pq.h"
#include "pq_vectors.h"
#include "sha2.h"
#include "slh_dsa.h"
#include "wallet.h"

static uint32_t rng_ctr = 0x12345678u;
void hw_rng_fill(void *buf, size_t len)
{
    uint8_t *p = buf;
    for (size_t i = 0; i < len; i++) {
        rng_ctr = rng_ctr * 1664525u + 1013904223u;
        p[i] = (uint8_t)(rng_ctr >> 24);
    }
}
bool hw_rng_is_hardware(void) { return false; }

static int failures, checks;
#define CHECK(cond, ...)                                \
    do {                                                \
        checks++;                                       \
        if (!(cond)) {                                  \
            failures++;                                 \
            printf("FAIL %s:%d: ", __FILE__, __LINE__); \
            printf(__VA_ARGS__);                        \
            printf("\n");                               \
        }                                               \
    } while (0)

static bool sha256_eq(const uint8_t *buf, size_t len, const uint8_t expect[32])
{
    uint8_t h[32];
    sha256_Raw(buf, len, h);
    return memcmp(h, expect, 32) == 0;
}

static void test_acvp_mldsa65(void)
{
    static uint8_t pk[PQ_MLDSA65_PK_BYTES], sk[PQ_MLDSA65_SK_BYTES], sig[PQ_MLDSA65_SIG_BYTES];
    static const uint8_t zeros[32] = {0};

    // 1. KeyGen ACVP vector
    CHECK(pq_mldsa65_keygen(ACVP_MLDSA65_KG_SEED, pk, sk) == 0, "ML-DSA-65 ACVP keygen");
    CHECK(sha256_eq(pk, sizeof(pk), ACVP_MLDSA65_KG_PK_SHA256), "ML-DSA-65 ACVP keygen pk mismatch");
    CHECK(sha256_eq(sk, sizeof(sk), ACVP_MLDSA65_KG_SK_SHA256), "ML-DSA-65 ACVP keygen sk mismatch");

    // 2. SigGen internal deterministic ACVP vector
    CHECK(pq_mldsa65_sign_internal(sig, ACVP_MLDSA65_INT_MSG, sizeof(ACVP_MLDSA65_INT_MSG),
                                   ACVP_MLDSA65_INT_SK, zeros) == 0,
          "ML-DSA-65 ACVP internal sign");
    CHECK(sha256_eq(sig, sizeof(sig), ACVP_MLDSA65_INT_SIG_SHA256), "ML-DSA-65 ACVP internal sig mismatch");

    // 3. SigGen external pure deterministic ACVP vector
    CHECK(pq_mldsa65_sign(sig, ACVP_MLDSA65_EXT_MSG, sizeof(ACVP_MLDSA65_EXT_MSG),
                          ACVP_MLDSA65_EXT_CTX_LEN ? ACVP_MLDSA65_EXT_CTX : NULL,
                          ACVP_MLDSA65_EXT_CTX_LEN, ACVP_MLDSA65_EXT_SK, zeros) == 0,
          "ML-DSA-65 ACVP external sign");
    CHECK(sha256_eq(sig, sizeof(sig), ACVP_MLDSA65_EXT_SIG_SHA256), "ML-DSA-65 ACVP external sig mismatch");

    // 4. Sign + verify + tamper checks on freshly generated keypair
    const char *msg = "Ironbond post-quantum verification test";
    const char *ctx = "ironbond/pq-test/v1";
    CHECK(pq_mldsa65_sign(sig, (const uint8_t *)msg, strlen(msg), (const uint8_t *)ctx, strlen(ctx), sk, NULL) == 0,
          "ML-DSA-65 hedged sign");
    CHECK(pq_mldsa65_verify(sig, (const uint8_t *)msg, strlen(msg), (const uint8_t *)ctx, strlen(ctx), pk),
          "ML-DSA-65 verify valid");
    CHECK(!pq_mldsa65_verify(sig, (const uint8_t *)msg, strlen(msg), (const uint8_t *)"wrong-ctx", 9, pk),
          "ML-DSA-65 wrong ctx rejected");
    sig[100] ^= 1;
    CHECK(!pq_mldsa65_verify(sig, (const uint8_t *)msg, strlen(msg), (const uint8_t *)ctx, strlen(ctx), pk),
          "ML-DSA-65 tampered sig rejected");
}

static void test_acvp_slh128s(void)
{
    static uint8_t pk[SLH128S_PK_BYTES], sk[SLH128S_SK_BYTES], sig[SLH128S_SIG_BYTES];

    // 1. KeyGen ACVP vector
    slh128s_keygen_internal(pk, sk, ACVP_SLH128S_KG_SKSEED, ACVP_SLH128S_KG_SKPRF, ACVP_SLH128S_KG_PKSEED);
    CHECK(memcmp(pk, ACVP_SLH128S_KG_PK, sizeof(pk)) == 0, "SLH-DSA-128s ACVP keygen pk mismatch");
    CHECK(memcmp(sk, ACVP_SLH128S_KG_SK, sizeof(sk)) == 0, "SLH-DSA-128s ACVP keygen sk mismatch");

    // 2. SigGen internal deterministic ACVP vector
    slh128s_sign_internal(sig, ACVP_SLH128S_INT_MSG, sizeof(ACVP_SLH128S_INT_MSG), ACVP_SLH128S_INT_SK, NULL);
    CHECK(sha256_eq(sig, sizeof(sig), ACVP_SLH128S_INT_SIG_SHA256), "SLH-DSA-128s ACVP internal sig mismatch");
    CHECK(slh128s_verify_internal(sig, ACVP_SLH128S_INT_MSG, sizeof(ACVP_SLH128S_INT_MSG), ACVP_SLH128S_INT_SK + 32),
          "SLH-DSA-128s ACVP internal verify");

    // 3. SigGen external pure deterministic ACVP vector
    CHECK(slh128s_sign(sig, ACVP_SLH128S_EXT_MSG, sizeof(ACVP_SLH128S_EXT_MSG),
                       ACVP_SLH128S_EXT_CTX_LEN ? ACVP_SLH128S_EXT_CTX : NULL,
                       ACVP_SLH128S_EXT_CTX_LEN, ACVP_SLH128S_EXT_SK, NULL) == 0,
          "SLH-DSA-128s ACVP external sign");
    CHECK(sha256_eq(sig, sizeof(sig), ACVP_SLH128S_EXT_SIG_SHA256), "SLH-DSA-128s ACVP external sig mismatch");
    CHECK(slh128s_verify(sig, ACVP_SLH128S_EXT_MSG, sizeof(ACVP_SLH128S_EXT_MSG),
                         ACVP_SLH128S_EXT_CTX_LEN ? ACVP_SLH128S_EXT_CTX : NULL,
                         ACVP_SLH128S_EXT_CTX_LEN, ACVP_SLH128S_EXT_SK + 32),
          "SLH-DSA-128s ACVP external verify");

    // 4. Tamper checks
    sig[500] ^= 0x80;
    CHECK(!slh128s_verify(sig, ACVP_SLH128S_EXT_MSG, sizeof(ACVP_SLH128S_EXT_MSG),
                          ACVP_SLH128S_EXT_CTX_LEN ? ACVP_SLH128S_EXT_CTX : NULL,
                          ACVP_SLH128S_EXT_CTX_LEN, ACVP_SLH128S_EXT_SK + 32),
          "SLH-DSA-128s tampered sig rejected");
}

static void test_wallet_pq_derivation_and_intents(void)
{
    wallet_use_test_seed();
    static uint8_t pk1[PQ_MAX_PK_BYTES], sk1[PQ_MAX_SK_BYTES], pk2[PQ_MAX_PK_BYTES], sig[PQ_MAX_SIG_BYTES];
    char addr1[PQ_ADDR_MAX], addr2[PQ_ADDR_MAX], addr_pass[PQ_ADDR_MAX], addr_slh[PQ_ADDR_MAX];
    size_t pk_len = 0, sk_len = 0, sig_len = 0;
    pq_alg_t alg = 0;
    const char *why = NULL;

    // ML-DSA-65 deterministic derivation
    CHECK(pq_derive_keypair("m/44'/9991'/1'/0'/0'", &alg, pk1, sizeof(pk1), &pk_len, sk1, sizeof(sk1), &sk_len, addr1,
                            sizeof(addr1), NULL, &why) == 0,
          "derive ML-DSA-65 (%s)", why ? why : "ok");
    CHECK(alg == PQ_ALG_MLDSA65 && pk_len == PQ_MLDSA65_PK_BYTES && sk_len == PQ_MLDSA65_SK_BYTES, "ML-DSA-65 sizes");
    CHECK(strncmp(addr1, "ibpq1p", 6) == 0, "ML-DSA-65 Bech32m prefix (witver 1 -> 'p'): %s", addr1);

    // Same path gives identical keypair
    CHECK(pq_derive_keypair("m/44'/9991'/1'/0'/0'", &alg, pk2, sizeof(pk2), &pk_len, NULL, 0, NULL, addr2, sizeof(addr2),
                            NULL, &why) == 0,
          "re-derive ML-DSA-65");
    CHECK(memcmp(pk1, pk2, pk_len) == 0 && strcmp(addr1, addr2) == 0, "deterministic keypair");

    // Different index gives different keypair
    CHECK(pq_derive_keypair("m/44'/9991'/1'/0'/1'", &alg, pk2, sizeof(pk2), &pk_len, NULL, 0, NULL, addr2, sizeof(addr2),
                            NULL, &why) == 0,
          "derive index 1");
    CHECK(strcmp(addr1, addr2) != 0, "distinct index -> distinct address");

    // SLH-DSA-128s derivation
    CHECK(pq_derive_keypair("m/44'/9991'/2'/0'/0'", &alg, pk2, sizeof(pk2), &pk_len, NULL, 0, NULL, addr_slh,
                            sizeof(addr_slh), NULL, &why) == 0,
          "derive SLH-DSA-128s (%s)", why ? why : "ok");
    CHECK(alg == PQ_ALG_SLH_SHA2_128S && pk_len == PQ_SLH128S_PK_BYTES, "SLH-DSA-128s sizes");
    CHECK(strncmp(addr_slh, "ibpq1z", 6) == 0, "SLH-DSA-128s Bech32m prefix (witver 2 -> 'z'): %s", addr_slh);

    // BIP39 passphrase isolation
    CHECK(wallet_set_passphrase("quantum-cave") == 0, "set passphrase");
    CHECK(pq_derive_keypair("m/44'/9991'/1'/0'/0'", &alg, pk2, sizeof(pk2), &pk_len, NULL, 0, NULL, addr_pass,
                            sizeof(addr_pass), NULL, &why) == 0,
          "derive under passphrase");
    CHECK(strcmp(addr1, addr_pass) != 0, "passphrase changes PQ address");
    wallet_set_passphrase("");

    // Invalid paths refused
    CHECK(!pq_path_parse("m/44'/60'/0'/0/0", NULL, NULL, NULL, &why), "ETH path rejected");
    CHECK(!pq_path_parse("m/44'/9991'/1'/0/0'", NULL, NULL, NULL, &why), "unhardened PQ path rejected");
    CHECK(!pq_path_parse("m/44'/9991'/9'/0'/0'", NULL, NULL, NULL, &why), "unknown PQ alg rejected");

    // Clear-signing structured intent + end-to-end sign & verify (with From + Vault replay domain)
    intent_t in;
    uint8_t payload[512];
    size_t plen = 0;
    const char *ctx = NULL;
    pq_request_t vreq = {
        .alg = PQ_ALG_MLDSA65,
        .kind = PQ_INTENT_VAULT_TX,
        .path = "m/44'/9991'/1'/0'/0'",
        .signer_addr = addr1,
        .chain = "Ethereum",
        .vault = "0x1111111111111111111111111111111111111111",
        .to = "0x7a16ff8270133f063aab6c9977183d9e72835428",
        .asset = "ETH",
        .amount = "2.5",
        .nonce = 42,
    };
    CHECK(pq_build_intent(&vreq, &in, payload, sizeof(payload), &plen, &ctx, &why) == 0,
          "build vault intent (%s)", why ? why : "ok");
    CHECK(in.nfields >= 7 && strcmp(in.fields[0].label, "From") == 0 && strcmp(in.fields[0].value, addr1) == 0,
          "vault review shows From signer address");
    CHECK(strcmp(in.fields[1].label, "Path") == 0 && strcmp(in.fields[3].label, "Vault") == 0,
          "vault review shows Path and Vault domain");
    CHECK(pq_sign(PQ_ALG_MLDSA65, sig, &sig_len, payload, plen, (const uint8_t *)ctx, strlen(ctx), sk1, NULL) == 0,
          "sign vault intent");
    CHECK(pq_verify(PQ_ALG_MLDSA65, sig, sig_len, payload, plen, (const uint8_t *)ctx, strlen(ctx), pk1, PQ_MLDSA65_PK_BYTES),
          "verify vault intent");

    // Control characters (\n, \t) refused (no glyph ambiguity with '?'), and messages are not address-grouped.
    const char *ctrl_msg = "ABCD\nEFGH";
    pq_request_t ctrl_req = {
        .alg = PQ_ALG_MLDSA65,
        .kind = PQ_INTENT_MESSAGE,
        .path = "m/44'/9991'/1'/0'/0'",
        .signer_addr = addr1,
        .msg = (const uint8_t *)ctrl_msg,
        .msg_len = strlen(ctrl_msg),
    };
    CHECK(pq_build_intent(&ctrl_req, &in, payload, sizeof(payload), &plen, &ctx, &why) != 0,
          "newline in PQ message refused");

    const char *ok_msg = "Sign in to Ironbond";
    ctrl_req.msg = (const uint8_t *)ok_msg;
    ctrl_req.msg_len = strlen(ok_msg);
    CHECK(pq_build_intent(&ctrl_req, &in, payload, sizeof(payload), &plen, &ctx, &why) == 0 && in.risk == RISK_WARN,
          "printable PQ message accepted with RISK_WARN");
    CHECK(strcmp(in.fields[2].label, "Message") == 0 && in.fields[2].is_address == 2,
          "PQ message rendered with byte-exact wrap (is_address == 2)");
    const char *hex_msg = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    ctrl_req.msg = (const uint8_t *)hex_msg;
    ctrl_req.msg_len = strlen(hex_msg);
    CHECK(pq_build_intent(&ctrl_req, &in, payload, sizeof(payload), &plen, &ctx, &why) != 0,
          "bare hex hash refused in PQ_INTENT_MESSAGE");

    // Leading, trailing, and consecutive spaces refused (no whitespace ambiguity)
    static const char *ws_bad[] = {" leading", "trailing ", "double  space"};
    for (size_t i = 0; i < 3; i++) {
        ctrl_req.msg = (const uint8_t *)ws_bad[i];
        ctrl_req.msg_len = strlen(ws_bad[i]);
        CHECK(pq_build_intent(&ctrl_req, &in, payload, sizeof(payload), &plen, &ctx, &why) != 0,
              "ambiguous whitespace refused: '%s'", ws_bad[i]);
    }

    // Firmware release signing: must take canonical 68-byte IBFW v2 prefix, reject high version bits.
    uint8_t fw_pre[PQ_FW_HEADER_PREFIX_LEN];
    memset(fw_pre, 0, sizeof(fw_pre));
    memcpy(fw_pre, "IBFW", 4);
    fw_pre[4] = 2;
    fw_pre[8] = 0; fw_pre[9] = 2; fw_pre[10] = 0; fw_pre[11] = 0;  // v0.2.0
    fw_pre[12] = 0x10; fw_pre[13] = 0x04;                          // payload_size = 1040
    memset(fw_pre + 16, 0xAB, 32);
    memset(fw_pre + 48, 0xCD, 20);
    pq_request_t fw_req = {
        .alg = PQ_ALG_MLDSA65,
        .kind = PQ_INTENT_FW_RELEASE,
        .path = "m/44'/9991'/1'/0'/0'",
        .signer_addr = addr1,
        .msg = fw_pre,
        .msg_len = sizeof(fw_pre),
    };
    CHECK(pq_build_intent(&fw_req, &in, payload, sizeof(payload), &plen, &ctx, &why) == 0 && plen == 32,
          "canonical IBFW v2 prefix accepted (%s)", why ? why : "ok");
    CHECK(in.risk == RISK_DANGER && in.warning[0] != 0 && strlen(in.fields[5].value) == 64 &&
              strlen(in.fields[4].value) == 40,
          "firmware review shows full 64-hex payload SHA-256 and 40-hex commit");
    fw_pre[11] = 1;  // invalid top version byte
    CHECK(pq_build_intent(&fw_req, &in, payload, sizeof(payload), &plen, &ctx, &why) != 0,
          "high version bits rejected");

    // Both late (address-encode) and early (invalid path) failures must zeroize caller-supplied secret key.
    static uint8_t sk_wipe[PQ_MAX_SK_BYTES];
    size_t sk_wipe_len = 999;
    char tiny_addr[1];
    CHECK(pq_derive_keypair("m/44'/9991'/1'/0'/0'", NULL, NULL, 0, NULL, sk_wipe, sizeof(sk_wipe), &sk_wipe_len,
                            tiny_addr, sizeof(tiny_addr), NULL, &why) != 0,
          "tiny address buffer fails");
    uint8_t nz = 0;
    for (size_t i = 0; i < PQ_MLDSA65_SK_BYTES; i++)
        nz |= sk_wipe[i];
    CHECK(nz == 0 && sk_wipe_len == 0, "caller sk zeroized on address-encode failure");

    memset(sk_wipe, 0xA5, sizeof(sk_wipe));
    sk_wipe_len = 123;
    CHECK(pq_derive_keypair("m/44'/60'/0'/0/0", NULL, NULL, 0, NULL, sk_wipe, sizeof(sk_wipe), &sk_wipe_len,
                            addr2, sizeof(addr2), NULL, &why) != 0,
          "invalid path fails");
    nz = 0;
    for (size_t i = 0; i < sizeof(sk_wipe); i++)
        nz |= sk_wipe[i];
    CHECK(nz == 0 && sk_wipe_len == 0 && addr2[0] == 0, "caller sk and metadata wiped on early path failure");

    // Blind-signing binary bytes must be refused
    uint8_t raw_bin[4] = {0xDE, 0xAD, 0x00, 0xFF};
    pq_request_t bad_req = {
        .alg = PQ_ALG_MLDSA65,
        .kind = PQ_INTENT_MESSAGE,
        .path = "m/44'/9991'/1'/0'/0'",
        .signer_addr = addr1,
        .msg = raw_bin,
        .msg_len = sizeof(raw_bin),
    };
    CHECK(pq_build_intent(&bad_req, &in, payload, sizeof(payload), &plen, &ctx, &why) != 0,
          "binary message refused");
}

int main(void)
{
    CHECK(pq_slh_selftest() == 0 && pq_slh_selftest() == 0, "lazy FIPS 205 SLH-DSA-128s self-test passes (and caches)");
    test_acvp_mldsa65();
    test_acvp_slh128s();
    test_wallet_pq_derivation_and_intents();
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
