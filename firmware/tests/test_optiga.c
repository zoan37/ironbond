// OPTIGA Trust M driver, without the chip (no simulator exists):
//  - our PAL's shielded-connection crypto (TLS-PRF-SHA256, AES-128-CCM) against
//    independent references (tools/gen_optiga_vectors.py);
//  - the library's instances fit our static memory pool;
//  - with no chip on the bus every driver call fails cleanly (no hang, no secret).
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "optiga_crypt.h"
#include "optiga_util.h"
#include "optiga_vectors.h"
#include "p256.h"
#include "pal_crypt.h"
#include "pal_os_datastore.h"
#include "se_optiga.h"
#include "sha2.h"

static int failures, checks;
#define CHECK(cond, ...)                                \
    do {                                                \
        checks++;                                       \
        if (!(cond)) {                                  \
            failures++;                                 \
            printf("FAIL %s:%d: ", __FILE__, __LINE__); \
            printf(__VA_ARGS__);                        \
            printf("\n");                               \
        } else {                                        \
            printf("ok    ");                           \
            printf(__VA_ARGS__);                        \
            printf("\n");                               \
        }                                               \
    } while (0)

// ---- hw_ stubs: an empty I2C bus ----------------------------------------------------------

static int i2c_calls;
int hw_i2c_write(int bus, uint8_t addr, const uint8_t *buf, size_t len) { (void)bus, (void)addr, (void)buf, (void)len; i2c_calls++; return -1; }
int hw_i2c_read(int bus, uint8_t addr, uint8_t *buf, size_t len) { (void)bus, (void)addr, (void)buf, (void)len; i2c_calls++; return -1; }
uint32_t hw_millis(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint32_t)(t.tv_sec * 1000 + t.tv_nsec / 1000000);
}
void hw_delay_ms(uint32_t ms)
{
    struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000};
    nanosleep(&t, NULL);
}
void hw_rng_fill(void *buf, size_t len) { memset(buf, 0x5a, len); }
static uint8_t stored_pbs[128];
static int stored_pbs_len = -1;
static bool bind_fail;
bool hw_device_bind_is_hardware(void) { return false; }
int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    if (bind_fail)
        return -1;
    for (int i = 0; i < 32; i++)
        out[i] = (uint8_t)(in[i] ^ 0xA5);
    return 0;
}
int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    if (strcmp(name, "optiga_pbs") != 0 || stored_pbs_len < 0 || (size_t)stored_pbs_len > cap)
        return -1;
    memcpy(buf, stored_pbs, (size_t)stored_pbs_len);
    return stored_pbs_len;
}
int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
    if (strcmp(name, "optiga_pbs") != 0 || len > sizeof(stored_pbs))
        return -1;
    memcpy(stored_pbs, buf, len);
    stored_pbs_len = (int)len;
    return 0;
}

static void cb(void *ctx, optiga_lib_status_t s) { (void)ctx, (void)s; }

int main(void)
{
    for (size_t i = 0; i < sizeof(prf_vecs) / sizeof(prf_vecs[0]); i++) {
        const prf_vec_t *v = &prf_vecs[i];
        uint8_t out[100];
        pal_status_t rc = pal_crypt_tls_prf_sha256(NULL, v->secret, v->secret_len, (const uint8_t *)v->label,
                                                   (uint16_t)strlen(v->label), v->seed, v->seed_len, out, v->out_len);
        CHECK(rc == PAL_STATUS_SUCCESS && memcmp(out, v->out, v->out_len) == 0, "TLS PRF vector %zu (%u bytes)", i,
              v->out_len);
    }

    for (size_t i = 0; i < sizeof(ccm_vecs) / sizeof(ccm_vecs[0]); i++) {
        const ccm_vec_t *v = &ccm_vecs[i];
        uint8_t ct[80], pt[64];
        uint16_t ct_len = (uint16_t)(v->pt_len + v->mac_len);
        pal_status_t rc = pal_crypt_encrypt_aes128_ccm(NULL, v->pt, v->pt_len, v->key, v->nonce, v->nonce_len, v->ad,
                                                       v->ad_len, v->mac_len, ct);
        CHECK(rc == PAL_STATUS_SUCCESS && memcmp(ct, v->ct, ct_len) == 0, "AES-CCM encrypt vector %zu", i);
        rc = pal_crypt_decrypt_aes128_ccm(NULL, v->ct, ct_len, v->key, v->nonce, v->nonce_len, v->ad, v->ad_len,
                                          v->mac_len, pt);
        CHECK(rc == PAL_STATUS_SUCCESS && memcmp(pt, v->pt, v->pt_len) == 0, "AES-CCM decrypt vector %zu", i);
        memcpy(ct, v->ct, ct_len);
        ct[ct_len - 1] ^= 1;
        memset(pt, 0xee, sizeof(pt));
        rc = pal_crypt_decrypt_aes128_ccm(NULL, ct, ct_len, v->key, v->nonce, v->nonce_len, v->ad, v->ad_len,
                                          v->mac_len, pt);
        int leaked = 0;
        for (int j = 0; j < v->pt_len; j++)
            leaked |= pt[j] != 0 && pt[j] != 0xee;
        CHECK(rc != PAL_STATUS_SUCCESS && !leaked, "AES-CCM vector %zu: a bad MAC is rejected, no plaintext out", i);
    }
    uint8_t ct[8];
    CHECK(pal_crypt_decrypt_aes128_ccm(NULL, ct, 4, ccm_vecs[0].key, ccm_vecs[0].nonce, 8, NULL, 0, 8, ct) !=
              PAL_STATUS_SUCCESS,
          "AES-CCM: input shorter than the MAC is rejected");

    // The library allocates its instances through our pool.
    for (int round = 0; round < 3; round++) {
        optiga_util_t *u = optiga_util_create(0, cb, NULL);
        optiga_crypt_t *c = optiga_crypt_create(0, cb, NULL);
        CHECK(u && c, "util + crypt instances fit the static pool (round %d)", round);
        if (c)
            optiga_crypt_destroy(c);
        if (u)
            optiga_util_destroy(u);
    }

    // Independent byte-for-byte verification of OPTIGA V1+V3 access-condition metadata
    // against Infineon SRM opcodes: AND = 0xFD, Conf = 0x20, Int = 0x21, Luc = 0x40, Type TA = 0x11.
    static const uint8_t want_binding[] = {0x20, 0x08, 0xD0, 0x03, 0x21, 0xE0, 0xE8, 0xD1, 0x01, 0xFF};
    static const uint8_t want_anchor[] = {0x20, 0x16, 0xD0, 0x07, 0x21, 0xE0, 0xE8, 0xFD, 0x20, 0xE1, 0x40, 0xD1,
                                          0x03, 0x20, 0xE1, 0x40, 0xD3, 0x03, 0x20, 0xE1, 0x40, 0xE8, 0x01, 0x11};
    static const uint8_t want_key[] = {0x20, 0x0E, 0xD0, 0x03, 0x20, 0xE1, 0x40, 0xD3, 0x07, 0x40, 0xE1, 0x20,
                                       0xFD, 0x20, 0xE1, 0x40};
    static const uint8_t want_counter[] = {0x20, 0x0E, 0xD0, 0x07, 0x21, 0xE0, 0xE8, 0xFD, 0x20, 0xE1, 0x40, 0xD1,
                                           0x03, 0x20, 0xE1, 0x40};
    static const uint8_t want_check[] = {0x20, 0x0A, 0xD0, 0x03, 0x20, 0xE1, 0x40, 0xD1, 0x03, 0x20, 0xE1, 0x40};
    const uint8_t *md = NULL;
    size_t md_len = 0;
    CHECK(opt_policy_metadata(OPT_OID_BINDING, &md, &md_len) && md_len == sizeof(want_binding) &&
              memcmp(md, want_binding, md_len) == 0,
          "OPTIGA E140 binding secret metadata matches SRM opcodes (Read=Never)");
    CHECK(opt_policy_metadata(OPT_OID_ANCHOR, &md, &md_len) && md_len == sizeof(want_anchor) &&
              memcmp(md, want_anchor, md_len) == 0,
          "OPTIGA E0E8 Trust Anchor metadata matches SRM opcodes (Int AND Conf, Type=TA)");
    CHECK(opt_policy_metadata(OPT_OID_KEY, &md, &md_len) && md_len == sizeof(want_key) &&
              memcmp(md, want_key, md_len) == 0,
          "OPTIGA E0F1 OPRF key metadata matches SRM opcodes (Luc AND Conf)");
    CHECK(opt_policy_metadata(OPT_OID_COUNTER, &md, &md_len) && md_len == sizeof(want_counter) &&
              memcmp(md, want_counter, md_len) == 0,
          "OPTIGA E120 counter metadata matches SRM opcodes (Int AND Conf)");
    CHECK(opt_policy_metadata(OPT_OID_CHECK, &md, &md_len) && md_len == sizeof(want_check) &&
              memcmp(md, want_check, md_len) == 0,
          "OPTIGA F1D0 check-tag metadata matches SRM opcodes (Conf)");

    // NIST P-256 RFC 6979 Appendix A.2.5 (msg = "sample", SHA-256) + Hash-to-Curve + ECDH.
    static const uint8_t rfc_sk[32] = {0xC9, 0xAF, 0xA9, 0xD8, 0x45, 0xBA, 0x75, 0x16, 0x6B, 0x5C, 0x21,
                                       0x57, 0x67, 0xB1, 0xD6, 0x93, 0x4E, 0x50, 0xC3, 0xDB, 0x36, 0xE8,
                                       0x9B, 0x12, 0x7B, 0x8A, 0x62, 0x2B, 0x12, 0x0F, 0x67, 0x21};
    static const uint8_t rfc_pub_x[32] = {0x60, 0xFE, 0xD4, 0xBA, 0x25, 0x5A, 0x9D, 0x31, 0xC9, 0x61, 0xEB,
                                          0x74, 0xC6, 0x35, 0x6D, 0x68, 0xC0, 0x49, 0xB8, 0x92, 0x3B, 0x61,
                                          0xFA, 0x6C, 0xE6, 0x69, 0x62, 0x2E, 0x60, 0xF2, 0x9F, 0xB6};
    static const uint8_t rfc_pub_y[32] = {0x79, 0x03, 0xFE, 0x10, 0x08, 0xB8, 0xBC, 0x99, 0xA4, 0x1A, 0xE9,
                                          0xE9, 0x56, 0x28, 0xBC, 0x64, 0xF2, 0xF1, 0xB2, 0x0C, 0x2D, 0x7E,
                                          0x9F, 0x51, 0x77, 0xA3, 0xC2, 0x94, 0xD4, 0x46, 0x22, 0x99};
    static const uint8_t rfc_r[32] = {0xEF, 0xD4, 0x8B, 0x2A, 0xAC, 0xB6, 0xA8, 0xFD, 0x11, 0x40, 0xDD,
                                      0x9C, 0xD4, 0x5E, 0x81, 0xD6, 0x9D, 0x2C, 0x87, 0x7B, 0x56, 0xAA,
                                      0xF9, 0x91, 0xC3, 0x4D, 0x0E, 0xA8, 0x4E, 0xAF, 0x37, 0x16};
    static const uint8_t rfc_s[32] = {0xF7, 0xCB, 0x1C, 0x94, 0x2D, 0x65, 0x7C, 0x41, 0xD4, 0x36, 0xC7,
                                      0xA1, 0xB6, 0xE2, 0x9F, 0x65, 0xF3, 0xE9, 0x00, 0xDB, 0xB9, 0xAF,
                                      0xF4, 0x06, 0x4D, 0xC4, 0xAB, 0x2F, 0x84, 0x3A, 0xCD, 0xA8};
    uint8_t p_pub[65], p_dig[32], p_sig[64], p_der[72], p_pt[65], p_sk2[32], p_pub2[65], sh1[32], sh2[32];
    CHECK(p256_public_key(rfc_sk, p_pub) && p_pub[0] == 0x04 && memcmp(p_pub + 1, rfc_pub_x, 32) == 0 &&
              memcmp(p_pub + 33, rfc_pub_y, 32) == 0,
          "P-256 public key matches RFC 6979 A.2.5");
    sha256_Raw((const uint8_t *)"sample", 6, p_dig);
    CHECK(p256_ecdsa_sign_digest(rfc_sk, p_dig, p_sig) && memcmp(p_sig, rfc_r, 32) == 0 &&
              memcmp(p_sig + 32, rfc_s, 32) == 0,
          "P-256 ECDSA-SHA256 matches RFC 6979 A.2.5");
    size_t p_der_len = p256_sig_to_der(p_sig, p_der);
    CHECK(p_der_len >= 68 && p_der_len <= 72 && p_der[0] == 0x30 && p_der[1] == p_der_len - 2,
          "P-256 DER signature framing valid");
    p256_derive_key(p_dig, p_sk2);
    CHECK(p256_public_key(p_sk2, p_pub2) && p256_ecdh(rfc_sk, p_pub2, sh1) && p256_ecdh(p_sk2, p_pub, sh2) &&
              memcmp(sh1, sh2, 32) == 0,
          "P-256 ECDH symmetry holds");
    CHECK(p256_hash_to_point(p_dig, p_pt) && p_pt[0] == 0x04 && p256_ecdh(rfc_sk, p_pt, sh1),
          "P-256 Hash-to-Curve produces valid on-curve OPRF point");

    // Pairing secret storage must be DHUK-bound AEAD, never plaintext in flash.
    uint8_t pbs_in[64], pbs_out[64];
    for (int i = 0; i < 64; i++)
        pbs_in[i] = (uint8_t)(0x30 + i);
    CHECK(pal_os_datastore_write(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID, pbs_in, 64) == PAL_STATUS_SUCCESS,
          "PBS AEAD write succeeds");
    CHECK(stored_pbs_len == 4 + 1 + 12 + 64 + 16 && memcmp(stored_pbs, "IBSE", 4) == 0 &&
              memcmp(stored_pbs + 17, pbs_in, 64) != 0,
          "PBS stored encrypted with IBSE header (not plaintext)");
    uint16_t pbs_len = sizeof(pbs_out);
    CHECK(pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID, pbs_out, &pbs_len) == PAL_STATUS_SUCCESS &&
              pbs_len == 64 && memcmp(pbs_out, pbs_in, 64) == 0,
          "PBS AEAD read round-trips");
    stored_pbs[20] ^= 0x01;
    pbs_len = sizeof(pbs_out);
    CHECK(pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID, pbs_out, &pbs_len) != PAL_STATUS_SUCCESS,
          "tampered PBS record rejected");
    memcpy(stored_pbs, pbs_in, 64);
    stored_pbs_len = 64;
    pbs_len = sizeof(pbs_out);
    CHECK(pal_os_datastore_read(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID, pbs_out, &pbs_len) != PAL_STATUS_SUCCESS,
          "legacy plaintext PBS record rejected");
    bind_fail = true;
    CHECK(pal_os_datastore_write(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID, pbs_in, 64) != PAL_STATUS_SUCCESS,
          "PBS write fails closed when hw_device_bind fails");
    bind_fail = false;
    stored_pbs_len = -1;

    // No chip: every call fails, quickly, and never returns secret bytes.
    uint32_t t0 = hw_millis();
    uint8_t proof[32] = {1}, secret[32], left = 77;
    memset(secret, 0xcc, sizeof(secret));
    CHECK(opt_release(proof, secret, &left) == SE_ERROR, "release with no chip: error");
    int zero = 1;
    for (int j = 0; j < 32; j++)
        zero &= secret[j] == 0;
    CHECK(zero, "release with no chip: secret buffer wiped");
    CHECK(opt_check_reset(proof) == SE_ERROR, "check_reset with no chip: error");
    CHECK(opt_provision(proof, 10, proof, secret) == SE_ERROR, "provision with no chip: error");
    CHECK(opt_attempts_left(&left) == SE_ERROR, "attempts_left with no chip: error");
    CHECK(opt_wipe() == SE_ERROR, "wipe with no chip: error");
    CHECK(opt_pair() == SE_ERROR, "pair with no chip: error");
    uint32_t ms = hw_millis() - t0;
    CHECK(i2c_calls > 0 && ms < 30000, "no-chip calls hit the bus and gave up (%d transfers, %u ms)", i2c_calls, ms);

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
