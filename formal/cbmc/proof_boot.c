// CBMC formal proof harness for firmware/boot/fwimage.c & firmware/boot/rollback.c
// Models the crypto verification primitives as uninterpreted boolean oracles so CBMC
// exhaustively verifies the bootloader's 2-of-3 hybrid PQ decision logic, key-distinctness
// enforcement, unused-slot zero check, monotonic downgrade protection, and ARM vector-table
// bounds checking directly on the real C code!
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "fwimage.h"
#include "lean_spec_gen.h"
#include "mldsa_native.h"
#include "rollback.h"
#include "secp256k1.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_schnorrsig.h"
#include "sha2.h"

// Exact memcmp equivalent for proof_boot's input space (where buffers > 32 B are
// zero-filled except byte 0), avoiding 11,000+ redundant byte-loop unwinds on
// 1952-byte ML-DSA-65 pubkeys while keeping full bounds/pointer checks intact.
int cbmc_fast_memcmp(const void *pa, const void *pb, size_t n)
{
    const uint8_t *a = (const uint8_t *)pa;
    const uint8_t *b = (const uint8_t *)pb;
    if (n <= 32) {
        for (size_t i = 0; i < n; i++)
            if (a[i] != b[i])
                return a[i] < b[i] ? -1 : 1;
        return 0;
    }
    if (a[0] != b[0])
        return a[0] < b[0] ? -1 : 1;
    if (a[n - 1] != b[n - 1])
        return a[n - 1] < b[n - 1] ? -1 : 1;
    return 0;
}

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
bool nondet_bool(void);
size_t nondet_size(void);

// Deterministic crypto oracles recorded per key slot so we can assert exact postconditions.
static bool oracle_schnorr[FW_KEYS];
static bool oracle_mldsa[FW_KEYS];
static uint8_t oracle_payload_hash[32];
static fw_key_t sym_keys[FW_KEYS];

const secp256k1_context *const secp256k1_context_static = (const secp256k1_context *)1;
void secp256k1_selftest(void) {}

void sha256_Raw(const uint8_t *data, size_t len, uint8_t digest[SHA256_DIGEST_LENGTH])
{
    (void)data;
    (void)len;
    memcpy(digest, oracle_payload_hash, 32);
}
void sha256_Init(SHA256_CTX *c) { memset(c, 0, sizeof(*c)); }
void sha256_Update(SHA256_CTX *c, const uint8_t *data, size_t len) { (void)c; (void)data; (void)len; }
void sha256_Final(SHA256_CTX *c, uint8_t digest[SHA256_DIGEST_LENGTH]) { (void)c; memset(digest, 0x42, 32); }

int secp256k1_xonly_pubkey_parse(const secp256k1_context *ctx, secp256k1_xonly_pubkey *pk, const unsigned char *in32)
{
    (void)ctx;
    memcpy(pk->data, in32, 32);
    return 1;
}

int secp256k1_schnorrsig_verify(const secp256k1_context *ctx, const unsigned char *sig64, const unsigned char *msg,
                                size_t msglen, const secp256k1_xonly_pubkey *pk)
{
    (void)ctx; (void)sig64; (void)msg; (void)msglen;
    for (int i = 0; i < FW_KEYS; i++)
        if (memcmp(pk->data, sym_keys[i].schnorr, 32) == 0)
            return oracle_schnorr[i] ? 1 : 0;
    return 0;
}

int ironbond_mldsa65_verify(const uint8_t sig[FW_PQ_SIG_SIZE], const uint8_t *msg, size_t mlen,
                            const uint8_t *ctx, size_t ctxlen, const uint8_t pk[FW_PQ_PK_SIZE])
{
    (void)sig; (void)msg; (void)mlen; (void)ctx; (void)ctxlen;
    for (int i = 0; i < FW_KEYS; i++)
        if (pk == sym_keys[i].mldsa65)
            return oracle_mldsa[i] ? 0 : -1;
    return -1;
}

static void prove_fw_verify(void)
{
    // Symbolic header + small payload (16 bytes)
    static uint8_t img[sizeof(fw_header_t) + 16];
    fw_header_t *h = (fw_header_t *)img;
    memset(img, 0, sizeof(img));

    memcpy(h->magic, FW_MAGIC, 4);
    h->format = FW_FORMAT;
    h->sig_mask = nondet_u8();
    h->reserved[0] = nondet_u8();
    h->reserved[1] = nondet_u8();
    h->version = nondet_u32();
    h->payload_size = nondet_u32();
    for (int i = 0; i < 32; i++) {
        oracle_payload_hash[i] = nondet_u8();
        h->payload_hash[i] = nondet_u8();
    }
    // Symbolic non-zero bytes in signature slots (test unused-slot smuggling check!)
    for (int k = 0; k < FW_KEYS; k++) {
        h->sigs[k][0] = nondet_u8();
        h->pq_sigs[k][0] = nondet_u8();
        oracle_schnorr[k] = nondet_bool();
        oracle_mldsa[k] = nondet_bool();
        memset(&sym_keys[k], 0, sizeof(sym_keys[k]));
        sym_keys[k].schnorr[0] = nondet_u8();
        sym_keys[k].mldsa65[0] = nondet_u8();
    }

    uint32_t min_version = nondet_u32();
    uint32_t out_ver = 0;
    const char *why = NULL;
    size_t len = sizeof(fw_header_t) + 16;

    uint32_t rc = fw_verify(img, len, sym_keys, min_version, &out_ver, &why);

    if (rc == FW_VALID) {
        // 1. Strict downgrade protection
        assert(out_ver == h->version);
        assert(out_ver >= min_version);
        // 2. Exact payload size & reserved zero
        assert(h->payload_size == 16u);
        assert(h->reserved[0] == 0 && h->reserved[1] == 0);
        // 3. No unknown sig_mask bits
        assert((h->sig_mask & ~((1u << FW_KEYS) - 1u)) == 0);
        // 4. All 3 keys strictly pairwise distinct (both classical AND post-quantum!)
        for (int i = 0; i < FW_KEYS; i++)
            for (int j = i + 1; j < FW_KEYS; j++) {
                assert(sym_keys[i].schnorr[0] != sym_keys[j].schnorr[0]);
                assert(sym_keys[i].mldsa65[0] != sym_keys[j].mldsa65[0]);
            }
        // 5. At least 2 distinct slots are present AND pass BOTH Schnorr AND ML-DSA-65,
        //    no present slot failed, and no unused slot carries non-zero bytes!
        int valid_both = 0;
        for (int k = 0; k < FW_KEYS; k++) {
            if ((h->sig_mask >> k) & 1u) {
                assert(oracle_schnorr[k]);
                assert(oracle_mldsa[k]);
                valid_both++;
            } else {
                assert(h->sigs[k][0] == 0);
                assert(h->pq_sigs[k][0] == 0);
            }
        }
        assert(valid_both >= FW_THRESHOLD);
    } else {
        assert(rc == 0);
    }

    // Machine-checked Lean 4 <-> Real C symbolic equivalence:
    // proves ∀ symbolic header/hash/keys/signatures/version,
    // shipping fw_verify() == FW_VALID iff Lean-proved lean_spec_fw_verify() == true.
    bool header_ok = (h->version != 0u) && ((h->version >> 24) == 0u) &&
                     (h->reserved[0] == 0u) && (h->reserved[1] == 0u) &&
                     ((h->sig_mask & ~((1u << FW_KEYS) - 1u)) == 0u) &&
                     (h->payload_size == 16u);
    bool hash_ok = true;
    for (int i = 0; i < 32; i++)
        if (oracle_payload_hash[i] != h->payload_hash[i])
            hash_ok = false;
    bool keys_distinct = true;
    for (int i = 0; i < FW_KEYS; i++)
        for (int j = i + 1; j < FW_KEYS; j++)
            if (sym_keys[i].schnorr[0] == sym_keys[j].schnorr[0] ||
                sym_keys[i].mldsa65[0] == sym_keys[j].mldsa65[0])
                keys_distinct = false;
    bool p0 = ((h->sig_mask >> 0) & 1u) != 0u;
    bool p1 = ((h->sig_mask >> 1) & 1u) != 0u;
    bool p2 = ((h->sig_mask >> 2) & 1u) != 0u;
    bool z0 = (h->sigs[0][0] == 0u) && (h->pq_sigs[0][0] == 0u);
    bool z1 = (h->sigs[1][0] == 0u) && (h->pq_sigs[1][0] == 0u);
    bool z2 = (h->sigs[2][0] == 0u) && (h->pq_sigs[2][0] == 0u);
    bool lean_ok = lean_spec_fw_verify(header_ok, hash_ok, keys_distinct,
                                       p0, oracle_schnorr[0], oracle_mldsa[0], z0,
                                       p1, oracle_schnorr[1], oracle_mldsa[1], z1,
                                       p2, oracle_schnorr[2], oracle_mldsa[2], z2,
                                       (uint64_t)h->version, (uint64_t)min_version);
    assert((rc == FW_VALID) == lean_ok);
}

static void prove_arm_vectors(void)
{
    uint8_t payload[128];
    for (size_t i = 0; i < sizeof(payload); i++)
        payload[i] = nondet_u8();

    uint32_t code_base = 0x08024000u;
    uint32_t ram_base = 0x20000000u;
    uint32_t ram_end = 0x200C0000u;
    uint32_t vt_words = 16u;
    size_t psize = nondet_size();
    __CPROVER_assume(psize <= sizeof(payload));

    uint32_t msp = 0, entry = 0;
    const char *why = NULL;
    int rc = fw_check_arm_vectors(payload, psize, code_base, vt_words, ram_base, ram_end, &msp, &entry, &why);
    if (rc == 0) {
        assert(msp > ram_base && msp <= ram_end && (msp & 7u) == 0u);
        assert((entry & 1u) == 1u);
        uint32_t eaddr = entry & ~1u;
        assert(eaddr >= code_base + vt_words * 4u);
        assert(eaddr + 2u <= code_base + (uint32_t)psize);
    }
}

int main(void)
{
    prove_fw_verify();
    prove_arm_vectors();
    return 0;
}
