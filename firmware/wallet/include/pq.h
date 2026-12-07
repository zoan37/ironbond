// Ironbond post-quantum cryptography:
//   - ML-DSA-65       (NIST FIPS 204, lattice-based, Category 3)
//   - SLH-DSA-SHA2-128s (NIST FIPS 205, pure SHA-256 hash-based, zero lattice assumptions)
//
// Both schemes are STATELESS so restoring from the 24-word BIP39 seed backup is
// always safe (no one-time state to lose or reuse).
//
// Key derivation:
//   Paths are all-hardened: m/44'/9991'/<alg>'/<account>'/<index>'
//     alg = 1: ML-DSA-65         (account < 100, index < 1000)
//     alg = 2: SLH-DSA-SHA2-128s (account < 100, index < 1000)
//   (Firmware signing keys live at m/44'/9991'/0'/<slot>' for slot < 3.)
//
// Addresses:
//   ibpq1...  Bech32m(hrp="ibpq", witver=alg, prog=SHA-256(alg || pk))
//             32-byte (256-bit) quantum-safe key commitment, 64 chars.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "intent.h"
#include "mldsa_native.h"
#include "slh_dsa.h"

typedef enum {
    PQ_ALG_MLDSA65 = 1,
    PQ_ALG_SLH_SHA2_128S = 2,
} pq_alg_t;

#define PQ_MLDSA65_PK_BYTES MLDSA65_PUBLICKEYBYTES   // 1952
#define PQ_MLDSA65_SK_BYTES MLDSA65_SECRETKEYBYTES   // 4032
#define PQ_MLDSA65_SIG_BYTES MLDSA65_BYTES           // 3309

#define PQ_SLH128S_PK_BYTES SLH128S_PK_BYTES         // 32
#define PQ_SLH128S_SK_BYTES SLH128S_SK_BYTES         // 64
#define PQ_SLH128S_SIG_BYTES SLH128S_SIG_BYTES       // 7856

#define PQ_MAX_PK_BYTES PQ_MLDSA65_PK_BYTES
#define PQ_MAX_SK_BYTES PQ_MLDSA65_SK_BYTES
#define PQ_MAX_SIG_BYTES PQ_SLH128S_SIG_BYTES        // 7856
#define PQ_ADDR_MAX 92

// Human-readable name ("ML-DSA-65" or "SLH-DSA-128s"), or NULL if invalid.
const char *pq_alg_name(pq_alg_t alg);
size_t pq_pk_len(pq_alg_t alg);
size_t pq_sk_len(pq_alg_t alg);
size_t pq_sig_len(pq_alg_t alg);

// Validates a PQ derivation path and extracts (alg, account, index).
// Accepts m/44'/9991'/<alg>'/<account>'/<index>' (alg in {1,2}, account < 100, index < 1000).
bool pq_path_parse(const char *path, pq_alg_t *alg, uint32_t *account, uint32_t *index, const char **why);

// Raw primitives (used by tests, bootloader, and wallet wrappers).
int pq_slh_selftest(void);  // Lazy, cached, fail-closed FIPS 205 (SLH-DSA-SHA2-128s) KAT
bool pq_slh_selftest_passed(void);
int pq_slh_selftest_status(void);  // 1 = passed, 0 = not run yet, -1 = failed
int pq_mldsa65_keygen(const uint8_t seed[32], uint8_t pk[PQ_MLDSA65_PK_BYTES], uint8_t sk[PQ_MLDSA65_SK_BYTES]);
// Pure FIPS 204 signing with M' = 0x00 || len(ctx) || ctx || msg.
// If rnd == NULL, hedges with 32 bytes from hw_rng_fill().
int pq_mldsa65_sign(uint8_t sig[PQ_MLDSA65_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                    const uint8_t *ctx, size_t ctx_len, const uint8_t sk[PQ_MLDSA65_SK_BYTES],
                    const uint8_t rnd[32]);
// Internal FIPS 204 signing (no prefix; for ACVP internal vectors).
int pq_mldsa65_sign_internal(uint8_t sig[PQ_MLDSA65_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                             const uint8_t sk[PQ_MLDSA65_SK_BYTES], const uint8_t rnd[32]);
bool pq_mldsa65_verify(const uint8_t sig[PQ_MLDSA65_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                       const uint8_t *ctx, size_t ctx_len, const uint8_t pk[PQ_MLDSA65_PK_BYTES]);
bool pq_mldsa65_verify_internal(const uint8_t sig[PQ_MLDSA65_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                                const uint8_t pk[PQ_MLDSA65_PK_BYTES]);

// Key hash (SHA-256(alg_byte || pk)) and Bech32m address ("ibpq1...").
void pq_pubkey_hash(pq_alg_t alg, const uint8_t *pk, size_t pk_len, uint8_t hash[32]);
int pq_format_address(pq_alg_t alg, const uint8_t *pk, size_t pk_len, char *out, size_t cap);

// Derive keypair from the active wallet seed for a validated path.
// Outputs pk (cap `pk_cap`, length `*pk_len`), optional sk (cap `sk_cap`, length `*sk_len`),
// optional address string, and optional 32-byte key hash. On ANY error, all provided
// caller buffers and output lengths are wiped/cleared.
int pq_derive_keypair(const char *path, pq_alg_t *alg_out,
                      uint8_t *pk, size_t pk_cap, size_t *pk_len,
                      uint8_t *sk, size_t sk_cap, size_t *sk_len,
                      char *addr, size_t addr_cap,
                      uint8_t key_hash[32], const char **why);

// Unified sign/verify for either algorithm (pure FIPS 204/205 mode, hedged with hw_rng_fill if rnd == NULL).
int pq_sign(pq_alg_t alg, uint8_t *sig, size_t *sig_len, const uint8_t *msg, size_t msg_len,
            const uint8_t *ctx, size_t ctx_len, const uint8_t *sk, const uint8_t *rnd);
bool pq_verify(pq_alg_t alg, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len,
               const uint8_t *ctx, size_t ctx_len, const uint8_t *pk, size_t pk_len);

// Fault-hardened post-sign self-verifier: runs pq_verify() twice independently against
// complementary Hamming-distant 32-bit sentinels to stop Bellcore fault attacks.
#define PQ_CHECK_OK  0x5A3CC3A5u
#define PQ_CHECK_BAD 0xA5C33C5Au
uint32_t pq_verify_checked(pq_alg_t alg, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len,
                           const uint8_t *ctx, size_t ctx_len, const uint8_t *pk, size_t pk_len);

// Clear-signing structured PQ intents (never blind-signs raw hashes):
//   PQ_INTENT_MESSAGE:    printable UTF-8/ASCII message or sign-in statement
//   PQ_INTENT_VAULT_TX:   PQ smart-account / vault transfer (chain, to, asset, amount, nonce)
//   PQ_INTENT_FW_RELEASE: firmware release authorization (version, commit, payload hash)
typedef enum {
    PQ_INTENT_MESSAGE = 1,
    PQ_INTENT_VAULT_TX = 2,
    PQ_INTENT_FW_RELEASE = 3,
} pq_intent_kind_t;

typedef struct {
    pq_alg_t alg;
    pq_intent_kind_t kind;
    const char *path;
    const char *signer_addr; // required: derived ibpq1... address of `path` (shown as From)
    const char *chain;       // VAULT_TX: e.g. "Ethereum", "Base", "HyperEVM", "Solana"
    const char *vault;       // VAULT_TX: verifying vault/contract address (replay domain)
    const char *to;          // VAULT_TX: recipient address (0x..., ibpq1..., or base58)
    const char *asset;       // VAULT_TX: e.g. "ETH", "USDC", "SOL"
    const char *amount;      // VAULT_TX: decimal string e.g. "1.5"
    uint64_t nonce;          // VAULT_TX: replay-protection nonce
    const uint8_t *msg;      // MESSAGE: 1..111 printable ASCII bytes; FW_RELEASE: 68-byte canonical IBFW v2 header prefix
    size_t msg_len;
} pq_request_t;

#define PQ_FW_HEADER_PREFIX_LEN 68  // magic(4)|fmt(1)|mask(1)|res(2)|ver(4)|size(4)|payload_hash(32)|build_id(20)
#define PQ_MSG_MAX_LEN 111          // matches intent_field_t.value[112] so zero bytes are ever truncated

// Validates a PQ request, formats its canonical signing payload (out_payload, out_len)
// and domain context (out_ctx, out_ctx_len), and fills `intent` for the screen.
// Returns 0 on success, -1 with *why set if refused.
int pq_build_intent(const pq_request_t *req, intent_t *intent,
                    uint8_t *out_payload, size_t payload_cap, size_t *out_payload_len,
                    const char **out_ctx, const char **why);
