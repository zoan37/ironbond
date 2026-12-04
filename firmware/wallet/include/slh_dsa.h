// NIST FIPS 205 SLH-DSA-SHA2-128s (stateless hash-based signatures).
//
// Zero lattice assumptions: security rests strictly on SHA-256.
// Zero dynamic allocation; small fixed stack footprint (~2 KB).
//
// Parameter set SLH-DSA-SHA2-128s (FIPS 205 Table 2):
//   n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4, m = 30
//   PK = 32 bytes, SK = 64 bytes, SIG = 7856 bytes
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SLH128S_N 16
#define SLH128S_PK_BYTES 32
#define SLH128S_SK_BYTES 64
#define SLH128S_SIG_BYTES 7856
#define SLH128S_SEED_BYTES 48  // SK.seed (16) || SK.prf (16) || PK.seed (16)

// FIPS 205 Algorithm 18: slh_keygen_internal(SK.seed, SK.prf, PK.seed) -> (PK, SK).
void slh128s_keygen_internal(uint8_t pk[SLH128S_PK_BYTES], uint8_t sk[SLH128S_SK_BYTES],
                             const uint8_t sk_seed[SLH128S_N], const uint8_t sk_prf[SLH128S_N],
                             const uint8_t pk_seed[SLH128S_N]);

// FIPS 205 Algorithm 19: slh_sign_internal(M, SK, addrnd).
// If addrnd is NULL, deterministic mode uses PK.seed (opt_rand = PK.seed).
void slh128s_sign_internal(uint8_t sig[SLH128S_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                           const uint8_t sk[SLH128S_SK_BYTES], const uint8_t addrnd[SLH128S_N]);

// FIPS 205 Algorithm 20: slh_verify_internal(M, SIG, PK). Returns true iff valid.
bool slh128s_verify_internal(const uint8_t sig[SLH128S_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                             const uint8_t pk[SLH128S_PK_BYTES]);

// Pure-mode FIPS 205 Algorithms 22 & 24 with domain separation M' = 0x00 || len(ctx) || ctx || M.
// Returns 0 on success, -1 if ctx_len > 255.
int slh128s_sign(uint8_t sig[SLH128S_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                 const uint8_t *ctx, size_t ctx_len, const uint8_t sk[SLH128S_SK_BYTES],
                 const uint8_t addrnd[SLH128S_N]);

bool slh128s_verify(const uint8_t sig[SLH128S_SIG_BYTES], const uint8_t *msg, size_t msg_len,
                    const uint8_t *ctx, size_t ctx_len, const uint8_t pk[SLH128S_PK_BYTES]);
