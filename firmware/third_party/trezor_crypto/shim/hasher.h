// Ours, not vendored: the one piece of trezor-crypto's hasher.h that libtropic's
// trezor-crypto backend uses (SHA-256), so hasher.c and the dozen hash functions
// it pulls in stay out of the build. Only libtropic's backend sees this header.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "memzero.h"
#include "sha2.h"

typedef enum { HASHER_SHA2 = 0 } HasherType;

typedef struct {
    HasherType type;
    SHA256_CTX ctx;
} Hasher;

static inline void hasher_InitParam(Hasher *h, HasherType type, const void *param, uint32_t param_size)
{
    (void)param, (void)param_size;
    h->type = type;
    sha256_Init(&h->ctx);
}

static inline void hasher_Update(Hasher *h, const uint8_t *data, size_t len)
{
    sha256_Update(&h->ctx, data, len);
}

static inline void hasher_Final(Hasher *h, uint8_t hash[32])
{
    sha256_Final(&h->ctx, hash);
    memzero(h, sizeof(*h));
}
