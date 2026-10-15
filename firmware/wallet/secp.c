#include "secp.h"

#include <stddef.h>
#include <string.h>

#include "hw/rng.h"
#include "secp256k1_recovery.h"
#include "hw/zeroize.h"

static secp256k1_context *ctx;

const secp256k1_context *secp_ctx(void)
{
    if (!ctx) {
        uint8_t seed[32];
        ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        hw_rng_fill(seed, sizeof(seed));
        if (!secp256k1_context_randomize(ctx, seed)) {
            secp256k1_context_destroy(ctx);
            ctx = NULL;
        }
        hw_zeroize(seed, sizeof(seed));
    }
    return ctx;
}

int secp_sign_recoverable(const uint8_t digest[32], const uint8_t priv[32], uint8_t r[32], uint8_t s[32], int *recid)
{
    const secp256k1_context *c = secp_ctx();
    secp256k1_ecdsa_recoverable_signature sig;
    uint8_t rs[64];
    if (!c || !secp256k1_ecdsa_sign_recoverable(c, &sig, digest, priv, NULL, NULL))
        return -1;
    secp256k1_ecdsa_recoverable_signature_serialize_compact(c, rs, recid, &sig);
    memcpy(r, rs, 32);
    memcpy(s, rs + 32, 32);
    hw_zeroize(rs, sizeof(rs));
    hw_zeroize(&sig, sizeof(sig));
    return 0;
}
