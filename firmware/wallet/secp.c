#include "secp.h"

#include <stddef.h>

#include "hw/rng.h"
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
