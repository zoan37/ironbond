#pragma once

#include "secp256k1.h"

// Shared signing context, created on first use and blinded with hardware
// randomness (side-channel protection; signatures stay RFC 6979 deterministic).
const secp256k1_context *secp_ctx(void);
