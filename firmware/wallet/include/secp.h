#pragma once

#include <stdint.h>

#include "secp256k1.h"

// Shared signing context, created on first use and blinded with hardware
// randomness (side-channel protection; signatures stay RFC 6979 deterministic).
const secp256k1_context *secp_ctx(void);

// ECDSA over a 32-byte digest with RFC 6979 nonces, low-S. recid is the
// recovery id (0/1): EIP-1559 y_parity, or v - 27 for EIP-712/personal_sign.
int secp_sign_recoverable(const uint8_t digest[32], const uint8_t priv[32], uint8_t r[32], uint8_t s[32], int *recid);
