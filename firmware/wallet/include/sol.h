// Solana: clear signing of transaction messages (legacy and v0).
//
// Policy (v1): one signer (this wallet, the fee payer); only System transfers
// from this wallet, plus Compute Budget limit/price so the fee is known. v0
// address-table lookups, durable nonces, SPL tokens and every other program
// are refused for now: the device can't show what they do.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "intent.h"

#define SOL_MAX_TRANSFERS 8

// msg: the serialized message (what gets signed). signer: our public key.
int sol_message_intent(const uint8_t *msg, size_t len, const uint8_t signer[32], intent_t *in, const char **why);

// "1.250000000 SOL" (exact, 9 decimals).
void sol_format_lamports(uint64_t lamports, char *out, size_t cap);
