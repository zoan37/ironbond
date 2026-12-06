// Solana: clear signing of transaction messages (legacy and v0).
//
// Policy: one signer (this wallet, the fee payer). Allowed instructions:
//   - System Transfer of SOL from this wallet;
//   - SPL Token TransferChecked of a known token (compiled-in list) from this
//     wallet's own associated token account. The recipient is shown as a wallet
//     address only when the device can prove the destination token account is
//     that wallet's: from a CreateAssociatedTokenAccount in the same transaction,
//     or from an owner hint the host supplies (re-derived, never trusted).
//     Otherwise the token account is shown with a warning;
//   - Associated Token Account creation (paid by this wallet);
//   - Compute Budget limit/price, so the fee is known.
// v0 address-table lookups, durable nonces and every other program are refused.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "intent.h"

#define SOL_MAX_TRANSFERS 8

// msg: the serialized message (what gets signed). signer: our public key.
// owners: optional recipient-wallet hints (n x 32 bytes) for token transfers.
int sol_message_intent(const uint8_t *msg, size_t len, const uint8_t signer[32], const uint8_t *owners, size_t n_owners,
                       intent_t *in, const char **why);

// Associated token account of (owner, mint) under token_program: a program-derived
// address. 0 on success.
int sol_ata(const uint8_t owner[32], const uint8_t token_program[32], const uint8_t mint[32], uint8_t out[32]);

// "1.250000000 SOL" (exact, 9 decimals).
void sol_format_lamports(uint64_t lamports, char *out, size_t cap);

// Fault-hardened Ed25519 post-sign self-verifier: calls ed25519_sign_open() twice
// independently against complementary Hamming-distant 32-bit sentinels.
#define SOL_CHECK_OK  0x5A9669A5u
#define SOL_CHECK_BAD 0xA569965Au
uint32_t sol_verify_checked(const uint8_t *msg, size_t len, const uint8_t pub[32], const uint8_t sig[64]);
