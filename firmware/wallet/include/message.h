// personal_sign (EIP-191) messages: Sign-In-With-Ethereum (EIP-4361) decoded
// field by field, or plain text shown in full. Refused: anything the screen
// can't show exactly (non-ASCII, control characters, too long), raw hashes,
// and SIWE messages for another account or with Resources (capability grants).
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "intent.h"

#define MSG_MAX_LEN 1000

// keccak256("\x19Ethereum Signed Message:\n" || decimal len || msg)
void msg_digest(const uint8_t *msg, size_t len, uint8_t digest[32]);

// signer: this account's 0x address (any case). -1 + *why when refused.
int msg_intent(const uint8_t *msg, size_t len, const char *signer, intent_t *out, const char **why);
