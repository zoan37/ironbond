// Local policy that only the device can apply, because only the device knows
// what this wallet has done before:
//   - recipients: first-time sends get a warning; an address that *looks like* a
//     known one (same first and last characters) but isn't gets DANGER: that's
//     address poisoning;
//   - Hyperliquid agents: an agent approved before can't be approved again
//     (re-approving a pruned agent can make old signed actions replayable).
// Lists are per wallet (fingerprint) and MAC'd with a key from the seed, so
// someone with the flash can't plant a "known" address.
#pragma once

#include <stdint.h>

#include "intent.h"

typedef enum { RECIPIENT_NEW, RECIPIENT_KNOWN, RECIPIENT_LOOKALIKE, RECIPIENT_ERROR } recipient_t;

// Add warnings/risk to an intent, or refuse it (-1, *why set).
int policy_apply(intent_t *in, const char **why);
// After the user approved and before releasing the signature: remember recipient/agent.
// Returns 0 on success, -1 if durable persistence failed (fail closed for agent denylist).
int policy_record(const intent_t *in);

// Lower level (also used by tests).
recipient_t policy_recipient(const uint8_t addr[20], int *uses, uint8_t similar[20]);
// Wipe any in-RAM session policy books (called on wallet_clear / lock).
void policy_clear_ram(void);
// Erase the current non-passphrase wallet's persisted policy books from flash
// and wipe RAM policy state (called during authenticated factory reset; strictly
// zero flash operations when wallet_has_passphrase() is active).
void policy_erase_wallet(void);
