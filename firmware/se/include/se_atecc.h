// ATECC608 driver: one of the three secrets behind the PIN (docs/key-storage.md),
// in the multi-SE hardware wallet style, but never bricked by a forgotten PIN. Slot map
// (DRAFT: the config bytes that enforce it are permanent once locked, so
// docs/secure-elements.md lists what to verify on a spare chip first):
//   slot 1  pairing key, shared with this MCU (MCU copy in storage "atecc_pair").
//           Keys encrypted reads, and writes that can only destroy (the secret).
//   slot 3  PIN proof. Used only by CheckMac with a random nonce; LimitedUse, so it
//           stops working once counter 0 reaches the match value. Written with the
//           reset key (WriteKey = 5).
//   slot 4  the secret. Encrypted read (ReadKey = 1), and only after CheckMac on
//           slot 3 succeeded (ReqAuth, AuthKey = 3). Written with the pairing key.
//   slot 5  reset key, derived from the recovery words (se.h). Never readable;
//           written with its own current value, so only the words the chip was
//           set up with can set it up again. A fresh chip holds the bootstrap key
//           (atc_bootstrap_key: from the pairing key, written at bring-up with it),
//           not zeros: the first encrypted write must not be readable off the bus.
//   slot 6  counter-match value (multiple of 32), followed by our max attempts.
//           Written with the reset key: refilled after each unlock (the keystore
//           has the seed then), and raised again when re-provisioning after a lockout.
// attempts left = match - counter0. With the keystore's chained proofs, wrong PINs
// never reach this chip (only TROPIC01 can tell a PIN guess is right).
#pragma once

#include <stdint.h>

#include "se.h"

#define ATC_SLOT_PAIR 1
#define ATC_SLOT_PROOF 3
#define ATC_SLOT_SECRET 4
#define ATC_SLOT_RESET 5
#define ATC_SLOT_MATCH 6

// Store the 32-byte pairing key authenticated under the MCU's hardware device key.
int atc_store_pair(const uint8_t pair[32]);
// Non-destructive check that reset_key (or a fresh chip) may re-provision this chip.
se_rc_t atc_check_reset(const uint8_t reset_key[32]);
int atc_selftest_ro(char *out, size_t cap);
// Works on a fresh chip (slot 5 = bootstrap key) or one set up with the same
// reset_key, including after a lockout; otherwise SE_BOUND.
se_rc_t atc_provision(const uint8_t proof[32], uint8_t max_attempts, const uint8_t reset_key[32], uint8_t secret[32]);
// Spends an attempt; doesn't refill (that needs the reset key): call atc_refill.
se_rc_t atc_release(const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left);
se_rc_t atc_refill(const uint8_t reset_key[32]);
se_rc_t atc_attempts_left(uint8_t *left);
se_rc_t atc_wipe(void);
// What bring-up writes to slot 5 (with the pairing key, before the data zone is locked).
void atc_bootstrap_key(const uint8_t pair[32], uint8_t out[32]);
