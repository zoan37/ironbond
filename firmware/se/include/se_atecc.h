// ATECC608 driver: one of the three secrets behind the PIN (docs/key-storage.md),
// using CheckMac + monotonic counter, never bricked by a forgotten PIN.
// Exact 128-byte config zone layout: docs/atecc608-config.md.
//   slot 1  pairing write key (MCU copy in storage "atecc_pair"). Keys encrypted
//           writes to slot 4 (provision and wipe). No ReqAuth so wipe works even
//           when locked out. Writable with reset key (slot 5) for MCU re-pairing.
//   slot 2  pairing read key = atc_read_key(pair). Keys encrypted reads of slot 4.
//           KeyConfig.ReqAuth = 1, AuthKey = 3: GenDig(slot 2) succeeds ONLY after
//           CheckMac on slot 3 passed. Writable with reset key (slot 5).
//   slot 3  PIN proof. Used by CheckMac with a random nonce; LimitedUse = 1, so it
//           stops working once counter 0 reaches the match value in slot 6.
//           Written with the reset key (WriteKey = 5).
//   slot 4  the secret. Encrypted read (ReadKey = 2, gated by slot 2 ReqAuth);
//           encrypted write (WriteKey = 1, pairing key).
//   slot 5  reset key, derived from the recovery words (se.h). Never readable;
//           written with its own current value (WriteKey = 5), so only the words
//           the chip was set up with can set it up or re-pair it again. A fresh
//           chip holds atc_bootstrap_key(pair), never zeros.
//   slot 6  counter-match value (multiple of 32), followed by our max attempts.
//           Cleartext readable; written with the reset key (WriteKey = 5).
// attempts left = match - counter0.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "se.h"

#define ATC_SLOT_PAIR 1
#define ATC_SLOT_READ 2
#define ATC_SLOT_PROOF 3
#define ATC_SLOT_SECRET 4
#define ATC_SLOT_RESET 5
#define ATC_SLOT_MATCH 6

// Store the 32-byte pairing key authenticated under the MCU's hardware device key.
int atc_store_pair(const uint8_t pair[32]);
// Derive the slot 2 read key from the pairing key.
void atc_read_key(const uint8_t pair[32], uint8_t out[32]);
// What bring-up writes to slot 5 (before the data zone is locked).
void atc_bootstrap_key(const uint8_t pair[32], uint8_t out[32]);
// Re-pair slots 1 and 2 to a fresh MCU pairing key using the current slot 5 reset key.
se_rc_t atc_repair(const uint8_t reset_key[32], const uint8_t new_pair[32]);
// Non-destructive check that reset_key (or a fresh chip) may re-provision this chip.
se_rc_t atc_check_reset(const uint8_t reset_key[32]);
int atc_selftest_ro(char *out, size_t cap);
se_rc_t atc_random(uint8_t *out, size_t len);
// Works on a fresh chip (slot 5 = bootstrap key) or one set up with the same
// reset_key, including after a lockout; otherwise SE_BOUND.
se_rc_t atc_provision(const uint8_t proof[32], uint8_t max_attempts, const uint8_t reset_key[32], uint8_t secret[32]);
// Spends an attempt; doesn't refill (that needs the reset key): call atc_refill.
se_rc_t atc_release(const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left);
se_rc_t atc_refill(const uint8_t reset_key[32]);
se_rc_t atc_attempts_left(uint8_t *left);
se_rc_t atc_wipe(void);
// Atomically rebind Slot 5 directly from old_reset_key to new_reset_key
// (never rests in an unbound flash-only state, so SWD mass erase never bricks the chip).
se_rc_t atc_rebind(const uint8_t old_reset_key[32], const uint8_t new_reset_key[32]);
// Read-only tri-state check: returns SE_BIND_FRESH only when Data Zone is verified
// unlocked (0x55), SE_BIND_BOUND when locked (0x00), or SE_BIND_UNKNOWN on bus/state error.
se_bind_state_t atc_bind_state(void);
