// ATECC608 driver: one of the three secrets behind the PIN (docs/key-storage.md),
// in the multi-SE hardware wallet style. Slot map (DRAFT: the config bytes that enforce
// it are permanent once locked, so docs/secure-elements.md lists what to verify
// on a spare chip first):
//   slot 1  pairing key, shared with this MCU (MCU copy in storage "atecc_pair").
//           Keys encrypted reads/writes, so the bus never carries a secret in clear.
//   slot 3  PIN proof. Used only by CheckMac with a random nonce; LimitedUse, so it
//           stops working once counter 0 reaches the match value. Written only
//           with the old proof (WriteKey = 3).
//   slot 4  the secret. Encrypted read (ReadKey = 1), and only after CheckMac on
//           slot 3 succeeded (ReqAuth, AuthKey = 3).
//   slot 6  counter-match value (multiple of 32), followed by our max attempts.
//           Encrypted write with the pairing key after PIN authorization.
// attempts left = match - counter0. When they run out, slot 3 is unusable for
// good: the chip can't be re-provisioned (as on a commercial hardware wallet).
#pragma once

#include <stdint.h>

#include "se.h"

#define ATC_SLOT_PAIR 1
#define ATC_SLOT_PROOF 3
#define ATC_SLOT_SECRET 4
#define ATC_SLOT_MATCH 6

// old_proof: the current proof, or NULL for a freshly locked chip (slot 3 = zeros).
se_rc_t atc_provision(const uint8_t *old_proof, const uint8_t proof[32], uint8_t max_attempts, uint8_t secret[32]);
se_rc_t atc_release(const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left);
se_rc_t atc_attempts_left(uint8_t *left);
se_rc_t atc_wipe(void);
