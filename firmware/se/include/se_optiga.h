// OPTIGA Trust M driver: one of the three secrets behind the PIN (docs/key-storage.md).
//
// PIN gating uses the chip's HMAC-verify authorization (Infineon's
// "hmac_verify_with_authorization_reference" use case, as Trezor Safe 3/5 do):
//   F1D0  AUTOREF object holding the PIN proof. Execute: Luc(E120) AND Conf(E140),
//         so every try needs the paired MCU and is limited by the counter.
//   E120  monotonic counter: value = attempts used, threshold = max attempts. Refilled by
//         the right PIN; reset by the reset key (recovery words) after a lockout.
//   F1D2  AUTOREF object holding the reset key (se.h): only its holder can rewrite the
//         PIN proof, reset the counter, or change the key itself (zeros when fresh).
//   F1D1  the secret. Read: Auto(F1D0) AND Conf(E140): only after a correct proof,
//         only over the encrypted connection.
//   E140  platform binding secret shared with this MCU (keys the shielded connection).
// The attempt is counted before the proof is checked, so cutting power mid-check
// doesn't buy a free guess.
//
// Compile-only until the chip arrives (no simulator exists): every VERIFY note in
// se_optiga.c and docs/secure-elements.md must be checked on a spare board first.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "se.h"

#define OPT_OID_PROOF 0xF1D0
#define OPT_OID_SECRET 0xF1D1
#define OPT_OID_COUNTER 0xE120
#define OPT_OID_BINDING 0xE140
#define OPT_OID_RESET 0xF1D2

// One-time pairing: a fresh 64-byte binding secret, written to the chip and to MCU
// storage. Do this in a trusted setting (the first write is unencrypted).
se_rc_t opt_pair(void);
// Non-destructive check that reset_key (or a fresh chip) may re-provision this chip.
se_rc_t opt_check_reset(const uint8_t reset_key[32]);
int opt_selftest_ro(char *out, size_t cap);
// Works on a fresh chip or one set up with the same reset_key (also after a
// lockout); otherwise SE_BOUND.
se_rc_t opt_provision(const uint8_t proof[32], uint8_t max_attempts, const uint8_t reset_key[32], uint8_t secret[32]);
se_rc_t opt_refill(const uint8_t reset_key[32]);
se_rc_t opt_release(const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left);
se_rc_t opt_attempts_left(uint8_t *left);
se_rc_t opt_wipe(void);
// Returns the expected final access-condition metadata blob for an OID (for tests).
bool opt_policy_metadata(uint16_t oid, const uint8_t **out, size_t *len);
