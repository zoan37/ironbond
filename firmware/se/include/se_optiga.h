// OPTIGA Trust M driver (V1 & V3 compatible): one of the three secrets behind the PIN.
//
// PIN gating uses a hardware-counted ECDH-OPRF + ECDSA Protected Update:
//   E0F1  unexportable NIST P-256 private key d. Execute: Luc(E120) AND Conf(E140),
//         Change: Conf(E140) (regenerating d can only destroy the secret, never reveal).
//         On unlock, the MCU maps the PIN proof onto a curve point Q(PIN) and asks
//         the chip for ECDH(d, Q(PIN)) over the encrypted I2C bus. Every guess burns
//         one count on E120 in silicon before the result leaves the chip.
//   E120  hardware monotonic counter: value = attempts used, threshold = max attempts.
//         Change: Int(E0E8) AND Conf(E140): refilled only by an ECDSA P-256 Protected
//         Update manifest signed with reset_key (decrypted after a right PIN or 24-word
//         recovery).
//   E0E8  Trust Anchor X.509 certificate holding the P-256 public key for reset_key.
//         Change: Int(E0E8) AND Conf(E140): binds the chip to the owner's recovery words.
//   F1D0  32-byte check tag SHA-256("ironbond/opt-v1-chk" || ECDH(d, Q(PIN))) so
//         opt_release distinguishes right vs wrong PIN before vault decryption.
//   E140  platform binding secret shared with this MCU (keys the shielded connection).
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "se.h"

#define OPT_OID_KEY 0xE0F1
#define OPT_OID_ANCHOR 0xE0E8
#define OPT_OID_CHECK 0xF1D0
#define OPT_OID_COUNTER 0xE120
#define OPT_OID_BINDING 0xE140

// One-time pairing: a fresh 64-byte binding secret, written to the chip and to MCU
// storage. Do this in a trusted setting (the first write is unencrypted).
se_rc_t opt_pair(void);
// Non-destructive check that reset_key (or a fresh chip) may re-provision this chip.
se_rc_t opt_check_reset(const uint8_t reset_key[32]);
int opt_selftest_ro(char *out, size_t cap);
se_rc_t opt_random(uint8_t *out, size_t len);
// Works on a fresh chip or one set up with the same reset_key (also after a
// lockout); otherwise SE_BOUND.
se_rc_t opt_provision(const uint8_t proof[32], uint8_t max_attempts, const uint8_t reset_key[32], uint8_t secret[32]);
se_rc_t opt_refill(const uint8_t reset_key[32]);
se_rc_t opt_release(const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left);
se_rc_t opt_attempts_left(uint8_t *left);
se_rc_t opt_wipe(void);
// Atomically rebind Trust Anchor 0xE0E8 from old_reset_key to new_reset_key
// when 0xE0E8 is in creation state; fails closed (SE_BOUND) if operational or mismatched.
se_rc_t opt_rebind(const uint8_t old_reset_key[32], const uint8_t new_reset_key[32]);
// Tri-state bind check for OPTIGA Trust Anchor 0xE0E8.
se_bind_state_t opt_bind_state(void);
// Returns the expected final access-condition metadata blob for an OID (for tests).
bool opt_policy_metadata(uint16_t oid, const uint8_t **out, size_t *len);
