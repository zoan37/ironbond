// The three secure elements as the keystore sees them: each holds a 32-byte
// secret and releases it only for the right PIN proof, with its own retry
// counter. Implemented today by a software model (soft_se.c, stored via
// hw_storage); each real chip driver (TROPIC01, OPTIGA Trust M, ATECC608)
// replaces its model behind this same interface.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SE_COUNT 3

typedef enum {
    SE_OK = 0,
    SE_WRONG_PIN = -1,  // attempt spent
    SE_LOCKED = -2,     // no attempts left: the secret is gone
    SE_ERROR = -3,
    SE_BOUND = -4,      // set up with other recovery words: their reset key is needed
    SE_NOT_READY = -5,  // factory-unlocked chip not yet configured for hardware TRNG
} se_rc_t;

// Reset key: derived from the recovery words (keystore.c), stored only inside the
// chips that need one (OPTIGA, ATECC608), never in the MCU. Re-provisioning such a
// chip - a new PIN, or after a forgotten PIN wiped it - needs the key it was set up
// with, so the words restore everything but a thief without them can't reset any
// chip's attempt counter. A fresh chip accepts any key, and is then bound to it.

const char *se_name(int idx);
bool se_is_simulated(int idx);
typedef enum {
    SE_BIND_UNKNOWN = -1,  // bus/storage error: fail closed (do not treat as fresh)
    SE_BIND_FRESH = 0,     // verified unbound / factory-unlocked
    SE_BIND_BOUND = 1,     // bound to a seed's reset key
} se_bind_state_t;

// Read-only hardware presence probe (never writes, locks, or consumes retries).
bool se_probe(int idx);
// Tri-state bind check: returns SE_BIND_FRESH only when all reset-key-bound chips are
// verified unbound, SE_BIND_BOUND when any is bound, or SE_BIND_UNKNOWN on error.
// (Note: on a Data-locked ATECC608B, checking bootstrap status performs a self-write probe.)
se_bind_state_t se_bind_state(void);
// Read-only deep silicon self-test across all 3 SEs (sessions, UIDs, lock state, TRNGs; zero writes/locks).
int se_selftest_ro(char *out, size_t cap);
// Draw `len` raw bytes from chip idx's hardware TRNG (for multi-vendor seed entropy mixing).
// Returns SE_OK on success, SE_ERROR if simulated or on bus/chip failure.
se_rc_t se_random(int idx, uint8_t *out, size_t len);
// Non-destructive preflight: returns SE_OK if chip idx is fresh or already bound
// to reset_key, SE_BOUND if bound to different words, SE_ERROR on bus failure.
se_rc_t se_check_reset(int idx, const uint8_t reset_key[32]);
// Generate and store a fresh secret, guarded by proof, with max_attempts tries.
se_rc_t se_provision(int idx, const uint8_t proof[32], uint8_t max_attempts, const uint8_t reset_key[32],
                     uint8_t secret[32]);
// The counter is spent before checking (a power cut can't buy a free guess).
// TROPIC01 and OPTIGA refill it here on success; the ATECC608 can only with the
// reset key, so the keystore calls se_refill once it has the seed.
se_rc_t se_release(int idx, const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left);
se_rc_t se_refill(int idx, const uint8_t reset_key[32]);
se_rc_t se_attempts_left(int idx, uint8_t *left);
// Destroys the secret (no key needed: it can only destroy). The chip stays bound
// to its reset key. Returns SE_OK if destroyed, SE_ERROR if wipe could not complete.
se_rc_t se_wipe(int idx);
// Atomically rebinds a reset-key-bound chip directly from old_reset_key to
// new_reset_key (never leaves the chip resting in an unbound flash-only state).
// Preserves hardware pairing keys.
se_rc_t se_rebind(int idx, const uint8_t old_reset_key[32], const uint8_t new_reset_key[32]);
