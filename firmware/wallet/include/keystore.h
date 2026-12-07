// Seed at rest: encrypted under a key that needs the PIN, all three secure
// elements and this device. Design and rationale: docs/key-storage.md.
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define KS_PIN_MIN 6
#define KS_PIN_MAX 16
#define KS_ATTEMPTS 10

typedef struct {
    uint8_t entropy[32];
    uint8_t entropy_len;  // 16..32 (BIP39 12..24 words)
    char passphrase[65];  // "" unless the user chose to remember it on this device
} ks_secret_t;

typedef enum {
    KS_OK = 0,
    KS_WRONG_PIN,    // *attempts_left says how many remain
    KS_WIPED,        // out of attempts: secrets destroyed, restore from the 24 words
    KS_WIPE_FAILED,  // out of attempts: lockout triggered, but one or more SE/flash erases failed
    KS_NO_SEED,      // nothing stored
    KS_ERROR,
    KS_BOUND,          // setup: the secure elements were set up with other recovery words
    KS_INTERRUPTED,    // setup was cut mid-way: chips may not match blob; restore words + set PIN
    KS_PARTIAL_RESET,  // authenticated reset erased the sealed blob, but one or more SE wipes failed
} ks_rc_t;

bool keystore_exists(void);
bool keystore_storage_error(void);
bool keystore_setup_interrupted(void);
bool keystore_refill_failed(void);
const char *keystore_last_error(void);
// PIN: KS_PIN_MIN..KS_PIN_MAX digits. Provisions all three SEs and writes the blob.
// After a forgotten PIN (wipe), restoring the same words sets the chips up again;
// other words get KS_BOUND (the chips keep the reset key of the words they had).
ks_rc_t keystore_setup(const char *pin, const ks_secret_t *s);
ks_rc_t keystore_unlock(const char *pin, ks_secret_t *out, int *attempts_left);
// Minimum across the secure elements, or -1 if any SE could not be queried.
int keystore_attempts_left(void);
// Re-encrypt with a new payload (e.g. remember or forget the passphrase); needs the PIN.
ks_rc_t keystore_update(const char *pin, const ks_secret_t *s, int *attempts_left);
// Destroys the sealed blob and all SE secrets. Returns 0 if every SE wiped cleanly, -1 if any SE wipe failed.
int keystore_erase(void);
// Authenticated device wipe: verifies current PIN (dual Hamming-distant latch),
// erases sealed blob flash-first, and wipes all 3 SE secrets while keeping hardware
// SE reset-key binding and pairing keys intact (SWD mass-erase safe).
ks_rc_t keystore_factory_reset(const char *pin, int *attempts_left);
bool keystore_pin_valid(const char *pin);
