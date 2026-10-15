// The three secure elements as the keystore sees them: each holds a 32-byte
// secret and releases it only for the right PIN proof, with its own retry
// counter. Implemented today by a software model (soft_se.c, stored via
// hw_storage); each real chip driver (TROPIC01, OPTIGA Trust M, ATECC608)
// replaces its model behind this same interface.
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define SE_COUNT 3

typedef enum {
    SE_OK = 0,
    SE_WRONG_PIN = -1,  // attempt spent
    SE_LOCKED = -2,     // no attempts left: the secret is gone
    SE_ERROR = -3,
} se_rc_t;

const char *se_name(int idx);
bool se_is_simulated(int idx);
// Generate and store a fresh secret, guarded by proof, with max_attempts tries.
se_rc_t se_provision(int idx, const uint8_t proof[32], uint8_t max_attempts, uint8_t secret[32]);
// The counter is spent before checking (a power cut can't buy a free guess),
// and restored on success.
se_rc_t se_release(int idx, const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left);
se_rc_t se_attempts_left(int idx, uint8_t *left);
void se_wipe(int idx);
