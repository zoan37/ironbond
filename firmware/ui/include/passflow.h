// BIP39 passphrase entry on the device (never on the computer). A character
// wheel: < > spin (hold to spin fast), OK adds the character, X deletes, the
// DONE slot finishes. Afterwards the wallet fingerprint and first address are
// shown so the user can recognise the wallet (a typo opens a different, empty one).
#pragma once

#include <stdint.h>

#include "hw/display.h"

typedef enum { PASSFLOW_ACTIVE, PASSFLOW_DONE, PASSFLOW_CANCELLED } passflow_result_t;

void passflow_start(hw_display_t *d);
passflow_result_t passflow_tick(uint8_t pressed, uint8_t held);
void passflow_clear_ram(void);
