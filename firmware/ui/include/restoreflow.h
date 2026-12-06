// Restore a seed by entering its words on the device (never on the computer).
// The wheel offers only letters that can still form a BIP39 word and
// auto-completes once the word is unique, so an invalid word can't be typed.
#pragma once

#include <stdint.h>

#include "hw/display.h"

typedef enum { RESTORE_ACTIVE, RESTORE_DONE, RESTORE_CANCELLED } restore_result_t;

void restore_start(hw_display_t *d);
restore_result_t restore_tick(uint8_t pressed, uint8_t held);
void restore_clear_ram(void);
