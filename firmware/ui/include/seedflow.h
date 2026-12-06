// New-seed flow: dice -> device randomness shown as words -> the 24 seed words
// -> backup check (all 24 words, shuffled multiple choice) -> seed active (RAM only).
// See wallet/include/entropy.h and tools/verify_seed.py for the verification design.
#pragma once

#include <stdint.h>

#include "hw/display.h"

typedef enum { SEEDFLOW_ACTIVE, SEEDFLOW_DONE, SEEDFLOW_ABORTED } seedflow_result_t;

void seedflow_start(hw_display_t *d);
seedflow_result_t seedflow_tick(uint8_t pressed);
void seedflow_clear_ram(void);
