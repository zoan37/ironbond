// PIN entry on a digit wheel. The wheel starts at a random digit every time,
// so someone counting your button presses learns nothing; digits are masked.
#pragma once

#include <stdint.h>

#include "hw/display.h"

typedef enum { PINFLOW_ACTIVE, PINFLOW_DONE, PINFLOW_CANCELLED } pinflow_result_t;

// title: "UNLOCK", "NEW PIN", ...; note: one line under it (e.g. attempts left).
// cancellable: whether X on an empty entry cancels.
void pinflow_start(hw_display_t *d, const char *title, const char *note, int cancellable);
pinflow_result_t pinflow_tick(uint8_t pressed, uint8_t held);
// The entered PIN (valid after PINFLOW_DONE until pinflow_wipe()).
const char *pinflow_pin(void);
void pinflow_wipe(void);
