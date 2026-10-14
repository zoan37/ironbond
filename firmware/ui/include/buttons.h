#pragma once

#include <stdint.h>

typedef enum { BTN_LEFT, BTN_RIGHT, BTN_REJECT, BTN_APPROVE, BTN__COUNT } button_t;

#define BTN_MASK(b) (1u << (b))

// Call every few ms. Returns a mask of buttons that were pressed since the last
// call (debounced, press edge only).
uint8_t buttons_poll(void);

// Mask of buttons currently held (debounced).
uint8_t buttons_held(void);
