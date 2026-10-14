// Shared by the simulator front ends (sim_headless.c, sim_window.c).
#pragma once

#include <stdint.h>

#include "hw/display.h"

extern uint16_t sim_w, sim_h;
extern hw_color_t *sim_fb;      // sim_w * sim_h, RGB565
extern uint8_t sim_buttons;     // BTN_MASK bits of buttons currently held
extern uint32_t sim_rng_state;  // xorshift seed; fixed in headless mode

// Provided by the front end.
uint32_t sim_now(void);
void sim_sleep(uint32_t ms);
