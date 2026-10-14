#pragma once

#include <stdbool.h>

// Pins are logical: the port maps each one to a physical pin (or to nothing,
// in which case writes are ignored and reads return the idle level).
typedef enum {
    HW_PIN_LCD_CS,
    HW_PIN_LCD_DC,
    HW_PIN_LCD_RST,
    HW_PIN_LCD_BL,      // backlight on/off only; never PWM-dimmed (no flicker)
    HW_PIN_BTN_LEFT,    // buttons are active-low with pull-ups
    HW_PIN_BTN_RIGHT,
    HW_PIN_BTN_REJECT,
    HW_PIN_BTN_APPROVE,
    HW_PIN_SE1_CS,      // TROPIC01 chip select
    HW_PIN__COUNT,
} hw_pin_t;

void hw_gpio_write(hw_pin_t pin, bool level);
bool hw_gpio_read(hw_pin_t pin);
