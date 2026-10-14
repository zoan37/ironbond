// SPI TFT driver for ILI9341 and ST7789 panels (240x320 and smaller).
// Portable: talks to the panel only through hw/spi.h and hw/gpio.h.
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "hw/display.h"

typedef enum {
    LCD_ILI9341,  // 2.8" 240x320 dev display
    LCD_ST7789,   // 2.0" 240x320 IPS (final-display candidate), also 1.3"/1.54" 240x240
} lcd_controller_t;

typedef struct {
    lcd_controller_t controller;
    uint16_t width, height;    // panel size in portrait orientation
    uint8_t rotation;          // 0..3, quarter turns clockwise
    bool bgr;                  // flip if red and blue come out swapped
    bool invert;               // flip if colors come out inverted (most ST7789 IPS need it on)
    uint16_t x_offset, y_offset;  // RAM offset, e.g. 240x240 ST7789 at rotation 2 needs y_offset 80
} lcd_config_t;

// Reset and initialize the panel, turn the backlight on, clear to black.
hw_display_t *lcd_init(const lcd_config_t *cfg);
