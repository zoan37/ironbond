#include "buttons.h"

#include "hw/gpio.h"
#include "hw/time.h"

#define DEBOUNCE_MS 25

static const hw_pin_t pins[BTN__COUNT] = {HW_PIN_BTN_LEFT, HW_PIN_BTN_RIGHT, HW_PIN_BTN_REJECT,
                                          HW_PIN_BTN_APPROVE};
static uint8_t stable, last_raw;
static uint32_t last_change;

uint8_t buttons_poll(void)
{
    uint8_t raw = 0;
    for (int i = 0; i < BTN__COUNT; i++)
        if (!hw_gpio_read(pins[i]))  // active-low
            raw |= BTN_MASK(i);

    uint32_t now = hw_millis();
    if (raw != last_raw) {
        last_raw = raw;
        last_change = now;
        return 0;
    }
    if (raw == stable || now - last_change < DEBOUNCE_MS)
        return 0;
    uint8_t pressed = raw & ~stable;
    stable = raw;
    return pressed;
}

uint8_t buttons_held(void)
{
    return stable;
}
