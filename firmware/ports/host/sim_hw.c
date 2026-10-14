// Fake hardware for the simulator: a framebuffer display, buttons driven by
// the front end, no secure elements, and a pseudo-random "TRNG".
#include <stdlib.h>

#include "buttons.h"
#include "hw/hw.h"
#include "sim.h"

uint16_t sim_w = 240, sim_h = 320;
hw_color_t *sim_fb;
uint8_t sim_buttons;
uint32_t sim_rng_state = 0x12345678;

static void fb_fill(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, hw_color_t c)
{
    for (uint16_t j = y; j < y + h && j < d->height; j++)
        for (uint16_t i = x; i < x + w && i < d->width; i++)
            sim_fb[j * d->width + i] = c;
}

static void fb_blit(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, const hw_color_t *px)
{
    for (uint16_t j = 0; j < h && y + j < d->height; j++)
        for (uint16_t i = 0; i < w && x + i < d->width; i++)
            sim_fb[(y + j) * d->width + x + i] = px[j * w + i];
}

static hw_display_t disp = {.fill_rect = fb_fill, .blit = fb_blit};

hw_display_t *hw_display(void) { return &disp; }
const char *hw_port_name(void) { return "host (sim)"; }

int hw_init(void)
{
    disp.width = sim_w, disp.height = sim_h;
    sim_fb = calloc((size_t)sim_w * sim_h, sizeof(*sim_fb));
    return sim_fb ? 0 : -1;
}

bool hw_gpio_read(hw_pin_t pin)
{
    if (pin >= HW_PIN_BTN_LEFT && pin <= HW_PIN_BTN_APPROVE)
        return !(sim_buttons & BTN_MASK(pin - HW_PIN_BTN_LEFT));  // active-low
    return true;
}

void hw_gpio_write(hw_pin_t pin, bool level) {}
int hw_spi_xfer(hw_spi_t bus, const uint8_t *tx, uint8_t *rx, size_t len) { return -1; }
int hw_i2c_write(hw_i2c_t bus, uint8_t addr, const uint8_t *buf, size_t len) { return -1; }
int hw_i2c_read(hw_i2c_t bus, uint8_t addr, uint8_t *buf, size_t len) { return -1; }
bool hw_i2c_probe(hw_i2c_t bus, uint8_t addr) { return false; }

// NOT random. Simulator only; it must never generate a seed anyone uses.
void hw_rng_fill(void *buf, size_t len)
{
    uint32_t x = sim_rng_state;
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13, x ^= x >> 17, x ^= x << 5;
        ((uint8_t *)buf)[i] = x;
    }
    sim_rng_state = x;
}

bool hw_rng_is_hardware(void) { return false; }

void hw_delay_ms(uint32_t ms) { sim_sleep(ms); }
uint32_t hw_millis(void) { return sim_now(); }
int hw_transport_write(const uint8_t *buf, size_t len) { return (int)len; }
int hw_transport_read(uint8_t *buf, size_t max, uint32_t timeout_ms) { return 0; }
