// Usage: sim OUT_DIR [W H] [KEYS]
// KEYS is a string of l r x o (left, right, reject, approve). A screenshot
// (PPM) is written before the first key and after each one: OUT_DIR/00.ppm ...
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "app.h"
#include "hw/hw.h"

static uint16_t W = 240, H = 320;
static hw_color_t *fb;
static uint32_t now_ms;
static int held_pin = -1;

static void fb_fill(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, hw_color_t c)
{
    for (uint16_t j = y; j < y + h && j < d->height; j++)
        for (uint16_t i = x; i < x + w && i < d->width; i++)
            fb[j * d->width + i] = c;
}

static void fb_blit(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, const hw_color_t *px)
{
    for (uint16_t j = 0; j < h && y + j < d->height; j++)
        for (uint16_t i = 0; i < w && x + i < d->width; i++)
            fb[(y + j) * d->width + x + i] = px[j * w + i];
}

static hw_display_t disp = {.fill_rect = fb_fill, .blit = fb_blit};

hw_display_t *hw_display(void) { return &disp; }
const char *hw_port_name(void) { return "host (sim)"; }
int hw_init(void)
{
    disp.width = W, disp.height = H;
    fb = calloc((size_t)W * H, sizeof(*fb));
    return 0;
}
void hw_gpio_write(hw_pin_t pin, bool level) {}
bool hw_gpio_read(hw_pin_t pin) { return (int)pin != held_pin; }
int hw_spi_xfer(hw_spi_t bus, const uint8_t *tx, uint8_t *rx, size_t len) { return -1; }
int hw_i2c_write(hw_i2c_t bus, uint8_t addr, const uint8_t *buf, size_t len) { return -1; }
int hw_i2c_read(hw_i2c_t bus, uint8_t addr, uint8_t *buf, size_t len) { return -1; }
bool hw_i2c_probe(hw_i2c_t bus, uint8_t addr) { return false; }
void hw_rng_fill(void *buf, size_t len)
{
    static uint32_t x = 0x12345678;  // fixed sequence: screenshots are reproducible
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13, x ^= x >> 17, x ^= x << 5;
        ((uint8_t *)buf)[i] = x;
    }
}
void hw_delay_ms(uint32_t ms) { now_ms += ms; }
uint32_t hw_millis(void) { return now_ms; }
int hw_transport_write(const uint8_t *buf, size_t len) { return (int)fwrite(buf, 1, len, stdout); }
int hw_transport_read(uint8_t *buf, size_t max, uint32_t timeout_ms) { return 0; }

static void shot(const char *dir, int n)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/%02d.ppm", dir, n);
    FILE *f = fopen(path, "wb");
    if (!f) {
        perror(path);
        exit(1);
    }
    fprintf(f, "P6\n%u %u\n255\n", W, H);
    for (size_t i = 0; i < (size_t)W * H; i++) {
        hw_color_t c = fb[i];
        uint8_t rgb[3] = {(c >> 8) & 0xF8, (c >> 3) & 0xFC, (c << 3) & 0xF8};
        fwrite(rgb, 1, 3, f);
    }
    fclose(f);
}

static void ticks(int n)
{
    while (n--) {
        app_tick();
        now_ms += 5;
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s OUT_DIR [W H] [KEYS]\n", argv[0]);
        return 2;
    }
    const char *keys = "";
    if (argc >= 4)
        W = atoi(argv[2]), H = atoi(argv[3]);
    if (argc == 3 || argc == 5)
        keys = argv[argc - 1];

    hw_init();
    app_init();
    ticks(10);
    shot(argv[1], 0);
    for (int k = 0; keys[k]; k++) {
        const char *p = strchr("lrxo", keys[k]);
        if (!p)
            continue;
        held_pin = HW_PIN_BTN_LEFT + (int)(p - "lrxo");
        ticks(10);
        held_pin = -1;
        ticks(10);
        shot(argv[1], k + 1);
    }
    return 0;
}
