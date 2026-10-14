#include "lcd.h"

#include <stddef.h>

#include "hw/gpio.h"
#include "hw/spi.h"
#include "hw/time.h"

enum {
    CMD_SWRESET = 0x01,
    CMD_SLPOUT = 0x11,
    CMD_NORON = 0x13,
    CMD_INVOFF = 0x20,
    CMD_INVON = 0x21,
    CMD_DISPON = 0x29,
    CMD_CASET = 0x2A,
    CMD_RASET = 0x2B,
    CMD_RAMWR = 0x2C,
    CMD_MADCTL = 0x36,
    CMD_COLMOD = 0x3A,
};

enum { MADCTL_MY = 0x80, MADCTL_MX = 0x40, MADCTL_MV = 0x20, MADCTL_BGR = 0x08 };

typedef struct {
    lcd_config_t cfg;
    hw_display_t disp;
} lcd_t;

static lcd_t lcd;

// One buffer of panel-order (big-endian) pixels; fill and blit stream through it.
static uint8_t line_buf[2 * 240 * 8];

static void write_cmd(uint8_t cmd, const uint8_t *data, size_t len)
{
    hw_gpio_write(HW_PIN_LCD_CS, 0);
    hw_gpio_write(HW_PIN_LCD_DC, 0);
    hw_spi_xfer(HW_SPI_LCD, &cmd, NULL, 1);
    if (len) {
        hw_gpio_write(HW_PIN_LCD_DC, 1);
        hw_spi_xfer(HW_SPI_LCD, data, NULL, len);
    }
    hw_gpio_write(HW_PIN_LCD_CS, 1);
}

#define CMD(c, ...)                                                    \
    do {                                                               \
        static const uint8_t d_[] = {__VA_ARGS__};                     \
        write_cmd((c), d_, sizeof(d_));                                \
    } while (0)

static void set_window(uint16_t x, uint16_t y, uint16_t w, uint16_t h)
{
    uint16_t x0 = x + lcd.cfg.x_offset, x1 = x0 + w - 1;
    uint16_t y0 = y + lcd.cfg.y_offset, y1 = y0 + h - 1;
    uint8_t ca[] = {x0 >> 8, x0 & 0xFF, x1 >> 8, x1 & 0xFF};
    uint8_t ra[] = {y0 >> 8, y0 & 0xFF, y1 >> 8, y1 & 0xFF};
    write_cmd(CMD_CASET, ca, sizeof(ca));
    write_cmd(CMD_RASET, ra, sizeof(ra));
    write_cmd(CMD_RAMWR, NULL, 0);
}

// Pixel data follows RAMWR; stream it with CS low and DC high.
static void begin_pixels(void)
{
    hw_gpio_write(HW_PIN_LCD_CS, 0);
    hw_gpio_write(HW_PIN_LCD_DC, 1);
}

static void end_pixels(void)
{
    hw_gpio_write(HW_PIN_LCD_CS, 1);
}

static bool clip(hw_display_t *d, uint16_t x, uint16_t y, uint16_t *w, uint16_t *h)
{
    if (x >= d->width || y >= d->height || *w == 0 || *h == 0)
        return false;
    if (*w > d->width - x)
        *w = d->width - x;
    if (*h > d->height - y)
        *h = d->height - y;
    return true;
}

static void lcd_fill_rect(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, hw_color_t c)
{
    if (!clip(d, x, y, &w, &h))
        return;
    size_t total = (size_t)w * h, chunk = sizeof(line_buf) / 2;
    for (size_t i = 0; i < chunk && i < total; i++) {
        line_buf[2 * i] = c >> 8;
        line_buf[2 * i + 1] = c & 0xFF;
    }
    set_window(x, y, w, h);
    begin_pixels();
    while (total) {
        size_t n = total < chunk ? total : chunk;
        hw_spi_xfer(HW_SPI_LCD, line_buf, NULL, 2 * n);
        total -= n;
    }
    end_pixels();
}

static void lcd_blit(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, const hw_color_t *px)
{
    uint16_t cw = w, ch = h;
    if (!clip(d, x, y, &cw, &ch))
        return;
    set_window(x, y, cw, ch);
    begin_pixels();
    size_t n = 0;
    for (uint16_t row = 0; row < ch; row++) {
        const hw_color_t *src = px + (size_t)row * w;
        for (uint16_t col = 0; col < cw; col++) {
            line_buf[n++] = src[col] >> 8;
            line_buf[n++] = src[col] & 0xFF;
            if (n == sizeof(line_buf)) {
                hw_spi_xfer(HW_SPI_LCD, line_buf, NULL, n);
                n = 0;
            }
        }
    }
    if (n)
        hw_spi_xfer(HW_SPI_LCD, line_buf, NULL, n);
    end_pixels();
}

static void init_ili9341(void)
{
    CMD(0xC0, 0x23);              // power control 1: GVDD 4.6 V
    CMD(0xC1, 0x10);              // power control 2
    CMD(0xC5, 0x3E, 0x28);        // VCOM control 1
    CMD(0xC7, 0x86);              // VCOM control 2
    CMD(0xB1, 0x00, 0x18);        // frame rate 79 Hz
    CMD(0xB6, 0x08, 0x82, 0x27);  // display function control
    CMD(0x26, 0x01);              // gamma curve 1
    CMD(0xE0, 0x0F, 0x31, 0x2B, 0x0C, 0x0E, 0x08, 0x4E, 0xF1, 0x37, 0x07, 0x10, 0x03, 0x0E, 0x09, 0x00);
    CMD(0xE1, 0x00, 0x0E, 0x14, 0x03, 0x11, 0x07, 0x31, 0xC1, 0x48, 0x08, 0x0F, 0x0C, 0x31, 0x36, 0x0F);
}

hw_display_t *lcd_init(const lcd_config_t *cfg)
{
    // MADCTL per rotation. The ILI9341 modules are mirrored, hence MX at rotation 0.
    static const uint8_t madctl_ili[4] = {MADCTL_MX, MADCTL_MV, MADCTL_MY, MADCTL_MX | MADCTL_MY | MADCTL_MV};
    static const uint8_t madctl_st[4] = {0, MADCTL_MX | MADCTL_MV, MADCTL_MX | MADCTL_MY, MADCTL_MY | MADCTL_MV};

    lcd.cfg = *cfg;
    uint8_t rot = cfg->rotation & 3;
    bool landscape = rot & 1;

    hw_gpio_write(HW_PIN_LCD_CS, 1);
    hw_gpio_write(HW_PIN_LCD_RST, 1);
    hw_delay_ms(5);
    hw_gpio_write(HW_PIN_LCD_RST, 0);
    hw_delay_ms(20);
    hw_gpio_write(HW_PIN_LCD_RST, 1);
    hw_delay_ms(120);

    write_cmd(CMD_SWRESET, NULL, 0);  // also covers boards with RST tied high
    hw_delay_ms(150);
    if (cfg->controller == LCD_ILI9341)
        init_ili9341();

    uint8_t madctl = (cfg->controller == LCD_ILI9341 ? madctl_ili : madctl_st)[rot];
    if (cfg->bgr)
        madctl |= MADCTL_BGR;
    write_cmd(CMD_MADCTL, &madctl, 1);
    CMD(CMD_COLMOD, 0x55);  // 16-bit RGB565
    write_cmd(cfg->invert ? CMD_INVON : CMD_INVOFF, NULL, 0);
    write_cmd(CMD_SLPOUT, NULL, 0);
    hw_delay_ms(120);
    write_cmd(CMD_NORON, NULL, 0);

    lcd.disp = (hw_display_t){
        .width = landscape ? cfg->height : cfg->width,
        .height = landscape ? cfg->width : cfg->height,
        .fill_rect = lcd_fill_rect,
        .blit = lcd_blit,
        .ctx = &lcd,
    };
    lcd_fill_rect(&lcd.disp, 0, 0, lcd.disp.width, lcd.disp.height, 0);
    write_cmd(CMD_DISPON, NULL, 0);
    hw_delay_ms(20);
    hw_gpio_write(HW_PIN_LCD_BL, 1);
    return &lcd.disp;
}
