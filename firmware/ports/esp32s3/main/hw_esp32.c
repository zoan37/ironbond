// ESP32-S3 implementation of the portable hw/ interface. Pins come from
// menuconfig ("ironbond dev board").
#include <stdlib.h>
#include <string.h>

#include "bootloader_random.h"
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "driver/spi_master.h"
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hw/hw.h"
#include "lcd.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "sha2.h"
#include "sdkconfig.h"

#ifndef CONFIG_CW_SE1_CS
#define CONFIG_CW_SE1_CS -1
#endif
#ifdef CONFIG_CW_LCD_BGR
#define LCD_BGR true
#else
#define LCD_BGR false
#endif
#ifdef CONFIG_CW_LCD_INVERT
#define LCD_INVERT true
#else
#define LCD_INVERT false
#endif

static const char *TAG = "hw";

static const int pin_map[HW_PIN__COUNT] = {
    [HW_PIN_LCD_CS] = CONFIG_CW_LCD_CS,
    [HW_PIN_LCD_DC] = CONFIG_CW_LCD_DC,
    [HW_PIN_LCD_RST] = CONFIG_CW_LCD_RST,
    [HW_PIN_LCD_BL] = CONFIG_CW_LCD_BL,
    [HW_PIN_BTN_LEFT] = CONFIG_CW_BTN_LEFT,
    [HW_PIN_BTN_RIGHT] = CONFIG_CW_BTN_RIGHT,
    [HW_PIN_BTN_REJECT] = CONFIG_CW_BTN_REJECT,
    [HW_PIN_BTN_APPROVE] = CONFIG_CW_BTN_APPROVE,
    [HW_PIN_SE1_CS] = CONFIG_CW_SE1_CS,
};

static spi_device_handle_t spi_dev[2];
static i2c_master_bus_handle_t i2c_bus;

#define I2C_MAX_DEVS 4
static struct {
    uint8_t addr;
    i2c_master_dev_handle_t dev;
} i2c_devs[I2C_MAX_DEVS];

static hw_display_t *display;

#if CONFIG_CW_QEMU
// QEMU stand-ins: buttons driven by main.c's script, display drawn into RAM.
static uint8_t qemu_buttons;

void hw_qemu_set_buttons(uint8_t mask)
{
    qemu_buttons = mask;
}

static hw_color_t *qemu_fb;

static void qemu_fill(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, hw_color_t c)
{
    for (uint16_t j = y; j < y + h && j < d->height; j++)
        for (uint16_t i = x; i < x + w && i < d->width; i++)
            qemu_fb[j * d->width + i] = c;
}

static void qemu_blit(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, const hw_color_t *px)
{
    for (uint16_t j = 0; j < h && y + j < d->height; j++)
        for (uint16_t i = 0; i < w && x + i < d->width; i++)
            qemu_fb[(y + j) * d->width + x + i] = px[j * w + i];
}

static hw_display_t qemu_display = {.width = 240, .height = 320, .fill_rect = qemu_fill, .blit = qemu_blit};

uint32_t hw_qemu_fb_checksum(void)
{
    uint32_t h = 2166136261u;  // FNV-1a over the framebuffer
    for (size_t i = 0; i < (size_t)qemu_display.width * qemu_display.height; i++)
        h = (h ^ qemu_fb[i]) * 16777619u;
    return h;
}
#endif

// ---- GPIO ----

void hw_gpio_write(hw_pin_t pin, bool level)
{
    if (pin < HW_PIN__COUNT && pin_map[pin] >= 0)
        gpio_set_level(pin_map[pin], level);
}

bool hw_gpio_read(hw_pin_t pin)
{
#if CONFIG_CW_QEMU
    if (pin >= HW_PIN_BTN_LEFT && pin <= HW_PIN_BTN_APPROVE)
        return !(qemu_buttons & (1u << (pin - HW_PIN_BTN_LEFT)));
#endif
    if (pin >= HW_PIN__COUNT || pin_map[pin] < 0)
        return true;  // idle level of an active-low input
    return gpio_get_level(pin_map[pin]);
}

static void gpio_setup(void)
{
    uint64_t out = 0, in = 0;
    for (int p = 0; p < HW_PIN__COUNT; p++) {
        if (pin_map[p] < 0)
            continue;
        bool is_btn = p >= HW_PIN_BTN_LEFT && p <= HW_PIN_BTN_APPROVE;
        *(is_btn ? &in : &out) |= 1ULL << pin_map[p];
    }
    gpio_config_t o = {.pin_bit_mask = out, .mode = GPIO_MODE_OUTPUT};
    gpio_config_t i = {.pin_bit_mask = in, .mode = GPIO_MODE_INPUT, .pull_up_en = GPIO_PULLUP_ENABLE};
    ESP_ERROR_CHECK(gpio_config(&o));
    ESP_ERROR_CHECK(gpio_config(&i));
    hw_gpio_write(HW_PIN_LCD_CS, 1);
    hw_gpio_write(HW_PIN_SE1_CS, 1);
    hw_gpio_write(HW_PIN_LCD_BL, 0);
}

// ---- SPI ----

static void spi_add(hw_spi_t which, spi_host_device_t host, int sclk, int mosi, int miso, int hz, int max_xfer)
{
    spi_bus_config_t bus = {
        .sclk_io_num = sclk,
        .mosi_io_num = mosi,
        .miso_io_num = miso,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = max_xfer,
    };
    ESP_ERROR_CHECK(spi_bus_initialize(host, &bus, SPI_DMA_CH_AUTO));
    spi_device_interface_config_t dev = {
        .clock_speed_hz = hz,
        .mode = 0,
        .spics_io_num = -1,  // CS is a plain GPIO driven by the caller
        .queue_size = 1,
    };
    ESP_ERROR_CHECK(spi_bus_add_device(host, &dev, &spi_dev[which]));
}

int hw_spi_xfer(hw_spi_t bus, const uint8_t *tx, uint8_t *rx, size_t len)
{
    if (bus > HW_SPI_SE1 || !spi_dev[bus])
        return -1;
    if (len == 0)
        return 0;
    spi_transaction_t t = {.length = len * 8, .tx_buffer = tx, .rx_buffer = rx};
    return spi_device_polling_transmit(spi_dev[bus], &t) == ESP_OK ? 0 : -1;
}

// ---- I2C ----

static i2c_master_dev_handle_t i2c_dev_for(uint8_t addr)
{
    for (int i = 0; i < I2C_MAX_DEVS; i++)
        if (i2c_devs[i].dev && i2c_devs[i].addr == addr)
            return i2c_devs[i].dev;
    for (int i = 0; i < I2C_MAX_DEVS; i++) {
        if (i2c_devs[i].dev)
            continue;
        i2c_device_config_t cfg = {
            .dev_addr_length = I2C_ADDR_BIT_LEN_7,
            .device_address = addr,
            .scl_speed_hz = 100000,
        };
        if (i2c_master_bus_add_device(i2c_bus, &cfg, &i2c_devs[i].dev) != ESP_OK)
            return NULL;
        i2c_devs[i].addr = addr;
        return i2c_devs[i].dev;
    }
    return NULL;
}

int hw_i2c_write(hw_i2c_t bus, uint8_t addr, const uint8_t *buf, size_t len)
{
    i2c_master_dev_handle_t d = (bus == HW_I2C_SE2 && i2c_bus) ? i2c_dev_for(addr) : NULL;
    return d && i2c_master_transmit(d, buf, len, 50) == ESP_OK ? 0 : -1;
}

int hw_i2c_read(hw_i2c_t bus, uint8_t addr, uint8_t *buf, size_t len)
{
    i2c_master_dev_handle_t d = (bus == HW_I2C_SE2 && i2c_bus) ? i2c_dev_for(addr) : NULL;
    return d && i2c_master_receive(d, buf, len, 50) == ESP_OK ? 0 : -1;
}

bool hw_i2c_probe(hw_i2c_t bus, uint8_t addr)
{
    return bus == HW_I2C_SE2 && i2c_bus && i2c_master_probe(i2c_bus, addr, 20) == ESP_OK;
}

// ---- RNG, time, transport ----

void hw_rng_fill(void *buf, size_t len)
{
    esp_fill_random(buf, len);
}

bool hw_rng_is_hardware(void)
{
    return true;
}

void hw_delay_ms(uint32_t ms)
{
    vTaskDelay(pdMS_TO_TICKS(ms) ? pdMS_TO_TICKS(ms) : 1);
}

uint32_t hw_millis(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

int hw_transport_write(const uint8_t *buf, size_t len)
{
#if CONFIG_CW_QEMU
    return (int)len;  // no USB in QEMU
#else
    return usb_serial_jtag_write_bytes(buf, len, pdMS_TO_TICKS(100));
#endif
}

int hw_transport_read(uint8_t *buf, size_t max, uint32_t timeout_ms)
{
#if CONFIG_CW_QEMU
    return 0;
#else
    return usb_serial_jtag_read_bytes(buf, max, pdMS_TO_TICKS(timeout_ms));
#endif
}

// ---- storage (NVS) and device binding ----

static nvs_handle_t nvs;

int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    if (!nvs)
        return HW_STORAGE_ERROR;
    size_t len = cap;
    esp_err_t err = nvs_get_blob(nvs, name, buf, &len);
    if (err == ESP_OK)
        return (int)len;
    return err == ESP_ERR_NVS_NOT_FOUND ? HW_STORAGE_NOT_FOUND : HW_STORAGE_ERROR;
}

int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
    return nvs && nvs_set_blob(nvs, name, buf, len) == ESP_OK && nvs_commit(nvs) == ESP_OK ? 0 : -1;
}

int hw_storage_erase(const char *name)
{
    if (!nvs)
        return -1;
    nvs_erase_key(nvs, name);
    return nvs_commit(nvs) == ESP_OK ? 0 : -1;
}

int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    // Dev stand-in. Real binding on the S3 needs an HMAC key burned into eFuse,
    // which this project never does on the dev board (see check_firmware.sh).
    uint8_t buf[48] = "ironbond-esp-device-bind-v1.....";
    memcpy(buf + 16, in, 32);
    sha256_Raw(buf, sizeof(buf), out);
    return 0;
}

bool hw_device_bind_is_hardware(void)
{
    return false;
}

static void storage_init(void)
{
    esp_err_t e = nvs_flash_init();
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        e = nvs_flash_init();
    }
    if (e != ESP_OK || nvs_open("ironbond", NVS_READWRITE, &nvs) != ESP_OK) {
        ESP_LOGE(TAG, "NVS unavailable: nothing will persist");
        nvs = 0;
    }
}

// ---- init ----

hw_display_t *hw_display(void)
{
    return display;
}

bool hw_test_seed_allowed(void)
{
#if CONFIG_CW_QEMU
    return true;
#else
    return false;  // a real dev board starts with no wallet until one is created or restored
#endif
}

const char *hw_port_name(void)
{
#if CONFIG_CW_QEMU
    return "esp32s3 (qemu)";
#else
    return "esp32s3 (dev)";
#endif
}

int hw_init(void)
{
    // With Wi-Fi/BT off, the S3 RNG only gets true entropy while this ADC
    // source is on. Fine for a dev board that never uses the ADC.
    bootloader_random_enable();
    storage_init();

#if CONFIG_CW_QEMU
    gpio_setup();
    qemu_fb = calloc((size_t)qemu_display.width * qemu_display.height, sizeof(*qemu_fb));
    display = &qemu_display;
    ESP_LOGW(TAG, "QEMU build: no LCD, USB or I2C");
    return qemu_fb ? 0 : -1;
#endif

    usb_serial_jtag_driver_config_t usb = {.tx_buffer_size = 1024, .rx_buffer_size = 1024};
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb));
    usb_serial_jtag_vfs_use_driver();

    gpio_setup();
    spi_add(HW_SPI_LCD, SPI2_HOST, CONFIG_CW_LCD_SCLK, CONFIG_CW_LCD_MOSI, -1, CONFIG_CW_LCD_SPI_MHZ * 1000000,
            4096);
#if CONFIG_CW_SE1_ENABLE
    spi_add(HW_SPI_SE1, SPI3_HOST, CONFIG_CW_SE1_SCLK, CONFIG_CW_SE1_MOSI, CONFIG_CW_SE1_MISO, 1000000, 512);
#endif

    i2c_master_bus_config_t i2c = {
        .i2c_port = -1,
        .sda_io_num = CONFIG_CW_SE2_SDA,
        .scl_io_num = CONFIG_CW_SE2_SCL,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };
    if (i2c_new_master_bus(&i2c, &i2c_bus) != ESP_OK) {
        ESP_LOGE(TAG, "I2C bus init failed");
        i2c_bus = NULL;
    }

    lcd_config_t lcd = {
#if CONFIG_CW_LCD_ST7789
        .controller = LCD_ST7789,
#else
        .controller = LCD_ILI9341,
#endif
        .width = CONFIG_CW_LCD_WIDTH,
        .height = CONFIG_CW_LCD_HEIGHT,
        .rotation = CONFIG_CW_LCD_ROTATION,
        .bgr = LCD_BGR,
        .invert = LCD_INVERT,
        .x_offset = CONFIG_CW_LCD_X_OFFSET,
        .y_offset = CONFIG_CW_LCD_Y_OFFSET,
    };
    display = lcd_init(&lcd);
    ESP_LOGI(TAG, "display %ux%u ready", display->width, display->height);
    return 0;
}
