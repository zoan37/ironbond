// STM32U585 (WeAct core board) implementation of hw/. Register-level on the
// CMSIS device header; no ST HAL. Status per block:
//   done (compile-tested, verify on hardware): GPIO, SysTick, RNG, USART1 transport
//   TODO before use: SPI (display, TROPIC01), I2C (OPTIGA, ATECC608), flash
//   storage, SAES device binding, USB. TODOs fail closed: storage/binding errors
//   mean no PIN can be set, never a weaker one.
// Pins: docs/wiring.md. Every pin choice is VERIFY against the WeAct pinout and
// the STM32U585 datasheet alternate-function table before wiring.
#include <stdbool.h>
#include <string.h>

#include "hw/hw.h"
#include "lcd.h"
#include "stm32u585xx.h"

// ---- pins ----
typedef struct {
    GPIO_TypeDef *port;
    uint8_t pin;
} pin_t;

static const pin_t pins[HW_PIN__COUNT] = {
    [HW_PIN_LCD_CS] = {GPIOA, 4},
    [HW_PIN_LCD_DC] = {GPIOB, 0},
    [HW_PIN_LCD_RST] = {GPIOB, 1},
    [HW_PIN_LCD_BL] = {GPIOB, 10},
    [HW_PIN_BTN_LEFT] = {GPIOA, 1},
    [HW_PIN_BTN_RIGHT] = {GPIOA, 2},
    [HW_PIN_BTN_REJECT] = {GPIOA, 3},
    [HW_PIN_BTN_APPROVE] = {GPIOA, 8},
    [HW_PIN_SE1_CS] = {GPIOB, 12},
};

static void gpio_mode(GPIO_TypeDef *p, uint8_t n, uint32_t mode, uint32_t pull)
{
    p->MODER = (p->MODER & ~(3u << (2 * n))) | (mode << (2 * n));
    p->PUPDR = (p->PUPDR & ~(3u << (2 * n))) | (pull << (2 * n));
}

static void gpio_af(GPIO_TypeDef *p, uint8_t n, uint32_t af)
{
    gpio_mode(p, n, 2, 0);
    p->AFR[n >> 3] = (p->AFR[n >> 3] & ~(0xFu << (4 * (n & 7)))) | (af << (4 * (n & 7)));
}

void hw_gpio_write(hw_pin_t pin, bool level)
{
    if (pin < HW_PIN__COUNT && pins[pin].port)
        pins[pin].port->BSRR = level ? (1u << pins[pin].pin) : (1u << (pins[pin].pin + 16));
}

bool hw_gpio_read(hw_pin_t pin)
{
    if (pin >= HW_PIN__COUNT || !pins[pin].port)
        return true;
    return (pins[pin].port->IDR >> pins[pin].pin) & 1;
}

static void gpio_init(void)
{
    RCC->AHB2ENR1 |= RCC_AHB2ENR1_GPIOAEN | RCC_AHB2ENR1_GPIOBEN | RCC_AHB2ENR1_GPIOCEN;
    for (int p = 0; p < HW_PIN__COUNT; p++) {
        if (!pins[p].port)
            continue;
        bool button = p >= HW_PIN_BTN_LEFT && p <= HW_PIN_BTN_APPROVE;
        gpio_mode(pins[p].port, pins[p].pin, button ? 0 : 1, button ? 1 : 0);  // input+pull-up / output
    }
    hw_gpio_write(HW_PIN_LCD_CS, 1);
    hw_gpio_write(HW_PIN_SE1_CS, 1);
    hw_gpio_write(HW_PIN_LCD_BL, 0);
}

// ---- time ----
static volatile uint32_t ms;

void SysTick_Handler(void)
{
    ms++;
}

void hw_systick_init(void)
{
    SystemCoreClockUpdate();
    SysTick_Config(SystemCoreClock / 1000);
}

uint32_t hw_millis(void)
{
    return ms;
}

void hw_delay_ms(uint32_t d)
{
    uint32_t start = ms;
    while (ms - start < d)
        __WFI();
}

// ---- RNG: fails closed. A seeding or clock error halts instead of returning
// predictable bytes (the silent-PRNG-2026 lesson). ----
static void rng_init(void)
{
    RCC->CR |= RCC_CR_HSI48ON;  // RNG kernel clock (default RNGSEL = HSI48) -- VERIFY in RM0456
    while (!(RCC->CR & RCC_CR_HSI48RDY)) {
    }
    RCC->AHB2ENR1 |= RCC_AHB2ENR1_RNGEN;
    // TODO(VERIFY): program the certified NIST configuration (RNG_CR CONFIG1..3,
    // NISTC, CLKDIV) with CONDRST per RM0456 before relying on this.
    RNG->CR |= RNG_CR_RNGEN;
}

void hw_rng_fill(void *buf, size_t len)
{
    uint8_t *p = buf;
    while (len) {
        uint32_t sr;
        while (!((sr = RNG->SR) & RNG_SR_DRDY)) {
            if (sr & (RNG_SR_SECS | RNG_SR_CECS))
                for (;;) {  // seed or clock error: never hand out bytes
                }
        }
        uint32_t v = RNG->DR;
        if (v == 0)  // RM0456: a zero word after an error must be discarded
            continue;
        size_t n = len < 4 ? len : 4;
        memcpy(p, &v, n);
        p += n, len -= n;
        v = 0;
    }
}

bool hw_rng_is_hardware(void)
{
    return true;
}

// ---- transport: USART1 (PA9 TX, PA10 RX, AF7) to the DAPLink's virtual COM
// port, for bring-up before USB exists. 115200 8N1. ----
static void usart_init(void)
{
    RCC->APB2ENR |= RCC_APB2ENR_USART1EN;
    gpio_af(GPIOA, 9, 7);
    gpio_af(GPIOA, 10, 7);
    USART1->BRR = SystemCoreClock / 115200;  // USART1 kernel clock = PCLK2 by default -- VERIFY
    USART1->CR1 = USART_CR1_TE | USART_CR1_RE | USART_CR1_UE;
}

int hw_transport_write(const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        while (!(USART1->ISR & USART_ISR_TXE_TXFNF)) {
        }
        USART1->TDR = buf[i];
    }
    return (int)len;
}

int hw_transport_read(uint8_t *buf, size_t max, uint32_t timeout_ms)
{
    size_t n = 0;
    uint32_t start = ms;
    while (n < max) {
        if (USART1->ISR & USART_ISR_RXNE_RXFNE)
            buf[n++] = (uint8_t)USART1->RDR;
        else if (n || ms - start >= timeout_ms)
            break;
    }
    return (int)n;
}

// ---- TODO blocks (fail closed) ----
int hw_spi_xfer(hw_spi_t bus, const uint8_t *tx, uint8_t *rx, size_t len)
{
    return -1;  // TODO: SPI1 (PA5/PA6/PA7, AF5) for the LCD, SPI2 (PB13/14/15, AF5) for TROPIC01
}

int hw_i2c_write(hw_i2c_t bus, uint8_t addr, const uint8_t *buf, size_t len)
{
    return -1;  // TODO: I2C1 (PB6 SCL, PB7 SDA, AF4) shared by OPTIGA (0x30) and ATECC608 (0x60)
}

int hw_i2c_read(hw_i2c_t bus, uint8_t addr, uint8_t *buf, size_t len)
{
    return -1;
}

bool hw_i2c_probe(hw_i2c_t bus, uint8_t addr)
{
    return false;
}

int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    return -1;  // TODO: records in a reserved flash region (two-copy atomic writes)
}

int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
    return -1;
}

int hw_storage_erase(const char *name)
{
    return -1;
}

int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    return -1;  // TODO: SAES with the derived hardware-unique key (DHUK)
}

bool hw_device_bind_is_hardware(void)
{
    return true;  // the real thing once implemented; until then binding fails, so no PIN can be set
}

// ---- display ----
static hw_display_t *display;

hw_display_t *hw_display(void)
{
    return display;
}

const char *hw_port_name(void)
{
    return "stm32u585 (bring-up)";
}

int hw_init(void)
{
    gpio_init();
    rng_init();
    usart_init();
    lcd_config_t lcd = {.controller = LCD_ST7789, .width = 240, .height = 320, .invert = true};
    display = lcd_init(&lcd);  // draws nothing until hw_spi_xfer is implemented
    return 0;
}
