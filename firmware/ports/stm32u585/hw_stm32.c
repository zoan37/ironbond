// STM32U585 (WeAct core board) implementation of hw/. Register-level on the
// CMSIS device header; no ST HAL. Status per block:
//   done (compile-tested, verify on hardware): 160 MHz PLL1 + ICACHE, GPIO, SysTick,
//   NIST RNG, USART1 transport, flash storage (flashstore.c; host-tested with power cuts),
//   SPI1/SPI2, I2C1, SAES device binding (DHUK)
//   TODO before use: USB WebHID. TODOs fail closed: storage/binding errors
//   mean no PIN can be set, never a weaker one.
// Pins: docs/wiring.md. Every pin choice is VERIFY against the WeAct pinout and
// the STM32U585 datasheet alternate-function table before wiring.
#include <stdbool.h>
#include <string.h>

#include "hw/flashstore.h"
#include "hw/hw.h"
#include "lcd.h"
#include "sha2.h"
#include "stm32u585xx.h"
#include "usb_cdc.h"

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

// ---- clock tree: 160 MHz from 4 MHz MSIS via PLL1 + EPOD booster + ICACHE ----
static void clock_init(void)
{
    // If the bootloader already configured PLL1 as SYSCLK (160 MHz), don't touch PLL1 while active.
    if ((RCC->CFGR1 & RCC_CFGR1_SWS_Msk) == (3u << RCC_CFGR1_SWS_Pos)) {
        ICACHE->CR |= ICACHE_CR_EN;
        return;
    }

    // 1. Voltage scaling Range 1 (VOS = 3, required for >110 MHz up to 160 MHz).
    RCC->AHB3ENR |= RCC_AHB3ENR_PWREN;
    (void)RCC->AHB3ENR;
    PWR->VOSR = (PWR->VOSR & ~PWR_VOSR_VOS_Msk) | (3u << PWR_VOSR_VOS_Pos);
    while (!(PWR->VOSR & PWR_VOSR_VOSRDY)) {
    }

    // 2. Select MSIS (4 MHz) as PLL1 + EPOD booster source (PLL1M=1, PLL1MBOOST=1 -> 4 MHz),
    //    then enable the EPOD booster (required above 55 MHz, RM0456 sec 10.5.4).
    RCC->PLL1CFGR = (1u << RCC_PLL1CFGR_PLL1SRC_Pos) |  // MSIS (4 MHz)
                    (0u << RCC_PLL1CFGR_PLL1RGE_Pos) |  // 4..8 MHz input range
                    (0u << RCC_PLL1CFGR_PLL1M_Pos) |    // div 1 -> 4 MHz
                    (0u << RCC_PLL1CFGR_PLL1MBOOST_Pos);  // div 1 -> 4 MHz booster clock
    PWR->VOSR |= PWR_VOSR_BOOSTEN;
    while (!(PWR->VOSR & PWR_VOSR_BOOSTRDY)) {
    }

    // 3. PLL1: VCO = 4 MHz * 80 = 320 MHz, PLL1R = /2 -> 160 MHz SYSCLK.
    RCC->PLL1DIVR = (79u << RCC_PLL1DIVR_PLL1N_Pos) |  // N = 80
                    (1u << RCC_PLL1DIVR_PLL1P_Pos) |   // P = 2
                    (1u << RCC_PLL1DIVR_PLL1Q_Pos) |   // Q = 2
                    (1u << RCC_PLL1DIVR_PLL1R_Pos);    // R = 2
    RCC->PLL1CFGR |= RCC_PLL1CFGR_PLL1REN;
    RCC->CR |= RCC_CR_PLL1ON;
    while (!(RCC->CR & RCC_CR_PLL1RDY)) {
    }

    // 4. Flash 4 wait states for 160 MHz at VOS Range 1 (RM0456 Table 50), then switch SYSCLK.
    FLASH->ACR = (FLASH->ACR & ~FLASH_ACR_LATENCY_Msk) | FLASH_ACR_LATENCY_4WS;
    while ((FLASH->ACR & FLASH_ACR_LATENCY_Msk) != FLASH_ACR_LATENCY_4WS) {
    }
    RCC->CFGR1 = (RCC->CFGR1 & ~RCC_CFGR1_SW_Msk) | (3u << RCC_CFGR1_SW_Pos);
    while ((RCC->CFGR1 & RCC_CFGR1_SWS_Msk) != (3u << RCC_CFGR1_SWS_Pos)) {
    }

    // 5. Enable 2-way instruction cache for near-zero wait-state execution from Flash.
    ICACHE->CR |= ICACHE_CR_EN;
}

void hw_systick_init(void)
{
    clock_init();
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

// ---- RNG: fails closed. Programs ST's NIST SP 800-90B configuration via CONDRST
// (RM0456 / AN4230) and halts on any seeding or clock error instead of returning
// predictable bytes (never silently fall back to a weak PRNG). ----
#define RNG_ERRORS (RNG_SR_SECS | RNG_SR_CECS | RNG_SR_SEIS | RNG_SR_CEIS)
#define RNG_HTCR_MAGIC 0x17590ABCu

// Strong override in firmware/ui/fault.c wipes all RAM secrets; weak no-op in bootloader.
extern void __attribute__((weak)) ironbond_emergency_scrub(void);
void __attribute__((naked, noreturn)) hw_fatal_scrub_and_reset(void);

static void __attribute__((noreturn)) rng_failed(uint8_t *start, size_t n)
{
    __disable_irq();
    for (size_t i = 0; i < n; i++)  // nothing from this request may be used
        ((volatile uint8_t *)start)[i] = 0;
    // Wipe ALL SRAM (SRAM1+SRAM2+SRAM3), turn off LCD backlight, and force hardware reset
    // so neither stack secrets nor 24-word seed screens can linger on hardware RNG failure.
    hw_fatal_scrub_and_reset();
}

static void rng_init(void)
{
    RCC->CR |= RCC_CR_HSI48ON;  // RNG kernel clock (default RNGSEL = HSI48)
    while (!(RCC->CR & RCC_CR_HSI48RDY)) {
    }
    RCC->AHB2ENR1 |= RCC_AHB2ENR1_RNGEN;
    (void)RCC->AHB2ENR1;

    // ST NIST SP 800-90B conditioning reset sequence (RM0456 sec 36.4.2):
    // 1. Assert CONDRST with certified CR value (polling mode, IE = 0).
    RNG->CR = RNG_CR_CONDRST | RNG_CR_NIST_VALUE;
    // 2. Unlock HTCR with magic key, then program NIST health-test config and NSCR.
    RNG->HTCR = RNG_HTCR_MAGIC;
    RNG->HTCR = RNG_HTCR_NIST_VALUE;
    RNG->NSCR = RNG_NSCR_NIST_VALUE;
    // 3. Clear CONDRST and enable RNG.
    RNG->CR = RNG_CR_NIST_VALUE | RNG_CR_RNGEN;
    while (RNG->CR & RNG_CR_CONDRST) {
    }
    // 4. Verify error-free readiness before any crypto consumer runs.
    uint32_t sr;
    while (!((sr = RNG->SR) & RNG_SR_DRDY)) {
        if (sr & RNG_ERRORS)
            rng_failed(NULL, 0);
    }
    if (sr & RNG_ERRORS)
        rng_failed(NULL, 0);
    (void)RNG->DR;  // discard first word after conditioning reset
    if (RNG->SR & RNG_ERRORS)
        rng_failed(NULL, 0);
    // Lock NIST SP 800-90B RNG configuration until system reset.
    RNG->CR |= RNG_CR_CONFIGLOCK;
}

void hw_rng_fill(void *buf, size_t len)
{
    uint8_t *p = buf, *start = buf;
    size_t total = len;
    while (len) {
        // Current (SECS/CECS) and latched (SEIS/CEIS) errors, checked whether or
        // not data is ready, and again after reading (as ST's HAL does).
        uint32_t sr;
        while (!((sr = RNG->SR) & RNG_SR_DRDY))
            if (sr & RNG_ERRORS)
                rng_failed(start, total);
        if (sr & RNG_ERRORS)
            rng_failed(start, total);
        volatile uint32_t v = RNG->DR;
        if (RNG->SR & RNG_ERRORS)
            rng_failed(start, total);
        if (v == 0)  // RM0456: a zero word after an error must be discarded
            continue;
        size_t n = len < 4 ? len : 4;
        uint32_t tmp = v;
        memcpy(p, &tmp, n);
        p += n, len -= n;
        v = 0;
        ((volatile uint32_t *)&tmp)[0] = 0;
    }
}

bool hw_rng_is_hardware(void)
{
    return true;
}

// ---- transport: USART1 (PA9 TX, PA10 RX, AF7) to the DAPLink's virtual COM
// port, for bring-up before USB exists. 115200 8N1, interrupt-driven RX ring
// buffer so frames are not dropped during LCD draws, 5 ms sleeps, or PQ ops. ----
#define UART_RX_CAP 2048u  // power of 2, holds >1 full frame
static uint8_t uart_rx_buf[UART_RX_CAP];
static volatile uint16_t uart_rx_head, uart_rx_tail;
static volatile uint8_t uart_rx_overflow;

void USART1_IRQHandler(void)
{
    uint32_t isr = USART1->ISR;
    if (isr & (USART_ISR_ORE | USART_ISR_FE | USART_ISR_NE | USART_ISR_PE)) {
        USART1->ICR = USART_ICR_ORECF | USART_ICR_FECF | USART_ICR_NECF | USART_ICR_PECF;
        while (USART1->ISR & USART_ISR_RXNE_RXFNE)
            (void)USART1->RDR;
        uart_rx_overflow = 1;
        return;
    }
    while (USART1->ISR & USART_ISR_RXNE_RXFNE) {
        uint8_t b = (uint8_t)USART1->RDR;
        uint16_t next = (uint16_t)((uart_rx_head + 1u) & (UART_RX_CAP - 1u));
        if (next == uart_rx_tail) {
            uart_rx_overflow = 1;
        } else {
            uart_rx_buf[uart_rx_head] = b;
            uart_rx_head = next;
        }
    }
}

static void usart_init(void)
{
    RCC->APB2ENR |= RCC_APB2ENR_USART1EN;
    gpio_af(GPIOA, 9, 7);
    gpio_af(GPIOA, 10, 7);
    GPIOA->PUPDR = (GPIOA->PUPDR & ~(3u << (2u * 10u))) | (1u << (2u * 10u));  // pull-up: idle high when unwired
    uart_rx_head = 0;
    uart_rx_tail = 0;
    uart_rx_overflow = 0;
    USART1->BRR = SystemCoreClock / 115200;
    USART1->ICR = USART_ICR_ORECF | USART_ICR_FECF | USART_ICR_NECF | USART_ICR_PECF;
    USART1->CR1 = USART_CR1_FIFOEN | USART_CR1_RXNEIE_RXFNEIE | USART_CR1_TE | USART_CR1_RE | USART_CR1_UE;
    NVIC_EnableIRQ(USART1_IRQn);
}

// Track the active transport (0=UART, 1=USB) and USB session ID so transport
// transitions or USB resets always flush stale RX queues, signal discontinuity
// (-1) to reset host.c's protocol parser, and never redirect a response across
// transports or sessions.
static int active_transport = -1;
static uint32_t active_usb_session;

static void uart_flush_rx(void)
{
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    uart_rx_tail = uart_rx_head;
    uart_rx_overflow = 0;
    hw_zeroize(uart_rx_buf, sizeof(uart_rx_buf));
    __set_PRIMASK(primask);
}

int hw_transport_write(const uint8_t *buf, size_t len)
{
    bool use_usb = usb_cdc_is_configured();
    int cur_t = use_usb ? 1 : 0;
    uint32_t cur_sess = usb_cdc_session_id();
    if (active_transport != -1 && (cur_t != active_transport || (cur_t == 1 && cur_sess != active_usb_session)))
        return -1;  // transport or USB session changed while processing request: do not redirect response
    active_transport = cur_t;
    active_usb_session = cur_sess;
    if (use_usb)
        return usb_cdc_write_session(buf, len, cur_sess);
    for (size_t i = 0; i < len; i++) {
        while (!(USART1->ISR & USART_ISR_TXE_TXFNF)) {
        }
        USART1->TDR = buf[i];
    }
    return (int)len;
}

static bool uart_take_overflow(void)
{
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    bool hit = uart_rx_overflow != 0;
    if (hit) {
        uart_rx_tail = uart_rx_head;
        uart_rx_overflow = 0;
        hw_zeroize(uart_rx_buf, sizeof(uart_rx_buf));
    }
    __set_PRIMASK(primask);
    return hit;
}

int hw_transport_read(uint8_t *buf, size_t max, uint32_t timeout_ms)
{
    bool use_usb = usb_cdc_is_configured();
    int cur_t = use_usb ? 1 : 0;
    uint32_t cur_sess = usb_cdc_session_id();
    if (active_transport != -1 && (cur_t != active_transport || (cur_t == 1 && cur_sess != active_usb_session))) {
        active_transport = cur_t;
        active_usb_session = cur_sess;
        uart_flush_rx();
        if (!use_usb)
            usb_cdc_flush_rx();
        return -1;  // out-of-band discontinuity: caller resets protocol parser before reading new session
    }
    active_transport = cur_t;
    active_usb_session = cur_sess;
    if (use_usb)
        return usb_cdc_read(buf, max, timeout_ms);
    if (uart_take_overflow())
        return -1;  // out-of-band signal: caller resets protocol parser
    size_t n = 0;
    uint32_t start = ms;
    while (n < max) {
        if (usb_cdc_is_configured()) {
            active_transport = 1;
            active_usb_session = usb_cdc_session_id();
            uart_flush_rx();
            return -1;
        }
        if (uart_take_overflow())
            return -1;  // overflow during drain: discard this batch and resync
        uint32_t primask = __get_PRIMASK();
        __disable_irq();
        uint16_t tail = uart_rx_tail;
        bool got = false;
        if (tail != uart_rx_head) {
            buf[n++] = uart_rx_buf[tail];
            ((volatile uint8_t *)uart_rx_buf)[tail] = 0;
            uart_rx_tail = (uint16_t)((tail + 1u) & (UART_RX_CAP - 1u));
            got = true;
        }
        __set_PRIMASK(primask);
        if (!got && (n || ms - start >= timeout_ms)) {
            break;
        }
    }
    if (uart_take_overflow())
        return -1;
    return (int)n;
}

// ---- SPI: SPI1 (PA5 SCK, PA6 MISO, PA7 MOSI, AF5) for the LCD, SPI2 (PB13/14/15,
// AF5) for TROPIC01. Master, mode 0, 8-bit, software chip select (hw_gpio_write).
// Polled. VERIFY on hardware: the U5 SPI sequence (TSIZE, CSTART, EOT) and the clock.
static SPI_TypeDef *spi_of(hw_spi_t bus)
{
    return bus == HW_SPI_LCD ? SPI1 : bus == HW_SPI_SE1 ? SPI2 : NULL;
}

static void spi_setup(SPI_TypeDef *s, uint32_t max_hz)
{
    uint32_t mbr = 0;  // SCK = kernel clock (PCLK, = SystemCoreClock at reset) / 2^(mbr + 1)
    while (mbr < 7 && SystemCoreClock >> (mbr + 1) > max_hz)
        mbr++;
    s->CR1 = SPI_CR1_SSI;  // disabled while configuring
    s->CR2 = 0;            // TSIZE = 0: continuous master mode (SPE stays on across chunks)
    s->CFG1 = mbr << SPI_CFG1_MBR_Pos | 7u << SPI_CFG1_DSIZE_Pos;  // 8-bit frames, FTHLV = 1 byte
    s->CFG2 = SPI_CFG2_MASTER | SPI_CFG2_SSM | SPI_CFG2_AFCNTR;    // keeps driving the pins when idle
    s->CR1 |= SPI_CR1_SPE;
    s->CR1 |= SPI_CR1_CSTART;
}

static void spi_init(void)
{
    RCC->APB2ENR |= RCC_APB2ENR_SPI1EN;
    RCC->APB1ENR1 |= RCC_APB1ENR1_SPI2EN;
    for (uint8_t n = 5; n <= 7; n++)
        gpio_af(GPIOA, n, 5);
    // PA6 (SPI1_MISO) is unused by write-only ST7789 LCD panels: enable pull-down so it never floats.
    GPIOA->PUPDR = (GPIOA->PUPDR & ~(3u << (2u * 6u))) | (2u << (2u * 6u));
    for (uint8_t n = 13; n <= 15; n++)
        gpio_af(GPIOB, n, 5);
    GPIOA->OSPEEDR = (GPIOA->OSPEEDR & ~((3u << (2 * 5)) | (3u << (2 * 7)))) |
                     (2u << (2 * 5)) | (2u << (2 * 7));  // high speed for 20 MHz LCD SPI
    GPIOB->OSPEEDR = (GPIOB->OSPEEDR & ~((3u << (2 * 12)) | (3u << (2 * 13)) | (3u << (2 * 15)))) |
                     (1u << (2 * 12)) | (1u << (2 * 13)) | (1u << (2 * 15));
    spi_setup(SPI1, 20000000);  // ST7789: 20 MHz (~60 ms full redraw)
    spi_setup(SPI2, 1000000);   // TROPIC01: 1 MHz conservative over breadboard jumpers
}

int hw_spi_xfer(hw_spi_t bus, const uint8_t *tx, uint8_t *rx, size_t len)
{
    SPI_TypeDef *s = spi_of(bus);
    if (!s)
        return -1;
    // Drain any stale RX byte before starting.
    while (s->SR & SPI_SR_RXP)
        (void)*(volatile uint8_t *)&s->RXDR;
    size_t sent = 0, got = 0;
    uint32_t start = ms;
    while (got < len) {
        if (sent < len && (sent - got) < 4u && (s->SR & SPI_SR_TXP)) {
            *(volatile uint8_t *)&s->TXDR = tx ? tx[sent] : 0xFFu;
            sent++;
        }
        if (s->SR & SPI_SR_RXP) {
            uint8_t b = *(volatile uint8_t *)&s->RXDR;
            if (rx)
                rx[got] = b;
            got++;
            start = ms;
        }
        if (ms - start > 100u)
            return -1;  // stuck: give up (caller fails closed)
    }
    return 0;
}

// ---- I2C1 (PB6 SCL, PB7 SDA, AF4, open drain), 100 kHz: OPTIGA (0x30) and
// ATECC608 (0x60). Polled, with RELOAD for frames over 255 bytes (OPTIGA's go up
// to 277). VERIFY on hardware: TIMINGR at the real I2C clock (here: PCLK1 =
// SystemCoreClock, timing from RM0456's 4 MHz-based table scaled by PRESC).
static void i2c_init(void)
{
    RCC->APB1ENR1 |= RCC_APB1ENR1_I2C1EN;
    for (uint8_t n = 6; n <= 7; n++) {
        GPIOB->OTYPER |= 1u << n;  // open drain
        gpio_af(GPIOB, n, 4);
        GPIOB->PUPDR = (GPIOB->PUPDR & ~(3u << (2 * n))) | (1u << (2 * n));  // weak pull-up (boards have their own)
    }
    I2C1->CR1 = 0;
    if (SystemCoreClock >= 100000000u) {
        // 160 MHz PCLK1: PRESC=15 (/16 -> tPRESC=100 ns), SCLL=49 (5 us), SCLH=39 (4 us) -> 100 kHz.
        uint32_t presc = SystemCoreClock / 10000000u;
        if (presc > 16u)
            presc = 16u;
        I2C1->TIMINGR = (presc ? presc - 1u : 0u) << 28 | 0x00942731u;
    } else {
        uint32_t presc = SystemCoreClock / 4000000u;  // tPRESC = 250 ns
        if (presc > 16u)
            presc = 16u;
        I2C1->TIMINGR = (presc ? presc - 1u : 0u) << 28 | 0x00420F13u;  // SCLL 5 us, SCLH 4 us: 100 kHz
    }
    I2C1->CR1 = I2C_CR1_PE;
}

static void i2c_reset(void)
{
    I2C1->CR1 &= ~I2C_CR1_PE;  // clears the state machine and flags
    for (volatile int i = 0; i < 16; i++)
        ;
    I2C1->CR1 |= I2C_CR1_PE;
}

static int i2c_xfer(uint8_t addr, bool read, uint8_t *buf, size_t len)
{
    uint32_t start = ms;
    size_t done = 0, chunk = len > 255 ? 255 : len;
    I2C1->ICR = I2C_ICR_NACKCF | I2C_ICR_STOPCF | I2C_ICR_BERRCF | I2C_ICR_ARLOCF;
    I2C1->ISR = I2C_ISR_TXE;  // flush any stale TXDR byte before starting a new transaction
    I2C1->CR2 = (uint32_t)addr << 1 << I2C_CR2_SADD_Pos | (read ? I2C_CR2_RD_WRN : 0) |
                (uint32_t)chunk << I2C_CR2_NBYTES_Pos | (len > 255 ? I2C_CR2_RELOAD : I2C_CR2_AUTOEND) | I2C_CR2_START;
    for (;;) {
        uint32_t isr = I2C1->ISR;
        if (isr & (I2C_ISR_BERR | I2C_ISR_ARLO)) {
            I2C1->ICR = I2C_ICR_BERRCF | I2C_ICR_ARLOCF | I2C_ICR_NACKCF | I2C_ICR_STOPCF;
            I2C1->ISR = I2C_ISR_TXE;
            i2c_reset();
            return -1;
        }
        if (isr & I2C_ISR_NACKF) {  // address or data not acknowledged (ATECC: busy)
            uint32_t nack_start = ms;
            while (!(I2C1->ISR & I2C_ISR_STOPF) && ms - nack_start < 20u)
                ;
            I2C1->ICR = I2C_ICR_NACKCF | I2C_ICR_STOPCF;
            I2C1->ISR = I2C_ISR_TXE;  // flush TXDR so a NACKed write byte never leaks to the next slave
            return -1;
        }
        if (!read && (isr & I2C_ISR_TXIS) && done < len) {
            I2C1->TXDR = buf[done++];
            start = ms;
        }
        if (read && (isr & I2C_ISR_RXNE) && done < len) {
            buf[done++] = (uint8_t)I2C1->RXDR;
            start = ms;
        }
        if (isr & I2C_ISR_TCR) {  // 255 more bytes went through: the next chunk
            size_t left = len - done;
            chunk = left > 255 ? 255 : left;
            I2C1->CR2 = (I2C1->CR2 & ~(I2C_CR2_NBYTES_Msk | I2C_CR2_RELOAD | I2C_CR2_AUTOEND)) |
                        (uint32_t)chunk << I2C_CR2_NBYTES_Pos | (left > 255 ? I2C_CR2_RELOAD : I2C_CR2_AUTOEND);
        }
        if (isr & I2C_ISR_STOPF) {
            I2C1->ICR = I2C_ICR_STOPCF;
            return done == len ? 0 : -1;
        }
        if (ms - start > 50) {
            i2c_reset();
            return -1;
        }
    }
}

int hw_i2c_write(hw_i2c_t bus, uint8_t addr, const uint8_t *buf, size_t len)
{
    return bus == HW_I2C_SE2 ? i2c_xfer(addr, false, (uint8_t *)buf, len) : -1;
}

int hw_i2c_read(hw_i2c_t bus, uint8_t addr, uint8_t *buf, size_t len)
{
    return bus == HW_I2C_SE2 && len ? i2c_xfer(addr, true, buf, len) : -1;
}

bool hw_i2c_probe(hw_i2c_t bus, uint8_t addr)
{
    return bus == HW_I2C_SE2 && i2c_xfer(addr, false, NULL, 0) == 0;  // address only: ACK?
}

// ---- storage: flashstore.c (power-cut safe, host-tested) on the last 64 KB of
// flash: pages 120-127 of bank 2, 0x081F0000-0x081FFFFF (the linker script keeps the
// image out). Two store banks of four 8 KB pages.
// VERIFY on hardware (RM0456 sec. 7): default option bytes (SWAP_BANK = 0, so this is
// bank 2 and BKER = 1 erases it); the erase/program sequences below; that a torn
// quad-word reads back as an ECC double error (NMI, handled below) and nothing worse.
#define STORE_BASE 0x081F0000u
#define STORE_PAGE FLASH_PAGE_SIZE
#define STORE_FIRST_PAGE 120u  // page number within bank 2
#define STORE_BANK (4u * STORE_PAGE)
#define FLASH_ERRORS (FLASH_NSSR_OPERR | FLASH_NSSR_PROGERR | FLASH_NSSR_WRPERR | FLASH_NSSR_PGAERR | \
                      FLASH_NSSR_SIZERR | FLASH_NSSR_PGSERR)

static bool store_in_bank2(void)
{
    // Fixed logical address 0x081F0000 is physical Bank 2 when SWAP_BANK=0,
    // and physical Bank 1 when SWAP_BANK=1 (RM0456 sec 7.5.8).
    return (FLASH->OPTR & FLASH_OPTR_SWAP_BANK) == 0;
}

static void store_cache_invalidate(void)
{
    if (ICACHE->CR & ICACHE_CR_EN) {  // code-bus reads of the store may be cached
        ICACHE->CR |= ICACHE_CR_CACHEINV;
        while (ICACHE->SR & ICACHE_SR_BUSYF)
            ;
    }
    if ((RCC->AHB1ENR & RCC_AHB1ENR_DCACHE1EN) && (DCACHE1->CR & DCACHE_CR_EN)) {
        DCACHE1->CR |= DCACHE_CR_CACHEINV;
        while (DCACHE1->SR & DCACHE_SR_BUSYF)
            ;
    }
}

static int flash_wait(void)
{
    // RM0456 sec 7.3.7: wait for write-buffer completion (WDW=0) and BSY=0
    // before sampling errors or clearing PG/PER.
    uint32_t start = ms;
    while (FLASH->NSSR & (FLASH_NSSR_WDW | FLASH_NSSR_BSY)) {
        if (ms - start > 100)
            return -1;
    }
    uint32_t err = FLASH->NSSR & FLASH_ERRORS;
    FLASH->NSSR = err | FLASH_NSSR_EOP;  // write 1 to clear
    return err ? -1 : 0;
}

static int flash_begin(void)
{
    if (FLASH->NSCR & FLASH_NSCR_LOCK) {
        FLASH->NSKEYR = 0x45670123u;
        FLASH->NSKEYR = 0xCDEF89ABu;
    }
    if (flash_wait() != 0) {
        FLASH->NSCR |= FLASH_NSCR_LOCK;
        return -1;
    }
    return 0;
}

static void flash_end(void)
{
    FLASH->NSCR &= ~(FLASH_NSCR_PG | FLASH_NSCR_PER | FLASH_NSCR_BKER | FLASH_NSCR_PNB_Msk);
    FLASH->NSCR |= FLASH_NSCR_LOCK;
    store_cache_invalidate();
}

static int store_erase(uint32_t off)
{
    if (off % STORE_PAGE || off >= 2 * STORE_BANK || flash_begin())
        return -1;
    uint32_t page = STORE_FIRST_PAGE + off / STORE_PAGE;
    uint32_t bker = store_in_bank2() ? FLASH_NSCR_BKER : 0u;
    FLASH->NSCR = (FLASH->NSCR & ~(FLASH_NSCR_PNB_Msk | FLASH_NSCR_BKER)) | FLASH_NSCR_PER | bker |
                  (page << FLASH_NSCR_PNB_Pos);
    FLASH->NSCR |= FLASH_NSCR_STRT;
    int rc = flash_wait();
    flash_end();
    return rc;
}

static int store_program(uint32_t off, const uint8_t data[16])
{
    if (off % 16 || off + 16 > 2 * STORE_BANK || flash_begin())
        return -1;
    uint32_t w[4];
    memcpy(w, data, 16);
    volatile uint32_t *dst = (volatile uint32_t *)(STORE_BASE + off);
    FLASH->NSCR |= FLASH_NSCR_PG;
    uint32_t primask = __get_PRIMASK();
    __disable_irq();  // the four words of a quad-word go in back to back
    for (int i = 0; i < 4; i++)
        dst[i] = w[i];
    __DSB();
    __set_PRIMASK(primask);
    for (int i = 0; i < 4; i++)
        ((volatile uint32_t *)w)[i] = 0;
    int rc = flash_wait();
    flash_end();
    return rc;
}

static volatile uint32_t store_ecc_faults;
static volatile uint32_t stage_ecc_faults;

bool hw_stm32_take_stage_ecc_fault(void);
bool hw_stm32_take_stage_ecc_fault(void)
{
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    bool hit = stage_ecc_faults != 0u;
    stage_ecc_faults = 0u;
    if (FLASH->ECCR & FLASH_ECCR_ECCC)
        FLASH->ECCR = FLASH_ECCR_ECCIE | FLASH_ECCR_ECCC;
    __set_PRIMASK(primask);
    return hit;
}

static bool store_take_ecc_fault(void)
{
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    bool hit = store_ecc_faults != 0u;
    store_ecc_faults = 0u;
    __set_PRIMASK(primask);
    return hit;
}

static const flashstore_dev_t store_dev = {
    (const uint8_t *)STORE_BASE, STORE_BANK, STORE_PAGE, store_erase, store_program, store_take_ecc_fault,
};
static bool store_ok;

static void flash_ecc_init(void)
{
    // Clear any latched single-bit correction and enable the FLASH interrupt so
    // future ECCC events never mask ECC address capture or double-error NMIs
    // (RM0456 sec 7.3.2).
    FLASH->ECCR = FLASH_ECCR_ECCC | FLASH_ECCR_ECCIE;
    NVIC_EnableIRQ(FLASH_IRQn);
}

static bool store_ready(void)
{
    if (!store_ok)
        store_ok = fs_init(&store_dev) == 0;
    return store_ok;
}

// Promptly clear single-bit ECC corrections so subsequent ECCD NMIs remain armed.
void FLASH_IRQHandler(void)
{
    if (FLASH->ECCR & FLASH_ECCR_ECCC)
        FLASH->ECCR = FLASH_ECCR_ECCIE | FLASH_ECCR_ECCC;
}

// Pure-register, stack-free fatal fault & emergency reset handler:
//   1. Disables all maskable IRQs (cpsid i).
//   2. Clears LCD backlight GPIO (PB10, GPIOB->BSRR = 1 << 26) so seed words vanish immediately.
//   3. Clears MSPLIM and resets MSP = _estack so MSPLIM stack-overflow faults cannot lock up.
//   4. Zeroes ALL 768 KB of STM32U585 SRAM1+SRAM2+SRAM3 (0x20000000..0x200C0000) in registers.
//   5. Triggers hardware SYSRESETREQ via SCB->AIRCR (0xE000ED0C = 0x05FA0004).
void __attribute__((naked, noreturn)) hw_fatal_scrub_and_reset(void)
{
    __asm__ __volatile__(
        "cpsid i\n"
        // Turn off LCD backlight (PB10 reset = 1 << 26 -> GPIOB->BSRR @ 0x42020418) if GPIOB clock is enabled.
        "ldr r0, =0x46020C8C\n"
        "ldr r1, [r0]\n"
        "tst r1, #2\n"
        "beq 0f\n"
        "ldr r0, =0x42020418\n"
        "movs r1, #1\n"
        "lsls r1, r1, #26\n"
        "str r1, [r0]\n"
        "0:\n"
        // Reset MSPLIM = 0 and MSP = _estack so stack-overflow faults cannot double-fault/lockup.
        "movs r0, #0\n"
        "msr msplim, r0\n"
        "ldr r1, =_estack\n"
        "mov sp, r1\n"
        // Zero all 768 KB of SRAM1+SRAM2+SRAM3 (0x20000000..0x200C0000) without touching stack.
        "ldr r1, =0x20000000\n"
        "ldr r2, =0x200C0000\n"
        "1:\n"
        "str r0, [r1], #4\n"
        "cmp r1, r2\n"
        "blo 1b\n"
        "dsb sy\n"
        // Hardware system reset (SCB->AIRCR = VECTKEY | SYSRESETREQ).
        "ldr r0, =0xE000ED0C\n"
        "ldr r1, =0x05FA0004\n"
        "str r1, [r0]\n"
        "dsb sy\n"
        "2:\n"
        "b 2b\n"
        ::: "memory");
}

void __attribute__((naked)) HardFault_Handler(void)   { __asm__ __volatile__("b hw_fatal_scrub_and_reset\n"); }
void __attribute__((naked)) MemManage_Handler(void)   { __asm__ __volatile__("b hw_fatal_scrub_and_reset\n"); }
void __attribute__((naked)) BusFault_Handler(void)    { __asm__ __volatile__("b hw_fatal_scrub_and_reset\n"); }
void __attribute__((naked)) UsageFault_Handler(void)  { __asm__ __volatile__("b hw_fatal_scrub_and_reset\n"); }
void __attribute__((naked)) SecureFault_Handler(void) { __asm__ __volatile__("b hw_fatal_scrub_and_reset\n"); }
void __attribute__((naked)) SVC_Handler(void)         { __asm__ __volatile__("b hw_fatal_scrub_and_reset\n"); }
void __attribute__((naked)) PendSV_Handler(void)      { __asm__ __volatile__("b hw_fatal_scrub_and_reset\n"); }
void __attribute__((naked)) DebugMon_Handler(void)    { __asm__ __volatile__("b hw_fatal_scrub_and_reset\n"); }

// A double ECC error while reading flash raises NMI. In the store it means a
// torn or damaged quad-word: record the fault so flashstore fails closed on
// committed records while allowing recovery of an uncommitted tail write.
// Anywhere else (the firmware itself) it's fatal: scrub secrets and reset.
void NMI_Handler(void)
{
    uint32_t e = FLASH->ECCR;
    uint32_t addr = e & FLASH_ECCR_ADDR_ECC_Msk;
    bool in_store_bank = !(e & FLASH_ECCR_SYSF_ECC) && (((e & FLASH_ECCR_BK_ECC) != 0) == store_in_bank2());
    if ((e & FLASH_ECCR_ECCD) && in_store_bank && addr >= STORE_FIRST_PAGE * STORE_PAGE) {
        store_ecc_faults++;
        store_cache_invalidate();
        FLASH->ECCR = (e & FLASH_ECCR_ECCIE) | FLASH_ECCR_ECCD | (e & FLASH_ECCR_ECCC);
        return;
    }
    // Torn quad-word in Bank 2 A/B firmware staging Slot B (0x08100000..0x081DFFFF):
    // record fault so hw_fw_stage_verify() fails closed cleanly without rebooting.
    if ((e & FLASH_ECCR_ECCD) && in_store_bank && addr < 0x000E0000u) {
        stage_ecc_faults++;
        store_cache_invalidate();
        FLASH->ECCR = (e & FLASH_ECCR_ECCIE) | FLASH_ECCR_ECCD | (e & FLASH_ECCR_ECCC);
        return;
    }
    hw_fatal_scrub_and_reset();
}

int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    return store_ready() ? fs_read(name, buf, cap) : -1;
}

int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
    return store_ready() ? fs_write(name, buf, len) : -1;
}

int hw_storage_erase(const char *name)
{
    return store_ready() ? fs_erase(name) : -1;
}

// ---- device binding: SAES keyed with the DHUK (derived hardware-unique key) ----
// out = SHA-256(AES-256_DHUK(in[0..15]) || AES-256_DHUK(in[16..31])). The DHUK is
// derived inside the chip from its unique key and never readable by software, so
// a flash dump can't be opened on another chip (docs/key-storage.md).
// VERIFY on hardware (RM0456, SAES): KEYSEL = 1 selects the DHUK; KEYVALID after
// selection; SAES needs the RNG clocked (it draws masking randomness).
// The DHUK depends on the security state (secure/non-secure, privileged): moving
// this code into the TrustZone secure world changes it, and devices set up
// before then must be restored from their words.
#define SAES_ERR_MASK (AES_ISR_KEIF | AES_ISR_RNGEIF | AES_ISR_RWEIF)

static bool saes_wait(uint32_t mask, bool in_isr, uint32_t start)
{
    for (;;) {
        if (SAES->ISR & SAES_ERR_MASK)
            return false;
        if ((in_isr ? SAES->ISR : SAES->SR) & mask)
            return (SAES->ISR & SAES_ERR_MASK) == 0u;
        if (ms - start > 50)
            return false;
    }
}

// RM0456 sec 3.8.1 & Table 21: at RDP 0 (0xAA) or TrustZone RDP 0.5 (0x55 with
// TZEN=1), SAES DHUK is a shared development key, and enabling RDP 1 later
// changes DHUK (invalidating every SE PIN proof). With TZEN=0, 0x55 is a valid
// RDP 1 value. Require RDP >= 1 before allowing hardware device binding.
static bool stm32_rdp_protected(void)
{
    uint32_t optr = FLASH->OPTR;
    uint32_t rdp = (optr & FLASH_OPTR_RDP) >> FLASH_OPTR_RDP_Pos;
    return rdp != 0xAAu && !((optr & FLASH_OPTR_TZEN) && rdp == 0x55u);
}

int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    memset(out, 0, 32);
    if (!stm32_rdp_protected())
        return -1;
    uint32_t w[8], start = ms;
    memset(w, 0, sizeof(w));
    int rc = -1;
    // SAES requires the dedicated SHSI kernel oscillator (RM0456 / ST HAL RCC).
    if (!(RCC->CR & RCC_CR_SHSIRDY)) {
        RCC->CR |= RCC_CR_SHSION;
        while (!(RCC->CR & RCC_CR_SHSIRDY)) {
            if (ms - start > 50)
                return -1;
        }
    }
    RCC->AHB2ENR1 |= RCC_AHB2ENR1_SAESEN;
    (void)RCC->AHB2ENR1;
    while (SAES->SR & AES_SR_BUSY) {  // initializing after reset
        if (ms - start > 50)
            goto out;
    }
    SAES->CR = 0;
    SAES->ICR = 0xFFFFFFFFu;
    SAES->CR = 1u << AES_CR_KEYSEL_Pos | AES_CR_KEYSIZE;  // DHUK, 256-bit; ECB, encrypt (CHMOD = MODE = 0)
    if (!saes_wait(AES_SR_KEYVALID, false, start))
        goto out;
    SAES->CR |= AES_CR_EN;
    for (int b = 0; b < 2; b++) {
        for (int i = 0; i < 4; i++) {
            uint32_t v;
            memcpy(&v, in + 16 * b + 4 * i, 4);
            SAES->DINR = v;
            ((volatile uint32_t *)&v)[0] = 0;
        }
        if (!saes_wait(AES_ISR_CCF, true, start))
            goto out;
        for (int i = 0; i < 4; i++)
            w[4 * b + i] = SAES->DOUTR;
        if (SAES->ISR & SAES_ERR_MASK)
            goto out;
        SAES->ICR = AES_ICR_CCF;
    }
    if (SAES->ISR & SAES_ERR_MASK)
        goto out;
    sha256_Raw((const uint8_t *)w, sizeof(w), out);
    rc = 0;
out:
    SAES->CR |= AES_CR_IPRST;  // reset: drops the key and any state
    SAES->CR &= ~AES_CR_IPRST;
    SAES->ICR = 0xFFFFFFFFu;
    for (int i = 0; i < 8; i++)
        ((volatile uint32_t *)w)[i] = 0;
    if (rc != 0)
        for (int i = 0; i < 32; i++)
            ((volatile uint8_t *)out)[i] = 0;
    return rc;
}

bool hw_device_bind_is_hardware(void)
{
    return stm32_rdp_protected();
}

// ---- display ----
static hw_display_t *display;

hw_display_t *hw_display(void)
{
    return display;
}

bool hw_test_seed_allowed(void)
{
    return false;
}

const char *hw_port_name(void)
{
    return "stm32u585 (usb-cdc)";
}

int hw_init(void)
{
    gpio_init();
    flash_ecc_init();
    rng_init();
    usb_cdc_init();
    usart_init();
    spi_init();
    i2c_init();
    lcd_config_t lcd = {.controller = LCD_ST7789, .width = 240, .height = 320, .rotation = 2, .invert = true};
    display = lcd_init(&lcd);
    return 0;
}
