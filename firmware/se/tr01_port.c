// libtropic's platform port on our hw/ layer: SPI bus HW_SPI_SE1, chip select
// HW_PIN_SE1_CS, hw_rng for its randomness. Devices only (tests use upstream's
// TCP port to the TROPIC01 model).
#include <stdarg.h>

#include "hw/hw.h"
#include "libtropic_common.h"
#include "libtropic_port.h"

lt_ret_t lt_port_init(lt_l2_state_t *s2)
{
    (void)s2;
    hw_gpio_write(HW_PIN_SE1_CS, 1);
    return LT_OK;
}

lt_ret_t lt_port_deinit(lt_l2_state_t *s2)
{
    (void)s2;
    hw_gpio_write(HW_PIN_SE1_CS, 1);
    return LT_OK;
}

lt_ret_t lt_port_spi_csn_low(lt_l2_state_t *s2)
{
    (void)s2;
    hw_gpio_write(HW_PIN_SE1_CS, 0);
    return LT_OK;
}

lt_ret_t lt_port_spi_csn_high(lt_l2_state_t *s2)
{
    (void)s2;
    hw_gpio_write(HW_PIN_SE1_CS, 1);
    return LT_OK;
}

// Full duplex, in place at buff + offset (as upstream's STM32 ports do).
lt_ret_t lt_port_spi_transfer(lt_l2_state_t *s2, uint8_t offset, uint16_t tx_len, uint32_t timeout_ms)
{
    (void)timeout_ms;  // hw_spi_xfer has its own
    if ((size_t)offset + tx_len > TR01_L1_LEN_MAX)
        return LT_L1_DATA_LEN_ERROR;
    return hw_spi_xfer(HW_SPI_SE1, s2->buff + offset, s2->buff + offset, tx_len) == 0 ? LT_OK : LT_HAL_ERROR;
}

lt_ret_t lt_port_delay(lt_l2_state_t *s2, uint32_t ms)
{
    (void)s2;
    hw_delay_ms(ms);
    return LT_OK;
}

lt_ret_t lt_port_random_bytes(lt_l2_state_t *s2, void *buff, size_t count)
{
    (void)s2;
    hw_rng_fill(buff, count);
    return LT_OK;
}

int lt_port_log(const char *format, ...)
{
    (void)format;  // logging is compiled out (LT_LOG_ENABLE_* = 0)
    return 0;
}
