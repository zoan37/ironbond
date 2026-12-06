#include "app.h"
#include "hw/hw.h"
#include "hw/zeroize.h"
#include "mpu.h"
#include "stm32u585xx.h"

void hw_systick_init(void);
extern uint8_t _ssecret_bss[];
extern uint8_t _esecret_bss[];

int main(void)
{
    stm32_mpu_init();  // strict W^X (Code [_sflash,_eflash) RO+X; SRAM/periph/flashstore XN) + MSPLIM == _stack_limit
    hw_zeroize(_ssecret_bss, (size_t)(_esecret_bss - _ssecret_bss));
    hw_systick_init();
    __enable_irq();
    hw_init();
    app_init();
    for (;;) {
        app_tick();
        hw_delay_ms(5);
    }
}
