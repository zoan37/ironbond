#include "app.h"
#include "hw/hw.h"
#include "mpu.h"
#include "stm32u585xx.h"

void hw_systick_init(void);

int main(void)
{
    stm32_mpu_init();  // strict W^X (Code [_sflash,_eflash) RO+X; SRAM/periph/flashstore XN) + MSPLIM == _stack_limit
    hw_systick_init();
    __enable_irq();
    hw_init();
    app_init();
    for (;;) {
        app_tick();
        hw_delay_ms(5);
    }
}
