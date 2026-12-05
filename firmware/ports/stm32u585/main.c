#include "app.h"
#include "hw/hw.h"
#include "mpu.h"
#include "stm32u585xx.h"

void hw_systick_init(void);

int main(void)
{
    stm32_mpu_init(64u * 1024u);  // strict W^X (SRAM/peripherals/flashstore XN) + MSPLIM guard
    hw_systick_init();
    __enable_irq();
    hw_init();
    app_init();
    for (;;) {
        app_tick();
        hw_delay_ms(5);
    }
}
