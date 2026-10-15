#include "app.h"
#include "hw/hw.h"
#include "stm32u585xx.h"

void hw_systick_init(void);

int main(void)
{
    hw_systick_init();
    hw_init();
    app_init();
    for (;;) {
        app_tick();
        hw_delay_ms(5);
    }
}
