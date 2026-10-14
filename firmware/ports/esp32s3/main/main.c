#include "app.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hw/hw.h"

void app_main(void)
{
    ESP_LOGW("clearsign", "DEV BOARD: throwaway seeds only");
    hw_init();
    app_init();
    for (;;) {
        app_tick();
        vTaskDelay(pdMS_TO_TICKS(5));
    }
}
