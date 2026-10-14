#include "app.h"
#include "buttons.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hw/hw.h"
#include "sdkconfig.h"

static const char *TAG = "clearsign";

#if CONFIG_CW_QEMU
void hw_qemu_set_buttons(uint8_t mask);
uint32_t hw_qemu_fb_checksum(void);

static void tick_ms(int ms)
{
    for (int t = 0; t < ms; t += 5) {
        app_tick();
        vTaskDelay(pdMS_TO_TICKS(5));
    }
}

static void press(button_t b)
{
    hw_qemu_set_buttons(BTN_MASK(b));
    tick_ms(60);
    hw_qemu_set_buttons(0);
    tick_ms(60);
    ESP_LOGI(TAG, "QEMU pressed %d, screen fnv=%08lx", b, (unsigned long)hw_qemu_fb_checksum());
}

// Walk every page and both approve/reject paths, then report. The host script
// (tools/qemu_test.sh) checks these lines.
static void qemu_script(void)
{
    press(BTN_APPROVE);  // status: new RNG sample
    press(BTN_RIGHT);    // test wallet: derives the address on first view
    press(BTN_RIGHT);    // Hyperliquid review
    press(BTN_APPROVE);
    press(BTN_RIGHT);    // ETH review
    press(BTN_REJECT);
    press(BTN_RIGHT);    // wraps to status
    press(BTN_LEFT);     // wraps back to ETH
    ESP_LOGI(TAG, "QEMU-RESULT selftest=%s min_free_heap=%u stack_free=%u",
             app_selftest_result() == 0 ? "pass" : "FAIL", (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT),
             (unsigned)uxTaskGetStackHighWaterMark(NULL));
    ESP_LOGI(TAG, "QEMU-DONE");
}
#endif

void app_main(void)
{
    ESP_LOGW(TAG, "DEV BOARD: throwaway seeds only");
    hw_init();
    app_init();
    if (app_selftest_result() != 0)
        ESP_LOGE(TAG, "SELF-TEST FAILED: do not use this build");
    else
        ESP_LOGI(TAG, "self-test pass");
#if CONFIG_CW_QEMU
    qemu_script();
#endif
    for (;;) {
        app_tick();
        vTaskDelay(pdMS_TO_TICKS(5));
    }
}
