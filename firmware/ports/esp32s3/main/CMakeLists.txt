idf_component_register(
    SRCS main.c hw_esp32.c
    PRIV_REQUIRES hw lcd ui wallet nvs_flash trezor_crypto bootloader_support heap freertos esp_driver_gpio esp_driver_spi esp_driver_i2c
                  esp_driver_usb_serial_jtag esp_hw_support esp_timer)
