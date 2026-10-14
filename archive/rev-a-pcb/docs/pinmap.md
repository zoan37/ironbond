# STM32U585VIT6 pin map (Rev A)

Generated from `MCU_PINS` in `tools/build_schematic.py`. Every alternate function
was checked against KiCad's STM32U585VITx symbol when the schematic was built.

| Pin | Net | Function |
|---|---|---|
| PA11 | `USB_DM` | USB_OTG_FS_DM |
| PA12 | `USB_DP` | USB_OTG_FS_DP |
| PA13 | `SWDIO` | DEBUG_JTMS-SWDIO |
| PA14 | `SWCLK` | DEBUG_JTCK-SWCLK |
| PB3 | `SWO` | DEBUG_JTDO-SWO |
| PA9 | `UART_TX` | USART1_TX |
| PA10 | `UART_RX` | USART1_RX |
| PH3 | `BOOT0` | BOOT0 strap |
| PC14 | `OSC32_IN` | RCC_OSC32_IN |
| PC15 | `OSC32_OUT` | RCC_OSC32_OUT |
| PE13 | `LCD_SCK` | SPI1_SCK |
| PE15 | `LCD_MOSI` | SPI1_MOSI |
| PE12 | `LCD_CS` | GPIO |
| PE11 | `LCD_DC` | GPIO |
| PE10 | `LCD_RST` | GPIO |
| PA4 | `LCD_BL` | DAC1_OUT1 |
| PD12 | `SE_SCL` | I2C4_SCL |
| PD13 | `SE_SDA` | I2C4_SDA |
| PD14 | `SE_RST` | GPIO |
| PD15 | `SE_PWR_EN_N` | GPIO |
| PC0 | `BTN_UP` | GPIO |
| PC1 | `BTN_DOWN` | GPIO |
| PC2 | `BTN_OK` | GPIO |
| PC3 | `BTN_CANCEL` | GPIO |
| PC6 | `CAM_D0` | DCMI_D0 |
| PC7 | `CAM_D1` | DCMI_D1 |
| PC8 | `CAM_D2` | DCMI_D2 |
| PC9 | `CAM_D3` | DCMI_D3 |
| PE4 | `CAM_D4` | DCMI_D4 |
| PD3 | `CAM_D5` | DCMI_D5 |
| PE5 | `CAM_D6` | DCMI_D6 |
| PE6 | `CAM_D7` | DCMI_D7 |
| PD8 | `CAM_HSYNC` | DCMI_HSYNC |
| PB7 | `CAM_VSYNC` | DCMI_VSYNC |
| PD9 | `CAM_PCLK` | DCMI_PIXCLK |
| PA8 | `CAM_XCLK` | RCC_MCO |
| PB8 | `CAM_SCL` | I2C1_SCL |
| PB9 | `CAM_SDA` | I2C1_SDA |
| PD10 | `CAM_PWDN` | GPIO |
| PD11 | `CAM_RST` | GPIO |
| PB0 | `LED_STATUS` | GPIO |
| PC13 | `TAMP_IN1` | TAMP_IN1 |
| PA0 | `TAMP_IN2` | TAMP_IN2 |
| PA1 | `EXP_PA1` | GPIO |
| PA2 | `EXP_PA2` | GPIO |
| PA3 | `EXP_PA3` | GPIO |
| PA5 | `EXP_PA5` | DAC1_OUT2 |
| PA6 | `EXP_PA6` | GPIO |
| PA7 | `EXP_PA7` | GPIO |
| PB4 | `EXP_PB4` | GPIO |
| PB5 | `EXP_PB5` | GPIO |
| PB10 | `EXP_PB10` | GPIO |
| PB12 | `EXP_PB12` | SPI2_NSS |
| PB13 | `EXP_PB13` | SPI2_SCK |
| PB14 | `EXP_PB14` | SPI2_MISO |
| PB15 | `EXP_PB15` | SPI2_MOSI |

Unlisted GPIOs are marked no-connect. HSE (PH0/PH1) is unused: USB runs from
HSI48 trimmed by CRS against USB SOF.
