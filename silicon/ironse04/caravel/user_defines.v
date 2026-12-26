// ============================================================================
// IronSE-04 ChipFoundry Caravel `user_defines.v` (Power-On GPIO Configuration)
// ============================================================================
// Configures ALL 33 user GPIOs (GPIO 5..37) with valid power-on modes (ZERO
// `GPIO_MODE_INVALID`!). GPIOs 24..34 are set to `GPIO_MODE_USER_STD_ANALOG`
// to expose the 59-FET 5V thick-oxide HV ReRAM periphery rails & probe nodes
// directly on `analog_io[17..27]`.
// ============================================================================
`default_nettype none

`ifndef __USER_DEFINES_H
`define __USER_DEFINES_H

`define GPIO_MODE_INVALID                  13'hXXXX

`define GPIO_MODE_MGMT_STD_INPUT_NOPULL    13'h0403
`define GPIO_MODE_MGMT_STD_INPUT_PULLDOWN  13'h0c01
`define GPIO_MODE_MGMT_STD_INPUT_PULLUP    13'h0801
`define GPIO_MODE_MGMT_STD_OUTPUT          13'h1809
`define GPIO_MODE_MGMT_STD_BIDIRECTIONAL   13'h1801
`define GPIO_MODE_MGMT_STD_ANALOG          13'h000b

`define GPIO_MODE_USER_STD_INPUT_NOPULL    13'h0402
`define GPIO_MODE_USER_STD_INPUT_PULLDOWN  13'h0c00
`define GPIO_MODE_USER_STD_INPUT_PULLUP    13'h0800
`define GPIO_MODE_USER_STD_OUTPUT          13'h1808
`define GPIO_MODE_USER_STD_BIDIRECTIONAL   13'h1800
`define GPIO_MODE_USER_STD_OUT_MONITORED   13'h1802
`define GPIO_MODE_USER_STD_ANALOG          13'h000a

// GPIOs 0..4 are fixed by Caravel housekeeping
`define USER_CONFIG_GPIO_5_INIT  `GPIO_MODE_USER_STD_INPUT_PULLUP    // ext_rst_n (active-low)
`define USER_CONFIG_GPIO_6_INIT  `GPIO_MODE_USER_STD_INPUT_PULLUP    // spi_cs_n  (active-low)
`define USER_CONFIG_GPIO_7_INIT  `GPIO_MODE_USER_STD_INPUT_PULLDOWN  // spi_sck
`define USER_CONFIG_GPIO_8_INIT  `GPIO_MODE_USER_STD_INPUT_PULLDOWN  // spi_mosi
`define USER_CONFIG_GPIO_9_INIT  `GPIO_MODE_USER_STD_OUTPUT          // spi_miso
`define USER_CONFIG_GPIO_10_INIT `GPIO_MODE_USER_STD_OUTPUT          // busy_o
`define USER_CONFIG_GPIO_11_INIT `GPIO_MODE_USER_STD_OUTPUT          // locked_o
`define USER_CONFIG_GPIO_12_INIT `GPIO_MODE_USER_STD_OUTPUT          // tamper_o
`define USER_CONFIG_GPIO_13_INIT `GPIO_MODE_USER_STD_INPUT_PULLDOWN  // tamper_in

// Active Metal5 PRNG Tamper Shield (4x RX + 4x TX)
`define USER_CONFIG_GPIO_14_INIT `GPIO_MODE_USER_STD_INPUT_PULLDOWN  // shield_rx[0]
`define USER_CONFIG_GPIO_15_INIT `GPIO_MODE_USER_STD_INPUT_PULLDOWN  // shield_rx[1]
`define USER_CONFIG_GPIO_16_INIT `GPIO_MODE_USER_STD_INPUT_PULLDOWN  // shield_rx[2]
`define USER_CONFIG_GPIO_17_INIT `GPIO_MODE_USER_STD_INPUT_PULLDOWN  // shield_rx[3]
`define USER_CONFIG_GPIO_18_INIT `GPIO_MODE_USER_STD_OUTPUT          // shield_tx[0]
`define USER_CONFIG_GPIO_19_INIT `GPIO_MODE_USER_STD_OUTPUT          // shield_tx[1]
`define USER_CONFIG_GPIO_20_INIT `GPIO_MODE_USER_STD_OUTPUT          // shield_tx[2]
`define USER_CONFIG_GPIO_21_INIT `GPIO_MODE_USER_STD_OUTPUT          // shield_tx[3]

// 59-FET 5V HV ReRAM Periphery Sense-Amp Digital Outputs (1.8V)
`define USER_CONFIG_GPIO_22_INIT `GPIO_MODE_USER_STD_OUTPUT          // periph_dout_s (strict)
`define USER_CONFIG_GPIO_23_INIT `GPIO_MODE_USER_STD_OUTPUT          // periph_dout_l (loose)

// 59-FET 5V HV ReRAM Periphery Direct Analog Pads (analog_io[17..27] = GPIO[24..34])
`define USER_CONFIG_GPIO_24_INIT `GPIO_MODE_USER_STD_ANALOG          // analog_io[17]: vpp (4.2V)
`define USER_CONFIG_GPIO_25_INIT `GPIO_MODE_USER_STD_ANALOG          // analog_io[18]: vset (3.2V)
`define USER_CONFIG_GPIO_26_INIT `GPIO_MODE_USER_STD_ANALOG          // analog_io[19]: vrst (3.5V)
`define USER_CONFIG_GPIO_27_INIT `GPIO_MODE_USER_STD_ANALOG          // analog_io[20]: vwl_set (1.9V)
`define USER_CONFIG_GPIO_28_INIT `GPIO_MODE_USER_STD_ANALOG          // analog_io[21]: g_cl (1.0V)
`define USER_CONFIG_GPIO_29_INIT `GPIO_MODE_USER_STD_ANALOG          // analog_io[22]: wl (HV probe)
`define USER_CONFIG_GPIO_30_INIT `GPIO_MODE_USER_STD_ANALOG          // analog_io[23]: bl (HV probe)
`define USER_CONFIG_GPIO_31_INIT `GPIO_MODE_USER_STD_ANALOG          // analog_io[24]: sl (HV probe)
`define USER_CONFIG_GPIO_32_INIT `GPIO_MODE_USER_STD_ANALOG          // analog_io[25]: bl_sa (probe)
`define USER_CONFIG_GPIO_33_INIT `GPIO_MODE_USER_STD_ANALOG          // analog_io[26]: ns_cmp (probe)
`define USER_CONFIG_GPIO_34_INIT `GPIO_MODE_USER_STD_ANALOG          // analog_io[27]: nl_cmp (probe)

// 59-FET HV ReRAM Periphery External 1.8V Digital Trigger Inputs
`define USER_CONFIG_GPIO_35_INIT `GPIO_MODE_USER_STD_INPUT_PULLDOWN  // en_rd
`define USER_CONFIG_GPIO_36_INIT `GPIO_MODE_USER_STD_INPUT_PULLDOWN  // en_set
`define USER_CONFIG_GPIO_37_INIT `GPIO_MODE_USER_STD_INPUT_PULLDOWN  // en_rst

`endif // __USER_DEFINES_H
`default_nettype wire
