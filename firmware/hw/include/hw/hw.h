// Portable hardware interface. Everything above this layer (lcd/, ui/, wallet/)
// is plain C with no platform includes; a port (ports/esp32s3, later the
// STM32U585) implements these functions.
#pragma once

#include <stdbool.h>

#include "hw/display.h"
#include "hw/fwupdate.h"
#include "hw/gpio.h"
#include "hw/i2c.h"
#include "hw/rng.h"
#include "hw/spi.h"
#include "hw/storage.h"
#include "hw/time.h"
#include "hw/transport.h"
#include "hw/zeroize.h"

// Configure every pin and bus the board uses. Call once at boot, before anything else.
int hw_init(void);

// Short name of the port, shown on the dev screen ("esp32s3", "host", "stm32u585").
const char *hw_port_name(void);

// Whether this build may fall back to the public test seed when nothing is stored:
// the simulator and QEMU (tests depend on known addresses), never a real board,
// where a missing or unreadable seed must leave no wallet rather than a public one.
bool hw_test_seed_allowed(void);
