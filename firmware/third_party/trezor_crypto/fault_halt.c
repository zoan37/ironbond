// Ours, not vendored: trezor-crypto calls tc_fault_handler() when a constant-time
// check detects that its loop was cut short (a fault-injection glitch). Never
// continue after that: stop here. On the ESP32 abort() panics and reboots; on the
// final device this should also wipe RAM secrets first.
#include <stdlib.h>

#include "fault_handler.h"

void tc_fault_handler(const char *msg)
{
    (void)msg;
    abort();
}
