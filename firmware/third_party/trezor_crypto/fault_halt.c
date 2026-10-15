// Ours, not vendored: trezor-crypto calls tc_fault_handler() when a constant-time
// check detects that its loop was cut short (a fault-injection glitch). Never
// continue after that: stop here. On the ESP32 abort() panics and reboots; on the
// final device this should also wipe RAM secrets first.
#include <stddef.h>
#include <stdlib.h>

#include "fault_handler.h"

void tc_fault_handler(const char *msg)
{
    (void)msg;
    abort();
}

// Ours: trezor-crypto's random_buffer is renamed to this at compile time (see
// CMakeLists.txt). Only Ed25519 CoSi nonces would call it, and nothing here
// uses CoSi. Halting beats handing out non-hardware randomness.
void clearsign_no_software_rng(unsigned char *buf, size_t len);
void clearsign_no_software_rng(unsigned char *buf, size_t len)
{
    (void)buf, (void)len;
    abort();
}
