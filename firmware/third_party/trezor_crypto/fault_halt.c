// Ours, not vendored: trezor-crypto calls tc_fault_handler() when a constant-time
// check detects that its loop was cut short (a fault-injection glitch). Never
// continue after that: stop here. On the ESP32 abort() panics and reboots; on the
// final device this should also wipe RAM secrets first.
#include <stddef.h>
#include <stdlib.h>

#include "fault_handler.h"

// Strong override in firmware/ui/fault.c wipes all RAM secrets; weak no-op in standalone unit tests.
void __attribute__((weak)) ironbond_emergency_scrub(void) {}

void tc_fault_handler(const char *msg)
{
    (void)msg;
    ironbond_emergency_scrub();
    abort();
}

// Ours: trezor-crypto's random_buffer is renamed to this at compile time (see
// CMakeLists.txt). Only Ed25519 CoSi nonces would call it, and nothing here
// uses CoSi. Halting beats handing out non-hardware randomness.
void ironbond_no_software_rng(unsigned char *buf, size_t len);
void ironbond_no_software_rng(unsigned char *buf, size_t len)
{
    (void)buf, (void)len;
    ironbond_emergency_scrub();
    abort();
}
