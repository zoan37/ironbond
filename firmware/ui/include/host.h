// Serves requests from the host (computer) over hw_transport. While a request
// is on screen it owns the display and the buttons.
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "hw/display.h"

void host_init(hw_display_t *d);

// Poll the transport and drive the current request. Returns true while a host
// request owns the screen; when it returns false after being true, the caller
// should redraw its own page.
bool host_tick(uint8_t pressed, uint8_t held);

// While blocked (e.g. during seed creation), every request is answered "busy".
void host_set_blocked(bool blocked);

// True while a request waits for the user (for the simulator's auto-approve mode).
bool host_waiting_for_user(void);

// True while an already-approved multi-frame host session (Monero key-image sync,
// Monero tx build/sign, PSBT/PQ download) is actively exchanging frames.
bool host_session_active(uint32_t now_ms);

// Explicitly reject any pending host prompt (e.g. before locking the device) so
// the computer is notified immediately instead of waiting for a timeout.
void host_cancel_pending(const char *reason);

// Wipe all RAM-resident host session buffers (addresses, intents, uploads, digests).
void host_clear_ram(void);
