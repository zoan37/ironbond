// PIN lifecycle: locked at boot when a PIN is set, set-a-PIN flow (with the
// option to remember the passphrase under the PIN), lock now, wipe after 10
// wrong PINs. While any of this owns the screen, host requests get "busy".
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "hw/display.h"

// At boot. Returns true if the device starts locked (a PIN is set).
bool security_init(hw_display_t *d);
// The SECURITY page in the app, and OK / X on it (returns true if a flow started).
void security_draw_page(void);
bool security_page_ok(void);
bool security_page_manage(void);
// Lock immediately (wipes all RAM secrets and enters UNLOCK). Returns true if locked.
bool security_lock_now(void);
// True while the device is already locked (unlock prompt or locked recovery screen).
bool security_is_locked(void);
// Scrub security module's own in-RAM PIN/state buffers (called by emergency fault scrub).
void security_clear_ram(void);
// True while a security flow owns the screen and buttons.
bool security_tick(uint8_t pressed, uint8_t held);
// The wallet in RAM was just created or restored, so it isn't (yet) the stored one.
void security_seed_replaced(void);
// The session passphrase in RAM was changed via PASSPHRASE flow.
void security_passphrase_changed(void);
// True when a PIN-protected keystore exists in flash (not interrupted) so idle lock can engage.
bool security_can_lock(void);
// True when the wallet in RAM is the one stored under the PIN (and setup is not interrupted).
bool security_seed_stored(void);
// True when a passphrase is stored encrypted under the PIN in flash.
bool security_passphrase_stored(void);
// True when the active session passphrase matches what is stored under the PIN.
bool security_passphrase_matches_stored(void);
