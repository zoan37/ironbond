// TROPIC01 driver: one of the three secrets behind the PIN (docs/key-storage.md).
//
// PIN gating is TROPIC01's MAC-and-Destroy, following Tropic Square's PIN
// verification scheme (application note ODN_TR01_app_002, libtropic's
// mac_and_destroy example). Each PIN attempt consumes one M&D slot inside the
// chip; a wrong PIN destroys it, so after max_attempts wrong PINs the secret
// can't be recomputed by anyone, including us. The attempt is counted (and the
// counter written to the chip) before the PIN is checked, so cutting power
// mid-check doesn't buy a free guess.
//
// "proof" is what the keystore derives from the PIN for this chip (32 bytes); the
// chip never sees the PIN itself. Every call opens and closes its own secure
// session (X25519 + AES-GCM, paired with host key slot 0).
#pragma once

#include <stdint.h>

#include "libtropic.h"
#include "se.h"

#define TR01_MAX_ATTEMPTS 10     // M&D slots used (the chip has 128)
#define TR01_RMEM_SLOT 510       // R-memory slots 510 and 511: the scheme's counter and ciphertexts, alternating

// The caller sets up h (h->l2.device = port device, h->l3.crypto_ctx = crypto context).
bool tr01_probe(lt_handle_t *h);
int tr01_selftest_ro(lt_handle_t *h, char *out, size_t cap);
se_rc_t tr01_random(lt_handle_t *h, uint8_t *out, size_t len);
se_rc_t tr01_provision(lt_handle_t *h, const uint8_t proof[32], uint8_t max_attempts, uint8_t secret[32]);
se_rc_t tr01_release(lt_handle_t *h, const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left);
se_rc_t tr01_attempts_left(lt_handle_t *h, uint8_t *left);
se_rc_t tr01_wipe(lt_handle_t *h);
