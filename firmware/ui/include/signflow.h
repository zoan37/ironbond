// One signing request, from decoded intent to the user's decision:
//   [warning] -> review (OK / < > through every page) -> press (or hold, for
//   risky intents) on the last page -> approved/rejected.
// The same flow serves demo requests and requests from the host.
#pragma once

#include <stdint.h>

#include "hw/display.h"
#include "intent.h"

// Outcomes are far apart in bits, so a corrupted register doesn't become "approved".
typedef enum { FLOW_ACTIVE = 0x0F1E2D3C, FLOW_APPROVED = 0x5AC3A55A, FLOW_REJECTED = 0x24B8DB24 } flow_result_t;

// Holds before approving: none for plain requests, longer the riskier it is.
#define HOLD_MS_WARN 1500
#define HOLD_MS_DANGER 3000

// in == NULL means the request was refused; why says why.
void signflow_start(hw_display_t *d, const intent_t *in, const char *why);

// Call every few ms with newly pressed and currently held button masks.
flow_result_t signflow_tick(uint8_t pressed, uint8_t held);

// FLOW_APPROVED only if the user really approved the current request (a latch set
// at the one place approval happens, cleared by signflow_start / signflow_clear_approval).
// Signing code checks this as well as the returned value: one glitch can't fake both.
uint32_t signflow_approval(void);
void signflow_clear_approval(void);

// Redraw the current stage (e.g. after returning to this page).
void signflow_redraw(void);
