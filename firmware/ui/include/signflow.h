// One signing request, from decoded intent to the user's decision:
//   [warning] -> review (OK / < > through every page) -> press (or hold, for
//   risky intents) on the last page -> approved/rejected.
// The same flow serves demo requests and requests from the host.
#pragma once

#include <stdint.h>

#include "hw/display.h"
#include "intent.h"

typedef enum { FLOW_ACTIVE, FLOW_APPROVED, FLOW_REJECTED } flow_result_t;

// Holds before approving: none for plain requests, longer the riskier it is.
#define HOLD_MS_WARN 1500
#define HOLD_MS_DANGER 3000

// in == NULL means the request was refused; why says why.
void signflow_start(hw_display_t *d, const intent_t *in, const char *why);

// Call every few ms with newly pressed and currently held button masks.
flow_result_t signflow_tick(uint8_t pressed, uint8_t held);

// Redraw the current stage (e.g. after returning to this page).
void signflow_redraw(void);
