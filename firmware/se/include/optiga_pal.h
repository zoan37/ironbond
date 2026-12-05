// Our OPTIGA Trust M platform layer (optiga_pal.c).
#pragma once

// Run due library timer events, or sleep 1 ms. Called while waiting for an operation.
void optiga_pal_poll(void);
// Disarm any pending timer callback so an aborted/timed-out operation becomes quiescent.
void optiga_pal_cancel(void);
