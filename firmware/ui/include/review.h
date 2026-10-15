// Screens for a signing request. Everything shown comes from an intent the
// device decoded itself; there is no blind-sign screen.
#pragma once

#include "hw/display.h"
#include "intent.h"

// hint: bottom bar text; NULL draws the standard Reject / Approve bar.
void review_draw(hw_display_t *d, const intent_t *in, const char *hint);

// One page of a review that may not fit one screen; returns the page count.
// Nothing is ever drawn where it can't be seen: long reviews become pages.
int review_draw_page(hw_display_t *d, const intent_t *in, const char *hint, int page);

// Full-screen warning before the review (amber for WARN, red for DANGER).
void review_draw_warning(hw_display_t *d, const intent_t *in);

// Request the device can't explain, so it won't sign it.
void review_draw_refused(hw_display_t *d, const char *network, const char *why);

// Hold-to-confirm progress in the bottom bar, 0..1000.
void review_draw_hold(hw_display_t *d, int permille, risk_t risk);

void review_draw_result(hw_display_t *d, int approved, const char *detail);
