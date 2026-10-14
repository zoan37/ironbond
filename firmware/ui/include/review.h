// The clear-signing review screen: what every signature request is shown as.
// Rule: if the firmware can't fill in every field from data it decoded itself,
// it refuses to sign. There is no blind-sign fallback.
#pragma once

#include "hw/display.h"

typedef struct {
    const char *label;  // "Amount", "To", "Fee", ...
    const char *value;
    int is_address;     // drawn in full, grouped in 4s, never truncated
} review_field_t;

typedef struct {
    const char *network;   // big banner: "HYPERLIQUID", "ETHEREUM", ...
    hw_color_t network_color;
    const char *action;    // "Withdraw", "Approve agent", ...
    const review_field_t *fields;
    int nfields;
    const char *hint;      // if set, shown instead of the Reject / Approve bar
} review_t;

void review_draw(hw_display_t *d, const review_t *r);
