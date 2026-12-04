// What a signing request *means*, decoded by the device itself. The UI only
// renders an intent; it never sees raw request bytes. Anything that can't be
// turned into an intent is refused (no blind signing).
#pragma once

#include <stdint.h>

#define INTENT_MAX_FIELDS 18

typedef enum {
    RISK_NONE,    // plain review, press to approve
    RISK_WARN,    // warning screen first, hold to approve
    RISK_DANGER,  // red warning screen first, hold to approve
} risk_t;

typedef struct {
    char label[28];
    char value[112];  // a Monero integrated address is 106 characters
    uint8_t is_address;  // drawn in full, grouped, never truncated
} intent_field_t;

typedef struct {
    char network[20];      // banner: "ETHEREUM", "HYPERLIQUID"
    uint32_t network_rgb;  // banner color, 0xRRGGBB
    char action[32];       // "Send", "Withdraw", "Approve USDC"
    intent_field_t fields[INTENT_MAX_FIELDS];
    int nfields;
    risk_t risk;
    char warning[160];     // shown on its own screen when risk != RISK_NONE
    // Set by decoders so policy (policy.h) can check them against what this wallet has seen.
    uint8_t has_recipient, recipient[20];  // where funds go
    uint8_t has_agent, agent[20];          // Hyperliquid agent being approved
    uint8_t overflow;  // a field didn't fit (too many, or too long): the request is refused, never shown cut
} intent_t;

// Helpers for decoders.
void intent_init(intent_t *in, const char *network, uint32_t rgb, const char *action);
void intent_add(intent_t *in, const char *label, const char *value, int is_address);
