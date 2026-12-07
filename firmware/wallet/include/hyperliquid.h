// Hyperliquid user-signed actions (EIP-712, "HyperliquidSignTransaction"
// domain): the actions a cold key should sign. Trading goes through an agent
// key; L1 "phantom agent" actions are deliberately not supported here.
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "intent.h"

typedef enum {
    HL_WITHDRAW = 0,
    HL_USD_SEND = 1,
    HL_SPOT_SEND = 2,
    HL_APPROVE_AGENT = 3,
    HL_C_DEPOSIT = 4,
    HL_C_WITHDRAW = 5,
    HL_TOKEN_DELEGATE = 6,
    HL_USD_CLASS_TRANSFER = 7,
    HL_APPROVE_BUILDER_FEE = 8,
    HL_ACCEPT_TERMS = 9,
    HL_SEND_ASSET = 10,
} hl_kind_t;

typedef struct {
    hl_kind_t kind;
    bool mainnet;                 // hyperliquidChain "Mainnet" / "Testnet"
    uint64_t signature_chain_id;  // EIP-712 domain chainId (any chain; SDK uses 0x66eee)
    char destination[43];         // withdraw / usdSend / spotSend / sendAsset / validator / builder
    char amount[32];              // decimal string (or maxFeeRate e.g. "0.01%")
    char token[80];               // spotSend / sendAsset: "NAME:0x<token id>" or collateral symbol (e.g. "USDC")
    char agent_address[43];       // approveAgent
    char agent_name[33];          // approveAgent, may be empty
    char source_dex[32];          // sendAsset: "" (Perps), "spot", or HIP-3 DEX name
    char destination_dex[32];     // sendAsset: "" (Perps), "spot", or HIP-3 DEX name
    char from_sub_account[43];    // sendAsset: "" (main account) or lowercase 0x subaccount address
    uint64_t time_or_nonce;       // ms timestamp ("time" or "nonce")
    uint64_t wei;                 // cDeposit / cWithdraw / tokenDelegate (1e-8 HYPE)
    bool flag;                    // tokenDelegate: isUndelegate; usdClassTransfer: toPerp
} hl_action_t;

// Validates the fields (formats the device can show unambiguously). -1 + *why on error.
int hl_validate(const hl_action_t *a, const char **why);
void hl_digest(const hl_action_t *a, uint8_t digest[32]);
int hl_intent(const hl_action_t *a, intent_t *out, const char **why);

// ms since epoch -> "2025-10-15 14:00:00 UTC".
void hl_format_time(uint64_t ms, char *out, int cap);
// Unix seconds as a UTC date; past year 9999 as "never (year > 9999)", so no
// value can wrap around to a near date.
void format_utc(uint64_t secs, char *out, int cap);
