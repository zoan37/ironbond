// OpenSea Seaport 1.6 off-chain order clear-signing (EIP-712).
// Verifying contract: 0x0000000000000068F116a894984e2DB1123eB395 (canonical on
// Ethereum, Arbitrum, Base, Optimism, Sepolia).
//
// Supports any ERC-721 / ERC-1155 NFT contract address (no collection allowlist
// required), native ETH/HYPE, and known ERC-20 tokens. Refuses criteria/wildcard
// orders and flags zero-consideration giveaways as RISK_DANGER.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "intent.h"

#define SEAPORT_MAX_OFFER 2
#define SEAPORT_MAX_CONSID 4

typedef enum {
    SEAPORT_NATIVE = 0,
    SEAPORT_ERC20 = 1,
    SEAPORT_ERC721 = 2,
    SEAPORT_ERC1155 = 3,
} seaport_item_type_t;

typedef struct {
    uint8_t item_type;       // 0=NATIVE, 1=ERC20, 2=ERC721, 3=ERC1155
    uint8_t token[20];
    uint8_t identifier[32];  // uint256 BE (tokenId)
    uint8_t start_amount[32];
    uint8_t end_amount[32];
    uint8_t recipient[20];   // consideration items only
} seaport_item_t;

typedef struct {
    uint64_t chain_id;
    uint8_t offerer[20];
    uint8_t zone[20];
    uint8_t order_type;      // 0..3 (FULL/PARTIAL x OPEN/RESTRICTED)
    uint64_t start_time;
    uint64_t end_time;
    uint8_t zone_hash[32];
    uint8_t salt[32];
    uint8_t conduit_key[32];
    uint8_t counter[32];
    seaport_item_t offer[SEAPORT_MAX_OFFER];
    uint8_t n_offer;
    seaport_item_t consideration[SEAPORT_MAX_CONSID];
    uint8_t n_consid;
} seaport_order_t;

extern const uint8_t SEAPORT_1_6_ADDRESS[20];

// Parse canonical binary order blob from host T_RAW (offerer is filled by caller).
int seaport_parse_raw(const uint8_t *raw, size_t len, seaport_order_t *out, const char **why);
void seaport_digest(const seaport_order_t *o, uint8_t digest[32]);
int seaport_intent(const seaport_order_t *o, const uint8_t signer[20], intent_t *in, const char **why);
