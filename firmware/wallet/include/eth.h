// Ethereum (and Hyperliquid, same key and address) helpers.
#pragma once

#include <stdint.h>

#define ETH_ADDR_STR 43  // "0x" + 40 hex + NUL

// 20-byte address -> EIP-55 checksummed "0x..." string.
void eth_checksum_address(const uint8_t addr[20], char out[ETH_ADDR_STR]);

// Private key -> checksummed address. Returns 0 on success.
int eth_address(const uint8_t priv[32], char out[ETH_ADDR_STR]);
