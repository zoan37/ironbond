// Bech32 (BIP173) and bech32m (BIP350) SegWit addresses. Witness v0 uses bech32,
// v1+ (Taproot and later) bech32m.
#pragma once

#include <stddef.h>
#include <stdint.h>

// hrp "bc" / "tb". out needs 91 bytes. 0 on success.
int segwit_addr_encode(char *out, size_t cap, const char *hrp, int witver, const uint8_t *prog, size_t prog_len);

// Strict decode (checksum variant must match the version, lowercase or uppercase
// only, BIP141 program lengths). 0 on success.
int segwit_addr_decode(int *witver, uint8_t *prog, size_t *prog_len, const char *hrp, const char *addr);
