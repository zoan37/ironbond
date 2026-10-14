#include "eth.h"

#include <stddef.h>

#include "secp.h"
#include "sha3.h"

void eth_checksum_address(const uint8_t addr[20], char out[ETH_ADDR_STR])
{
    static const char hex[] = "0123456789abcdef";
    char lower[40];
    uint8_t h[32];
    for (int i = 0; i < 20; i++) {
        lower[2 * i] = hex[addr[i] >> 4];
        lower[2 * i + 1] = hex[addr[i] & 15];
    }
    keccak_256((const unsigned char *)lower, sizeof(lower), h);
    out[0] = '0', out[1] = 'x';
    for (int i = 0; i < 40; i++) {
        int nibble = (h[i / 2] >> (i % 2 ? 0 : 4)) & 15;
        char c = lower[i];
        out[2 + i] = (c >= 'a' && nibble >= 8) ? c - 32 : c;
    }
    out[42] = 0;
}

int eth_address(const uint8_t priv[32], char out[ETH_ADDR_STR])
{
    const secp256k1_context *ctx = secp_ctx();
    secp256k1_pubkey pub;
    uint8_t ser[65], h[32];
    size_t len = sizeof(ser);
    if (!ctx || !secp256k1_ec_pubkey_create(ctx, &pub, priv))
        return -1;
    secp256k1_ec_pubkey_serialize(ctx, ser, &len, &pub, SECP256K1_EC_UNCOMPRESSED);
    keccak_256(ser + 1, 64, h);  // drop the 0x04 prefix
    eth_checksum_address(h + 12, out);
    return 0;
}
