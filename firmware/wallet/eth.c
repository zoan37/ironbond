#include "eth.h"

#include "ct.h"

#include <stddef.h>
#include <string.h>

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
    if (!ctx)
        return -1;
    secp256k1_pubkey pub;
    uint8_t ser[65], h[32];
    size_t len = sizeof(ser);
    int ok = secp256k1_ec_pubkey_create(ctx, &pub, priv);
    ct_declassify(&ok, sizeof(ok));
    if (!ok)
        return -1;
    ct_declassify(&pub, sizeof(pub));  // the address is public
    secp256k1_ec_pubkey_serialize(ctx, ser, &len, &pub, SECP256K1_EC_UNCOMPRESSED);
    keccak_256(ser + 1, 64, h);  // drop the 0x04 prefix
    eth_checksum_address(h + 12, out);
    return 0;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int eth_parse_address(const char *s, uint8_t out[20])
{
    int lower = 0, upper = 0;
    if (s[0] != '0' || s[1] != 'x')
        return -1;
    for (int i = 0; i < 40; i++) {
        char c = s[2 + i];
        int v = hexval(c);
        if (v < 0)
            return -1;
        lower |= (c >= 'a' && c <= 'f');
        upper |= (c >= 'A' && c <= 'F');
        if (i % 2 == 0)
            out[i / 2] = (uint8_t)(v << 4);
        else
            out[i / 2] |= (uint8_t)v;
    }
    if (s[42] != 0)
        return -1;
    if (lower && upper) {
        char check[ETH_ADDR_STR];
        eth_checksum_address(out, check);
        if (strncmp(check + 2, s + 2, 40) != 0)
            return -1;
    }
    return 0;
}
