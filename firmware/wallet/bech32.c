#include "bech32.h"

#include <string.h>

enum { BECH32 = 1, BECH32M = 0x2bc830a3 };
static const char CHARSET[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

static uint32_t polymod_step(uint32_t pre)
{
    uint8_t b = (uint8_t)(pre >> 25);
    return ((pre & 0x1FFFFFF) << 5) ^ (-((b >> 0) & 1u) & 0x3b6a57b2u) ^ (-((b >> 1) & 1u) & 0x26508e6du) ^
           (-((b >> 2) & 1u) & 0x1ea119fau) ^ (-((b >> 3) & 1u) & 0x3d4233ddu) ^ (-((b >> 4) & 1u) & 0x2a1462b3u);
}

static uint32_t hrp_checksum(const char *hrp)
{
    uint32_t chk = 1;
    for (const char *c = hrp; *c; c++)
        chk = polymod_step(chk) ^ ((uint8_t)*c >> 5);
    chk = polymod_step(chk);
    for (const char *c = hrp; *c; c++)
        chk = polymod_step(chk) ^ ((uint8_t)*c & 0x1f);
    return chk;
}

// Regroup bits (8 -> 5 with padding, 5 -> 8 strict). -1 on invalid padding.
static int convert_bits(uint8_t *out, size_t *outlen, int outbits, const uint8_t *in, size_t inlen, int inbits, int pad)
{
    uint32_t val = 0, maxv = (1u << outbits) - 1;
    int bits = 0;
    for (size_t i = 0; i < inlen; i++) {
        val = (val << inbits) | in[i];
        bits += inbits;
        while (bits >= outbits) {
            bits -= outbits;
            out[(*outlen)++] = (uint8_t)((val >> bits) & maxv);
        }
    }
    if (pad) {
        if (bits)
            out[(*outlen)++] = (uint8_t)((val << (outbits - bits)) & maxv);
    } else if (bits >= inbits || ((val << (outbits - bits)) & maxv)) {
        return -1;
    }
    return 0;
}

int segwit_addr_encode(char *out, size_t cap, const char *hrp, int witver, const uint8_t *prog, size_t prog_len)
{
    uint8_t data[65];
    if (!out || !hrp || !prog)
        return -1;
    size_t dlen = 0, hlen = strlen(hrp);
    if (hlen == 0 || hlen > 83)
        return -1;
    for (size_t i = 0; i < hlen; i++) {
        char c = hrp[i];
        if (c < 33 || c > 126 || (c >= 'A' && c <= 'Z'))
            return -1;
    }
    if (witver < 0 || witver > 16 || prog_len < 2 || prog_len > 40 || (witver == 0 && prog_len != 20 && prog_len != 32))
        return -1;
    data[dlen++] = (uint8_t)witver;
    convert_bits(data, &dlen, 5, prog, prog_len, 8, 1);
    if (hlen + 1 + dlen + 6 > 90 || hlen + 1 + dlen + 6 + 1 > cap)
        return -1;
    uint32_t chk = hrp_checksum(hrp);
    memcpy(out, hrp, hlen);
    char *o = out + hlen;
    *o++ = '1';
    for (size_t i = 0; i < dlen; i++) {
        chk = polymod_step(chk) ^ data[i];
        *o++ = CHARSET[data[i]];
    }
    for (int i = 0; i < 6; i++)
        chk = polymod_step(chk);
    chk ^= witver == 0 ? BECH32 : BECH32M;
    for (int i = 0; i < 6; i++)
        *o++ = CHARSET[(chk >> ((5 - i) * 5)) & 31];
    *o = 0;
    return 0;
}

int segwit_addr_decode(int *witver, uint8_t *prog, size_t *prog_len, const char *hrp, const char *addr)
{
    if (!witver || !prog || !prog_len || !hrp || !addr)
        return -1;
    size_t len = strlen(addr), hlen = strlen(hrp);
    if (hlen == 0 || len < 8 || len > 90 || len < hlen + 8)
        return -1;
    int lower = 0, upper = 0;
    for (size_t i = 0; i < len; i++) {
        char c = addr[i];
        if (c < 33 || c > 126)
            return -1;
        lower |= c >= 'a' && c <= 'z';
        upper |= c >= 'A' && c <= 'Z';
    }
    if (lower && upper)
        return -1;
    size_t sep = len;
    while (sep > 0 && addr[sep - 1] != '1')
        sep--;
    if (sep == 0 || sep - 1 != hlen || len - sep < 6)
        return -1;
    for (size_t i = 0; i < hlen; i++) {
        char c = addr[i];
        if (c >= 'A' && c <= 'Z')
            c += 32;
        if (c != hrp[i])
            return -1;
    }
    uint8_t data[90];
    size_t dlen = len - sep;
    uint32_t chk = hrp_checksum(hrp);
    for (size_t i = 0; i < dlen; i++) {
        char c = addr[sep + i];
        if (c >= 'A' && c <= 'Z')
            c += 32;
        const char *p = strchr(CHARSET, c);
        if (!p || !c)
            return -1;
        data[i] = (uint8_t)(p - CHARSET);
        chk = polymod_step(chk) ^ data[i];
    }
    if (dlen < 7 || dlen - 7 > 64)  // max 40-byte witness program = 64 five-bit symbols
        return -1;
    *witver = data[0];
    if (*witver > 16 || chk != (uint32_t)(*witver == 0 ? BECH32 : BECH32M))
        return -1;
    *prog_len = 0;
    if (convert_bits(prog, prog_len, 8, data + 1, dlen - 7, 5, 0))
        return -1;
    if (*prog_len < 2 || *prog_len > 40 || (*witver == 0 && *prog_len != 20 && *prog_len != 32))
        return -1;
    return 0;
}
