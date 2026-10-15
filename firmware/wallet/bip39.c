#include "bip39.h"

#include <string.h>

#include "hw/zeroize.h"
#include "pbkdf2.h"
#include "sha2.h"

int bip39_word_index(const char *word, size_t len)
{
    int lo = 0, hi = BIP39_WORDLIST_LEN - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        const char *w = bip39_wordlist[mid];
        int c = strncmp(w, word, len);
        if (c == 0)
            c = w[len] ? 1 : 0;  // w is longer than word
        if (c == 0)
            return mid;
        if (c < 0)
            lo = mid + 1;
        else
            hi = mid - 1;
    }
    return -1;
}

static int bit(const uint8_t *buf, size_t i)
{
    return (buf[i / 8] >> (7 - i % 8)) & 1;
}

int bip39_from_entropy(const uint8_t *ent, size_t len, char *out, size_t cap)
{
    if (len < 16 || len > 32 || len % 4)
        return -1;
    uint8_t buf[33], hash[32];
    memcpy(buf, ent, len);
    sha256_Raw(ent, len, hash);
    buf[len] = hash[0];  // checksum is the first len/4 bits of the hash (<= 8)
    hw_zeroize(hash, sizeof(hash));
    size_t words = (len * 8 + len / 4) / 11, o = 0;
    for (size_t w = 0; w < words; w++) {
        int idx = 0;
        for (size_t b = 0; b < 11; b++)
            idx = (idx << 1) | bit(buf, w * 11 + b);
        const char *word = bip39_wordlist[idx];
        size_t wl = strlen(word);
        if (o + wl + 2 > cap) {
            hw_zeroize(buf, sizeof(buf));
            return -1;
        }
        if (w)
            out[o++] = ' ';
        memcpy(out + o, word, wl);
        o += wl;
    }
    out[o] = 0;
    hw_zeroize(buf, sizeof(buf));
    return 0;
}

int bip39_check(const char *mnemonic, uint8_t *ent, size_t *ent_len)
{
    uint8_t bits[33] = {0}, hash[32];
    size_t nbits = 0;
    const char *p = mnemonic;
    while (*p) {
        const char *e = strchr(p, ' ');
        size_t wl = e ? (size_t)(e - p) : strlen(p);
        int idx = bip39_word_index(p, wl);
        if (idx < 0 || nbits + 11 > sizeof(bits) * 8)
            goto fail;
        for (int b = 10; b >= 0; b--, nbits++)
            if ((idx >> b) & 1)
                bits[nbits / 8] |= 0x80 >> (nbits % 8);
        p += wl;
        if (*p == ' ' && *++p == 0)
            goto fail;  // trailing space
    }
    size_t words = nbits / 11;
    if (words < 12 || words > 24 || words % 3)
        goto fail;
    size_t elen = words * 11 * 32 / 33 / 8, cs = words / 3;
    sha256_Raw(bits, elen, hash);
    if ((hash[0] >> (8 - cs)) != (bits[elen] >> (8 - cs)))
        goto fail;
    if (ent) {
        memcpy(ent, bits, elen);
        *ent_len = elen;
    }
    hw_zeroize(bits, sizeof(bits));
    hw_zeroize(hash, sizeof(hash));
    return 0;
fail:
    hw_zeroize(bits, sizeof(bits));
    hw_zeroize(hash, sizeof(hash));
    return -1;
}

int bip39_to_seed(const char *mnemonic, const char *passphrase, uint8_t seed[BIP39_SEED_LEN])
{
    uint8_t salt[8 + 256];
    size_t plen = strlen(passphrase);
    if (plen > 256)
        return -1;
    for (size_t i = 0; i < plen; i++)
        if ((uint8_t)passphrase[i] > 0x7E || (uint8_t)passphrase[i] < 0x20)
            return -1;
    memcpy(salt, "mnemonic", 8);
    memcpy(salt + 8, passphrase, plen);
    pbkdf2_hmac_sha512((const uint8_t *)mnemonic, strlen(mnemonic), salt, 8 + plen, 2048, seed, BIP39_SEED_LEN);
    hw_zeroize(salt, sizeof(salt));
    return 0;
}

int bip39_prefix(const char *prefix, char next[27], int *exact, int *first)
{
    size_t pl = strlen(prefix);
    int count = 0, seen[26] = {0};
    *exact = -1, *first = -1;
    for (int i = 0; i < BIP39_WORDLIST_LEN; i++) {
        const char *w = bip39_wordlist[i];
        if (strncmp(w, prefix, pl))
            continue;
        if (*first < 0)
            *first = i;
        count++;
        if (!w[pl])
            *exact = i;
        else
            seen[w[pl] - 'a'] = 1;
    }
    int n = 0;
    for (int c = 0; c < 26; c++)
        if (seen[c])
            next[n++] = (char)('a' + c);
    next[n] = 0;
    return count;
}
