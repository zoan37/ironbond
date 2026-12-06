#include "bip39.h"

#include <string.h>

#include "ct.h"
#include "hw/zeroize.h"
#include "pbkdf2.h"
#include "sha2.h"

// Constant time: compares against all 2048 words and does the same work whatever
// the word is. (A binary search's path would reveal which word it is to a timing
// or power-analysis attacker during a restore.) The length is public.
int bip39_word_index(const char *word, size_t len)
{
    if (len == 0 || len > 8)
        return -1;
    uint8_t w[8] = {0};
    memcpy(w, word, len);
    uint32_t found = 0, idx = 0;
    for (uint32_t i = 0; i < BIP39_WORDLIST_LEN; i++) {
        const char *c = bip39_wordlist[i];  // public: branching on it is fine
        uint8_t cand[8] = {0};
        for (int j = 0; j < 8 && c[j]; j++)
            cand[j] = (uint8_t)c[j];
        uint32_t d = 0;
        for (int j = 0; j < 8; j++)
            d |= (uint32_t)(cand[j] ^ w[j]);
        uint32_t eq = (uint32_t)(((uint64_t)d - 1) >> 63);  // 1 iff d == 0, no branch
        idx |= i & (0u - eq);
        found |= eq;
    }
    hw_zeroize(w, sizeof(w));
    ct_declassify(&found, sizeof(found));  // only "is it a BIP39 word?" is revealed
    return found ? (int)idx : -1;
}

static int bit(const uint8_t *buf, size_t i)
{
    return (buf[i / 8] >> (7 - i % 8)) & 1;
}

int bip39_from_entropy(const uint8_t *ent, size_t len, char *out, size_t cap)
{
    if (!ent || !out || len < 16 || len > 32 || len % 4)
        return -1;
    uint8_t buf[33], hash[32];
    memcpy(buf, ent, len);
    sha256_Raw(ent, len, hash);
    buf[len] = hash[0];  // checksum is the first len/4 bits of the hash (<= 8)
    hw_zeroize(hash, sizeof(hash));
    size_t words = (len * 8 + len / 4) / 11, o = 0;
    for (size_t w = 0; w < words; w++) {
        uint32_t idx = 0;
        for (size_t b = 0; b < 11; b++)
            idx = (idx << 1) | (uint32_t)bit(buf, w * 11 + b);
        // Constant time: read every word, keep the one at idx (an indexed load
        // would put the secret index on the address bus). As in bip39_check, the
        // word's length is treated as public.
        uint8_t word[8] = {0};
        uint32_t wl = 0;
        for (uint32_t i = 0; i < BIP39_WORDLIST_LEN; i++) {
            const char *c = bip39_wordlist[i];
            uint32_t d = i ^ idx, m = 0u - (uint32_t)(((uint64_t)d - 1) >> 63);  // all ones iff i == idx
            uint32_t n = 0;
            for (int j = 0; j < 8 && c[j]; j++, n++)
                word[j] |= (uint8_t)c[j] & (uint8_t)m;
            wl |= n & m;
        }
        ct_declassify(&wl, sizeof(wl));
        if (o + wl + 2 > cap) {
            if (cap)
                hw_zeroize(out, cap);
            hw_zeroize(buf, sizeof(buf));
            hw_zeroize(word, sizeof(word));
            return -1;
        }
        if (w)
            out[o++] = ' ';
        memcpy(out + o, word, wl);
        o += wl;
        hw_zeroize(word, sizeof(word));
    }
    out[o] = 0;
    hw_zeroize(buf, sizeof(buf));
    return 0;
}

int bip39_check(const char *mnemonic, uint8_t *ent, size_t *ent_len)
{
    if (!mnemonic)
        return -1;
    uint8_t bits[33] = {0}, hash[32];
    size_t nbits = 0;
    const char *p = mnemonic;
    for (;;) {
        // Word boundaries (word lengths) are treated as public: hiding them would
        // need a much slower parser, and they narrow each word to a few hundred
        // candidates at most. The words themselves stay secret.
        size_t wl = 0;
        for (;; wl++) {
            unsigned char end = p[wl] == ' ' || p[wl] == 0;
            ct_declassify(&end, 1);
            if (end)
                break;
        }
        char sep = p[wl];  // ' ' or the end: a boundary, public as above
        ct_declassify(&sep, 1);
        int idx = bip39_word_index(p, wl);  // wl == 0 (double or leading space) fails here
        if (idx < 0 || nbits + 11 > sizeof(bits) * 8)
            goto fail;
        for (int b = 10; b >= 0; b--, nbits++)  // no branch on the index bits
            bits[nbits / 8] |= (uint8_t)((((uint32_t)idx >> b) & 1) << (7 - nbits % 8));
        p += wl;
        if (sep == 0)
            break;
        p++;
        char next = *p;
        ct_declassify(&next, 1);
        if (next == 0)
            goto fail;  // trailing space
    }
    size_t words = nbits / 11;
    if (words < 12 || words > 24 || words % 3)
        goto fail;
    size_t elen = words * 11 * 32 / 33 / 8, cs = words / 3;
    sha256_Raw(bits, elen, hash);
    uint32_t bad_checksum = (uint32_t)((hash[0] >> (8 - cs)) != (bits[elen] >> (8 - cs)));
    ct_declassify(&bad_checksum, sizeof(bad_checksum));  // only "checksum ok?" is revealed
    if (bad_checksum)
        goto fail;
    if (ent) {
        memcpy(ent, bits, elen);
        if (ent_len)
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
    size_t plen = ct_strlen_public(passphrase);  // lengths are public; contents are not
    if (plen > 256)
        return -1;
    uint32_t bad = 0;  // printable ASCII, checked without an early exit
    for (size_t i = 0; i < plen; i++)
        bad |= (uint32_t)((uint8_t)(passphrase[i] - 0x20) > 0x5E);
    ct_declassify(&bad, sizeof(bad));
    if (bad)
        return -1;
    memcpy(salt, "mnemonic", 8);
    memcpy(salt + 8, passphrase, plen);
    pbkdf2_hmac_sha512((const uint8_t *)mnemonic, (uint32_t)ct_strlen_public(mnemonic), salt, 8 + plen, 2048, seed,
                       BIP39_SEED_LEN);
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
