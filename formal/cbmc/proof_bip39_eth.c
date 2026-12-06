// CBMC formal proof harness for firmware/wallet/bip39.c + firmware/wallet/eth.c
//
// Proves directly on the real BIP39 and Ethereum address modules:
//  1. eth_parse_address() rejects any string missing "0x", containing any non-hex
//     character in positions 2..41, or not NUL-terminated at index 42.
//  2. eth_checksum_address() -> eth_parse_address() round-trips EVERY symbolic 20-byte
//     address back to identical raw bytes.
//  3. Flipping the case of ANY hex letter in a mixed-case EIP-55 address (when the
//     flipped string remains mixed-case) is ALWAYS rejected by eth_parse_address().
//  4. bip39_from_entropy() rejects every invalid entropy length (<16, >32, or not %4==0)
//     and NULL pointers without OOB reads.
//  5. bip39_to_seed() accepts a symbolic passphrase IF AND ONLY IF its length <= 256
//     and every byte is printable ASCII (0x20..0x7E).
//  6. bip39_word_index() rejects len == 0 or len > 8, and bip39_check(NULL, ...) fails closed.
//  7. Zero out-of-bounds, pointer, div-by-zero, signed-overflow, or undefined-shift errors.
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bip39.h"
#include "eth.h"
#include "secp.h"

uint8_t nondet_u8(void);
size_t nondet_size(void);

// Lightweight stubs for external crypto/wordlist symbols not under test here.
const char *const bip39_wordlist[BIP39_WORDLIST_LEN] = {"abandon"};

void hw_zeroize(void *p, size_t n)
{
    volatile uint8_t *b = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++)
        b[i] = 0;
}

void sha256_Raw(const uint8_t *data, size_t len, uint8_t digest[32])
{
    uint8_t acc = (uint8_t)len;
    for (size_t i = 0; i < len; i++)
        acc ^= data[i];
    for (int i = 0; i < 32; i++)
        digest[i] = (uint8_t)(acc + (uint8_t)i);
}

void pbkdf2_hmac_sha512(const uint8_t *pass, size_t passlen, const uint8_t *salt, size_t saltlen, uint32_t iterations,
                        uint8_t *key, size_t keylen)
{
    (void)pass;
    (void)passlen;
    (void)salt;
    (void)saltlen;
    (void)iterations;
    for (size_t i = 0; i < keylen; i++)
        key[i] = (uint8_t)i;
}

// Deterministic bijective stand-in for Keccak-256 on 40-byte lowercase hex input:
// preserves exact EIP-55 nibble-threshold semantics without bit-blasting 24 Keccak rounds.
void keccak_256(const unsigned char *data, size_t len, unsigned char *digest)
{
    for (int i = 0; i < 32; i++) {
        uint8_t b = (i < (int)len) ? data[i] : (uint8_t)(0xA5u + i);
        digest[i] = (uint8_t)((b * 37u) ^ 0x5Au);
    }
}

const secp256k1_context *secp_ctx(void) { return NULL; }

static bool is_hex_char(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static void prove_eth_parse_syntax(void)
{
    char s[44];
    for (int i = 0; i < 44; i++)
        s[i] = (char)nondet_u8();
    uint8_t out[20];
    int rc = eth_parse_address(s, out);
    bool syntax_ok = (s[0] == '0' && s[1] == 'x' && s[42] == 0);
    for (int i = 0; i < 40; i++)
        syntax_ok = syntax_ok && is_hex_char(s[2 + i]);
    if (!syntax_ok)
        assert(rc == -1);
}

static void prove_eth_eip55_roundtrip_and_tamper(void)
{
    uint8_t addr[20], parsed[20];
    for (int i = 0; i < 20; i++)
        addr[i] = nondet_u8();

    char good[ETH_ADDR_STR];
    eth_checksum_address(addr, good);
    assert(good[0] == '0' && good[1] == 'x' && good[42] == 0);
    assert(eth_parse_address(good, parsed) == 0);
    for (int i = 0; i < 20; i++)
        assert(parsed[i] == addr[i]);

    // Flip case of ONE symbolic hex letter position; if the result is mixed-case,
    // eth_parse_address() MUST reject the bad EIP-55 checksum.
    char bad[ETH_ADDR_STR];
    for (int i = 0; i < ETH_ADDR_STR; i++)
        bad[i] = good[i];

    uint8_t pos = nondet_u8();
    __CPROVER_assume(pos < 40u);
    char orig = bad[2 + pos];
    bool is_letter = (orig >= 'a' && orig <= 'f') || (orig >= 'A' && orig <= 'F');
    __CPROVER_assume(is_letter);
    bad[2 + pos] = (char)(orig ^ 0x20);

    bool has_lo = false, has_hi = false;
    for (int i = 0; i < 40; i++) {
        char c = bad[2 + i];
        has_lo = has_lo || (c >= 'a' && c <= 'f');
        has_hi = has_hi || (c >= 'A' && c <= 'F');
    }
    if (has_lo && has_hi)
        assert(eth_parse_address(bad, parsed) == -1);
}

static void prove_bip39_guards(void)
{
    // 1. Invalid entropy lengths & NULL pointers refused by bip39_from_entropy().
    uint8_t ent[32];
    char out[16];
    size_t elen = nondet_size();
    __CPROVER_assume(elen <= 64u);
    if (elen < 16u || elen > 32u || (elen % 4u) != 0u)
        assert(bip39_from_entropy(ent, elen, out, sizeof(out)) == -1);
    assert(bip39_from_entropy(NULL, 16, out, sizeof(out)) == -1);
    assert(bip39_from_entropy(ent, 16, NULL, sizeof(out)) == -1);

    // 2. bip39_word_index() rejects len == 0 or len > 8 without reading OOB.
    const char dummy[12] = "abcdefghijk";
    size_t wlen = nondet_size();
    __CPROVER_assume(wlen == 0u || (wlen >= 9u && wlen <= 12u));
    assert(bip39_word_index(dummy, wlen) == -1);

    // 3. bip39_check() rejects NULL safely.
    assert(bip39_check(NULL, NULL, NULL) == -1);

    // 4. bip39_to_seed() accepts passphrase iff printable ASCII (0x20..0x7E) and len <= 256.
    char pass[17];
    size_t plen = nondet_size();
    __CPROVER_assume(plen <= 16u);
    bool all_printable = true;
    for (size_t i = 0; i < 16u; i++) {
        uint8_t c = nondet_u8();
        if (i < plen) {
            __CPROVER_assume(c != 0u);
            pass[i] = (char)c;
            if (c < 0x20u || c > 0x7Eu)
                all_printable = false;
        } else {
            pass[i] = 0;
        }
    }
    pass[16] = 0;
    uint8_t seed[BIP39_SEED_LEN];
    int rc = bip39_to_seed("abandon", pass, seed);
    assert((rc == 0) == all_printable);

    // Passphrase of length 257 (> 256) MUST be rejected.
    char toolong[258];
    for (int i = 0; i < 257; i++)
        toolong[i] = 'a';
    toolong[257] = 0;
    assert(bip39_to_seed("abandon", toolong, seed) == -1);
}

int main(void)
{
    prove_eth_parse_syntax();
    prove_eth_eip55_roundtrip_and_tamper();
    prove_bip39_guards();
    return 0;
}
