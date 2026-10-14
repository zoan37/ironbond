// Wallet core tests: official BIP39/BIP32 vectors, known addresses, and the
// seed-entropy safeguards.
#include <stdio.h>
#include <string.h>

#include "bip32.h"
#include "bip39.h"
#include "entropy.h"
#include "eth.h"
#include "hw/rng.h"
#include "sha2.h"
#include "vectors.h"
#include "wallet.h"

static int failures, checks;

#define CHECK(cond, ...)                                       \
    do {                                                       \
        checks++;                                              \
        if (!(cond)) {                                         \
            failures++;                                        \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);        \
            printf(__VA_ARGS__);                               \
            printf("\n");                                      \
        }                                                      \
    } while (0)

// The wallet only uses this for blinding the secp256k1 context.
void hw_rng_fill(void *buf, size_t len)
{
    memset(buf, 0x5A, len);
}

bool hw_rng_is_hardware(void)
{
    return false;
}

static size_t unhex(const char *s, uint8_t *out)
{
    size_t n = strlen(s) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(s + 2 * i, "%2x", &v);
        out[i] = v;
    }
    return n;
}

static void tohex(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++)
        sprintf(out + 2 * i, "%02x", b[i]);
}

// A deterministic stream that looks random enough for the health tests.
static void fake_random(uint8_t *out, size_t len, uint32_t seed)
{
    for (size_t i = 0; i < len; i += 32) {
        uint8_t in[8] = {seed >> 24, seed >> 16, seed >> 8, seed, i >> 24, i >> 16, i >> 8, i}, h[32];
        sha256_Raw(in, sizeof(in), h);
        memcpy(out + i, h, len - i < 32 ? len - i : 32);
    }
}

static void test_wordlist(void)
{
    SHA256_CTX c;
    uint8_t h[32];
    char hex[65];
    sha256_Init(&c);
    for (int i = 0; i < BIP39_WORDLIST_LEN; i++) {
        sha256_Update(&c, (const uint8_t *)bip39_wordlist[i], strlen(bip39_wordlist[i]));
        sha256_Update(&c, (const uint8_t *)"\n", 1);
    }
    sha256_Final(&c, h);
    tohex(h, 32, hex);
    CHECK(!strcmp(hex, "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"),
          "wordlist differs from canonical english.txt");
}

static void test_bip39(void)
{
    for (size_t i = 0; i < sizeof(bip39_vectors) / sizeof(bip39_vectors[0]); i++) {
        const bip39_vector_t *v = &bip39_vectors[i];
        uint8_t ent[32], ent2[32], seed[64];
        char mn[BIP39_MAX_MNEMONIC], hex[129];
        size_t len = unhex(v->entropy, ent), len2 = 0;

        CHECK(bip39_from_entropy(ent, len, mn, sizeof(mn)) == 0 && !strcmp(mn, v->mnemonic),
              "bip39 vector %zu: mnemonic", i);
        CHECK(bip39_check(v->mnemonic, ent2, &len2) == 0 && len2 == len && !memcmp(ent, ent2, len),
              "bip39 vector %zu: check", i);
        bip39_to_seed(v->mnemonic, "TREZOR", seed);
        tohex(seed, 64, hex);
        CHECK(!strcmp(hex, v->seed), "bip39 vector %zu: seed", i);
    }

    const char *ok = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    CHECK(bip39_check(ok, NULL, NULL) == 0, "valid 12 words rejected");
    CHECK(bip39_check("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
                      "abandon", NULL, NULL) != 0, "bad checksum accepted");
    CHECK(bip39_check("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
                      "abou", NULL, NULL) != 0, "unknown word accepted");
    CHECK(bip39_check("abandon  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
                      "about", NULL, NULL) != 0, "double space accepted");
    CHECK(bip39_check("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                      NULL, NULL) != 0, "11 words accepted");
    CHECK(bip39_check("", NULL, NULL) != 0, "empty accepted");
    uint8_t seed[64];
    CHECK(bip39_to_seed(ok, "caf\xc3\xa9", seed) != 0, "non-ASCII passphrase accepted (needs NFKD)");
}

static void test_bip32(void)
{
    for (size_t i = 0; i < sizeof(bip32_vectors) / sizeof(bip32_vectors[0]); i++) {
        const bip32_vector_t *v = &bip32_vectors[i];
        uint8_t seed[64];
        uint32_t path[BIP32_MAX_DEPTH];
        size_t n, slen = unhex(v->seed, seed);
        bip32_node_t node;
        char key[65], chain[65];

        CHECK(bip32_parse_path(v->path, path, BIP32_MAX_DEPTH, &n) == 0, "path %s", v->path);
        CHECK(bip32_derive(seed, slen, path, n, &node) == 0, "derive %s", v->path);
        tohex(node.key, 32, key);
        tohex(node.chain, 32, chain);
        CHECK(!strcmp(key, v->key) && !strcmp(chain, v->chain), "bip32 vector %zu (%s)", i, v->path);
    }

    uint32_t p[BIP32_MAX_DEPTH];
    size_t n;
    CHECK(bip32_parse_path("m/44'/60'/0'/0/0", p, 10, &n) == 0 && n == 5 && p[0] == (44 | BIP32_HARDENED) &&
              p[4] == 0, "parse eth path");
    CHECK(bip32_parse_path("m", p, 10, &n) == 0 && n == 0, "parse m");
    CHECK(bip32_parse_path("m/2147483648", p, 10, &n) != 0, "index overflow accepted");
    CHECK(bip32_parse_path("m//1", p, 10, &n) != 0, "empty component accepted");
    CHECK(bip32_parse_path("44'/0", p, 10, &n) != 0, "missing m accepted");
    CHECK(bip32_parse_path("m/1/2/3", p, 2, &n) != 0, "too deep accepted");
}

static void eth_from_mnemonic(const char *mn, char out[ETH_ADDR_STR])
{
    uint8_t seed[64];
    uint32_t path[] = {44 | BIP32_HARDENED, 60 | BIP32_HARDENED, BIP32_HARDENED, 0, 0};
    bip32_node_t node;
    bip39_to_seed(mn, "", seed);
    bip32_derive(seed, 64, path, 5, &node);
    eth_address(node.key, out);
}

static void test_eth(void)
{
    char addr[ETH_ADDR_STR];
    // MetaMask / ethers default account for well-known public test mnemonics.
    eth_from_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                      addr);
    CHECK(!strcmp(addr, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"), "abandon..about -> %s", addr);
    eth_from_mnemonic("test test test test test test test test test test test junk", addr);
    CHECK(!strcmp(addr, "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"), "test..junk -> %s", addr);

    // EIP-55 examples.
    static const char *eip55[] = {"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
                                  "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
                                  "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
                                  "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"};
    for (size_t i = 0; i < 4; i++) {
        uint8_t raw[20];
        char lower[41];
        for (int j = 0; j < 40; j++)
            lower[j] = eip55[i][2 + j] | 0x20;  // lowercase hex (digits unaffected)
        lower[40] = 0;
        unhex(lower, raw);
        eth_checksum_address(raw, addr);
        CHECK(!strcmp(addr, eip55[i]), "eip55 %s -> %s", eip55[i], addr);
    }
}

static void test_entropy(void)
{
    static uint8_t a[ENTROPY_SAMPLE_LEN], b[ENTROPY_SAMPLE_LEN], bad[ENTROPY_SAMPLE_LEN];
    char dice[128];
    uint8_t out1[32], out2[32];
    memset(dice, '3', 99);
    dice[99] = 0;
    fake_random(a, sizeof(a), 1);
    fake_random(b, sizeof(b), 2);
    entropy_source_t src[2] = {{"mcu", a, sizeof(a)}, {"tropic01", b, sizeof(b)}};

    CHECK(entropy_health_check(a, sizeof(a)) == ENTROPY_OK, "random-looking sample failed health");
    memset(bad, 0, sizeof(bad));
    CHECK(entropy_health_check(bad, sizeof(bad)) == ENTROPY_ERR_REPEAT, "all-zero sample passed");
    for (size_t i = 0; i < sizeof(bad); i++)
        bad[i] = (i % 2) ? a[i] : 0xAA;  // every other byte stuck: no long runs, but biased
    CHECK(entropy_health_check(bad, sizeof(bad)) == ENTROPY_ERR_PROPORTION, "half-stuck sample passed");
    CHECK(entropy_health_check(a, 100) == ENTROPY_ERR_SHORT, "short sample passed");

    CHECK(entropy_mix(src, 2, dice, out1) == ENTROPY_OK, "good inputs rejected");
    CHECK(entropy_mix(src, 2, dice, out2) == ENTROPY_OK && !memcmp(out1, out2, 32), "not deterministic");
    CHECK(entropy_mix(src, 0, dice, out2) == ENTROPY_ERR_NO_SOURCE, "no chip source accepted");

    dice[98] = 0;
    CHECK(entropy_mix(src, 2, dice, out2) == ENTROPY_ERR_DICE_FEW, "98 rolls accepted");
    dice[98] = '7';
    CHECK(entropy_mix(src, 2, dice, out2) == ENTROPY_ERR_DICE_BAD, "roll of 7 accepted");
    dice[98] = '4';
    CHECK(entropy_mix(src, 2, dice, out2) == ENTROPY_OK && memcmp(out1, out2, 32), "one die changed, same seed");
    dice[98] = '3';

    a[500] ^= 1;
    CHECK(entropy_mix(src, 2, dice, out2) == ENTROPY_OK && memcmp(out1, out2, 32), "one RNG bit changed, same seed");
    a[500] ^= 1;
    entropy_source_t swapped[2] = {src[1], src[0]};
    CHECK(entropy_mix(swapped, 2, dice, out2) == ENTROPY_OK && memcmp(out1, out2, 32), "source order ignored");

    memset(bad, 0, sizeof(bad));
    entropy_source_t one_dead[2] = {src[0], {"atecc608", bad, sizeof(bad)}};
    CHECK(entropy_mix(one_dead, 2, dice, out2) == ENTROPY_ERR_REPEAT, "dead second source accepted");

    // Same chip output, different dice -> different seed: dice alone carry the entropy.
    memset(dice, '6', 99);
    CHECK(entropy_mix(src, 2, dice, out2) == ENTROPY_OK && memcmp(out1, out2, 32), "dice ignored");
}

int main(void)
{
    test_wordlist();
    test_bip39();
    test_bip32();
    test_eth();
    test_entropy();

    char msg[48];
    CHECK(wallet_selftest(msg, sizeof(msg)) == 0, "power-on self-test: %s", msg);
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
