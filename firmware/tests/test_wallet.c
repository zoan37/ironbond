// Wallet core tests: official BIP39/BIP32 vectors, known addresses, and the
// seed-entropy safeguards.
#include <stdio.h>
#include <string.h>

#include "bech32.h"
#include "bip32.h"
#include "btc.h"
#include "btc_vectors.h"
#include "base58.h"
#include "ed25519.h"
#include "slip10.h"
#include "sol.h"
#include "sol_vectors.h"
#include "bip39.h"
#include "eip712.h"
#include "eip712_generic.h"
#include "entropy.h"
#include "eth.h"
#include "hw/rng.h"
#include "hw/zeroize.h"
#include "hw/storage.h"
#include "sha2.h"
#include "evm.h"
#include "permit.h"
#include "policy.h"
#include "seaport.h"
#include "hyperliquid.h"
#include "feeguard.h"
#include "message.h"
#include "monero_tx.h"
#include "monero_wallet.h"
#include "xmr_vectors.h"
#include "xmr_ki_vectors.h"
#include "sha3.h"
#include "ed25519-donna.h"  // sender-side math for the end-to-end key-image check
#include "rlp.h"
#include "antiexfil_vectors.h"
#include "secp.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_recovery.h"
#include "secp256k1_schnorrsig.h"
#include "signing_vectors.h"
#include "u256.h"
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
static uint8_t rng_byte = 0x5A;  // deterministic; a test may change it to show randomness is used
void hw_rng_fill(void *buf, size_t len)
{
    memset(buf, rng_byte, len);
}

bool hw_rng_is_hardware(void)
{
    return false;
}

// The wallet library now links the keystore, which needs storage and binding.
int hw_storage_read(const char *name, uint8_t *buf, size_t cap) { (void)name, (void)buf, (void)cap; return HW_STORAGE_NOT_FOUND; }
int hw_storage_write(const char *name, const uint8_t *buf, size_t len) { (void)name, (void)buf, (void)len; return -1; }
int hw_storage_erase(const char *name) { (void)name; return 0; }
int hw_device_bind(const uint8_t in[32], uint8_t out[32]) { memcpy(out, in, 32); return 0; }
bool hw_device_bind_is_hardware(void) { return false; }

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
    uint8_t ent_null_len[32] = {0};
    CHECK(bip39_check(ok, ent_null_len, NULL) == 0, "bip39_check allows NULL ent_len when ent is non-NULL");
    char small_mn[16];
    memset(small_mn, 0xA5, sizeof(small_mn));
    CHECK(bip39_from_entropy(ent_null_len, 16, small_mn, sizeof(small_mn)) != 0, "small buffer rejected");
    int nonzero = 0;
    for (size_t i = 0; i < sizeof(small_mn); i++)
        nonzero |= small_mn[i] != 0;
    CHECK(!nonzero, "small buffer zeroized on bip39_from_entropy error");
    uint8_t seed[64];
    CHECK(bip39_to_seed(ok, "caf\xc3\xa9", seed) != 0, "non-ASCII passphrase accepted (needs NFKD)");
}

static void test_bip39_prefix(void)
{
    char next[27];
    int exact, first, n;
    n = bip39_prefix("", next, &exact, &first);
    CHECK(n == 2048 && exact < 0 && first == 0 && strlen(next) == 25, "empty prefix: %d words, %zu letters", n,
          strlen(next));  // no BIP39 word starts with 'x'
    CHECK(!strchr(next, 'x'), "'x' offered as a first letter");
    n = bip39_prefix("act", next, &exact, &first);
    CHECK(n > 1 && exact >= 0 && !strcmp(bip39_wordlist[exact], "act"), "act is both a word and a prefix");
    n = bip39_prefix("abou", next, &exact, &first);
    CHECK(n == 1 && !strcmp(bip39_wordlist[first], "about"), "abou -> about");
    n = bip39_prefix("zz", next, &exact, &first);
    CHECK(n == 0 && first < 0 && next[0] == 0, "no match");
    // Every word is reachable and unique within its first 4 letters.
    int max_letters = 0;
    for (int i = 0; i < BIP39_WORDLIST_LEN; i++) {
        char p[9] = {0};
        for (int k = 1; k <= 8; k++) {
            strncpy(p, bip39_wordlist[i], k);
            p[k] = 0;
            if (bip39_prefix(p, next, &exact, &first) == 1 || exact == i) {
                if (k > max_letters)
                    max_letters = k;
                break;
            }
        }
    }
    CHECK(max_letters <= 4, "some word needs %d letters", max_letters);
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
    static const char good_dice1[] =
        "624315614233516543261253462145631526413546215342615436215634125361423561243652145632145632165432516";
    static const char good_dice2[] =
        "153462165423651423165432164523165243162543164253165342162453163542165423164352162534163452164532152";
    memcpy(dice, good_dice1, 100);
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
    dice[98] = good_dice1[98];

    a[500] ^= 1;
    CHECK(entropy_mix(src, 2, dice, out2) == ENTROPY_OK && memcmp(out1, out2, 32), "one RNG bit changed, same seed");
    a[500] ^= 1;
    entropy_source_t swapped[2] = {src[1], src[0]};
    CHECK(entropy_mix(swapped, 2, dice, out2) == ENTROPY_OK && memcmp(out1, out2, 32), "source order ignored");

    memset(bad, 0, sizeof(bad));
    entropy_source_t one_dead[2] = {src[0], {"atecc608", bad, sizeof(bad)}};
    CHECK(entropy_mix(one_dead, 2, dice, out2) == ENTROPY_ERR_REPEAT, "dead second source accepted");

    // Patterned/constant dice MUST be rejected by entropy_mix / entropy_final directly.
    memset(dice, '6', 99);
    dice[99] = 0;
    CHECK(entropy_mix(src, 2, dice, out2) == ENTROPY_ERR_DICE_PATTERN, "all-sixes dice accepted by entropy_mix");
    // Same chip output, different realistic dice -> different seed: dice alone carry the entropy.
    CHECK(entropy_mix(src, 2, good_dice2, out2) == ENTROPY_OK && memcmp(out1, out2, 32), "dice ignored");
}

static void test_key(uint8_t priv[32])
{
    uint8_t seed[64];
    uint32_t path[] = {44 | BIP32_HARDENED, 60 | BIP32_HARDENED, BIP32_HARDENED, 0, 0};
    bip32_node_t node;
    bip39_to_seed("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "",
                  seed);
    bip32_derive(seed, 64, path, 5, &node);
    memcpy(priv, node.key, 32);
}

static void test_u256_rlp(void)
{
    u256_t a;
    char s[100];
    uint8_t one_eth[] = {0x0d, 0xe0, 0xb6, 0xb3, 0xa7, 0x64, 0x00, 0x00};
    u256_from_be(&a, one_eth, sizeof(one_eth));
    u256_to_decimal(&a, 18, s, sizeof(s));
    CHECK(!strcmp(s, "1"), "1 ETH -> %s", s);
    u256_from_u64(&a, 1234500000ULL);
    u256_to_decimal(&a, 6, s, sizeof(s));
    CHECK(!strcmp(s, "1,234.5"), "1234.5 -> %s", s);
    u256_from_u64(&a, 5);
    u256_to_decimal(&a, 18, s, sizeof(s));
    CHECK(!strcmp(s, "0.000000000000000005"), "5 wei -> %s", s);
    u256_from_u64(&a, 0);
    u256_to_decimal(&a, 6, s, sizeof(s));
    CHECK(!strcmp(s, "0"), "zero -> %s", s);
    u256_from_u64(&a, 1000000ULL);
    u256_to_decimal(&a, 0, s, sizeof(s));
    CHECK(!strcmp(s, "1,000,000"), "commas -> %s", s);
    u256_t b;
    u256_from_u64(&a, 30000000000ULL);
    CHECK(u256_mul_u64(&b, &a, 21000) == 0 && (u256_to_decimal(&b, 18, s, sizeof(s)), !strcmp(s, "0.00063")),
          "fee -> %s", s);
    memset(a.b, 0xff, 32);
    CHECK(u256_mul_u64(&b, &a, 2) != 0, "overflow not detected");
    CHECK(u256_is_effectively_unlimited(&a), "max not unlimited");

    // Non-canonical RLP must be rejected.
    static const uint8_t single_as_string[] = {0x81, 0x05};      // 0x05 must be a bare byte
    static const uint8_t long_form_short[] = {0xb8, 0x01, 0xaa};  // length 1 in long form
    static const uint8_t truncated[] = {0x83, 0x01, 0x02};
    const uint8_t *cur;
    rlp_item_t it;
    cur = single_as_string;
    CHECK(rlp_next(&cur, single_as_string + 2, &it) != 0, "non-canonical single byte accepted");
    cur = long_form_short;
    CHECK(rlp_next(&cur, long_form_short + 3, &it) != 0, "long form for short string accepted");
    cur = truncated;
    CHECK(rlp_next(&cur, truncated + 3, &it) != 0, "truncated item accepted");
    static const uint8_t leading_zero_int[] = {0x82, 0x00, 0x01};
    uint64_t v;
    cur = leading_zero_int;
    CHECK(rlp_next(&cur, leading_zero_int + 3, &it) == 0 && rlp_to_u64(&it, &v) != 0, "leading-zero int accepted");
}

static void test_evm(void)
{
    uint8_t priv[32];
    test_key(priv);
    for (size_t i = 0; i < sizeof(evm_vectors) / sizeof(evm_vectors[0]); i++) {
        const evm_vector_t *v = &evm_vectors[i];
        static uint8_t raw[512];
        uint8_t digest[32], r[32], s_[32];
        char hex[65];
        size_t len = unhex(v->raw, raw);
        evm_tx_t tx;
        intent_t in;
        const char *why = NULL;
        int parsed = evm_parse_tx(raw, len, &tx, &why);
        int ok = parsed == 0 && evm_tx_intent(&tx, &in, &why) == 0;
        if (!strcmp(v->expect, "REFUSE")) {
            const char *want = !strncmp(v->name, "fee_", 4) ? "far above normal" : "Unknown contract call";
            CHECK(!ok && why && strstr(why, want), "%s: should be refused (want '%s'): %s", v->name, want, why ? why : "?");
            continue;
        }
        CHECK(ok, "%s: refused (%s)", v->name, why ? why : "?");
        if (!ok)
            continue;
        risk_t want = !strcmp(v->expect, "DANGER") ? RISK_DANGER : !strcmp(v->expect, "WARN") ? RISK_WARN : RISK_NONE;
        CHECK(in.risk == want, "%s: risk %d, want %d", v->name, in.risk, want);
        evm_tx_digest(raw, len, digest);
        tohex(digest, 32, hex);
        CHECK(!strcmp(hex, v->digest), "%s: digest", v->name);
        int recid = -1;
        secp_sign_recoverable(digest, priv, r, s_, &recid);
        char rh[65], sh[65];
        tohex(r, 32, rh);
        tohex(s_, 32, sh);
        CHECK(!strcmp(rh, v->r) && !strcmp(sh, v->s) && recid == v->y_parity, "%s: signature differs from eth-account",
              v->name);
    }

    // Spot checks of what the user would see.
    uint8_t raw[512];
    evm_tx_t tx;
    intent_t in;
    const char *why;
    size_t len = unhex(evm_vectors[0].raw, raw);
    evm_parse_tx(raw, len, &tx, &why);
    evm_tx_intent(&tx, &in, &why);
    CHECK(!strcmp(in.network, "ETHEREUM") && !strcmp(in.fields[0].value, "0.05 ETH") &&
              !strcmp(in.fields[1].value, "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045") &&
              !strcmp(in.fields[2].value, "0.00063 ETH"),
          "eth send intent: %s / %s / %s", in.fields[0].value, in.fields[1].value, in.fields[2].value);
    len = unhex(evm_vectors[1].raw, raw);
    evm_parse_tx(raw, len, &tx, &why);
    evm_tx_intent(&tx, &in, &why);
    CHECK(!strcmp(in.network, "ARBITRUM") && !strcmp(in.action, "Send USDC") && !strcmp(in.fields[0].value, "250 USDC"),
          "usdc intent: %s %s", in.action, in.fields[0].value);
    len = unhex(evm_vectors[2].raw, raw);
    evm_parse_tx(raw, len, &tx, &why);
    evm_tx_intent(&tx, &in, &why);
    CHECK(!strcmp(in.fields[0].value, "UNLIMITED USDC") && in.warning[0], "unlimited approve intent: %s",
          in.fields[0].value);

    static const uint8_t type4[] = {0x04, 0xc0};
    CHECK(evm_parse_tx(type4, 2, &tx, &why) != 0 && strstr(why, "7702"), "7702 tx not refused by policy");
    static const uint8_t legacy[] = {0xc0, 0x80};
    CHECK(evm_parse_tx(legacy, 2, &tx, &why) != 0, "legacy tx accepted");
    // A signed tx has 12 fields, not 9: must not be accepted as a signing request.
    len = unhex(evm_vectors[0].raw, raw);
    CHECK(evm_parse_tx(raw, len - 1, &tx, &why) != 0, "truncated tx accepted");

    for (size_t i = 0; i < evm_token_count; i++) {
        uint8_t a[20];
        CHECK(eth_parse_address(evm_tokens[i].address, a) == 0, "token %s %s: bad EIP-55 address",
              evm_tokens[i].symbol, evm_tokens[i].address);
    }
    // Every supported EVM chain must list its wrapped-native ERC-20 so Seaport/transferFrom can't disguise it as an NFT.
    for (size_t i = 0; i < evm_chain_count; i++) {
        bool has_wrapped = false;
        for (size_t j = 0; j < evm_token_count; j++)
            if (evm_tokens[j].chain_id == evm_chains[i].chain_id && evm_tokens[j].symbol[0] == 'W')
                has_wrapped = true;
        CHECK(has_wrapped, "chain %s (%llu) lists its wrapped-native ERC-20",
              evm_chains[i].name, (unsigned long long)evm_chains[i].chain_id);
    }
    uint8_t a[20];
    CHECK(eth_parse_address("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96046", a) != 0, "bad checksum accepted");
    CHECK(eth_parse_address("0xd8da6bf26964af9d7eed9e03e53415d37aa96045", a) == 0, "lowercase rejected");
    CHECK(eth_parse_address("0Xd8da6bf26964af9d7eed9e03e53415d37aa96045", a) != 0, "uppercase 0X prefix rejected");

    // 2^128 - 1 and >= 10^(dec+9) count as unlimited; normal amounts do not.
    u256_t almost128;
    memset(almost128.b, 0, 16);
    memset(almost128.b + 16, 0xFF, 16);
    CHECK(u256_is_effectively_unlimited_dec(&almost128, 6) && u256_is_effectively_unlimited_dec(&almost128, 18),
          "2^128 - 1 counts as effectively unlimited");
    u256_t one_bil_usdc;
    u256_from_u64(&one_bil_usdc, 1000000000000000ULL);  // 10^15 = 1B USDC (6 dec)
    CHECK(u256_is_effectively_unlimited_dec(&one_bil_usdc, 6), "1B USDC counts as effectively unlimited");
    u256_t normal_amt;
    u256_from_u64(&normal_amt, 1000000000ULL);  // 1,000 USDC
    CHECK(!u256_is_effectively_unlimited_dec(&normal_amt, 6), "1,000 USDC is not unlimited");
    CHECK(u256_is_effectively_unlimited_dec(&normal_amt, 25), "decimals > 24 fails closed as unlimited");
    CHECK(u256_gte_u64(&almost128, 1000000000ULL) && u256_gte_u64(&normal_amt, 1000000000ULL),
          "u256_gte_u64 10^9 threshold check");
    // Descending sequential dice (654321...) rejected alongside ascending.
    char desc_dice[103];
    for (int i = 0; i < 102; i++)
        desc_dice[i] = (char)('6' - (i % 6));
    desc_dice[102] = '\0';
    CHECK(entropy_dice_sanity(desc_dice) == ENTROPY_ERR_DICE_PATTERN, "descending sequential dice rejected");

    // Hyperliquid spotSend: uppercase/non-hex ID rejected; known USDC ID with spoofed name rejected; unknown ID warns.
    hl_action_t hl = {.kind = HL_SPOT_SEND, .mainnet = true, .signature_chain_id = 42161, .time_or_nonce = 1760536800000ULL};
    snprintf(hl.destination, sizeof(hl.destination), "0x7a16ff8270133f063aab6c9977183d9e72835428");
    snprintf(hl.amount, sizeof(hl.amount), "100");
    snprintf(hl.token, sizeof(hl.token), "PURR:0xZZZZ3f870c0e9465323c0b6ed28096c2");
    CHECK(hl_validate(&hl, &why) != 0, "HL spotSend rejects non-hex token ID");
    snprintf(hl.token, sizeof(hl.token), "PURR:0x6d1e7cde53ba9467b783cb7c530ce054");
    CHECK(hl_validate(&hl, &why) != 0 && why && strstr(why, "does not match"),
          "HL spotSend rejects spoofed name on known USDC token ID");
    snprintf(hl.token, sizeof(hl.token), "USDC:0x6d1e7cde53ba9467b783cb7c530ce054");
    intent_t hl_in;
    CHECK(hl_intent(&hl, &hl_in, &why) == 0 && hl_in.risk == RISK_NONE, "HL spotSend accepts canonical USDC token");
    snprintf(hl.token, sizeof(hl.token), "USDC:0x11111111111111111111111111111111");
    CHECK(hl_validate(&hl, &why) != 0 && why && strstr(why, "does not match"),
          "HL spotSend rejects known USDC name paired with wrong token ID");
    snprintf(hl.token, sizeof(hl.token), "hype:0x11111111111111111111111111111111");
    CHECK(hl_validate(&hl, &why) != 0 && why && strstr(why, "does not match"),
          "HL spotSend rejects case-variant known HYPE name paired with wrong token ID");
    snprintf(hl.token, sizeof(hl.token), "MYSTERY:0x11111111111111111111111111111111");
    CHECK(hl_intent(&hl, &hl_in, &why) == 0 && hl_in.risk == RISK_WARN, "HL spotSend warns on unknown spot token ID");

    // Hyperliquid approveAgent: EIP-55 checksummed addresses must work (SDK/viem/ethers), bad checksum refused.
    hl_action_t ag = {.kind = HL_APPROVE_AGENT, .mainnet = true, .signature_chain_id = 42161, .time_or_nonce = 1};
    snprintf(ag.agent_address, sizeof(ag.agent_address), "0x7a16fF8270133F063aAb6C9977183D9e72835428");
    snprintf(ag.agent_name, sizeof(ag.agent_name), "trader");
    CHECK(hl_intent(&ag, &hl_in, &why) == 0 && hl_in.has_agent, "HL approveAgent accepts valid EIP-55 checksummed agent");
    ag.agent_address[2] = 'a';  // flip case -> invalid EIP-55 checksum
    ag.agent_address[3] = 'F';
    CHECK(hl_validate(&ag, &why) != 0, "HL approveAgent refuses invalid EIP-55 checksum");
}

static void test_permits(void)
{
    uint8_t priv[32], me[20];
    char addr[ETH_ADDR_STR];
    test_key(priv);
    eth_address(priv, addr);
    eth_parse_address(addr, me);
    for (size_t i = 0; i < sizeof(permit_vectors) / sizeof(permit_vectors[0]); i++) {
        const permit_vector_t *v = &permit_vectors[i];
        permit_t p = {.kind = (permit_kind_t)v->kind, .chain_id = v->chain, .deadline = v->deadline,
                      .expiration = v->expiration};
        eth_parse_address(v->token, p.token);
        eth_parse_address(v->spender, p.spender);
        memcpy(p.owner, me, 20);
        snprintf(p.domain_name, sizeof(p.domain_name), "%s", v->dname);
        snprintf(p.domain_version, sizeof(p.domain_version), "%s", v->dversion);
        unhex(v->value, p.value);
        unhex(v->nonce, p.nonce);
        intent_t in;
        const char *why = NULL;
        CHECK(permit_intent(&p, me, &in, &why) == 0, "%s refused: %s", v->name, why ? why : "?");
        risk_t want = !strcmp(v->expect, "DANGER") ? RISK_DANGER : RISK_WARN;
        CHECK(in.risk == want, "%s risk %d want %d", v->name, in.risk, want);
        uint8_t digest[32], r[32], s_[32];
        char rh[65], sh[65];
        int recid;
        permit_digest(&p, digest);
        secp_sign_recoverable(digest, priv, r, s_, &recid);
        tohex(r, 32, rh);
        tohex(s_, 32, sh);
        CHECK(!strcmp(rh, v->r) && !strcmp(sh, v->s) && recid + 27 == v->v, "%s: signature differs from eth-account",
              v->name);
        if (p.kind == PERMIT_EIP2612) {
            uint8_t other[20] = {1};
            CHECK(permit_intent(&p, other, &in, &why) != 0, "permit for another owner accepted");
        }
    }
}

static void test_btc(void)
{
    wallet_use_test_seed();  // earlier tests load other seeds
    // BIP350 address vectors (bech32 for v0, bech32m for v1+).
    for (size_t i = 0; i < sizeof(bip350_valid) / sizeof(bip350_valid[0]); i++) {
        const char *addr = bip350_valid[i][0];
        uint8_t script[42], prog[40];
        size_t slen = unhex(bip350_valid[i][1], script), plen;
        char hrp[3] = {addr[0] | 0x20, addr[1] | 0x20, 0}, enc[100], lower[100];
        int ver;
        CHECK(segwit_addr_decode(&ver, prog, &plen, hrp, addr) == 0 && plen == slen - 2 && !memcmp(prog, script + 2, plen) &&
                  (ver ? ver + 0x50 : 0) == script[0],
              "bip350 valid %zu decodes", i);
        for (size_t k = 0; addr[k] && k < sizeof(lower) - 1; k++)
            lower[k] = (char)(addr[k] | (addr[k] >= 'A' && addr[k] <= 'Z' ? 0x20 : 0)), lower[k + 1] = 0;
        CHECK(segwit_addr_encode(enc, sizeof(enc), hrp, ver, prog, plen) == 0 && !strcmp(enc, lower), "bip350 valid %zu encodes", i);
    }
    for (size_t i = 0; i < sizeof(bip350_invalid) / sizeof(bip350_invalid[0]); i++) {
        uint8_t prog[90];
        size_t plen;
        int ver;
        CHECK(segwit_addr_decode(&ver, prog, &plen, "bc", bip350_invalid[i]) != 0 &&
                  segwit_addr_decode(&ver, prog, &plen, "tb", bip350_invalid[i]) != 0,
              "bip350 invalid %zu rejected: %s", i, bip350_invalid[i]);
    }

    // BIP84: account xpub and addresses for the test seed.
    char xpub[120];
    const char *why = NULL;
    CHECK(wallet_btc_xpub(84, 0, 0, xpub, sizeof(xpub), &why) == 0 && !strcmp(xpub, bip84_account0_xpub), "bip84 account xpub: %s", xpub);
    for (size_t i = 0; i < sizeof(bip84_addresses) / sizeof(bip84_addresses[0]); i++) {
        uint32_t path[10];
        size_t n;
        uint8_t pub[33], h160[20];
        char addr[100];
        CHECK(bip32_parse_path(bip84_addresses[i].path, path, 10, &n) == 0 && wallet_btc_pubkey(path, n, pub, h160) == 0 &&
                  segwit_addr_encode(addr, sizeof(addr), "bc", 0, h160, 20) == 0 && !strcmp(addr, bip84_addresses[i].address),
              "bip84 %s -> %s", bip84_addresses[i].path, bip84_addresses[i].address);
    }
    uint32_t bad[] = {84 | BIP32_HARDENED, BIP32_HARDENED, BIP32_HARDENED, 2, 0};
    uint8_t priv[32];
    CHECK(wallet_derive_btc_key(bad, 5, priv, &why) != 0, "BTC path with branch 2 refused");
    bad[3] = 0, bad[0] = 44 | BIP32_HARDENED;
    CHECK(wallet_derive_btc_key(bad, 5, priv, &why) != 0, "BTC legacy 44' path refused (only 84')");

    // BIP86 (Taproot): account xpub, internal and output keys, bech32m addresses.
    CHECK(wallet_btc_xpub(86, 0, 0, xpub, sizeof(xpub), &why) == 0 && !strcmp(xpub, bip86_account0_xpub), "bip86 account xpub");
    for (size_t i = 0; i < sizeof(bip86_addresses) / sizeof(bip86_addresses[0]); i++) {
        uint32_t path[10];
        size_t n;
        uint8_t ik[32], ok[32];
        char ih[65], oh[65], addr[100];
        CHECK(bip32_parse_path(bip86_addresses[i].path, path, 10, &n) == 0 &&
                  wallet_btc_taproot_keys(path, n, ik, ok) == 0, "bip86 %s keys", bip86_addresses[i].path);
        tohex(ik, 32, ih), tohex(ok, 32, oh);
        CHECK(!strcmp(ih, bip86_addresses[i].internal) && !strcmp(oh, bip86_addresses[i].output) &&
                  segwit_addr_encode(addr, sizeof(addr), "bc", 1, ok, 32) == 0 && !strcmp(addr, bip86_addresses[i].address),
              "bip86 %s -> %s", bip86_addresses[i].path, bip86_addresses[i].address);
    }
    // Dogecoin: dgub account key and D... addresses.
    CHECK(wallet_btc_xpub(44, 3, 0, xpub, sizeof(xpub), &why) == 0 && !strcmp(xpub, doge_account0_xpub), "dogecoin account dgub");
    for (size_t i = 0; i < sizeof(doge_addresses) / sizeof(doge_addresses[0]); i++) {
        uint32_t path[10];
        size_t n;
        uint8_t pub[33], payload[21] = {0x1e};
        char addr[64];
        CHECK(bip32_parse_path(doge_addresses[i].path, path, 10, &n) == 0 && wallet_btc_pubkey(path, n, pub, payload + 1) == 0 &&
                  base58check_encode(payload, 21, addr, sizeof(addr)) == 0 && !strcmp(addr, doge_addresses[i].address),
              "dogecoin %s -> %s", doge_addresses[i].path, doge_addresses[i].address);
    }
    uint32_t btc44[] = {44 | BIP32_HARDENED, BIP32_HARDENED, BIP32_HARDENED, 0, 0};
    CHECK(wallet_derive_btc_key(btc44, 5, priv, &why) != 0, "m/44'/0' (legacy Bitcoin) refused: only Dogecoin uses 44'");

    // BIP341 key-path vector without a script tree: the tweak gives the right keys.
    {
        uint8_t k[32], tk[32], ik[32], ok[32], tpub[33];
        char ih[65];
        unhex(bip341_tweaks[0].priv, k), unhex(bip341_tweaks[0].tweaked_priv, tk);
        CHECK(secp_taproot_keys(k, ik, ok) == 0 && secp_pubkey33(tk, tpub) == 0, "bip341 tweak");
        tohex(ik, 32, ih);
        CHECK(!strcmp(ih, bip341_tweaks[0].internal) && !memcmp(ok, tpub + 1, 32), "bip341 internal key and tweaked output key");
    }

    // BIP143 native P2WPKH sighash (input 1 of the BIP's example).
    static uint8_t raw[400];
    static btc_tx_t tx;
    size_t len = unhex(bip143_tx, raw);
    uint8_t d[32], want[32];
    CHECK(btc_parse_unsigned_tx(raw, len, &tx, &why) == 0 && tx.nin == 2 && tx.nout == 2, "bip143 tx parses");
    tx.in[1].amount = bip143_amount;
    unhex(bip143_pkh, tx.in[1].pkh);
    btc_sighash(&tx, 1, d);
    unhex(bip143_sighash, want);
    CHECK(memcmp(d, want, 32) == 0, "bip143 native P2WPKH sighash");

    // PSBTs built and signed by embit.
    static uint8_t psbt[4096];
    uint32_t fp = 0;
    wallet_fingerprint(&fp);
    for (size_t i = 0; i < sizeof(psbt_vectors) / sizeof(psbt_vectors[0]); i++) {
        const psbt_vector_t *v = &psbt_vectors[i];
        intent_t in;
        why = NULL;
        len = unhex(v->psbt, psbt);
        int rc = btc_parse_psbt(psbt, len, fp, &tx, &why);
        if (rc == 0)
            rc = btc_tx_intent(&tx, &in, &why);
        if (!strcmp(v->expect, "REFUSE")) {
            CHECK(rc != 0 && why && strstr(why, v->why), "%s refused (want '%s'): %s", v->name, v->why, why ? why : "accepted!");
            continue;
        }
        CHECK(rc == 0, "%s decodes: %s", v->name, why ? why : "");
        if (rc)
            continue;
        if (i == 0 && tx.in[0].kind == BTC_P2WPKH) {
            // Inject a stray TAP_INTERNAL_KEY (0x17) into input 0's map (right before its 0x00 terminator)
            // and verify firmware refuses non-Taproot inputs carrying Taproot fields.
            static uint8_t mutated[4096];
            size_t pos = 5;
            while (pos < len) {  // skip global map
                uint8_t kl = psbt[pos++];
                if (!kl) break;
                pos += kl;
                uint64_t vl = psbt[pos++];
                if (vl == 0xfd) { vl = (uint64_t)psbt[pos] | ((uint64_t)psbt[pos + 1] << 8); pos += 2; }
                pos += (size_t)vl;
            }
            while (pos < len) {  // walk input 0 map to its 0x00 separator
                uint8_t kl = psbt[pos];
                if (!kl) break;
                pos += 1 + kl;
                uint64_t vl = psbt[pos++];
                if (vl == 0xfd) { vl = (uint64_t)psbt[pos] | ((uint64_t)psbt[pos + 1] << 8); pos += 2; }
                pos += (size_t)vl;
            }
            uint8_t stray[35] = {1, 0x17, 32};
            memcpy(mutated, psbt, pos);
            memcpy(mutated + pos, stray, sizeof(stray));
            memcpy(mutated + pos + sizeof(stray), psbt + pos, len - pos);
            static btc_tx_t bad_tx;
            const char *bwhy = NULL;
            CHECK(btc_parse_psbt(mutated, len + sizeof(stray), fp, &bad_tx, &bwhy) != 0 && bwhy &&
                      strstr(bwhy, "Non-Taproot"),
                  "P2WPKH input with stray TAP_INTERNAL_KEY (0x17) refused");
        }
        const char *risk = in.risk == RISK_NONE ? "OK" : in.risk == RISK_WARN ? "WARN" : "DANGER";
        CHECK(!strcmp(risk, v->expect), "%s risk %s, want %s", v->name, risk, v->expect);
        CHECK((int)tx.nin == v->nsigs, "%s: %d inputs", v->name, v->nsigs);
        for (size_t k = 0; k < tx.nin && (int)k < v->nsigs; k++) {
            uint8_t r[32], s[32], rs[64], want_rs[64];
            btc_sighash(&tx, k, d);
            if (tx.in[k].kind == BTC_P2TR) {  // BIP340 with fresh aux randomness: verify, don't compare
                uint8_t sig[64], aux[32] = {1};
                secp256k1_xonly_pubkey q;
                CHECK(wallet_derive_btc_key(tx.in[k].path, 5, priv, &why) == 0 && secp_taproot_sign(priv, d, aux, sig) == 0,
                      "%s input %zu taproot signs", v->name, k);
                CHECK(secp256k1_xonly_pubkey_parse(secp_ctx(), &q, tx.in[k].spk + 2) &&
                          secp256k1_schnorrsig_verify(secp_ctx(), sig, d, 32, &q),
                      "%s input %zu: BIP340 signature verifies for the output key", v->name, k);
                continue;
            }
            CHECK(wallet_derive_btc_key(tx.in[k].path, 5, priv, &why) == 0 && secp_sign_low_r(d, priv, r, s) == 0,
                  "%s input %zu signs", v->name, k);
            memcpy(rs, r, 32), memcpy(rs + 32, s, 32);
            unhex(v->sigs[k], want_rs);
            CHECK(memcmp(rs, want_rs, 64) == 0, "%s input %zu signature matches embit", v->name, k);
        }
    }
    hw_zeroize(priv, sizeof(priv));
}

static void test_solana(void)
{
    wallet_use_test_seed();
    for (size_t i = 0; i < sizeof(slip10_vectors) / sizeof(slip10_vectors[0]); i++) {
        uint8_t seed[64], key[32], chain[32], pub[32];
        uint32_t path[10];
        size_t n = 0;
        char kh[65], ph[65];
        size_t slen = unhex(slip10_vectors[i].seed, seed);
        CHECK(!strcmp(slip10_vectors[i].path, "m") || bip32_parse_path(slip10_vectors[i].path, path, 10, &n) == 0, "path");
        CHECK(slip10_ed25519_derive(seed, slen, path, n, key, chain) == 0, "slip10 %zu derives", i);
        ed25519_publickey(key, pub);
        tohex(key, 32, kh), tohex(pub, 32, ph);
        CHECK(!strcmp(kh, slip10_vectors[i].priv) && !strcmp(ph, slip10_vectors[i].pub), "SLIP-10 ed25519 %s",
              slip10_vectors[i].path);
    }
    uint32_t nh[] = {BIP32_HARDENED, 1};
    uint8_t k[32], c[32];
    CHECK(slip10_ed25519_derive((const uint8_t *)"seedseedseedseed", 16, nh, 2, k, c) != 0, "non-hardened ed25519 refused");

    const uint32_t H = BIP32_HARDENED;
    uint32_t p0[] = {44 | H, 501 | H, H, H}, p1[] = {44 | H, 501 | H, 1 | H, H};
    uint8_t pub0[32], pub1[32], priv[32];
    char addr[64];
    CHECK(wallet_sol_pubkey(p0, 4, pub0) == 0 && base58_encode(pub0, 32, addr, sizeof(addr)) == 0 && !strcmp(addr, sol_address0),
          "Solana account 0 = Phantom address (%s)", addr);
    CHECK(wallet_sol_pubkey(p1, 4, pub1) == 0 && base58_encode(pub1, 32, addr, sizeof(addr)) == 0 && !strcmp(addr, sol_address1),
          "Solana account 1 (%s)", addr);
    uint32_t bad[] = {44 | H, 501 | H, H};
    const char *why = NULL;
    CHECK(wallet_derive_sol_key(bad, 3, priv, &why) != 0, "Solana m/44'/501'/0' (no change level) refused");

    CHECK(wallet_derive_sol_key(p0, 4, priv, &why) == 0, "Solana key");
    for (size_t i = 0; i < sizeof(sol_vectors) / sizeof(sol_vectors[0]); i++) {
        const sol_vector_t *v = &sol_vectors[i];
        static uint8_t msg[1300];
        size_t len = unhex(v->msg, msg);
        intent_t in;
        why = NULL;
        static uint8_t owners[8 * 32];
        size_t nown = unhex(v->owners, owners) / 32;
        int rc = sol_message_intent(msg, len, pub0, owners, nown, &in, &why);
        if (!strcmp(v->expect, "REFUSE")) {
            CHECK(rc != 0 && why && strstr(why, v->why), "%s refused (want '%s'): %s", v->name, v->why, why ? why : "accepted!");
            continue;
        }
        CHECK(rc == 0, "%s decodes: %s", v->name, why ? why : "");
        const char *risk = in.risk == RISK_NONE ? "OK" : in.risk == RISK_WARN ? "WARN" : "DANGER";
        CHECK(!strcmp(risk, v->expect), "%s risk %s, want %s", v->name, risk, v->expect);
        uint8_t sig[64];
        char sh[129];
        ed25519_sign(msg, len, priv, sig);
        tohex(sig, 64, sh);
        CHECK(!strcmp(sh, v->sig), "%s signature matches solders", v->name);
    }
    intent_t in;
    size_t len;
    static uint8_t msg[1300];
    len = unhex(sol_vectors[1].msg, msg);
    sol_message_intent(msg, len, pub0, NULL, 0, &in, &why);
    CHECK(in.nfields == 2 && !strcmp(in.fields[0].label, "0.012345678 SOL to") &&
              !strcmp(in.fields[0].value, "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM") &&
              !strcmp(in.fields[1].value, "0.000005023 SOL"),
          "priority transfer shows amount, recipient and fee (5000 + ceil(450 x 50000 / 1e6) lamports): %s / %s",
          in.fields[0].label, in.nfields > 1 ? in.fields[1].value : "");
    // Token transfers show the recipient's wallet when the device can prove it.
    for (size_t i = 0; i < sizeof(sol_vectors) / sizeof(sol_vectors[0]); i++) {
        const sol_vector_t *v = &sol_vectors[i];
        static uint8_t owners[8 * 32];
        size_t nown = unhex(v->owners, owners) / 32;
        if (!strcmp(v->name, "usdc_with_create") || !strcmp(v->name, "usdt_owner_hint") || !strcmp(v->name, "usdt_no_hint")) {
            len = unhex(v->msg, msg);
            CHECK(sol_message_intent(msg, len, pub0, owners, nown, &in, &why) == 0, "%s decodes", v->name);
            const char *want = !strcmp(v->name, "usdc_with_create") ? "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
                               : !strcmp(v->name, "usdt_owner_hint") ? "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"
                                                                     : NULL;
            if (want)
                CHECK(!strcmp(in.fields[0].value, want) && strstr(in.fields[0].label, " to") && !strstr(in.fields[0].label, "acct"),
                      "%s: shows the recipient's wallet (%s: %s)", v->name, in.fields[0].label, in.fields[0].value);
            else
                CHECK(strstr(in.fields[0].label, " to acct") && in.risk == RISK_WARN, "%s: unproven owner warns (%s)", v->name,
                      in.fields[0].label);
        }
    }
    hw_zeroize(priv, sizeof(priv));
}

static void test_intent_limits(void)
{
    intent_t in;
    char v[200];
    intent_init(&in, "X", 0, "Send");
    intent_add(&in, "100000.123456 USDC to token acct", "addr", 1);
    CHECK(in.overflow && in.nfields == 0, "a label that doesn't fit is refused, not cut");
    intent_init(&in, "X", 0, "Send");
    memset(v, 'a', sizeof(v) - 1), v[sizeof(v) - 1] = 0;
    intent_add(&in, "Data", v, 0);
    CHECK(in.overflow, "a value that doesn't fit is refused, not cut");
    intent_init(&in, "X", 0, "Send");
    for (int i = 0; i < INTENT_MAX_FIELDS; i++)
        intent_add(&in, "f", "v", 0);
    CHECK(!in.overflow, "a full screen of fields is fine");
    intent_add(&in, "one more", "v", 0);
    CHECK(in.overflow && in.nfields == INTENT_MAX_FIELDS, "one field too many is refused, not dropped");
}

static void test_feeguard(void)
{
    const fee_limits_t lim = {100, 1000, 10000};
    intent_t in;
    const char *why = NULL;
    intent_init(&in, "X", 0, "Send");
    CHECK(fee_guard(&in, 100, 0, &lim, "fee", &why) == 0 && in.risk == RISK_NONE, "fee at the warn limit: no warning");
    CHECK(fee_guard(&in, 101, 0, &lim, "fee", &why) == 0 && in.risk == RISK_WARN, "just above warn: WARN");
    intent_init(&in, "X", 0, "Send");
    CHECK(fee_guard(&in, 1001, 0, &lim, "fee", &why) == 0 && in.risk == RISK_DANGER, "above danger: DANGER");
    why = NULL;
    CHECK(fee_guard(&in, 10001, 0, &lim, "fee", &why) == -1 && why, "above refuse: refused");
    intent_init(&in, "X", 0, "Send");
    CHECK(fee_guard(&in, 50, 400, &lim, "fee", &why) == 0 && in.risk == RISK_WARN, "fee > 10%% of the amount sent: WARN");
    intent_init(&in, "X", 0, "Send");
    CHECK(fee_guard(&in, 50, 40, &lim, "fee", &why) == 0 && in.risk == RISK_DANGER && strstr(in.warning, "MORE than"),
          "fee > amount sent: DANGER");
    intent_init(&in, "X", 0, "Approve");
    in.risk = RISK_DANGER;
    snprintf(in.warning, sizeof(in.warning), "UNLIMITED approval");
    CHECK(fee_guard(&in, 101, 0, &lim, "fee", &why) == 0 && in.risk == RISK_DANGER && !strcmp(in.warning, "UNLIMITED approval"),
          "a stronger warning is never replaced by a milder fee warning");
    const fee_limits_t test = {100, 0, 0};
    CHECK(fee_guard(&in, UINT64_MAX, 0, &test, "fee", &why) == 0, "testnet limits never refuse");
}

static void test_monero(void)
{
    CHECK(wallet_set_mnemonic(xmr_mnemonic, "") == 0, "Trezor's test mnemonic loads");
    const uint32_t H = BIP32_HARDENED;
    for (size_t i = 0; i < sizeof(xmr_accounts) / sizeof(xmr_accounts[0]); i++) {
        uint32_t path[3] = {44 | H, 128 | H, xmr_accounts[i].account | H};
        char addr[100], vh[65];
        uint8_t view[32];
        CHECK(xmr_address(path, 3, 0, 0, addr, sizeof(addr)) == 0 && strlen(addr) == XMR_ADDRESS_LEN &&
                  !strcmp(addr, xmr_accounts[i].address),
              "Monero account %u address = Trezor's", xmr_accounts[i].account);
        CHECK(xmr_view_key(path, 3, view) == 0, "view key");
        tohex(view, 32, vh);
        CHECK(!strcmp(vh, xmr_accounts[i].view_key), "Monero account %u view key = Trezor's", xmr_accounts[i].account);
    }
    for (size_t i = 0; i < sizeof(xmr_subaddresses) / sizeof(xmr_subaddresses[0]); i++) {
        uint32_t path[3] = {44 | H, 128 | H, xmr_subaddresses[i].account | H};
        char addr[100];
        CHECK(xmr_address(path, 3, xmr_subaddresses[i].major, xmr_subaddresses[i].minor, addr, sizeof(addr)) == 0 &&
                  !strcmp(addr, xmr_subaddresses[i].address),
              "Monero subaddress %u/%u/%u = monero-python's", xmr_subaddresses[i].account, xmr_subaddresses[i].major,
              xmr_subaddresses[i].minor);
    }
    uint32_t bad[3] = {44 | H, 128 | H, 0};  // account not hardened
    char addr[100];
    CHECK(xmr_address(bad, 3, 0, 0, addr, sizeof(addr)) != 0, "non-hardened Monero account refused");
    wallet_use_test_seed();
}

#define NV(a) (sizeof(a) / sizeof((a)[0]))

static void test_monero_key_images(void)
{
    // Every primitive against Monero's own tests/crypto/tests.txt (v0.18.5.1).
    uint8_t out[32];
    size_t ok = 0;
    for (size_t i = 0; i < NV(xv_hash_to_scalar); i++) {
        xmr_hash_to_scalar(xv_hash_to_scalar[i].data, xv_hash_to_scalar[i].len, out);
        ok += !memcmp(out, xv_hash_to_scalar[i].out, 32);
    }
    CHECK(ok == NV(xv_hash_to_scalar), "Monero hash_to_scalar: %zu/%zu vectors", ok, NV(xv_hash_to_scalar));
    ok = 0;
    for (size_t i = 0; i < NV(xv_hash_to_point); i++)
        ok += xmr_hash_to_point(xv_hash_to_point[i].in, out) == 0 && !memcmp(out, xv_hash_to_point[i].out, 32);
    CHECK(ok == NV(xv_hash_to_point), "Monero hash_to_point: %zu/%zu vectors", ok, NV(xv_hash_to_point));
    ok = 0;
    for (size_t i = 0; i < NV(xv_hash_to_ec); i++) {
        xmr_hash_to_ec(xv_hash_to_ec[i].in, out);
        ok += !memcmp(out, xv_hash_to_ec[i].out, 32);
    }
    CHECK(ok == NV(xv_hash_to_ec), "Monero hash_to_ec (Hp): %zu/%zu vectors", ok, NV(xv_hash_to_ec));
    ok = 0;
    size_t bad = 0;
    for (size_t i = 0; i < NV(xv_key_derivation); i++) {
        int rc = xmr_key_derivation(xv_key_derivation[i].pub, xv_key_derivation[i].sec, out);
        ok += xv_key_derivation[i].ok ? rc == 0 && !memcmp(out, xv_key_derivation[i].out, 32) : rc != 0;
        bad += !xv_key_derivation[i].ok;
    }
    CHECK(ok == NV(xv_key_derivation), "Monero generate_key_derivation: %zu/%zu vectors (%zu invalid points refused)", ok,
          NV(xv_key_derivation), bad);
    ok = 0;
    for (size_t i = 0; i < NV(xv_derive_secret_key); i++) {
        xmr_derive_secret_key(xv_derive_secret_key[i].deriv, xv_derive_secret_key[i].index, xv_derive_secret_key[i].base, out);
        ok += !memcmp(out, xv_derive_secret_key[i].out, 32);
    }
    CHECK(ok == NV(xv_derive_secret_key), "Monero derive_secret_key: %zu/%zu vectors", ok, NV(xv_derive_secret_key));
    ok = 0;
    for (size_t i = 0; i < NV(xv_key_image); i++)
        ok += xmr_generate_key_image(xv_key_image[i].pub, xv_key_image[i].sec, out) == 0 && !memcmp(out, xv_key_image[i].image, 32);
    CHECK(ok == NV(xv_key_image), "Monero generate_key_image: %zu/%zu vectors", ok, NV(xv_key_image));
    ok = bad = 0;
    for (size_t i = 0; i < NV(xv_ring1); i++) {
        ok += xmr_ring1_check(xv_ring1[i].prefix, xv_ring1[i].image, xv_ring1[i].pub, xv_ring1[i].sig) == xv_ring1[i].ok;
        bad += !xv_ring1[i].ok;
    }
    CHECK(ok == NV(xv_ring1), "Monero check_ring_signature (ring of 1): %zu/%zu vectors (%zu must fail)", ok, NV(xv_ring1), bad);

    // End to end: outputs paid to the test seed's account 0, built the way a sender
    // builds them, to the primary address and to two subaddresses.
    const uint32_t H = BIP32_HARDENED, path[3] = {44 | H, 128 | H, 0 | H}, other[3] = {44 | H, 128 | H, 1 | H};
    const uint32_t subs[3][2] = {{0, 0}, {0, 1}, {2, 7}};
    for (int t = 0; t < 3; t++) {
        uint32_t major = subs[t][0], minor = subs[t][1], index = 3 + (uint32_t)t * 200;  // 200+: 2-byte varint
        uint8_t spend_pub[32], view_pub[32], rb[32], R[32], deriv[32], sb[32], P[32], zero[32] = {0};
        uint8_t ki[32], sig[64], ki2[32], sig2[64];
        bignum256modm r, sc;
        ge25519 ALIGN(16) Rp, D, sG, Pp;
        CHECK(xmr_public_keys(path, 3, major, minor, spend_pub, view_pub) == 0, "address public keys");
        memset(rb, 0x11 + t, 32);
        rb[31] = 0x05;  // a valid scalar < l
        expand256_modm(r, rb, 32);
        if (major == 0 && minor == 0)
            ge25519_scalarmult_base_wrapper(&Rp, r);  // R = rG
        else {
            ge25519_unpack_vartime(&D, spend_pub);
            ge25519_scalarmult(&Rp, &D, r);  // subaddress payment: R = rD
        }
        ge25519_pack(R, &Rp);
        CHECK(xmr_key_derivation(view_pub, rb, deriv) == 0, "sender's derivation 8rA");
        xmr_derive_secret_key(deriv, index, zero, sb);  // Hs(8rA || index)
        expand256_modm(sc, sb, 32);
        ge25519_scalarmult_base_wrapper(&sG, sc);
        ge25519_unpack_vartime(&D, spend_pub);
        ge25519_add(&Pp, &sG, &D, 0);  // P = Hs(8rA || i)G + B (or + D)
        ge25519_pack(P, &Pp);

        CHECK(xmr_key_image(path, 3, R, index, major, minor, P, ki, sig) == 0, "key image for an output to %u/%u (index %u)",
              major, minor, index);
        CHECK(xmr_ring1_check(ki, ki, P, sig), "  its proof verifies like a view-only wallet's import (prefix = key image)");
        rng_byte = 0xA5;  // other hardware randomness: same key image, different proof (the nonce is hedged)
        CHECK(xmr_key_image(path, 3, R, index, major, minor, P, ki2, sig2) == 0 && !memcmp(ki, ki2, 32) &&
                  memcmp(sig, sig2, 64) && xmr_ring1_check(ki2, ki2, P, sig2),
              "  same key image again, with a fresh proof (hedged nonce)");
        rng_byte = 0x5A;
        CHECK(xmr_key_image(path, 3, R, index + 1, major, minor, P, ki2, sig2) != 0, "  wrong output index refused");
        CHECK(xmr_key_image(path, 3, R, index, major, minor + 1, P, ki2, sig2) != 0, "  wrong subaddress refused");
        CHECK(xmr_key_image(other, 3, R, index, major, minor, P, ki2, sig2) != 0, "  another account's request refused");
        R[0] ^= 1;
        CHECK(xmr_key_image(path, 3, R, index, major, minor, P, ki2, sig2) != 0, "  wrong transaction key refused");
    }
}

static void test_monero_spend_primitives(void)
{
    const uint32_t H = BIP32_HARDENED, path[3] = {44 | H, 128 | H, 0 | H};
    // Addresses: decode what we encode, primary and subaddress.
    const uint32_t subs[3][2] = {{0, 0}, {0, 1}, {3, 9}};
    for (int t = 0; t < 3; t++) {
        char addr[100];
        uint8_t sp[32], vp[32];
        xmr_addr_t a;
        xmr_address(path, 3, subs[t][0], subs[t][1], addr, sizeof(addr));
        xmr_public_keys(path, 3, subs[t][0], subs[t][1], sp, vp);
        CHECK(xmr_address_decode(addr, &a) == 0 && a.kind == (t ? XMR_ADDR_SUBADDRESS : XMR_ADDR_STANDARD) &&
                  !memcmp(a.spend, sp, 32) && !memcmp(a.view, vp, 32),
              "Monero address %u/%u decodes to its keys", subs[t][0], subs[t][1]);
        addr[50] = addr[50] == 'A' ? 'B' : 'A';
        CHECK(xmr_address_decode(addr, &a) != 0, "  a changed character fails the checksum");
    }
    {   // testnet prefix (53) with a valid checksum: refused (mainnet only)
        uint8_t raw[69], h[32];
        char addr[100];
        xmr_addr_t a;
        raw[0] = 53;
        xmr_public_keys(path, 3, 0, 0, raw + 1, raw + 33);
        keccak_256(raw, 65, h);
        memcpy(raw + 65, h, 4);
        xmr_base58_encode(raw, 69, addr, sizeof(addr));
        CHECK(xmr_address_decode(addr, &a) != 0, "testnet address refused");
        CHECK(xmr_address_decode("4", &a) != 0 && xmr_address_decode("", &a) != 0 && xmr_address_decode("0OIl", &a) != 0,
              "garbage addresses refused");
    }

    // Outputs: what the sender builds, the receiver (this device) recognizes.
    uint8_t sp[32], vp[32], rb[32] = {9}, R[32], deriv[32], x[32], ak[32], mask[32], C[32], enc[8];
    xmr_out_t o;
    bignum256modm r;
    ge25519 ALIGN(16) Rp;
    xmr_public_keys(path, 3, 0, 0, sp, vp);
    expand256_modm(r, rb, 32);
    ge25519_scalarmult_base_wrapper(&Rp, r);
    ge25519_pack(R, &Rp);
    xmr_key_derivation(vp, rb, deriv);
    const uint64_t amount = 1234567890123ull;
    xmr_output(deriv, 1, sp, amount, &o);
    CHECK(xmr_onetime(path, 3, R, 1, 0, 0, o.key, x, ak) == 0 && !memcmp(ak, o.amount_key, 32), "sender's output: receiver finds it, same amount key");
    xmr_commitment_mask(ak, mask);
    memcpy(enc, o.enc_amount, 8);
    xmr_amount_xor(ak, enc);
    uint64_t dec = 0;
    for (int i = 0; i < 8; i++)
        dec |= (uint64_t)enc[i] << (8 * i);
    xmr_commit(mask, amount, C);
    CHECK(!memcmp(mask, o.mask, 32) && dec == amount && !memcmp(C, o.commitment, 32), "  mask, amount and commitment decode");

    // CLSAG: ring of 16 with the real input at several positions.
    for (int l = 0; l < 16; l += 7) {
        uint8_t P[16][32], Cs[16][32], coff[32], a[32], z[32], msg[32];
        for (int i = 0; i < 16; i++) {
            uint8_t k[32] = {(uint8_t)(i + 1), 0x42, (uint8_t)l};
            bignum256modm ks;
            ge25519 ALIGN(16) K;
            expand256_modm(ks, k, 32);
            ge25519_scalarmult_base_wrapper(&K, ks);
            ge25519_pack(P[i], &K);
            k[1] = 0x43;
            expand256_modm(ks, k, 32);
            ge25519_scalarmult_base_wrapper(&K, ks);
            ge25519_pack(Cs[i], &K);
        }
        memcpy(P[l], o.key, 32);           // our output
        memcpy(Cs[l], o.commitment, 32);   // its commitment: mask*G + amount*H
        memset(a, 0x11, 32), a[31] = 0;    // pseudo-output mask
        xmr_commit(a, amount, coff);       // same amount, other mask
        bignum256modm ys, as, zs;
        expand256_modm(ys, o.mask, 32);
        expand256_modm(as, a, 32);
        sub256_modm(zs, ys, as);
        contract256_modm(z, zs);
        memset(msg, 0x5a, 32);
        xmr_clsag_t sig;
        CHECK(xmr_clsag_sign(msg, 16, (const uint8_t(*)[32])P, (const uint8_t(*)[32])Cs, coff, x, z, (size_t)l, &sig) == 0 &&
                  xmr_clsag_verify(msg, 16, (const uint8_t(*)[32])P, (const uint8_t(*)[32])Cs, coff, &sig),
              "CLSAG: real input at position %d signs and verifies", l);
        uint8_t ki[32], kisig[64];
        CHECK(xmr_key_image(path, 3, R, 1, 0, 0, o.key, ki, kisig) == 0 && !memcmp(ki, sig.I, 32), "  its key image is the output's key image");
        msg[0] ^= 1;
        CHECK(!xmr_clsag_verify(msg, 16, (const uint8_t(*)[32])P, (const uint8_t(*)[32])Cs, coff, &sig), "  other message: fails");
        msg[0] ^= 1;
        sig.s[(l + 3) % 16][0] ^= 1;
        CHECK(!xmr_clsag_verify(msg, 16, (const uint8_t(*)[32])P, (const uint8_t(*)[32])Cs, coff, &sig), "  tampered response: fails");
        sig.s[(l + 3) % 16][0] ^= 1;
        Cs[(l + 1) % 16][5] ^= 1;
        CHECK(!xmr_clsag_verify(msg, 16, (const uint8_t(*)[32])P, (const uint8_t(*)[32])Cs, coff, &sig), "  other ring commitment: fails");
        Cs[(l + 1) % 16][5] ^= 1;
        uint8_t coff2[32];
        xmr_commit(a, amount + 1, coff2);
        CHECK(xmr_clsag_sign(msg, 16, (const uint8_t(*)[32])P, (const uint8_t(*)[32])Cs, coff2, x, z, (size_t)l, &sig) != 0,
              "  pseudo-output with another amount: the device refuses to release it");
    }
}

static int msg_check(const char *text, intent_t *in, const char **why)
{
    return msg_intent((const uint8_t *)text, strlen(text), "0x9858effd232b4033e47d90003d41ec34ecaeda94", in, why);
}

static void test_messages(void)
{
    uint8_t priv[32];
    test_key(priv);
    for (size_t i = 0; i < sizeof(msg_vectors) / sizeof(msg_vectors[0]); i++) {
        const msg_vector_t *v = &msg_vectors[i];
        uint8_t d[32], want[32], r[32], s[32];
        char rh[65], sh[65];
        int recid;
        intent_t in;
        const char *why = NULL;
        msg_digest((const uint8_t *)v->text, strlen(v->text), d);
        unhex(v->digest, want);
        CHECK(memcmp(d, want, 32) == 0, "%s: EIP-191 digest", v->name);
        CHECK(secp_sign_recoverable(d, priv, r, s, &recid) == 0, "%s: sign", v->name);
        tohex(r, 32, rh), tohex(s, 32, sh);
        CHECK(!strcmp(rh, v->r) && !strcmp(sh, v->s) && recid + 27 == v->v, "%s: signature matches eth-account", v->name);
        CHECK(msg_check(v->text, &in, &why) == 0, "%s: decodes (%s)", v->name, why ? why : "");
        const char *risk = in.risk == RISK_NONE ? "NONE" : in.risk == RISK_WARN ? "WARN" : "DANGER";
        CHECK(!strcmp(risk, v->expect), "%s: risk %s, want %s", v->name, risk, v->expect);
    }

    intent_t in;
    const char *why = NULL;
    CHECK(msg_check(msg_vectors[0].text, &in, &why) == 0 && !strcmp(in.action, "Sign in") &&
              !strcmp(in.fields[0].value, "app.example.com") && !strcmp(in.fields[1].value, "Sign in to Example."),
          "SIWE: website and statement shown");
    int has_exp = 0, has_chain = 0;
    for (int i = 0; i < in.nfields; i++) {
        has_exp |= !strcmp(in.fields[i].label, "Expires") && !strcmp(in.fields[i].value, "2026-10-15T14:10:00Z");
        has_chain |= !strcmp(in.fields[i].label, "Chain ID") && !strcmp(in.fields[i].value, "1 (ETHEREUM)");
    }
    CHECK(has_exp && has_chain, "SIWE: expiry and named chain shown");
    CHECK(msg_check(msg_vectors[3].text, &in, &why) == 0 && in.nfields == 7 && !strcmp(in.fields[1].value, ""),
          "plain text: every line shown, blank lines included (%d fields)", in.nfields);

    static const struct {
        const char *text, *why_has;
    } bad[] = {
        {"0x4f8a1c2b3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8", "hex"},
        {"  4F8A1C2B3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8\n", "hex"},
        {"caf\xc3\xa9 login", "characters"},
        {"line one\r\nline two", "characters"},
        {"bell\x07", "characters"},
        {"", "Empty"},
        {"app.example.com wants you to sign in with your Ethereum account:\n0x7a16fF8270133F063aAb6C9977183D9e72835428\n\n"
         "URI: https://app.example.com\nVersion: 1\nChain ID: 1\nNonce: 1\nIssued At: 2026-10-15T14:00:00Z", "different account"},
        {"app.example.com wants you to sign in with your Ethereum account:\n0x9858EfFD232B4033E47d90003D41EC34EcaEda94\n\n"
         "URI: https://app.example.com\nVersion: 1\nChain ID: 1\nNonce: 1\nIssued At: 2026-10-15T14:00:00Z\n"
         "Resources:\n- ipfs://bafy", "Resources"},
        {"app.example.com wants you to sign in with your Ethereum account:\n0x9858EfFD232B4033E47d90003D41EC34EcaEda94\n\n"
         "URI: https://app.example.com\nVersion: 2\nChain ID: 1\nNonce: 1\nIssued At: 2026-10-15T14:00:00Z", "Malformed"},
        {"app.example.com wants you to sign in with your Ethereum account:\n0x9858EfFD232B4033E47d90003D41EC34EcaEda94\n\n"
         "Version: 1\nURI: https://app.example.com\nChain ID: 1\nNonce: 1\nIssued At: 2026-10-15T14:00:00Z", "Malformed"},
        {"app.example.com wants you to sign in with your Ethereum account:\n0x9858EfFD232B4033E47d90003D41EC34EcaEda94\n\n"
         "URI: https://app.example.com\nVersion: 1\nChain ID: 1\nNonce: 1\nIssued At: 2026-10-15T14:00:00Z\nSurprise: x", "Malformed"},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        why = NULL;
        CHECK(msg_check(bad[i].text, &in, &why) != 0 && why && strstr(why, bad[i].why_has), "refused #%zu (%s): %s", i,
              bad[i].why_has, why ? why : "accepted!");
    }
    char long_msg[1200];
    memset(long_msg, 'a', sizeof(long_msg) - 1);
    long_msg[sizeof(long_msg) - 1] = 0;
    CHECK(msg_check(long_msg, &in, &why) != 0 && strstr(why, "too long"), "1199 chars refused");
    for (int i = 0; i < 20; i++)
        memcpy(long_msg + i * 4, "ab\n\n", 4);
    long_msg[80] = 0;
    CHECK(msg_check(long_msg, &in, &why) != 0 && strstr(why, "too long"), "more lines than the review can show refused");
}

// Anti-exfil: our libsecp256k1-based version must match secp256k1-zkp byte for byte.
static void test_antiexfil(void)
{
    const secp256k1_context *c = secp_ctx();
    for (size_t i = 0; i < sizeof(ae_vectors) / sizeof(ae_vectors[0]); i++) {
        const ae_vector_t *v = &ae_vectors[i];
        uint8_t priv[32], msg[32], data[32], want_commit[32], want_r0[33], want_sig[64], want_pub[33];
        uint8_t commit[32], r0[33], pub[33], r[32], s[32], rs[64], rec65[65];
        int recid = -1;
        unhex(v->priv, priv), unhex(v->msg, msg), unhex(v->host_data, data);
        unhex(v->commit, want_commit), unhex(v->r0, want_r0), unhex(v->sig, want_sig), unhex(v->pub, want_pub);
        secp_ae_host_commit(data, commit);
        CHECK(memcmp(commit, want_commit, 32) == 0, "ae %zu: host commitment", i);
        CHECK(secp_pubkey33(priv, pub) == 0 && memcmp(pub, want_pub, 33) == 0, "ae %zu: pubkey", i);
        CHECK(secp_ae_signer_commit(msg, priv, commit, r0) == 0 && memcmp(r0, want_r0, 33) == 0, "ae %zu: R0 matches zkp", i);
        CHECK(secp_ae_sign(msg, priv, data, r, s, &recid) == 0, "ae %zu: sign", i);
        memcpy(rs, r, 32), memcpy(rs + 32, s, 32);
        CHECK(memcmp(rs, want_sig, 64) == 0, "ae %zu: signature matches zkp", i);

        // The recovery id is right: recovering gives back the signer's key.
        secp256k1_ecdsa_recoverable_signature rsig;
        secp256k1_pubkey rpub;
        size_t len = 33;
        CHECK(recid == 0 || recid == 1, "ae %zu: recid %d", i, recid);
        CHECK(secp256k1_ecdsa_recoverable_signature_parse_compact(c, &rsig, rs, recid) &&
                  secp256k1_ecdsa_recover(c, &rpub, &rsig, msg) &&
                  secp256k1_ec_pubkey_serialize(c, rec65, &len, &rpub, SECP256K1_EC_COMPRESSED) &&
                  memcmp(rec65, want_pub, 33) == 0,
              "ae %zu: recovers the signer", i);

        // Different host data -> a different nonce; same data -> deterministic.
        uint8_t r2[32], s2[32];
        int recid2;
        data[0] ^= 1;
        CHECK(secp_ae_sign(msg, priv, data, r2, s2, &recid2) == 0 && memcmp(r2, r, 32) != 0, "ae %zu: host data changes R", i);
    }
}

static void test_hyperliquid(void)
{
    uint8_t priv[32];
    test_key(priv);
    for (size_t i = 0; i < sizeof(hl_vectors) / sizeof(hl_vectors[0]); i++) {
        const hl_vector_t *v = &hl_vectors[i];
        hl_action_t a = {.mainnet = true, .signature_chain_id = 0x66eee, .time_or_nonce = v->time_or_nonce};
        a.kind = !strcmp(v->kind, "withdraw3") ? HL_WITHDRAW
                 : !strcmp(v->kind, "usdSend") ? HL_USD_SEND
                 : !strcmp(v->kind, "spotSend") ? HL_SPOT_SEND
                                                : HL_APPROVE_AGENT;
        snprintf(a.destination, sizeof(a.destination), "%s", v->destination);
        snprintf(a.amount, sizeof(a.amount), "%s", v->amount);
        snprintf(a.token, sizeof(a.token), "%s", v->token);
        snprintf(a.agent_address, sizeof(a.agent_address), "%s", v->agent_address);
        snprintf(a.agent_name, sizeof(a.agent_name), "%s", v->agent_name);
        intent_t in;
        const char *why = NULL;
        CHECK(hl_intent(&a, &in, &why) == 0, "%s: refused (%s)", v->name, why ? why : "?");
        uint8_t digest[32], r[32], s_[32];
        char hex[65], rh[65], sh[65];
        hl_digest(&a, digest);
        tohex(digest, 32, hex);
        CHECK(!strcmp(hex, v->digest), "%s: EIP-712 digest differs from the Hyperliquid SDK", v->name);
        int recid = -1;
        secp_sign_recoverable(digest, priv, r, s_, &recid);
        tohex(r, 32, rh);
        tohex(s_, 32, sh);
        CHECK(!strcmp(rh, v->r) && !strcmp(sh, v->s) && recid + 27 == v->v, "%s: signature differs from the SDK",
              v->name);
        CHECK((a.kind == HL_APPROVE_AGENT) == (in.risk == RISK_WARN), "%s: risk", v->name);
    }

    char t[40];
    hl_format_time(1760536800000ULL, t, sizeof(t));
    CHECK(!strcmp(t, "2025-10-15 14:00:00 UTC"), "time -> %s", t);
    hl_format_time(951782400000ULL, t, sizeof(t));  // leap day
    CHECK(!strcmp(t, "2000-02-29 00:00:00 UTC"), "leap day -> %s", t);
    format_utc(2305843011005975552ULL, t, sizeof(t));  // * 1000 would wrap to 2026-10-18
    CHECK(!strcmp(t, "never (year > 9999)"), "huge deadline -> %s", t);
    format_utc(253402300799ULL, t, sizeof(t));
    CHECK(!strcmp(t, "9999-12-31 23:59:59 UTC"), "last representable second -> %s", t);

    hl_action_t bad = {.kind = HL_WITHDRAW, .mainnet = true, .signature_chain_id = 0x66eee, .time_or_nonce = 1};
    const char *why;
    snprintf(bad.destination, sizeof(bad.destination), "0x7a16fF8270133F063aAb6C9977183D9e72835428");
    snprintf(bad.amount, sizeof(bad.amount), "1");
    CHECK(hl_validate(&bad, &why) != 0, "mixed-case HL destination accepted (signed as a string!)");
    snprintf(bad.destination, sizeof(bad.destination), "0x7a16ff8270133f063aab6c9977183d9e72835428");
    snprintf(bad.amount, sizeof(bad.amount), "1.2.3");
    CHECK(hl_validate(&bad, &why) != 0, "bad amount accepted");
    snprintf(bad.amount, sizeof(bad.amount), "-5");
    CHECK(hl_validate(&bad, &why) != 0, "negative amount accepted");
}

// Known answer shared with tools/verify_seed.py --selftest: the C mixing and an
// independent Python implementation must agree.
static void test_seedgen(void)
{
    static const char dice[] =
        "6243156142335165432612534621456315264135462153"
        "42615436215634125361423561243652145632145632165432516";
    static const char expect[] = "news better surround attitude excuse weekend chunk negative decrease mercy viable hand trust soda allow brown forum civil leaf horror fiction acoustic require chef";
    uint8_t device[32], ent[32];
    char words[BIP39_MAX_MNEMONIC];
    const char *label = "ironbond selftest device entropy";
    sha256_Raw((const uint8_t *)label, strlen(label), device);
    CHECK(entropy_final(device, dice, ent) == ENTROPY_OK, "entropy_final failed");
    bip39_from_entropy(ent, 32, words, sizeof(words));
    CHECK(!strcmp(words, expect), "seed differs from verify_seed.py: %s", words);
    CHECK(entropy_dice_sanity(dice) == ENTROPY_OK, "realistic dice rejected");

    char d[128];
    memset(d, '1', 99), d[99] = 0;
    CHECK(entropy_dice_sanity(d) == ENTROPY_ERR_DICE_PATTERN, "all-ones dice accepted");
    for (int i = 0; i < 99; i++)
        d[i] = (char)('1' + i % 6);
    CHECK(entropy_dice_sanity(d) == ENTROPY_ERR_DICE_PATTERN, "123456... dice accepted");
    memcpy(d, dice, 99);
    memset(d + 40, '4', 8);
    CHECK(entropy_dice_sanity(d) == ENTROPY_ERR_DICE_PATTERN, "run of 8 accepted");
    memcpy(d, dice, 99), d[98] = 0;
    CHECK(entropy_dice_sanity(d) == ENTROPY_ERR_DICE_FEW, "98 rolls accepted");
}

// Reference values from eth-account (address) and an independent BIP32 fingerprint calc.
static void test_passphrase(void)
{
    static const struct {
        const char *pass, *address;
        uint32_t fp;
    } v[] = {
        {"", "0x9858EfFD232B4033E47d90003D41EC34EcaEda94", 0x73c5da0a},
        {"TREZOR", "0x9c32F71D4DB8Fb9e1A58B0a80dF79935e7256FA6", 0xb4e3f5ed},
        {"correct horse battery staple!", "0xCb4Bc300B2833a036e4DeBDb5201031818EAA6f9", 0x84b6de09},
        {"", "0x9858EfFD232B4033E47d90003D41EC34EcaEda94", 0x73c5da0a},  // clearing it restores the base wallet
    };
    wallet_use_test_seed();
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        uint8_t priv[32];
        char addr[ETH_ADDR_STR];
        uint32_t fp = 0;
        const char *why;
        CHECK(wallet_set_passphrase(v[i].pass) == 0, "set passphrase '%s'", v[i].pass);
        CHECK(wallet_has_passphrase() == (v[i].pass[0] != 0), "passphrase flag for '%s'", v[i].pass);
        wallet_derive_eth_key("m/44'/60'/0'/0/0", priv, &why);
        eth_address(priv, addr);
        CHECK(!strcmp(addr, v[i].address), "passphrase '%s' -> %s", v[i].pass, addr);
        CHECK(wallet_fingerprint(&fp) == 0 && fp == v[i].fp, "passphrase '%s' fingerprint %08x", v[i].pass,
              (unsigned)fp);
    }
    CHECK(wallet_set_passphrase("caf\xc3\xa9") != 0, "non-ASCII passphrase accepted (needs NFKD)");
    char long_pass[WALLET_MAX_PASSPHRASE + 2];
    memset(long_pass, 'a', sizeof(long_pass) - 1), long_pass[sizeof(long_pass) - 1] = 0;
    CHECK(wallet_set_passphrase(long_pass) != 0, "over-long passphrase accepted");
    CHECK(!wallet_has_passphrase(), "failed set left a passphrase active");
}

static void test_hl_staking_seaport_nft(void)
{
    uint8_t digest[32];
    char hex[65];
    intent_t in;
    const char *why = NULL;

    // 1. Hyperliquid staking, delegation, spot<->perp transfer, and builder fee EIP-712 digests
    // (cross-checked against extension/src/eip712.js).
    hl_action_t a;
    memset(&a, 0, sizeof(a));
    a.kind = HL_C_DEPOSIT;
    a.mainnet = true;
    a.signature_chain_id = 0x66eee;
    a.wei = 2500000000ULL;  // 25 HYPE
    a.time_or_nonce = 1735689600000ULL;
    CHECK(hl_intent(&a, &in, &why) == 0 && !strcmp(in.action, "Stake deposit") && !strcmp(in.fields[0].value, "25 HYPE"),
          "HL CDeposit intent decodes 25 HYPE");
    hl_digest(&a, digest);
    tohex(digest, 32, hex);
    CHECK(!strcmp(hex, "c1fb33f02c91544795fa7de40b41297f7fa74bec719bb8f818fa29a59d2e9588"),
          "HL CDeposit EIP-712 digest matches reference");
    a.wei = 0;
    CHECK(hl_intent(&a, &in, &why) != 0, "HL CDeposit refuses 0 wei");

    memset(&a, 0, sizeof(a));
    a.kind = HL_C_WITHDRAW;
    a.mainnet = true;
    a.signature_chain_id = 0x66eee;
    a.wei = 1250000000ULL;  // 12.5 HYPE
    a.time_or_nonce = 1735689600001ULL;
    CHECK(hl_intent(&a, &in, &why) == 0 && !strcmp(in.action, "Stake withdraw") &&
              !strcmp(in.fields[0].value, "12.5 HYPE"),
          "HL CWithdraw intent decodes 12.5 HYPE");
    hl_digest(&a, digest);
    tohex(digest, 32, hex);
    CHECK(!strcmp(hex, "b020d016cf6eb239200a150a07b1fc092273b2869a5ec82b80f4df155e825c2c"),
          "HL CWithdraw EIP-712 digest matches reference");

    memset(&a, 0, sizeof(a));
    a.kind = HL_TOKEN_DELEGATE;
    a.mainnet = true;
    a.signature_chain_id = 0x66eee;
    snprintf(a.destination, sizeof(a.destination), "0x5acee03000000000000000000000000000000001");
    a.wei = 1000000000ULL;  // 10 HYPE
    a.flag = false;
    a.time_or_nonce = 1735689600002ULL;
    CHECK(hl_intent(&a, &in, &why) == 0 && !strcmp(in.action, "Delegate HYPE") && !strcmp(in.fields[0].value, "10 HYPE"),
          "HL TokenDelegate intent decodes 10 HYPE");
    hl_digest(&a, digest);
    tohex(digest, 32, hex);
    CHECK(!strcmp(hex, "187a6a15e0827efeb4a72eb5acdf571429c256a577181630a6f87513ab6ef437"),
          "HL TokenDelegate EIP-712 digest matches reference");

    memset(&a, 0, sizeof(a));
    a.kind = HL_USD_CLASS_TRANSFER;
    a.mainnet = true;
    a.signature_chain_id = 0x66eee;
    snprintf(a.amount, sizeof(a.amount), "500.25");
    a.flag = true;
    a.time_or_nonce = 1735689600003ULL;
    CHECK(hl_intent(&a, &in, &why) == 0 && !strcmp(in.action, "Spot -> Perp") &&
              !strcmp(in.fields[0].value, "500.25 USDC"),
          "HL UsdClassTransfer intent decodes Spot -> Perp");
    hl_digest(&a, digest);
    tohex(digest, 32, hex);
    CHECK(!strcmp(hex, "cdc35895509a3b1b49a8579f3ef3556d401401800b115876665ba938f6288969"),
          "HL UsdClassTransfer EIP-712 digest matches reference");

    memset(&a, 0, sizeof(a));
    a.kind = HL_APPROVE_BUILDER_FEE;
    a.mainnet = true;
    a.signature_chain_id = 0x66eee;
    snprintf(a.destination, sizeof(a.destination), "0x1111111111111111111111111111111111111111");
    snprintf(a.amount, sizeof(a.amount), "0.01%%");
    a.time_or_nonce = 1735689600004ULL;
    CHECK(hl_intent(&a, &in, &why) == 0 && in.risk == RISK_WARN && !strcmp(in.fields[0].value, "0.01%"),
          "HL ApproveBuilderFee intent warns and shows rate");
    hl_digest(&a, digest);
    tohex(digest, 32, hex);
    CHECK(!strcmp(hex, "574d3c36fe32de27aaf249be78e4bfad0bbd986b5336e952d3dc296e599e8524"),
          "HL ApproveBuilderFee EIP-712 digest matches reference");
    snprintf(a.amount, sizeof(a.amount), "0.01");  // missing '%'
    CHECK(hl_intent(&a, &in, &why) != 0, "HL ApproveBuilderFee refuses malformed rate without %%");

    memset(&a, 0, sizeof(a));
    a.kind = HL_ACCEPT_TERMS;
    a.mainnet = true;
    a.signature_chain_id = 0x66eee;
    a.time_or_nonce = 1735689600005ULL;
    CHECK(hl_intent(&a, &in, &why) == 0 && !strcmp(in.action, "Accept Terms"),
          "HL AcceptTerms intent decodes cleanly");
    hl_digest(&a, digest);
    tohex(digest, 32, hex);
    CHECK(!strcmp(hex, "b21d6d6a93e08998afeaa0ee06a841dfccde0842ad3cf1552618c752c50a3cc4"),
          "HL AcceptTerms EIP-712 digest matches JS reference");

    memset(&a, 0, sizeof(a));
    a.kind = HL_SEND_ASSET;
    a.mainnet = true;
    a.signature_chain_id = 0x66eee;
    snprintf(a.destination, sizeof(a.destination), "0x1111111111111111111111111111111111111111");
    snprintf(a.source_dex, sizeof(a.source_dex), "spot");
    snprintf(a.destination_dex, sizeof(a.destination_dex), "spot");
    snprintf(a.token, sizeof(a.token), "UBTC:0x8f254b963e8468305d409b33aa137c67");
    snprintf(a.amount, sizeof(a.amount), "0.001");
    a.time_or_nonce = 1735689600006ULL;
    CHECK(hl_intent(&a, &in, &why) == 0 && !strcmp(in.action, "Send UBTC") &&
              !strcmp(in.fields[0].value, "0.001 UBTC") && in.risk == RISK_NONE,
          "HL SendAsset UBTC spot transfer decodes cleanly as known token");
    hl_digest(&a, digest);
    tohex(digest, 32, hex);
    CHECK(!strcmp(hex, "b06e494a66b474b729ea544adaeefc1b8ea9bb03877a8b42db810a0bed32a4a9"),
          "HL SendAsset EIP-712 digest matches JS reference");
    snprintf(a.token, sizeof(a.token), "UBTC:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    CHECK(hl_intent(&a, &in, &why) != 0, "HL SendAsset refuses spoofed UBTC token ID");
    snprintf(a.token, sizeof(a.token), "UBTC:0x8f254b963e8468305d409b33aa137c67");
    snprintf(a.source_dex, sizeof(a.source_dex), "Perps");
    CHECK(hl_intent(&a, &in, &why) != 0, "HL SendAsset refuses Perps DEX alias");
    snprintf(a.source_dex, sizeof(a.source_dex), "a -> b");
    CHECK(hl_intent(&a, &in, &why) != 0, "HL SendAsset refuses route-injection DEX");
    snprintf(a.source_dex, sizeof(a.source_dex), "spot");
    snprintf(a.token, sizeof(a.token), "USDC");
    CHECK(hl_intent(&a, &in, &why) == 0 && in.risk == RISK_NONE, "HL SendAsset bare USDC trusted");
    snprintf(a.token, sizeof(a.token), "FAKE");
    CHECK(hl_intent(&a, &in, &why) == 0 && in.risk == RISK_WARN, "HL SendAsset bare non-USDC warns");
    memset(a.amount, '1', 31);
    a.amount[31] = '\0';
    memset(a.token, 'A', 79);
    a.token[79] = '\0';
    CHECK(hl_intent(&a, &in, &why) != 0, "HL SendAsset refuses silently-truncated amount+token");

    // 2. OpenSea Seaport 1.6 order: sell any ERC-721 NFT for ETH + OpenSea fee.
    seaport_order_t o;
    memset(&o, 0, sizeof(o));
    o.chain_id = 1;
    eth_parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94", o.offerer);
    o.order_type = 0;
    o.start_time = 1735689600ULL;
    o.end_time = 1738281600ULL;
    o.salt[31] = 42;
    unhex("0000007b02230091a7ed01230072f7006a004d60a8d4e71d599b8104250f0000", o.conduit_key);
    o.n_offer = 1;
    o.offer[0].item_type = SEAPORT_ERC721;
    eth_parse_address("0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D", o.offer[0].token);
    o.offer[0].identifier[30] = (uint8_t)(1234 >> 8);
    o.offer[0].identifier[31] = (uint8_t)(1234 & 0xff);
    o.offer[0].start_amount[31] = 1;
    o.offer[0].end_amount[31] = 1;
    o.n_consid = 2;
    o.consideration[0].item_type = SEAPORT_NATIVE;
    {
        uint64_t seller_wei = 975000000000000000ULL, fee_wei = 25000000000000000ULL;
        for (int i = 0; i < 8; i++) {
            o.consideration[0].start_amount[31 - i] = o.consideration[0].end_amount[31 - i] =
                (uint8_t)(seller_wei >> (8 * i));
            o.consideration[1].start_amount[31 - i] = o.consideration[1].end_amount[31 - i] =
                (uint8_t)(fee_wei >> (8 * i));
        }
    }
    memcpy(o.consideration[0].recipient, o.offerer, 20);
    o.consideration[1].item_type = SEAPORT_NATIVE;
    eth_parse_address("0x0000a26b00c1F0DF003000390027140000fAa719", o.consideration[1].recipient);

    CHECK(seaport_intent(&o, o.offerer, &in, &why) == 0 && !strcmp(in.action, "Seaport 1.6 order") &&
              in.risk == RISK_WARN && !strcmp(in.fields[0].value, "ERC-721 #1234") &&
              !strcmp(in.fields[2].value, "0.975 ETH"),
          "Seaport 1.6 listing decodes NFT #1234 -> 0.975 ETH + fee");
    seaport_digest(&o, digest);
    tohex(digest, 32, hex);
    CHECK(!strcmp(hex, "9ee937d8ee518c7e712f45d4c534ed70445078559b2d30214dfa0504eb7647ad"),
          "Seaport 1.6 EIP-712 digest matches reference");

    // Zero-consideration phishing order must escalate to RISK_DANGER!
    seaport_order_t phish = o;
    phish.n_consid = 0;
    CHECK(seaport_intent(&phish, phish.offerer, &in, &why) == 0 && in.risk == RISK_DANGER &&
              strstr(in.warning, "NOTHING"),
          "Seaport 1.6 zero-consideration giveaway escalates to RISK_DANGER");
    // Criteria/wildcard orders must be refused.
    seaport_order_t crit = o;
    crit.offer[0].item_type = 4;
    CHECK(seaport_intent(&crit, crit.offerer, &in, &why) != 0, "Seaport criteria itemType 4 refused");
    // Unknown ERC-20 token in Seaport must be refused.
    seaport_order_t bad_tok = o;
    bad_tok.consideration[0].item_type = SEAPORT_ERC20;
    eth_parse_address("0x1234567890123456789012345678901234567890", bad_tok.consideration[0].token);
    CHECK(seaport_intent(&bad_tok, bad_tok.offerer, &in, &why) != 0, "Seaport unknown ERC-20 token refused");

    // Round-4 regression tests:
    // 1. Known ERC-20 (USDC) disguised as ERC-721 itemType=2 must be refused!
    seaport_order_t usdc_nft = o;
    eth_parse_address("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", usdc_nft.offer[0].token);
    CHECK(seaport_intent(&usdc_nft, usdc_nft.offerer, &in, &why) != 0,
          "Seaport ERC-721 targeting known ERC-20 (USDC) refused");
    // 2. Order type, conduit, zone/zoneHash visibility & validation:
    seaport_order_t partial = o;
    partial.order_type = 1;  // PARTIAL_OPEN
    intent_t in_full, in_partial;
    CHECK(seaport_intent(&o, o.offerer, &in_full, &why) == 0 &&
              seaport_intent(&partial, partial.offerer, &in_partial, &why) == 0 &&
              memcmp(&in_full, &in_partial, sizeof(intent_t)) != 0,
          "Seaport FULL_OPEN vs PARTIAL_OPEN produce distinct reviews");
    seaport_order_t open_with_zone = o;
    eth_parse_address("0x1111111111111111111111111111111111111111", open_with_zone.zone);
    CHECK(seaport_intent(&open_with_zone, open_with_zone.offerer, &in, &why) != 0,
          "Seaport open order with non-zero zone refused");
    seaport_order_t bad_conduit = o;
    bad_conduit.conduit_key[0] = 0xAA;
    CHECK(seaport_intent(&bad_conduit, bad_conduit.offerer, &in, &why) != 0,
          "Seaport unknown conduitKey refused");
    seaport_order_t bad_zhash = o;
    bad_zhash.zone_hash[31] = 1;
    CHECK(seaport_intent(&bad_zhash, bad_zhash.offerer, &in, &why) != 0,
          "Seaport non-zero zoneHash refused");
    // 3. Dutch auction (startAmount != endAmount) must display startTime so different schedules differ!
    seaport_order_t dutch1 = o, dutch2 = o;
    dutch1.consideration[0].end_amount[24] = 0x01;  // different end_amount
    dutch2.consideration[0].end_amount[24] = 0x01;
    dutch2.start_time += 86400;
    intent_t in_d1, in_d2;
    CHECK(seaport_intent(&dutch1, dutch1.offerer, &in_d1, &why) == 0 &&
              seaport_intent(&dutch2, dutch2.offerer, &in_d2, &why) == 0 &&
              memcmp(&in_d1, &in_d2, sizeof(intent_t)) != 0,
          "Seaport Dutch auction includes start time in review");
    // 4. Dutch auction dropping from 10 ETH to 1 wei (or 0) must escalate to RISK_DANGER!
    seaport_order_t one_wei = o;
    memset(one_wei.consideration[0].start_amount, 0, 32);
    one_wei.consideration[0].start_amount[24] = 0x8a;  // ~10 ETH
    memset(one_wei.consideration[0].end_amount, 0, 32);
    one_wei.consideration[0].end_amount[31] = 1;       // 1 wei!
    CHECK(seaport_intent(&one_wei, one_wei.offerer, &in, &why) == 0 && in.risk == RISK_DANGER,
          "Seaport 10 ETH -> 1 wei Dutch auction escalates to RISK_DANGER");
    // 5. Huge uint256 ERC-1155 amount that overflows display must fail closed, never show "(overflow)"!
    seaport_order_t huge = o;
    huge.offer[0].item_type = SEAPORT_ERC1155;
    memset(huge.offer[0].start_amount, 0xff, 32);
    memset(huge.offer[0].end_amount, 0xfe, 32);
    CHECK(seaport_intent(&huge, huge.offerer, &in, &why) != 0,
          "Seaport overlong ERC-1155 variable amount refused (no placeholder blind-signing)");

    // 3. Generic ERC-721 NFT transfer clear-signing (any contract address!).
    evm_tx_t tx;
    memset(&tx, 0, sizeof(tx));
    tx.chain_id = 1;
    tx.gas_limit = 100000;
    tx.max_fee.b[28] = 0x05;  // ~0.08 Gwei -> tiny fee
    tx.has_to = true;
    eth_parse_address("0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D", tx.to);  // arbitrary NFT contract
    uint8_t cd[4 + 160] = {0};
    // safeTransferFrom(address,address,uint256) selector 0x42842e0e
    cd[0] = 0x42, cd[1] = 0x84, cd[2] = 0x2e, cd[3] = 0x0e;
    eth_parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94", cd + 4 + 12);
    eth_parse_address("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", cd + 36 + 12);
    cd[68 + 30] = (uint8_t)(7777 >> 8), cd[68 + 31] = (uint8_t)(7777 & 0xff);
    tx.data = cd;
    tx.data_len = 4 + 96;
    CHECK(evm_tx_intent(&tx, &in, &why) == 0 && !strcmp(in.action, "Send NFT") &&
              !strcmp(in.fields[0].value, "#7777") && in.has_recipient,
          "ERC-721 safeTransferFrom (3-arg) clear-signs any NFT contract");

    // safeTransferFrom(address,address,uint256,bytes) with empty data -> OK; non-empty data -> REFUSED!
    cd[0] = 0xb8, cd[1] = 0x8d, cd[2] = 0x4f, cd[3] = 0xde;
    cd[100 + 31] = 0x80;  // offset = 128
    cd[132 + 31] = 0x00;  // length = 0
    tx.data_len = 4 + 160;
    CHECK(evm_tx_intent(&tx, &in, &why) == 0 && !strcmp(in.action, "Send NFT") && !strcmp(in.fields[0].value, "#7777"),
          "ERC-721 safeTransferFrom (4-arg, empty data) clear-signs");
    cd[132 + 31] = 0x04;  // non-empty hook payload!
    CHECK(evm_tx_intent(&tx, &in, &why) != 0, "ERC-721 safeTransferFrom with non-empty data refused");

    // transferFrom (0x23b872dd) on arbitrary NFT contract -> Send NFT + RISK_WARN; on known USDC -> Transfer USDC!
    cd[0] = 0x23, cd[1] = 0xb8, cd[2] = 0x72, cd[3] = 0xdd;
    tx.data_len = 4 + 96;
    CHECK(evm_tx_intent(&tx, &in, &why) == 0 && !strcmp(in.action, "Send NFT") && in.risk == RISK_WARN,
          "ERC-721 transferFrom clear-signs with ERC-20 ambiguity warning");
    eth_parse_address("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", tx.to);  // Mainnet USDC
    memset(cd + 68, 0, 32);
    cd[68 + 29] = 0x0f, cd[68 + 30] = 0x42, cd[68 + 31] = 0x40;  // 1_000_000 = 1 USDC
    CHECK(evm_tx_intent(&tx, &in, &why) == 0 && !strcmp(in.action, "Transfer USDC") &&
              !strcmp(in.fields[0].value, "1 USDC"),
          "ERC-20 transferFrom on known USDC decodes with USDC decimals");

    // HyperEVM (999) Circle native USDC approve + CoreDepositWallet deposit(amount, destinationDex)
    tx.chain_id = 999;
    eth_parse_address("0xb88339CB7199b77E23DB6E890353E22632Ba630f", tx.to);
    memset(cd, 0, sizeof(cd));
    cd[0] = 0x09, cd[1] = 0x5e, cd[2] = 0xa7, cd[3] = 0xb3;  // approve(address,uint256)
    eth_parse_address("0x6B9E773128f453f5c2C60935Ee2DE2CBc5390A24", cd + 4 + 12);
    cd[36 + 28] = 0x05, cd[36 + 29] = 0xf5, cd[36 + 30] = 0xe1, cd[36 + 31] = 0x00;  // 100 USDC
    tx.data_len = 4 + 64;
    CHECK(evm_tx_intent(&tx, &in, &why) == 0 && !strcmp(in.action, "Approve USDC") &&
              !strcmp(in.fields[0].value, "100 USDC"),
          "HyperEVM native USDC approve(100 USDC) clear-signs cleanly");

    eth_parse_address("0x6B9E773128f453f5c2C60935Ee2DE2CBc5390A24", tx.to);
    memset(cd, 0, sizeof(cd));
    cd[0] = 0x2b, cd[1] = 0x2d, cd[2] = 0xfd, cd[3] = 0x2c;  // deposit(uint256,uint32)
    cd[4 + 28] = 0x05, cd[4 + 29] = 0xf5, cd[4 + 30] = 0xe1, cd[4 + 31] = 0x00;  // 100 USDC
    tx.data_len = 4 + 64;
    CHECK(evm_tx_intent(&tx, &in, &why) == 0 && !strcmp(in.action, "Deposit USDC") &&
              !strcmp(in.fields[0].value, "100 USDC") && !strcmp(in.fields[1].value, "HyperCore Perps"),
          "HyperEVM CoreDepositWallet.deposit(100 USDC, Perps) clear-signs cleanly");
    cd[36 + 28] = 0xFF, cd[36 + 29] = 0xFF, cd[36 + 30] = 0xFF, cd[36 + 31] = 0xFF;  // Spot
    CHECK(evm_tx_intent(&tx, &in, &why) == 0 && !strcmp(in.fields[1].value, "HyperCore Spot"),
          "HyperEVM CoreDepositWallet.deposit(100 USDC, Spot) decodes Spot destination");
    cd[36 + 27] = 0x01;  // non-canonical uint32 upper byte
    CHECK(evm_tx_intent(&tx, &in, &why) != 0, "CoreDepositWallet refuses non-canonical uint32 destinationDex");
    cd[36 + 27] = 0x00;
    tx.chain_id = 1;  // wrong chain
    CHECK(evm_tx_intent(&tx, &in, &why) != 0, "CoreDepositWallet.deposit refused off HyperEVM");
}

static void put_le32_buf(uint8_t **p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        *(*p)++ = (uint8_t)(v >> (8 * i));
}

static void put_le64_buf(uint8_t **p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        *(*p)++ = (uint8_t)(v >> (8 * i));
}

static void test_monero_tx(void)
{
    wallet_use_test_seed();
    const uint32_t H = BIP32_HARDENED, path[3] = {44 | H, 128 | H, 0 | H};

    // Derive a valid incoming output paid to subaddress (0, 0) of this wallet.
    uint8_t sp[32], vp[32], rb[32] = {0x17, 0x29}, R[32], deriv[32];
    xmr_out_t own_in;
    bignum256modm r;
    ge25519 ALIGN(16) Rp;
    xmr_public_keys(path, 3, 0, 0, sp, vp);
    expand256_modm(r, rb, 32);
    ge25519_scalarmult_base_wrapper(&Rp, r);
    ge25519_pack(R, &Rp);
    xmr_key_derivation(vp, rb, deriv);
    const uint64_t in_amt = 2000000000000ULL;   // 2.0 XMR
    const uint64_t send_amt = 1000000000000ULL; // 1.0 XMR
    const uint64_t fee = 200000000ULL;          // 0.0002 XMR
    const uint64_t chg_amt = in_amt - send_amt - fee;
    xmr_output(deriv, 1, sp, in_amt, &own_in);

    // Recipient address (different subaddress of account 1 so it is valid mainnet).
    const uint32_t other_path[3] = {44 | H, 128 | H, 1 | H};
    char recip_addr[100];
    xmr_address(other_path, 3, 0, 0, recip_addr, sizeof(recip_addr));
    size_t rlen = strlen(recip_addr);

    // Build a valid 16-member ring with our real output at index 5.
    uint8_t P[XMR_RING][32], Cs[XMR_RING][32];
    for (int i = 0; i < XMR_RING; i++) {
        uint8_t k[32] = {(uint8_t)(i + 3), 0x55, 0x01};
        bignum256modm ks;
        ge25519 ALIGN(16) K;
        expand256_modm(ks, k, 32);
        ge25519_scalarmult_base_wrapper(&K, ks);
        ge25519_pack(P[i], &K);
        k[1] = 0x56;
        expand256_modm(ks, k, 32);
        ge25519_scalarmult_base_wrapper(&K, ks);
        ge25519_pack(Cs[i], &K);
    }
    memcpy(P[5], own_in.key, 32);
    memcpy(Cs[5], own_in.commitment, 32);

    // Assemble XMRTX1 upload buffer.
    static uint8_t buf[4096];
    uint8_t *w = buf;
    memcpy(w, "XMRTX1", 6), w += 6;
    put_le64_buf(&w, fee);
    *w++ = 2;  // n_out: recipient + change
    *w++ = 1;  // n_in
    // Output 0: standard address
    *w++ = 0;
    *w++ = (uint8_t)rlen;
    memcpy(w, recip_addr, rlen), w += rlen;
    put_le64_buf(&w, send_amt);
    // Output 1: change to (0, 1)
    uint8_t *chg_minor_pos = NULL;
    *w++ = 1;
    put_le32_buf(&w, 0);
    chg_minor_pos = w;
    put_le32_buf(&w, 1);
    put_le64_buf(&w, chg_amt);
    // Input 0
    memcpy(w, R, 32), w += 32;
    put_le32_buf(&w, 1);  // out_index
    put_le32_buf(&w, 0);  // major
    put_le32_buf(&w, 0);  // minor
    uint8_t *in_amt_pos = w;
    put_le64_buf(&w, in_amt);
    *w++ = 0;             // flags (not coinbase)
    *w++ = XMR_RING;      // ring size = 16
    *w++ = 5;             // real index
    uint8_t *off_pos = w;
    for (int i = 0; i < XMR_RING; i++)
        put_le64_buf(&w, (uint64_t)(1000 + i * 17));
    memcpy(w, P, sizeof(P)), w += sizeof(P);
    memcpy(w, Cs, sizeof(Cs)), w += sizeof(Cs);
    size_t total_len = (size_t)(w - buf);

    static xmr_tx_t tx;
    intent_t in;
    const char *why = NULL;
    CHECK(xmr_tx_parse(buf, total_len, path, &tx, &in, &why) == 0 && !strcmp(in.network, "MONERO"),
          "XMRTX1 parse valid RingCT transfer (%s)", why ? why : "ok");
    CHECK(xmr_tx_build(&tx) == 0 && tx.built && tx.extra_len > 32, "XMRTX1 build outputs + tx extra + prefix hash");
    uint8_t bp_hash[32];
    memset(bp_hash, 0xAB, sizeof(bp_hash));
    xmr_tx_set_bp(&tx, bp_hash);
    xmr_clsag_t sig;
    CHECK(xmr_tx_clsag(&tx, 0, &sig) == 0, "XMRTX1 CLSAG sign input 0 succeeds");
    CHECK(xmr_tx_clsag(&tx, 0, &sig) != 0, "XMRTX1 refuses signing the same input twice");
    xmr_tx_clear(&tx);

    // Negative 1: change minor >= 200 (outside wallet2 lookahead) must be refused.
    uint8_t bad[4096];
    memcpy(bad, buf, total_len);
    uint8_t *p = bad + (chg_minor_pos - buf);
    put_le32_buf(&p, 200);
    CHECK(xmr_tx_parse(bad, total_len, path, &tx, &in, &why) != 0, "XMRTX1 refuses change minor >= 200");

    // Negative 2: non-increasing ring offsets must be refused.
    memcpy(bad, buf, total_len);
    p = bad + (off_pos - buf) + 8;
    put_le64_buf(&p, 1000);  // duplicate of offset[0]
    CHECK(xmr_tx_parse(bad, total_len, path, &tx, &in, &why) != 0, "XMRTX1 refuses non-increasing ring offsets");

    // Negative 3: tampered input amount fails commitment verification.
    memcpy(bad, buf, total_len);
    p = bad + (in_amt_pos - buf);
    put_le64_buf(&p, in_amt + 1);
    CHECK(xmr_tx_parse(bad, total_len, path, &tx, &in, &why) != 0, "XMRTX1 refuses mismatched input commitment/amount");

    // Negative 4: trailing garbage byte must be refused.
    memcpy(bad, buf, total_len);
    bad[total_len] = 0x00;
    CHECK(xmr_tx_parse(bad, total_len + 1, path, &tx, &in, &why) != 0, "XMRTX1 refuses trailing garbage byte");

    // Negative 5: bad magic refused.
    memcpy(bad, buf, total_len);
    bad[0] = 'Z';
    CHECK(xmr_tx_parse(bad, total_len, path, &tx, &in, &why) != 0, "XMRTX1 refuses bad magic");

    // Negative 6: 1-output Monero tx refused (HF v12+ consensus requires >= 2 outputs).
    memcpy(bad, buf, total_len);
    bad[14] = 1;
    CHECK(xmr_tx_parse(bad, total_len, path, &tx, &in, &why) != 0, "XMRTX1 refuses n_out < 2");

    // Negative 7: invalid coinbase flags (> 1) refused.
    memcpy(bad, buf, total_len);
    bad[off_pos - buf - 3] = 2;  // coinbase flag byte right before ring_size & real_index
    CHECK(xmr_tx_parse(bad, total_len, path, &tx, &in, &why) != 0, "XMRTX1 refuses invalid coinbase flag > 1");

    // Round 11: xmr_tx_parse error exit MUST clear partially parsed input masks & key images.
    memcpy(bad, buf, total_len);
    bad[total_len] = 0xAA;  // trailing byte fails AFTER input 0's mask and key_image were computed
    CHECK(xmr_tx_parse(bad, total_len + 1, path, &tx, &in, &why) != 0, "XMRTX1 fails on trailing byte");
    uint8_t zeros[32] = {0};
    CHECK(memcmp(tx.in[0].mask, zeros, 32) == 0 && memcmp(tx.in[0].key_image, zeros, 32) == 0,
          "XMRTX1 parse failure wipes tx->in[0] mask and key_image");

    // Round 11: HL_SPOT_SEND forbids whitespace in token name and formats Token ID as is_address=1.
    hl_action_t spot;
    memset(&spot, 0, sizeof(spot));
    spot.kind = HL_SPOT_SEND;
    spot.mainnet = true;
    spot.signature_chain_id = 42161;
    spot.time_or_nonce = 1700000000000ULL;
    snprintf(spot.destination, sizeof(spot.destination), "0x7a16ff8270133f063aab6c9977183d9e72835428");
    snprintf(spot.amount, sizeof(spot.amount), "10");
    snprintf(spot.token, sizeof(spot.token), "000 USDC:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    CHECK(hl_intent(&spot, &in, &why) != 0, "HL_SPOT_SEND refuses whitespace in token name");
    snprintf(spot.token, sizeof(spot.token), "MEME:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    CHECK(hl_intent(&spot, &in, &why) == 0 && in.risk == RISK_WARN, "HL_SPOT_SEND accepts unverified non-space token");
    bool tok_is_addr = false;
    for (int f = 0; f < in.nfields; f++)
        if (strcmp(in.fields[f].label, "Token ID") == 0 && in.fields[f].is_address == 1)
            tok_is_addr = true;
    CHECK(tok_is_addr, "HL_SPOT_SEND marks Token ID as is_address=1 for 4-char grouping");

    // Round 11: policy_apply RECIPIENT_LOOKALIKE preserves prior warning (e.g. unverified spot token).
    // Use a passphrase session so policy.c exercises its in-RAM recipient book (test_wallet stubs flash).
    policy_clear_ram();
    CHECK(wallet_set_passphrase("r11-policy") == 0, "set passphrase for RAM policy test");
    intent_t rec_in;
    memset(&rec_in, 0, sizeof(rec_in));
    rec_in.has_recipient = 1;
    eth_parse_address("0x7a16ff8270133f063aab6c9977183d9e72835428", rec_in.recipient);
    CHECK(policy_record(&rec_in) == 0, "policy records known recipient");
    snprintf(spot.destination, sizeof(spot.destination), "0x7a16ff8270999999999999999999999999995428");
    CHECK(hl_intent(&spot, &in, &why) == 0 && policy_apply(&in, &why) == 0 && in.risk == RISK_DANGER &&
              strstr(in.warning, "LOOKALIKE") && strstr(in.warning, "Also:") && strstr(in.warning, "Unverified"),
          "RECIPIENT_LOOKALIKE escalates to DANGER while preserving prior warning");
    policy_clear_ram();
    CHECK(wallet_set_passphrase("") == 0, "restore default empty passphrase");

    // Bitcoin duplicate-prevout & unallocated SegWit v2+ refusal checks.
    static const uint8_t dup_tx[] = {
        0x02, 0x00, 0x00, 0x00,  // version
        0x02,                    // 2 inputs
        // input 0: txid 0x11..11, vout 0, empty scriptSig, seq ffffffff
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        // input 1: identical prevout!
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        0x01,  // 1 output
        0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // 4096 sats
        0x16, 0x00, 0x14,
        0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        0x00, 0x00, 0x00, 0x00,  // locktime
    };
    btc_tx_t btx;
    CHECK(btc_parse_unsigned_tx(dup_tx, sizeof(dup_tx), &btx, &why) != 0 && why && strstr(why, "Duplicate"),
          "BTC refuses duplicate prevout inputs");
    uint8_t sw_v2[18] = {0x52, 0x10};  // unallocated SegWit v2
    uint8_t sw_v1_bad[22] = {0x51, 0x14};  // non-32-byte v1
    char addr_out[100];
    CHECK(btc_script_address(sw_v2, sizeof(sw_v2), BTC_COIN_MAIN, addr_out, sizeof(addr_out)) != 0,
          "BTC refuses unallocated SegWit v2 output script");
    CHECK(btc_script_address(sw_v1_bad, sizeof(sw_v1_bad), BTC_COIN_MAIN, addr_out, sizeof(addr_out)) != 0,
          "BTC refuses non-32-byte SegWit v1 output script");

    // Round 11: Dogecoin > 21M DOGE builds intent cleanly without uint64 overflow.
    static const uint8_t doge_p2pkh[25] = {
        0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x88, 0xac,
    };
    memset(&btx, 0, sizeof(btx));
    btx.coin = BTC_COIN_DOGE;
    btx.version = 1;
    btx.base_size = 192;
    btx.nin = 1;
    btx.in[0].kind = BTC_P2PKH;
    btx.in[0].sequence = 0xffffffffu;
    btx.in[0].amount = 50000000ULL * 100000000ULL;  // 50M DOGE (> 21M BTC_MAX_MONEY)
    btx.nout = 1;
    btx.out[0].amount = 49999999ULL * 100000000ULL;  // 1 DOGE fee
    btx.out[0].script = doge_p2pkh;
    btx.out[0].script_len = sizeof(doge_p2pkh);
    CHECK(btc_tx_intent(&btx, &in, &why) == 0 && !in.overflow, "DOGE > 21M DOGE intent succeeds cleanly");
}

static size_t gen_put_u16(uint8_t *b, size_t p, uint16_t v)
{
    b[p++] = (uint8_t)(v & 0xFFu);
    b[p++] = (uint8_t)(v >> 8);
    return p;
}

static size_t gen_put_u64(uint8_t *b, size_t p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        b[p++] = (uint8_t)(v >> (8 * i));
    return p;
}

static void test_eip712_generic(void)
{
    uint8_t raw[512];
    size_t p = 0;
    const uint8_t contract[20] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
                                  0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05};
    const uint8_t voter[20] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                               0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};

    // Valid flat scalar schema: SnapshotVote(address voter,string proposal,uint8 choice,int8 delta,bool active)
    raw[p++] = EIP712_GEN_VERSION;
    raw[p++] = EIP712_DOM_NAME | EIP712_DOM_VERSION | EIP712_DOM_CHAIN_ID | EIP712_DOM_CONTRACT;
    raw[p++] = 8; memcpy(raw + p, "Snapshot", 8); p += 8;
    raw[p++] = 1; raw[p++] = '1';
    p = gen_put_u64(raw, p, 1ULL);
    memcpy(raw + p, contract, 20); p += 20;
    raw[p++] = 12; memcpy(raw + p, "SnapshotVote", 12); p += 12;
    raw[p++] = 5;

    // 1. address voter
    raw[p++] = EIP712_GEN_ADDRESS; raw[p++] = 0; raw[p++] = 5; memcpy(raw + p, "voter", 5); p += 5;
    p = gen_put_u16(raw, p, 20); memcpy(raw + p, voter, 20); p += 20;
    // 2. string proposal
    raw[p++] = EIP712_GEN_STRING; raw[p++] = 0; raw[p++] = 8; memcpy(raw + p, "proposal", 8); p += 8;
    p = gen_put_u16(raw, p, 11); memcpy(raw + p, "Approve #42", 11); p += 11;
    // 3. uint8 choice = 3
    raw[p++] = EIP712_GEN_UINT; raw[p++] = 1; raw[p++] = 6; memcpy(raw + p, "choice", 6); p += 6;
    p = gen_put_u16(raw, p, 32); memset(raw + p, 0, 31); raw[p + 31] = 3; p += 32;
    // 4. int8 delta = -128 (0xFF..FF 0x80)
    raw[p++] = EIP712_GEN_INT; raw[p++] = 1; raw[p++] = 5; memcpy(raw + p, "delta", 5); p += 5;
    p = gen_put_u16(raw, p, 32); memset(raw + p, 0xFF, 31); raw[p + 31] = 0x80; p += 32;
    // 5. bool active = true
    raw[p++] = EIP712_GEN_BOOL; raw[p++] = 0; raw[p++] = 6; memcpy(raw + p, "active", 6); p += 6;
    p = gen_put_u16(raw, p, 1); raw[p++] = 1;

    eip712_generic_t g;
    intent_t in;
    const char *why = NULL;
    CHECK(eip712_gen_parse(raw, p, voter, &g, &why) == 0, "generic EIP-712 parses valid scalar schema (%s)", why ? why : "ok");
    CHECK(eip712_gen_intent(&g, &in, &why) == 0 && !in.overflow, "generic EIP-712 builds intent cleanly");
    CHECK(in.risk == RISK_DANGER && in.warning[0] != 0, "generic EIP-712 enforces RISK_DANGER (3s hold)");
    bool saw_delta = false, saw_choice = false, saw_prop = false, saw_dom = false;
    for (int i = 0; i < in.nfields; i++) {
        if (!strcmp(in.fields[i].label, "delta") && !strcmp(in.fields[i].value, "[int8] -128"))
            saw_delta = true;
        if (!strcmp(in.fields[i].label, "choice") && !strcmp(in.fields[i].value, "[uint8] 3"))
            saw_choice = true;
        if (!strcmp(in.fields[i].label, "proposal") && !strcmp(in.fields[i].value, "[string] \"Approve #42\"") &&
            in.fields[i].is_address == 2)
            saw_prop = true;
        if (!strcmp(in.fields[i].label, "Domain name") && !strcmp(in.fields[i].value, "\"Snapshot\""))
            saw_dom = true;
    }
    CHECK(saw_delta && saw_choice && saw_prop && saw_dom,
          "generic EIP-712 renders typed values, quoted strings (lay_exact), and unambiguous Domain labels");

    // Cross-check digest against direct eip712_hash_struct for a flat uint8/string/address/bool struct
    uint8_t d1[32], d2[32], dom[32], sh[32];
    eip712_gen_digest(&g, d1);
    eip712_field_t dom_f[] = {
        {.name = "name", .type = EIP712_STRING, .str = "Snapshot"},
        {.name = "version", .type = EIP712_STRING, .str = "1"},
        {.name = "chainId", .type = EIP712_UINT256, .u64 = 1},
        {.name = "verifyingContract", .type = EIP712_ADDRESS, .addr = contract},
    };
    eip712_hash_struct("EIP712Domain", dom_f, 4, dom);
    uint8_t delta_word[32];
    memset(delta_word, 0xFF, 31); delta_word[31] = 0x80;
    eip712_field_t msg_f[] = {
        {.name = "voter", .type = EIP712_ADDRESS, .addr = voter},
        {.name = "proposal", .type = EIP712_STRING, .str = "Approve #42"},
        {.name = "choice", .type = EIP712_UINT8, .u64 = 3},
        {.name = "delta", .type = EIP712_STRUCT, .u256 = delta_word, .struct_type = "int8"},
        {.name = "active", .type = EIP712_BOOL, .b = true},
    };
    eip712_hash_struct("SnapshotVote", msg_f, 5, sh);
    eip712_digest(dom, sh, d2);
    CHECK(memcmp(d1, d2, 32) == 0, "generic EIP-712 digest matches canonical EIP-712 keccak256 bit-for-bit");

    // Negative: third-party address != signer_addr refused (blocks Aave/Compound/0x/1inch drainers)
    CHECK(eip712_gen_parse(raw, p, contract, &g, &why) == -1, "generic EIP-712 refuses third-party address != signer");

    // Negative: trailing byte refused
    raw[p] = 0;
    CHECK(eip712_gen_parse(raw, p + 1, voter, &g, &why) == -1, "generic EIP-712 refuses trailing bytes");

    // Negative: domain salt bit (0x10) refused
    raw[1] |= 0x10;
    CHECK(eip712_gen_parse(raw, p, voter, &g, &why) == -1, "generic EIP-712 refuses domain salt/unknown mask bit");
    raw[1] &= (uint8_t)~0x10;

    // Negative: denylisted primary types (exact + substring stems + primitive names) refused
    static const char *const deny[] = {"Permit", "PermitSingle", "OrderComponents", "SafeTx", "Agent",
                                       "HyperliquidFoo", "DelegationWithSig", "Authorization", "OtcOrder",
                                       "OrderRFQ", "OrderERC20", "uint256"};
    for (size_t i = 0; i < sizeof(deny) / sizeof(deny[0]); i++) {
        uint8_t b[96];
        size_t q = 0;
        b[q++] = 1; b[q++] = EIP712_DOM_NAME;
        b[q++] = 4; memcpy(b + q, "Dapp", 4); q += 4;
        uint8_t tl = (uint8_t)strlen(deny[i]);
        b[q++] = tl; memcpy(b + q, deny[i], tl); q += tl;
        b[q++] = 1; b[q++] = EIP712_GEN_BOOL; b[q++] = 0; b[q++] = 2; memcpy(b + q, "ok", 2); q += 2;
        q = gen_put_u16(b, q, 1); b[q++] = 1;
        CHECK(eip712_gen_parse(b, q, voter, &g, &why) == -1, "generic EIP-712 refuses denylisted type %s", deny[i]);
    }

    // Negative: opaque bytes kind (6), decorated hex hash string, and >64-bit uint256 refused
    {
        uint8_t b[128];
        size_t q = 0;
        b[q++] = 1; b[q++] = EIP712_DOM_NAME;
        b[q++] = 4; memcpy(b + q, "Dapp", 4); q += 4;
        b[q++] = 5; memcpy(b + q, "Login", 5); q += 5;
        b[q++] = 1; b[q++] = 6; b[q++] = 0; b[q++] = 4; memcpy(b + q, "blob", 4); q += 4;
        q = gen_put_u16(b, q, 2); b[q++] = 0xAA; b[q++] = 0xBB;
        CHECK(eip712_gen_parse(b, q, voter, &g, &why) == -1, "generic EIP-712 refuses opaque bytes field kind");

        q = 0;
        b[q++] = 1; b[q++] = EIP712_DOM_NAME;
        b[q++] = 4; memcpy(b + q, "Dapp", 4); q += 4;
        b[q++] = 5; memcpy(b + q, "Login", 5); q += 5;
        b[q++] = 1; b[q++] = EIP712_GEN_STRING; b[q++] = 0; b[q++] = 4; memcpy(b + q, "hash", 4); q += 4;
        static const char hx[] = "hash: 0xdeadbeef0123456789abcdef01234567";
        q = gen_put_u16(b, q, (uint16_t)(sizeof(hx) - 1)); memcpy(b + q, hx, sizeof(hx) - 1); q += sizeof(hx) - 1;
        CHECK(eip712_gen_parse(b, q, voter, &g, &why) == -1, "generic EIP-712 refuses decorated >=32 hex run in string");

        // uint256 nonce <= 2^64-1 accepted; > 2^64-1 refused
        q = 0;
        b[q++] = 1; b[q++] = EIP712_DOM_NAME;
        b[q++] = 4; memcpy(b + q, "Dapp", 4); q += 4;
        b[q++] = 5; memcpy(b + q, "Login", 5); q += 5;
        b[q++] = 1; b[q++] = EIP712_GEN_UINT; b[q++] = 32; b[q++] = 5; memcpy(b + q, "nonce", 5); q += 5;
        q = gen_put_u16(b, q, 32);
        memset(b + q, 0, 32);
        b[q + 31] = 42;
        CHECK(eip712_gen_parse(b, q + 32, voter, &g, &why) == 0, "generic EIP-712 accepts uint256 nonce <= 2^64-1");
        b[q + 23] = 1;  // 2^64
        CHECK(eip712_gen_parse(b, q + 32, voter, &g, &why) == -1, "generic EIP-712 refuses uint256 > 2^64-1");
    }
}

int main(void)
{
    test_wordlist();
    test_bip39();
    test_bip39_prefix();
    test_bip32();
    test_eth();
    test_entropy();
    test_u256_rlp();
    test_evm();
    test_hyperliquid();
    test_hl_staking_seaport_nft();
    test_permits();
    test_eip712_generic();
    test_antiexfil();
    test_messages();
    test_btc();
    test_solana();
    test_monero();
    test_monero_key_images();
    test_monero_spend_primitives();
    test_monero_tx();
    test_intent_limits();
    test_feeguard();
    test_seedgen();
    test_passphrase();

    char msg[48];
    CHECK(wallet_selftest(msg, sizeof(msg)) == 0, "power-on self-test: %s", msg);
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
