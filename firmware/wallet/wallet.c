#include "wallet.h"

#include <stdio.h>
#include <string.h>

#include "bip32.h"
#include "bip39.h"
#include "eth.h"
#include "hw/zeroize.h"

static const char TEST_MNEMONIC[] =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

static uint8_t active_seed[BIP39_SEED_LEN];
static bool seed_set, seed_is_test;

const char *wallet_status(void)
{
    return !seed_set ? "no seed" : seed_is_test ? "test seed" : "seed in RAM";
}

void wallet_use_test_seed(void)
{
    bip39_to_seed(TEST_MNEMONIC, "", active_seed);
    seed_set = seed_is_test = true;
}

int wallet_set_mnemonic(const char *mnemonic, const char *passphrase)
{
    uint8_t seed[BIP39_SEED_LEN];
    if (bip39_check(mnemonic, NULL, NULL) || bip39_to_seed(mnemonic, passphrase, seed))
        return -1;
    memcpy(active_seed, seed, sizeof(seed));
    hw_zeroize(seed, sizeof(seed));
    seed_set = true;
    seed_is_test = !strcmp(mnemonic, TEST_MNEMONIC) && !passphrase[0];
    return 0;
}

bool wallet_is_test_seed(void)
{
    return seed_set && seed_is_test;
}

int wallet_derive_eth_key(const char *path, uint8_t priv[32], const char **why)
{
    uint32_t p[BIP32_MAX_DEPTH];
    size_t n;
    bip32_node_t node;
    *why = NULL;
    if (!seed_set)
        *why = "No seed on this device";
    else if (bip32_parse_path(path, p, BIP32_MAX_DEPTH, &n) || n != 5 || p[0] != (44 | BIP32_HARDENED) ||
             p[1] != (60 | BIP32_HARDENED) || p[2] != BIP32_HARDENED || p[3] != 0 || p[4] >= 1000)
        *why = "Only m/44'/60'/0'/0/i paths are allowed";
    else if (bip32_derive(active_seed, sizeof(active_seed), p, n, &node))
        *why = "Key derivation failed";
    if (!*why)
        memcpy(priv, node.key, 32);
    hw_zeroize(&node, sizeof(node));
    return *why ? -1 : 0;
}

int wallet_selftest(char *msg, size_t cap)
{
    // BIP39 vector (all-zero entropy) and the MetaMask address it gives.
    static const char mnemonic[] =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    static const char expect_addr[] = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
    static const uint8_t expect_seed_head[4] = {0x5e, 0xb0, 0x0b, 0xbd};  // BIP39 seed, empty passphrase
    static const uint32_t path[] = {44 | BIP32_HARDENED, 60 | BIP32_HARDENED, BIP32_HARDENED, 0, 0};

    uint8_t ent[32], seed[BIP39_SEED_LEN];
    size_t ent_len = 0;
    char words[BIP39_MAX_MNEMONIC], addr[ETH_ADDR_STR];
    bip32_node_t node;
    const char *fail = NULL;

    if (bip39_check(mnemonic, ent, &ent_len) || ent_len != 16)
        fail = "bip39 check";
    else if (bip39_from_entropy(ent, ent_len, words, sizeof(words)) || strcmp(words, mnemonic))
        fail = "bip39 encode";
    else if (bip39_to_seed(mnemonic, "", seed) || memcmp(seed, expect_seed_head, 4))
        fail = "bip39 seed";
    else if (bip32_derive(seed, sizeof(seed), path, 5, &node))
        fail = "bip32 derive";
    else if (eth_address(node.key, addr) || strcmp(addr, expect_addr))
        fail = "eth address";

    hw_zeroize(seed, sizeof(seed));
    hw_zeroize(&node, sizeof(node));
    hw_zeroize(ent, sizeof(ent));
    snprintf(msg, cap, fail ? "FAIL: %s" : "pass", fail);
    return fail ? -1 : 0;
}
