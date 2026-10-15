#include "wallet.h"

#include <stdio.h>
#include <string.h>

#include "bip32.h"
#include "bip39.h"
#include "eth.h"
#include "hmac.h"
#include "hw/zeroize.h"
#include "ripemd160.h"
#include "secp.h"
#include "sha2.h"

static const char TEST_MNEMONIC[] =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

static uint8_t active_seed[BIP39_SEED_LEN];
static char active_mnemonic[BIP39_MAX_MNEMONIC];  // kept so a passphrase can be applied or changed
static char active_passphrase[WALLET_MAX_PASSPHRASE + 1];
static bool seed_set, seed_is_test, has_passphrase;

const char *wallet_status(void)
{
    if (!seed_set)
        return "no seed";
    if (seed_is_test)
        return has_passphrase ? "test seed + passphrase" : "test seed";
    return has_passphrase ? "seed + passphrase (RAM)" : "seed in RAM";
}

void wallet_use_test_seed(void)
{
    wallet_set_mnemonic(TEST_MNEMONIC, "");
}

int wallet_set_mnemonic(const char *mnemonic, const char *passphrase)
{
    uint8_t seed[BIP39_SEED_LEN];
    if (strlen(mnemonic) >= sizeof(active_mnemonic) || strlen(passphrase) > WALLET_MAX_PASSPHRASE ||
        bip39_check(mnemonic, NULL, NULL) || bip39_to_seed(mnemonic, passphrase, seed))
        return -1;
    memcpy(active_seed, seed, sizeof(seed));
    hw_zeroize(seed, sizeof(seed));
    hw_zeroize(active_mnemonic, sizeof(active_mnemonic));
    strcpy(active_mnemonic, mnemonic);
    hw_zeroize(active_passphrase, sizeof(active_passphrase));
    strcpy(active_passphrase, passphrase);
    seed_set = true;
    seed_is_test = !strcmp(mnemonic, TEST_MNEMONIC);
    has_passphrase = passphrase[0] != 0;
    return 0;
}

int wallet_set_passphrase(const char *passphrase)
{
    if (!seed_set)
        return -1;
    char mnemonic[BIP39_MAX_MNEMONIC];
    strcpy(mnemonic, active_mnemonic);
    int rc = wallet_set_mnemonic(mnemonic, passphrase);
    hw_zeroize(mnemonic, sizeof(mnemonic));
    return rc;
}

bool wallet_has_passphrase(void)
{
    return seed_set && has_passphrase;
}

int wallet_export(uint8_t entropy[32], uint8_t *entropy_len, char passphrase[WALLET_MAX_PASSPHRASE + 1])
{
    size_t len = 0;
    if (!seed_set || bip39_check(active_mnemonic, entropy, &len))
        return -1;
    *entropy_len = (uint8_t)len;
    strcpy(passphrase, active_passphrase);
    return 0;
}

int wallet_set_entropy(const uint8_t *entropy, uint8_t len, const char *passphrase)
{
    char mnemonic[BIP39_MAX_MNEMONIC];
    int rc = bip39_from_entropy(entropy, len, mnemonic, sizeof(mnemonic)) || wallet_set_mnemonic(mnemonic, passphrase);
    hw_zeroize(mnemonic, sizeof(mnemonic));
    return rc ? -1 : 0;
}

void wallet_clear(void)
{
    hw_zeroize(active_seed, sizeof(active_seed));
    hw_zeroize(active_mnemonic, sizeof(active_mnemonic));
    hw_zeroize(active_passphrase, sizeof(active_passphrase));
    seed_set = seed_is_test = has_passphrase = false;
}

bool wallet_has_seed(void)
{
    return seed_set;
}

int wallet_aux_key(const char *label, uint8_t out[32])
{
    if (!seed_set)
        return -1;
    hmac_sha256(active_seed, sizeof(active_seed), (const uint8_t *)label, (uint32_t)strlen(label), out);
    return 0;
}

int wallet_fingerprint(uint32_t *fp)
{
    bip32_node_t master;
    uint8_t pub[33], sha[32], h160[20];
    size_t plen = sizeof(pub);
    secp256k1_pubkey pk;
    int rc = -1;
    if (seed_set && bip32_master(active_seed, sizeof(active_seed), &master) == 0 &&
        secp256k1_ec_pubkey_create(secp_ctx(), &pk, master.key)) {
        secp256k1_ec_pubkey_serialize(secp_ctx(), pub, &plen, &pk, SECP256K1_EC_COMPRESSED);
        sha256_Raw(pub, sizeof(pub), sha);
        ripemd160(sha, sizeof(sha), h160);
        *fp = (uint32_t)h160[0] << 24 | (uint32_t)h160[1] << 16 | (uint32_t)h160[2] << 8 | h160[3];
        rc = 0;
    }
    hw_zeroize(&master, sizeof(master));
    return rc;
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
