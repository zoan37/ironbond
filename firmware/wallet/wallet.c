#include "wallet.h"

#include <stdio.h>
#include <string.h>

#include "bip32.h"
#include "bip39.h"
#include "eth.h"
#include "hw/zeroize.h"

const char *wallet_status(void)
{
    return "test seed only";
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
