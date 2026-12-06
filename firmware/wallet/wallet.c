#include "wallet.h"

#include <stdio.h>
#include <string.h>

#include "base58.h"
#include "bip32.h"
#include "consteq.h"
#include "ct.h"
#include "bip39.h"
#include "eth.h"
#include "hkdf.h"
#include "hmac.h"
#include "hw/zeroize.h"
#include "pq.h"
#include "ripemd160.h"
#include "secp.h"
#include "slip10.h"
#include "ed25519.h"
#include "sha2.h"

static const char TEST_MNEMONIC[] =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

static HW_SECRET_BSS uint8_t active_seed[BIP39_SEED_LEN];
static HW_SECRET_BSS char active_mnemonic[BIP39_MAX_MNEMONIC];  // kept so a passphrase can be applied or changed
static HW_SECRET_BSS char active_passphrase[WALLET_MAX_PASSPHRASE + 1];
static bool seed_set, seed_is_test, has_passphrase;

const char *wallet_status(void)
{
    if (!seed_set)
        return "no seed";
    if (seed_is_test)
        return "test seed";
    // Never reveal passphrase usage over MSG_INFO (preserves hidden-wallet deniability).
    return "seed active";
}

void wallet_use_test_seed(void)
{
    wallet_set_mnemonic(TEST_MNEMONIC, "");
}

int wallet_set_mnemonic(const char *mnemonic, const char *passphrase)
{
    uint8_t seed[BIP39_SEED_LEN];
    size_t mlen = ct_strlen_public(mnemonic), plen = ct_strlen_public(passphrase);  // lengths public, contents secret
    if (mlen >= sizeof(active_mnemonic) || plen > WALLET_MAX_PASSPHRASE || bip39_check(mnemonic, NULL, NULL) ||
        bip39_to_seed(mnemonic, passphrase, seed))
        return -1;
    memcpy(active_seed, seed, sizeof(seed));
    hw_zeroize(seed, sizeof(seed));
    hw_zeroize(active_mnemonic, sizeof(active_mnemonic));
    memcpy(active_mnemonic, mnemonic, mlen + 1);
    hw_zeroize(active_passphrase, sizeof(active_passphrase));
    memcpy(active_passphrase, passphrase, plen + 1);
    seed_set = true;
    // Constant time: strcmp would stop at the first differing character, telling
    // a timing attacker how much of the user's phrase matches the public one.
    seed_is_test = ct_strlen_public(mnemonic) == sizeof(TEST_MNEMONIC) - 1 &&
                   consteq((const uint8_t *)mnemonic, (const uint8_t *)TEST_MNEMONIC, sizeof(TEST_MNEMONIC) - 1);
    has_passphrase = plen != 0;
    return 0;
}

int wallet_set_passphrase(const char *passphrase)
{
    if (!seed_set)
        return -1;
    char mnemonic[BIP39_MAX_MNEMONIC];
    snprintf(mnemonic, sizeof(mnemonic), "%s", active_mnemonic);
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
    snprintf(passphrase, WALLET_MAX_PASSPHRASE + 1, "%s", active_passphrase);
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

bool wallet_btc_path_ok(const uint32_t *p, size_t n)
{
    if (!p || n != WALLET_BTC_DEPTH)
        return false;
    const uint32_t H = BIP32_HARDENED;
    bool btc = (p[0] == (84 | H) || p[0] == (86 | H)) && (p[1] == H || p[1] == (1 | H));
    bool doge = p[0] == (44 | H) && p[1] == (3 | H);  // Dogecoin, BIP44 (legacy P2PKH)
    return (btc || doge) && p[2] >= H && p[2] < (100 | H) && p[3] <= 1 && p[4] < 1000000;
}

int wallet_derive_btc_key(const uint32_t *path, size_t n, uint8_t priv[32], const char **why)
{
    bip32_node_t node;
    *why = NULL;
    if (!seed_set)
        *why = "No seed on this device";
    else if (!wallet_btc_path_ok(path, n))
        *why = "Only m/84'|86'/0'|1'/a'/0|1/i (Bitcoin) or m/44'/3'/a'/0|1/i (Dogecoin) paths are allowed";
    else if (bip32_derive(active_seed, sizeof(active_seed), path, n, &node))
        *why = "Key derivation failed";
    if (!*why)
        memcpy(priv, node.key, 32);
    hw_zeroize(&node, sizeof(node));
    return *why ? -1 : 0;
}

static void hash160(const uint8_t *in, size_t len, uint8_t out[20])
{
    uint8_t sha[32];
    sha256_Raw(in, len, sha);
    ripemd160(sha, sizeof(sha), out);
}

static int pub33(const uint8_t priv[32], uint8_t out[33])
{
    secp256k1_pubkey pk;
    size_t len = 33;
    const secp256k1_context *c = secp_ctx();
    if (!c)
        return -1;
    int ok = secp256k1_ec_pubkey_create(c, &pk, priv);
    ct_declassify(&ok, sizeof(ok));
    if (!ok)
        return -1;
    ct_declassify(&pk, sizeof(pk));  // public key
    return secp256k1_ec_pubkey_serialize(c, out, &len, &pk, SECP256K1_EC_COMPRESSED) ? 0 : -1;
}

int wallet_btc_pubkey(const uint32_t *path, size_t n, uint8_t pub[33], uint8_t h160[20])
{
    uint8_t priv[32];
    const char *why;
    int rc = wallet_derive_btc_key(path, n, priv, &why) == 0 && pub33(priv, pub) == 0 ? 0 : -1;
    hw_zeroize(priv, sizeof(priv));
    if (rc == 0 && h160)
        hash160(pub, 33, h160);
    return rc;
}

int wallet_btc_taproot_keys(const uint32_t *path, size_t n, uint8_t internal[32], uint8_t output[32])
{
    uint8_t priv[32];
    const char *why;
    int rc = n == WALLET_BTC_DEPTH && path[0] == (86 | BIP32_HARDENED) && wallet_derive_btc_key(path, n, priv, &why) == 0 &&
                     secp_taproot_keys(priv, internal, output) == 0
                 ? 0
                 : -1;
    hw_zeroize(priv, sizeof(priv));
    return rc;
}

int wallet_btc_xpub(uint32_t purpose, uint32_t coin, uint32_t account, char *out, size_t cap, const char **why)
{
    const uint32_t H = BIP32_HARDENED;
    uint32_t path[3] = {purpose | H, coin | H, account | H};
    bip32_node_t parent, node;
    uint8_t ser[78], ppub[33], fp[20];
    int rc = -1;
    *why = NULL;
    if (!seed_set)
        *why = "No seed on this device";
    else if (!(((purpose == 84 || purpose == 86) && coin <= 1) || (purpose == 44 && coin == 3)) || account >= 100)
        *why = "Only m/84'|86'/0'|1'/a' or m/44'/3'/a' (a < 100)";
    else if (bip32_derive(active_seed, sizeof(active_seed), path, 2, &parent) || bip32_child(&parent, path[2], &node) ||
             pub33(parent.key, ppub) || pub33(node.key, ser + 45))
        *why = "Key derivation failed";
    if (!*why) {
        uint32_t version = coin == 3 ? 0x02FACAFD : coin ? 0x043587CF : 0x0488B21E;  // dgub / tpub / xpub
        hash160(ppub, 33, fp);
        ser[0] = version >> 24, ser[1] = version >> 16, ser[2] = version >> 8, ser[3] = (uint8_t)version;
        ser[4] = 3;  // depth
        memcpy(ser + 5, fp, 4);
        ser[9] = path[2] >> 24, ser[10] = path[2] >> 16, ser[11] = path[2] >> 8, ser[12] = (uint8_t)path[2];
        memcpy(ser + 13, node.chain, 32);
        rc = base58check_encode(ser, sizeof(ser), out, cap);
        if (rc)
            *why = "Buffer too small";
    }
    hw_zeroize(&parent, sizeof(parent));
    hw_zeroize(&node, sizeof(node));
    return rc;
}

bool wallet_sol_path_ok(const uint32_t *p, size_t n)
{
    const uint32_t H = BIP32_HARDENED;
    return n == 4 && p[0] == (44 | H) && p[1] == (501 | H) && p[2] >= H && p[2] < (100 | H) && p[3] == H;
}

int wallet_derive_sol_key(const uint32_t *path, size_t n, uint8_t priv[32], const char **why)
{
    uint8_t chain[32];
    *why = NULL;
    if (!seed_set)
        *why = "No seed on this device";
    else if (!wallet_sol_path_ok(path, n))
        *why = "Only m/44'/501'/a'/0' Solana paths are allowed";
    else if (slip10_ed25519_derive(active_seed, sizeof(active_seed), path, n, priv, chain))
        *why = "Key derivation failed";
    hw_zeroize(chain, sizeof(chain));
    return *why ? -1 : 0;
}

int wallet_slip10_ed25519(const uint32_t *path, size_t n, uint8_t key[32], uint8_t chain[32], const char **why)
{
    *why = NULL;
    if (!seed_set)
        *why = "No seed on this device";
    else if (slip10_ed25519_derive(active_seed, sizeof(active_seed), path, n, key, chain))
        *why = "Key derivation failed";
    return *why ? -1 : 0;
}

int wallet_derive_pq_seed(const char *canon_path, uint8_t *out, size_t out_len, const char **why)
{
    static const char salt[] = "ironbond/pq-derive/v1";
    if (why)
        *why = NULL;
    if (!seed_set) {
        if (why)
            *why = "No seed on this device";
        return -1;
    }
    if (!canon_path || !canon_path[0] || !out || out_len == 0 || out_len > 64) {
        if (why)
            *why = "Invalid PQ seed derivation parameters";
        return -1;
    }
    hkdf_sha256((const uint8_t *)salt, sizeof(salt) - 1, active_seed, sizeof(active_seed),
                (const uint8_t *)canon_path, strlen(canon_path), out, out_len);
    return 0;
}

int wallet_sol_pubkey(const uint32_t *path, size_t n, uint8_t pub[32])
{
    uint8_t priv[32];
    const char *why;
    if (wallet_derive_sol_key(path, n, priv, &why))
        return -1;
    ed25519_publickey(priv, pub);
    hw_zeroize(priv, sizeof(priv));
    return 0;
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
    else {
        // Full NIST FIPS 204 (ML-DSA-65) + FIPS 205 (SLH-DSA-SHA2-128s) KeyGen + Sign/Verify KATs at boot.
        static const uint8_t ml_seed[32] = {
            0x89, 0xfa, 0x68, 0xc4, 0xfb, 0x91, 0xef, 0x4b, 0x99, 0x88, 0x1f, 0xee, 0xc9, 0xc1, 0x01, 0xb9,
            0xb5, 0x83, 0x87, 0xd2, 0x0a, 0xc4, 0x90, 0x67, 0xfc, 0xd0, 0x94, 0x8e, 0xe6, 0x3a, 0xbd, 0xf7};
        static const uint8_t expect_ml_pk_sha[32] = {
            0x2e, 0x1c, 0xe7, 0xbf, 0x4f, 0xa9, 0xe8, 0xfe, 0x95, 0x22, 0x2e, 0xe7, 0x3e, 0x72, 0x65, 0x6b,
            0x3f, 0xda, 0x0c, 0x15, 0xb5, 0xf0, 0xfc, 0x0f, 0x59, 0x06, 0xf4, 0xa2, 0x02, 0x54, 0xc9, 0xe7};
        static const uint8_t expect_ml_sk_sha[32] = {
            0x62, 0xd3, 0x2c, 0x82, 0xbf, 0xb6, 0xa8, 0x2d, 0xd8, 0xf6, 0x57, 0xc3, 0x43, 0x6b, 0x52, 0xcd,
            0xc3, 0x10, 0x1f, 0xc9, 0x3d, 0xf8, 0x13, 0xd1, 0x5c, 0x3a, 0xe6, 0xfd, 0x35, 0x50, 0x8a, 0xd8};
        static const uint8_t slh_skseed[16] = {
            0x10, 0x10, 0xa0, 0x4f, 0xbd, 0xbb, 0xe3, 0x31, 0xef, 0x54, 0xe5, 0x2b, 0x4e, 0x58, 0xbc, 0xb0};
        static const uint8_t slh_skprf[16] = {
            0x0a, 0x73, 0x34, 0xac, 0x59, 0x98, 0xaf, 0x38, 0x6c, 0xd1, 0x55, 0xd9, 0x89, 0xd6, 0x24, 0x6c};
        static const uint8_t slh_pkseed[16] = {
            0x50, 0xdb, 0x57, 0xe8, 0xf0, 0x3f, 0x02, 0xb7, 0xc6, 0x70, 0xe4, 0x61, 0x1f, 0x07, 0xc8, 0xcf};
        static const uint8_t expect_slh_pk[32] = {
            0x50, 0xdb, 0x57, 0xe8, 0xf0, 0x3f, 0x02, 0xb7, 0xc6, 0x70, 0xe4, 0x61, 0x1f, 0x07, 0xc8, 0xcf,
            0x3c, 0x91, 0xe9, 0x3c, 0xd3, 0xe8, 0x58, 0x63, 0x12, 0x33, 0x74, 0x65, 0xd6, 0x4b, 0x20, 0x56};
        static const uint8_t zeros32[32] = {0};
        static uint8_t pk[PQ_MLDSA65_PK_BYTES], sk[PQ_MLDSA65_SK_BYTES], sig[PQ_MLDSA65_SIG_BYTES];
        uint8_t h_pk[32], h_sk[32], spk[SLH128S_PK_BYTES], ssk[SLH128S_SK_BYTES];

        if (pq_mldsa65_keygen(ml_seed, pk, sk) != 0) {
            fail = "ml-dsa-65 keygen";
        } else {
            sha256_Raw(pk, sizeof(pk), h_pk);
            sha256_Raw(sk, sizeof(sk), h_sk);
            if (memcmp(h_pk, expect_ml_pk_sha, 32) != 0 || memcmp(h_sk, expect_ml_sk_sha, 32) != 0)
                fail = "ml-dsa-65 kat";
            else if (pq_mldsa65_sign(sig, (const uint8_t *)"kat", 3, (const uint8_t *)"ib", 2, sk, zeros32) != 0 ||
                     !pq_mldsa65_verify(sig, (const uint8_t *)"kat", 3, (const uint8_t *)"ib", 2, pk))
                fail = "ml-dsa-65 sign/verify";
            else {
                slh128s_keygen_internal(spk, ssk, slh_skseed, slh_skprf, slh_pkseed);
                if (memcmp(spk, expect_slh_pk, sizeof(spk)) != 0)
                    fail = "slh-dsa-128s kat";
            }
        }
        hw_zeroize(pk, sizeof(pk));
        hw_zeroize(sk, sizeof(sk));
        hw_zeroize(sig, sizeof(sig));
        hw_zeroize(ssk, sizeof(ssk));
    }

    hw_zeroize(seed, sizeof(seed));
    hw_zeroize(&node, sizeof(node));
    hw_zeroize(ent, sizeof(ent));
    snprintf(msg, cap, fail ? "FAIL: %s" : "pass", fail);
    return fail ? -1 : 0;
}
