// Constant-time test: run every operation that touches a secret (keys, seeds,
// PINs, nonces) under valgrind with the secret marked uninitialized. memcheck
// then reports any branch or memory address that depends on it, which is
// exactly a timing leak. Same method as libsecp256k1's ctime_tests.
//   valgrind --error-exitcode=42 build/tests/ctime_tests     (ctest runs this)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "bip32.h"
#include "bip39.h"
#include "ed25519.h"
#include "eth.h"
#include "hkdf.h"
#include "hw/storage.h"
#include "keystore.h"
#include "monero_wallet.h"
#include "ed25519-donna.h"
#include "pq.h"
#include "secp.h"
#include "slip10.h"
#include "wallet.h"

#define SECRET(p, n) VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define PUBLIC(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))

// ---- stubs ----
void hw_rng_fill(void *buf, size_t len)
{
    memset(buf, 0x5A, len);
    SECRET(buf, len);  // randomness is secret
}
bool hw_rng_is_hardware(void) { return false; }
static struct { char name[16]; uint8_t data[2048]; int len; } rec[16];
static int find(const char *n)
{
    for (int i = 0; i < 16; i++)
        if (rec[i].name[0] && !strcmp(rec[i].name, n))
            return i;
    return -1;
}
int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    int i = find(name);
    if (i < 0)
        return HW_STORAGE_NOT_FOUND;
    if ((size_t)rec[i].len > cap)
        return HW_STORAGE_ERROR;
    memcpy(buf, rec[i].data, rec[i].len);
    return rec[i].len;
}
int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
    int i = find(name);
    for (int j = 0; i < 0 && j < 16; j++)
        if (!rec[j].name[0])
            i = j;
    if (i < 0 || len > sizeof(rec[i].data))
        return -1;
    snprintf(rec[i].name, sizeof(rec[i].name), "%s", name);
    memcpy(rec[i].data, buf, len);
    PUBLIC(rec[i].data, len);  // what goes to flash is stored (encrypted) data, not a timing channel
    rec[i].len = (int)len;
    return 0;
}
int hw_storage_erase(const char *name)
{
    int i = find(name);
    if (i >= 0)
        rec[i].name[0] = 0;
    return 0;
}
int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    for (int i = 0; i < 32; i++)
        out[i] = in[i] ^ 0xA5;
    return 0;
}
bool hw_device_bind_is_hardware(void) { return false; }

static void step(const char *name)
{
    printf("  %s\n", name);
    fflush(stdout);
}

int main(void)
{
    if (!RUNNING_ON_VALGRIND) {
        printf("ctime_tests must run under valgrind\n");
        return 77;  // ctest: skipped
    }
    uint8_t priv[32], digest[32], r[32], s[32], pub[33], out[64], seed[64], host[32], commit[32], r0[33];
    int recid;
    for (int i = 0; i < 32; i++)
        priv[i] = (uint8_t)(i * 7 + 1), digest[i] = (uint8_t)(i * 3), host[i] = (uint8_t)(i + 9);
    for (int i = 0; i < 64; i++)
        seed[i] = (uint8_t)(i * 5 + 2);

    step("secp_sign_recoverable (ECDSA, RFC 6979)");
    SECRET(priv, 32);
    secp_sign_recoverable(digest, priv, r, s, &recid);
    step("secp_sign_low_r (Bitcoin, RFC 6979 + counter)");
    secp_sign_low_r(digest, priv, r, s);
    step("secp_pubkey33");
    secp_pubkey33(priv, pub);
    step("anti-exfil: signer commit + sign");
    secp_ae_host_commit(host, commit);
    secp_ae_signer_commit(digest, priv, commit, r0);
    secp_ae_sign(digest, priv, host, r, s, &recid);
    step("Taproot: tweaked keys + BIP340 signing");
    uint8_t ik[32], ok32[32], tsig[64], aux[32] = {0};
    SECRET(aux, 32);
    secp_taproot_keys(priv, ik, ok32);
    secp_taproot_sign(priv, digest, aux, tsig);
    step("eth_address (key -> address)");
    char addr[ETH_ADDR_STR];
    eth_address(priv, addr);

    step("bip32_derive (BIP32 from a secret seed)");
    uint32_t path[5] = {44 | BIP32_HARDENED, 60 | BIP32_HARDENED, BIP32_HARDENED, 0, 7};
    bip32_node_t node;
    SECRET(seed, 64);
    bip32_derive(seed, 64, path, 5, &node);
    step("slip10_ed25519_derive + ed25519_publickey + ed25519_sign");
    uint8_t k[32], chain[32], epub[32], esig[64];
    uint32_t spath[4] = {44 | BIP32_HARDENED, 501 | BIP32_HARDENED, BIP32_HARDENED, BIP32_HARDENED};
    slip10_ed25519_derive(seed, 64, spath, 4, k, chain);
    ed25519_publickey(k, epub);
    ed25519_sign(digest, 32, k, esig);
    step("hkdf_sha256");
    hkdf_sha256((const uint8_t *)"salt", 4, seed, 64, (const uint8_t *)"info", 4, out, 32);

    step("bip39_from_entropy (stored entropy -> words, at every unlock)");
    {
        uint8_t ent[32];
        char words[300];
        for (int i = 0; i < 32; i++)
            ent[i] = (uint8_t)(i * 11 + 5);
        SECRET(ent, 32);
        bip39_from_entropy(ent, 32, words, sizeof(words));
    }

    step("wallet: set mnemonic + passphrase (restore, seed derivation) + derive keys");
    char mnemonic[] = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    char passphrase[] = "correct horse battery";
    // Contents secret; lengths are public (BIP39 hashes the whole phrase anyway).
    SECRET(mnemonic, sizeof(mnemonic) - 1);
    SECRET(passphrase, sizeof(passphrase) - 1);
    wallet_set_mnemonic(mnemonic, passphrase);
    uint8_t wpriv[32];
    const char *why;
    wallet_derive_eth_key("m/44'/60'/0'/0/0", wpriv, &why);
    uint32_t bpath[5] = {84 | BIP32_HARDENED, BIP32_HARDENED, BIP32_HARDENED, 0, 0};
    uint8_t h160[20];
    wallet_btc_pubkey(bpath, 5, pub, h160);

    step("Monero: view key, primary address, subaddress (variable-base scalar mult)");
    uint32_t xpath[3] = {44 | BIP32_HARDENED, 128 | BIP32_HARDENED, BIP32_HARDENED};
    uint8_t xview[32];
    char xaddr[100];
    xmr_view_key(xpath, 3, xview);
    xmr_address(xpath, 3, 0, 0, xaddr, sizeof(xaddr));
    xmr_address(xpath, 3, 1, 2, xaddr, sizeof(xaddr));

    step("Monero: key image + proof for an output paid to the account");
    {
        uint8_t spub[32], vpub[32], rb[32] = {7}, R[32], deriv[32], sb[32], P[32], zero[32] = {0}, ki[32], ksig[64];
        bignum256modm r, sc;
        ge25519 ALIGN(16) Rp, B, sG, Pp;
        xmr_public_keys(xpath, 3, 0, 0, spub, vpub);  // public
        expand256_modm(r, rb, 32);  // the sender's r: public here
        ge25519_scalarmult_base_wrapper(&Rp, r);
        ge25519_pack(R, &Rp);
        xmr_key_derivation(vpub, rb, deriv);
        xmr_derive_secret_key(deriv, 5, zero, sb);
        expand256_modm(sc, sb, 32);
        ge25519_scalarmult_base_wrapper(&sG, sc);
        ge25519_unpack_vartime(&B, spub);
        ge25519_add(&Pp, &sG, &B, 0);
        ge25519_pack(P, &Pp);
        if (xmr_key_image(xpath, 3, R, 5, 0, 0, P, ki, ksig) != 0)
            printf("  FAIL: key image not produced (signing path not covered)\n");
    }

    step("Monero: CLSAG ring signature spending that output");
    {
        uint8_t spub[32], vpub[32], rb[32] = {7}, R[32], deriv[32], x[32], ak[32], coff[32], z[32], msg[32] = {3};
        uint8_t ring_P[16][32], ring_C[16][32], pmask[32] = {0x22};
        bignum256modm r, ms, as;
        ge25519 ALIGN(16) Rp, K;
        xmr_out_t o;
        xmr_public_keys(xpath, 3, 0, 0, spub, vpub);
        expand256_modm(r, rb, 32);
        ge25519_scalarmult_base_wrapper(&Rp, r);
        ge25519_pack(R, &Rp);
        xmr_key_derivation(vpub, rb, deriv);
        xmr_output(deriv, 5, spub, 77777, &o);  // public: what a sender put on chain
        PUBLIC(&o, sizeof(o));
        for (int i = 0; i < 16; i++) {
            uint8_t k[32] = {(uint8_t)(i + 1), 9};
            bignum256modm ks;
            expand256_modm(ks, k, 32);
            ge25519_scalarmult_base_wrapper(&K, ks);
            ge25519_pack(ring_P[i], &K);
            ge25519_pack(ring_C[i], &K);
        }
        memcpy(ring_P[6], o.key, 32);
        memcpy(ring_C[6], o.commitment, 32);
        if (xmr_onetime(xpath, 3, R, 5, 0, 0, o.key, x, ak) != 0)
            printf("  FAIL: output not recognized (signing path not covered)\n");
        xmr_commit(pmask, 77777, coff);
        PUBLIC(coff, 32);  // the pseudo-output is published
        expand256_modm(ms, o.mask, 32);
        expand256_modm(as, pmask, 32);
        sub256_modm(ms, ms, as);
        contract256_modm(z, ms);
        xmr_clsag_t sig;
        if (xmr_clsag_sign(msg, 16, (const uint8_t(*)[32])ring_P, (const uint8_t(*)[32])ring_C, coff, x, z, 6, &sig) != 0)
            printf("  FAIL: CLSAG not produced (signing path not covered)\n");
    }

    step("PQ ML-DSA-65 + SLH-DSA-128s: BIP39 derivation, keygen, and hedged signing");
    {
        static uint8_t pq_seed[48], pq_pk[PQ_MLDSA65_PK_BYTES], pq_sk[PQ_MLDSA65_SK_BYTES], pq_sig[PQ_MLDSA65_SIG_BYTES];
        const char *why = NULL;
        wallet_derive_pq_seed("m/44'/9991'/1'/0'/0'", pq_seed, 32, &why);
        SECRET(pq_seed, 32);
        pq_mldsa65_keygen(pq_seed, pq_pk, pq_sk);
        const char *m = "ironbond pq ctime";
        pq_mldsa65_sign(pq_sig, (const uint8_t *)m, strlen(m), (const uint8_t *)"ctx", 3, pq_sk, NULL);

        // SLH-DSA-SHA2-128s keygen (SK.seed + SK.prf secret; PK.seed public)
        uint8_t spk[SLH128S_PK_BYTES], ssk[SLH128S_SK_BYTES];
        wallet_derive_pq_seed("m/44'/9991'/2'/0'/0'", pq_seed, 48, &why);
        SECRET(pq_seed, 32);
        PUBLIC(pq_seed + 32, 16);
        slh128s_keygen_internal(spk, ssk, pq_seed, pq_seed + 16, pq_seed + 32);
    }

    step("keystore: setup + unlock with the right PIN and a wrong one");
    ks_secret_t sec = {.entropy_len = 32};
    memset(sec.entropy, 0x11, 32);
    char pin[] = "48151623", bad[] = "48151624";
    keystore_setup(pin, &sec);
    SECRET(pin, 8);
    SECRET(bad, 8);
    ks_secret_t got;
    int left;
    keystore_unlock(pin, &got, &left);
    keystore_unlock(bad, &got, &left);
    if (getenv("CT_CANARY")) {  // proves the test catches leaks: this branch must be reported
        volatile int sink = 0;
        if (priv[0] & 1)
            sink = 1;
        (void)sink;
    }
    printf("done\n");
    return 0;
}
