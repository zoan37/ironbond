// Wallet core: portable C, no platform includes. Only hw/zeroize.h and
// hw/rng.h from the HAL; secure elements come in through their own drivers.
//
// Done: bip39.h, bip32.h (secp256k1), eth.h (addresses), entropy.h (seed entropy).
// Curve math is vendored libsecp256k1; hashes are vendored trezor-crypto.
// Planned:
//   storage   seed encrypted under KDF(PIN, SE1 secret, SE2 secret), MCU-bound on U585
//   slip10    ed25519 derivation (Solana, Monero)
//   eth       tx + EIP-712 decoding and signing (Hyperliquid admin actions first)
//   btc       PSBT (BTC, DOGE) with change verification
//   sol, xmr  Solana transfers/SPL; Monero with Trezor-compatible SLIP-10 derivation
#pragma once

#include <stddef.h>

#include <stdbool.h>
#include <stdint.h>

// One-line state for the dev screen.
const char *wallet_status(void);

// Active seed, held in RAM only (encrypted storage under the three SEs comes later;
// see docs/key-storage.md). Dev builds start with the public test seed.
void wallet_use_test_seed(void);
// Validates the mnemonic (words + checksum) and derives the BIP39 seed. 0 on success.
int wallet_set_mnemonic(const char *mnemonic, const char *passphrase);
bool wallet_is_test_seed(void);

// BIP39 passphrase ("25th word"), applied to the current mnemonic for this session
// only; it is never stored. "" means no passphrase. Printable ASCII, up to
// WALLET_MAX_PASSPHRASE characters. Every passphrase opens a valid but *different*
// wallet, so show wallet_fingerprint() afterwards for the user to recognise.
#define WALLET_MAX_PASSPHRASE 64
int wallet_set_passphrase(const char *passphrase);
bool wallet_has_passphrase(void);

// BIP32 master fingerprint (first 4 bytes of HASH160 of the master public key),
// the standard 8-hex-digit wallet ID ("73c5da0a" for the test seed, no passphrase).
int wallet_fingerprint(uint32_t *fp);

// For the keystore: the current seed's BIP39 entropy and session passphrase.
int wallet_export(uint8_t entropy[32], uint8_t *entropy_len, char passphrase[WALLET_MAX_PASSPHRASE + 1]);
// Set the active seed from stored entropy (after a PIN unlock).
int wallet_set_entropy(const uint8_t *entropy, uint8_t len, const char *passphrase);
// Forget everything in RAM (lock).
void wallet_clear(void);
bool wallet_has_seed(void);

// A 32-byte key for local data that belongs to this wallet (e.g. the list of
// known recipients), derived from the seed: different for every passphrase.
int wallet_aux_key(const char *label, uint8_t out[32]);

// Only the standard Ethereum account path m/44'/60'/0'/0/i (i < 1000) is accepted,
// so a host can't make the device sign with an unexpected key. Hyperliquid uses
// the same key. Returns 0 on success; *why says what is wrong otherwise.
int wallet_derive_eth_key(const char *path, uint8_t priv[32], const char **why);

// Bitcoin single-sig: m/p'/c'/a'/k/i with p = 84 (native SegWit, BIP84) or 86
// (Taproot, BIP86), c = 0 (mainnet) or 1 (testnet); or Dogecoin m/44'/3'/a'/k/i
// (legacy P2PKH). a < 100, k = 0 (receive) or 1 (change), i < 1000000.
#define WALLET_BTC_DEPTH 5
bool wallet_btc_path_ok(const uint32_t *path, size_t n);
int wallet_derive_btc_key(const uint32_t *path, size_t n, uint8_t priv[32], const char **why);
// Compressed public key and HASH160 of it for an allowed path (no private key out).
int wallet_btc_pubkey(const uint32_t *path, size_t n, uint8_t pub[33], uint8_t h160[20]);
// Account extended public key m/p'/c'/a' ("xpub"/"tpub" version bytes; wallets
// read it as wpkh for 84', tr for 86'). out needs 112 bytes.
int wallet_btc_xpub(uint32_t purpose, uint32_t coin, uint32_t account, char *out, size_t cap, const char **why);
// Taproot (m/86'/...): internal and output x-only keys.
int wallet_btc_taproot_keys(const uint32_t *path, size_t n, uint8_t internal[32], uint8_t output[32]);

// Solana (SLIP-10 Ed25519): m/44'/501'/a'/0' (Phantom/Solflare default), a < 100.
bool wallet_sol_path_ok(const uint32_t *path, size_t n);
int wallet_derive_sol_key(const uint32_t *path, size_t n, uint8_t priv[32], const char **why);
int wallet_sol_pubkey(const uint32_t *path, size_t n, uint8_t pub[32]);

// SLIP-10 Ed25519 derivation for Monero accounts (m/44'/128'/a', checked by the caller).
int wallet_slip10_ed25519(const uint32_t *path, size_t n, uint8_t key[32], uint8_t chain[32], const char **why);

// Post-quantum deterministic seed expansion from the active BIP39 seed via HKDF-SHA256.
// `canon_path` is a validated canonical hardened path (e.g. "m/44'/9991'/1'/0'/0'").
// Produces `out_len` bytes (32 for ML-DSA-65, 48 for SLH-DSA-SHA2-128s).
int wallet_derive_pq_seed(const char *canon_path, uint8_t *out, size_t out_len, const char **why);

// Power-on known-answer tests: BIP39 round trip, PBKDF2 seed, BIP32 derivation
// and the ETH address for a published test vector. Run at every boot; a failure
// means the crypto is broken on this build/chip and nothing may be signed.
// Returns 0 on pass; msg gets a short description either way.
int wallet_selftest(char *msg, size_t cap);
