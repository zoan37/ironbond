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
//   sol, xmr  Solana transfers/SPL; Monero with Ledger's derivation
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

// Only the standard Ethereum account path m/44'/60'/0'/0/i (i < 1000) is accepted,
// so a host can't make the device sign with an unexpected key. Hyperliquid uses
// the same key. Returns 0 on success; *why says what is wrong otherwise.
int wallet_derive_eth_key(const char *path, uint8_t priv[32], const char **why);

// Power-on known-answer tests: BIP39 round trip, PBKDF2 seed, BIP32 derivation
// and the ETH address for a published test vector. Run at every boot; a failure
// means the crypto is broken on this build/chip and nothing may be signed.
// Returns 0 on pass; msg gets a short description either way.
int wallet_selftest(char *msg, size_t cap);
