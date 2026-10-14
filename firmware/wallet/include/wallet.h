// Wallet core: portable C, no platform includes. Only hw/zeroize.h and
// hw/rng.h from the HAL; secure elements come in through their own drivers.
//
// Planned modules (Phase 2), built on trezor-crypto (MIT, from trezor-firmware):
//   seed      BIP39 generation (mix MCU TRNG + TROPIC01 + ATECC608 + dice), 24 words
//   storage   seed encrypted under KDF(PIN, SE1 secret, SE2 secret), MCU-bound on U585
//   keys      BIP32 (secp256k1) and SLIP-10 (ed25519) derivation
//   eth       tx + EIP-712 decoding (Hyperliquid admin actions first)
//   btc       PSBT (BTC, DOGE) with change verification
//   sol, xmr  Solana transfers/SPL; Monero with Ledger's derivation
#pragma once

// One-line state for the dev screen.
const char *wallet_status(void);
