// Bitcoin: PSBT (BIP174 v0) clear signing for native SegWit (BIP84) and Taproot
// key-path (BIP86) wallets.
//
// Policy (refuse what can't be shown or verified):
//   - every input must be ours (BIP84/86 path, key re-derived and checked against
//     the UTXO script). P2WPKH inputs must carry the full previous transaction
//     (NON_WITNESS_UTXO), whose txid is checked: amounts can't be faked (the 2020
//     SegWit fee attack). Taproot's sighash commits to every input's amount and
//     script, so P2TR inputs may come with WITNESS_UTXO only;
//   - SIGHASH_ALL (or DEFAULT for Taproot) only; no finalized, script-hash or
//     Taproot script-path inputs;
//   - change is "yours" only if the device re-derives its key and gets the same
//     script; anything else is shown as a recipient with its address;
//   - fee = inputs - outputs, shown with its rate; unusually high fees warn.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "intent.h"

#define BTC_MAX_INPUTS 24
#define BTC_MAX_OUTPUTS 16
#define BTC_MAX_MONEY 2100000000000000ULL

typedef enum { BTC_P2WPKH, BTC_P2TR } btc_kind_t;

typedef struct {
    uint8_t prevout[36];  // txid (internal byte order) || vout LE
    uint32_t sequence;
    uint64_t amount;
    btc_kind_t kind;
    uint8_t spk[34];      // the UTXO's scriptPubKey (22 bytes P2WPKH, 34 bytes P2TR)
    uint8_t spk_len;
    uint8_t sighash;      // 1 = ALL; 0 = DEFAULT (Taproot only)
    uint8_t pkh[20];      // P2WPKH program = HASH160(pubkey)
    uint8_t pubkey[33];   // P2WPKH: compressed key; P2TR: x-only internal key in [1..32]
    uint32_t path[5];
} btc_input_t;

typedef struct {
    uint64_t amount;
    const uint8_t *script;
    size_t script_len;
    bool is_change;
    uint32_t path[5];
} btc_output_t;

typedef struct {
    uint32_t version, locktime, coin;  // coin: 0 mainnet, 1 testnet
    size_t nin, nout;
    btc_input_t in[BTC_MAX_INPUTS];
    btc_output_t out[BTC_MAX_OUTPUTS];
    size_t base_size;  // serialized size without witnesses
} btc_tx_t;

// Unsigned transaction in legacy (non-witness) serialization, empty scriptSigs.
int btc_parse_unsigned_tx(const uint8_t *raw, size_t len, btc_tx_t *tx, const char **why);

// Full PSBT; fingerprint = this wallet's master fingerprint. Pointers in tx point into psbt.
int btc_parse_psbt(const uint8_t *psbt, size_t len, uint32_t fingerprint, btc_tx_t *tx, const char **why);

// Signature hash for input i: BIP143 (P2WPKH, SIGHASH_ALL) or BIP341 (P2TR key
// path, SIGHASH_DEFAULT / ALL).
void btc_sighash(const btc_tx_t *tx, size_t i, uint8_t digest[32]);

int btc_tx_intent(const btc_tx_t *tx, intent_t *in, const char **why);

// Address for an output script, or -1 for scripts the device won't show.
int btc_script_address(const uint8_t *script, size_t len, uint32_t coin, char *out, size_t cap);

// "0.00123456 BTC" (exact, 8 decimals).
void btc_format_amount(uint64_t sats, uint32_t coin, char *out, size_t cap);
