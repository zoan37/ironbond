# Bitcoin

> **Status (2026-10-15):** native SegWit (BIP84) single-sig, mainnet and testnet, via
> PSBT. Taproot inputs, multisig and DOGE come next.

## What the device checks before you see anything

| Rule | Why |
|---|---|
| Every input is ours: the device re-derives the key from its BIP84 path and checks it against the UTXO's script | the host can't get a foreign or mislabelled input signed |
| Every input carries its **full previous transaction**, and its txid must match the outpoint | input amounts can't be faked: the 2020 SegWit fee attack, where a host lies about amounts across two signing sessions to burn funds as fee |
| SIGHASH_ALL only; no finalized, P2SH/P2WSH (multisig) or Taproot inputs yet | refuse what isn't implemented rather than half-support it |
| An output is "change" only if exactly one of our keys is claimed, the path is `m/84'/c'/a'/0\|1/i` with i < 1000 in the inputs' account, **and** the re-derived script matches | otherwise it's shown as a recipient with its full address. A change key that doesn't match its script is refused |
| Every other output is shown in full as an address (bech32 / bech32m / base58) next to its amount, on one page | OP_RETURN and unknown scripts are refused, not shown as hex |
| Fee = inputs − outputs, shown with its rate. DANGER if it's more than the amount sent; WARN above 500 sat/vB or 0.01 BTC | |
| Nonzero lock time is shown | |

Signatures are low-S, and low-R like Bitcoin Core (RFC 6979 with a counter) unless
anti-exfil is used. With anti-exfil, the host's randomness goes into every input's
nonce (one commitment per input; see `docs/anti-exfil.md`).

## Protocol

PSBTs don't fit one 1 KB frame, so they go in chunks:
1. `MSG_UPLOAD` (in order, max 32 KB).
2. `MSG_SIGN_PSBT` with the length and SHA-256.
3. After approval, `MSG_PSBT_SIG` once per input.

`MSG_GET_XPUB` returns the account xpub and the master fingerprint, enough for a
watch-only wallet. `GET_ADDRESS` / `SHOW_ADDRESS` take `m/84'/...` paths. Limits:
24 inputs and 16 outputs per transaction.

```sh
tools/cswallet.py tcp:127.0.0.1:7777 btc-xpub     # prints a wpkh([fp/84h/0h/0h]xpub/<0;1>/*) descriptor
tools/cswallet.py tcp:127.0.0.1:7777 sign-psbt tx.psbt --out signed.psbt
```

The signed PSBT can be finalized and broadcast by Sparrow or Bitcoin Core
(`finalizepsbt`), using a watch-only wallet made from the descriptor.

## Tests

- **Official vectors from the pinned BIP documents:**
  - BIP350 addresses (8 valid, 15 invalid)
  - the BIP84 account and its addresses
  - the BIP143 native P2WPKH sighash
- **PSBTs built and signed by embit 0.8.0:** signatures byte-identical, plus 7
  refusal cases (`tools/gen_btc_vectors.py`).
- **End to end through the simulator** (`tools/btc_sim_test.py`):
  - chunked upload
  - signatures verified under embit's sighash
  - anti-exfil for every input
