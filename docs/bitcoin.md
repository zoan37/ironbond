# Bitcoin (and Dogecoin)

> **Status (2026-10-15):** native SegWit (BIP84) and Taproot key-path (BIP86) single-sig,
> mainnet and testnet, plus **Dogecoin** (legacy P2PKH, BIP44 `m/44'/3'/...`), all via
> PSBT. Multisig and Taproot script paths come next.

## Dogecoin

Dogecoin has no SegWit, so it reuses the same PSBT path with:
- legacy P2PKH inputs (full previous transaction required, as always) and the
  original pre-SegWit signature hash
- `D…` addresses and `dgub` account keys
- SegWit outputs refused (they don't exist on Dogecoin)
- WARN above a 10 DOGE fee

The coin is identified by the key path (`m/44'/3'`, mainnet only). Mixing
Bitcoin and Dogecoin inputs is refused. Legacy Bitcoin `m/44'/0'` is not
supported.

Tests:
- addresses and the `dgub` key, cross-checked against the address published for
  the test seed
- PSBTs signed byte-identically to embit, verified under embit's legacy sighash
- refusals for a SegWit output and for mixed coins

## What the device checks before you see anything

| Rule | Why |
|---|---|
| Every input is ours: the device re-derives the key from its BIP84 path and checks it against the UTXO's script | the host can't get a foreign or mislabelled input signed |
| Every P2WPKH input carries its **full previous transaction**, and its txid must match the outpoint | input amounts can't be faked: the 2020 SegWit fee attack, where a host lies about amounts across two signing sessions to burn funds as fee |
| Taproot inputs may come with just the UTXO (`WITNESS_UTXO`) | BIP341's signature hash commits to every input's amount and script, so a lie makes the signature invalid |
| SIGHASH_ALL only (or DEFAULT for Taproot); no finalized, P2SH/P2WSH (multisig) or Taproot script-path inputs | refuse what isn't implemented rather than half-support it |
| An output is "change" only if exactly one of our keys is claimed, the path is `m/84'/c'/a'/0\|1/i` with i < 1000 in the inputs' account, **and** the re-derived script matches | otherwise it's shown as a recipient with its full address. A change key that doesn't match its script is refused |
| Every other output is shown in full as an address (bech32 / bech32m / base58) next to its amount, on one page | OP_RETURN and unknown scripts are refused, not shown as hex |
| Fee = inputs − outputs, shown with its rate. DANGER if it's more than the amount sent; WARN above 500 sat/vB or 0.01 BTC | |
| Nonzero lock time is shown | |

- **ECDSA (P2WPKH):** low-S, and low-R like Bitcoin Core (RFC 6979 with a counter)
  unless anti-exfil is used. With anti-exfil, the host's randomness goes into every
  input's nonce (one commitment per input; see `docs/anti-exfil.md`).
- **Taproot:** BIP340 Schnorr by the tweaked key, with fresh hardware randomness as
  BIP340's auxiliary input. Anti-exfil is refused for Taproot inputs for now: there
  is no vetted Schnorr sign-to-contract scheme yet.

## Protocol

PSBTs don't fit one 1 KB frame, so they go in chunks:
1. `MSG_UPLOAD` (in order, max 32 KB).
2. `MSG_SIGN_PSBT` with the length and SHA-256.
3. After approval, `MSG_PSBT_SIG` once per input.

`MSG_GET_XPUB` returns the account xpub and the master fingerprint, enough for a
watch-only wallet (`m/84'/...` → `wpkh(...)`, `m/86'/...` → `tr(...)` descriptor).
`GET_ADDRESS` / `SHOW_ADDRESS` take `m/84'/...` and `m/86'/...` paths.
`MSG_PSBT_SIG` returns `T_R`/`T_S` for ECDSA inputs, and `T_SIG` (64 bytes) + the
sighash type for Taproot ones. The CLI writes them as `PARTIAL_SIG` / `TAP_KEY_SIG`. Limits:
24 inputs and 16 outputs per transaction.

```sh
tools/ironbond.py tcp:127.0.0.1:7777 btc-xpub     # prints a wpkh([fp/84h/0h/0h]xpub/<0;1>/*) descriptor
tools/ironbond.py tcp:127.0.0.1:7777 sign-psbt tx.psbt --out signed.psbt
```

The signed PSBT can be finalized and broadcast by Sparrow or Bitcoin Core
(`finalizepsbt`), using a watch-only wallet made from the descriptor.

## Tests

**Against Bitcoin Core** (`tools/btc_regtest_test.py`, run by CI):
- Bitcoin Core 31.1 on regtest builds PSBTs for the device's own descriptors:
  SegWit, Taproot, mixed, anti-exfil and a spend of the device's change.
- The simulator signs them.
- Core finalizes them, accepts them to its mempool and mines them, so consensus code
  checks every signature.

**Unit and simulator tests:**

- **Official vectors from the pinned BIP documents:**
  - BIP350 addresses (8 valid, 15 invalid)
  - the BIP84 account and its addresses
  - the BIP143 native P2WPKH sighash
  - the BIP86 account, internal and output keys, and addresses
  - the BIP341 key tweak
- **PSBTs built and signed by embit 0.8.0:** signatures byte-identical, plus 7
  refusal cases (`tools/gen_btc_vectors.py`).
- **Taproot PSBTs:** embit-built and refused correctly. Every Taproot signature
  verifies under embit's own, independently implemented BIP341 sighash.
- **End to end through the simulator** (`tools/btc_sim_test.py`):
  - chunked upload
  - signatures verified under embit's sighash
  - anti-exfil for every input
