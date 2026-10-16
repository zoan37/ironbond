# Solana

> **Status (2026-10-15):** SOL transfers and SPL token transfers (USDC, USDT, wSOL),
> with priority fees. Legacy and v0 messages. Lookup tables and durable nonces come next.

## What the device signs (v1)

| Rule | Why |
|---|---|
| One signer: this wallet, as fee payer (`m/44'/501'/a'/0'`, the Phantom/Solflare path) | multi-signer transactions can make the device co-sign something it doesn't fully see |
| Only System `Transfer` from this wallet, to a writable account other than itself | each one is shown as "X SOL to <address>", the full base58 address on one page |
| Compute Budget `SetComputeUnitLimit` / `SetComputeUnitPrice` (once each) | so the device can show the maximum fee: 5000 lamports per signature + ceil(units × price / 10⁶). Above 0.01 SOL priority, WARN |
| SPL Token `TransferChecked` (Token and Token-2022) of a **compiled-in** token (USDC, USDT, wSOL), decimals must match | token names and decimals never come from the host |
| The source must be **this wallet's own associated token account**, re-derived on the device | no spending from accounts the screen doesn't explain |
| The recipient is shown as a **wallet address only when proven**: either a `CreateAssociatedTokenAccount` in the same transaction names the owner, or the host's owner hint (`T_SOL_OWNERS`) re-derives to exactly the destination. Otherwise the token account is shown and the review **warns** | people compare wallet addresses, not token accounts; the device never trusts the host's claim, it re-derives it |
| `CreateAssociatedTokenAccount` paid by this wallet, re-derived (a wrong account is refused); the rent (~0.00204 SOL each) is shown | |
| Refused: any other program (swaps, …), durable nonces, v0 address-table lookups, extra signers | the device can't show what they do. Lookup tables hide accounts the device can't see |

Associated token accounts are program-derived addresses: SHA-256 over owner, token
program, mint, bump and the ATA program, taking the first bump whose hash is *not* a
valid Ed25519 point. The point check is ed25519-donna's decompression from the
vendored trezor-crypto. Results match solders' `get_associated_token_address`.

Ed25519 signatures are deterministic (RFC 8032), so the anti-exfil scheme used
for ECDSA doesn't apply. A host can check a signature but can't tell whether the
nonce was the deterministic one. That residual risk is covered by reproducible,
signed firmware (`docs/firmware-updates.md`).

## The Ed25519 dependency: how it was chosen

Solana (and later Monero) needs Ed25519. Candidates: trezor-crypto's
ed25519-donna, Monocypher, libsodium, TweetNaCl, or writing our own.

**Picked: ed25519-donna from trezor-crypto, at the commit we already pin**
(trezor-firmware `core/v2.12.5`, 66ac7295). Reasons:
- **No new upstream:** same repo, tag and commit as the hashes we already use.
  Re-fetching left every existing file's hash unchanged; 27 files were added
  to `MANIFEST.sha256`.
- **Years in Trezor devices** (Cardano, Stellar, Monero, ...), in a 32-bit
  constant-time implementation.
- **Not exposed to the "double public key oracle" bug class (2022):**
  `ed25519_sign(m, len, sk, sig)` derives the public key itself; there's no
  public-key parameter to lie about.
- **It ships Monero's primitives** (`crypto/monero/`) at the same commit, which
  will matter for XMR.

**One problem, and how it's handled:**
- `ed25519.c` calls `random_buffer()`, trezor-crypto's software RNG, but only
  for CoSi multi-signature nonces, which we never use.
- We don't vendor `rand.c`. Instead, the build renames `random_buffer` at
  compile time to `clearsign_no_software_rng`, which halts. Upstream files stay
  byte-identical and no software RNG exists in the build.
- On the U585 the CoSi code isn't even linked, and `check_firmware.sh` still
  fails if any `random_buffer` symbol appears.

**Test oracles:**
- The official SLIP-10 spec, vendored and pinned from satoshilabs/slips: 12
  Ed25519 vectors.
- Phantom's well-known address for the public test seed.
- solders 0.29.0 (the library behind solana-py), in a scratch venv only, never
  vendored:
  - signatures are byte-identical
  - assembled transactions verify
  - refusals checked (`tools/gen_sol_vectors.py`, `tools/sol_sim_test.py`)

## Next

- **Lookup tables:** the host would have to supply table contents the device can
  check against an on-chain hash. Hard.
- **Monero:** reuses this Ed25519 code and trezor-crypto's `monero/`.
