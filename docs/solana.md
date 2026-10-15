# Solana

> **Status (2026-10-15):** SOL transfers with priority fees. Legacy and v0
> messages. SPL tokens, lookup tables and durable nonces come next.

## What the device signs (v1)

| Rule | Why |
|---|---|
| One signer: this wallet, as fee payer (`m/44'/501'/a'/0'`, the Phantom/Solflare path) | multi-signer transactions can make the device co-sign something it doesn't fully see |
| Only System `Transfer` from this wallet, to a writable account other than itself | each one is shown as "X SOL to <address>", the full base58 address on one page |
| Compute Budget `SetComputeUnitLimit` / `SetComputeUnitPrice` (once each) | so the device can show the maximum fee: 5000 lamports per signature + ceil(units × price / 10⁶). Above 0.01 SOL priority, WARN |
| Refused: any other program (SPL tokens, swaps, …), durable nonces, v0 address-table lookups, extra signers | the device can't show what they do. Lookup tables hide accounts the device can't see |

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

- **SPL token transfers:** show the recipient's wallet, not just the token
  account. The device can check that the associated token account is derived
  from that wallet.
- **Lookup tables:** the host would have to supply table contents the device can
  check against an on-chain hash. Hard.
- **Monero:** reuses this Ed25519 code and trezor-crypto's `monero/`.
