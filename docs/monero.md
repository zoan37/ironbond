# Monero

> **Status (2026-10-15): stage 1 and stage 2a built.**
> - **Built:**
>   - keys, primary addresses and subaddresses, verified on the device screen;
>   - view-key export for a watch-only wallet (needs a hold-to-confirm);
>   - **key images with proofs (2a).** Monero's own wallet (`monero-wallet-rpc`)
>     accepts them in CI.
> - **Not built yet:** signing a transfer (stage 2b). This document is the design
>   for it.

## Keys (built): Trezor-compatible

| Step | |
|---|---|
| `k` = SLIP-10 Ed25519 at `m/44'/128'/account'` | same as Trezor, so a seed restored there shows the same Monero wallet |
| spend `b = sc_reduce32(k)`, view `a = sc_reduce32(keccak(b))` | Monero's own account scheme (`account.cpp`) |
| primary address `= base58(0x12 ‖ bG ‖ aG ‖ checksum)` | 95 characters, starts with `4` |
| subaddress (major, minor) ≠ (0,0): `m = Hs("SubAddr\0" ‖ a ‖ major ‖ minor)`, `D = bG + mG`, `C = aD` → `base58(0x2a ‖ D ‖ C ‖ checksum)` | starts with `8`; one per payer keeps payments unlinkable |

Monero's base58 (8-byte blocks → 11 characters) and the scalar/point math are
written on the vendored trezor-crypto ed25519-donna; no new dependency.
trezor-crypto's `monero/` folder is vendored but not compiled (it pulls in trezor's
generic hasher and software RNG). Key images use ed25519-donna directly.

Tests:
- **Trezor's own device tests:** three accounts, addresses and view keys for its
  test mnemonic. Vendored and hash-pinned from the same trezor-firmware commit,
  read as text only.
- **monero-python 1.1.1** (an independent implementation): 12 subaddresses, and
  the simulator's test-seed address and view key (`tools/xmr_sim_test.py`).
  The generator first checks that monero-python reproduces Trezor's values.

Protocol: `GET_ADDRESS` / `SHOW_ADDRESS` with `m/44'/128'/a'` (plus `T_XMR_SUB` for a
subaddress), and `MSG_XMR_WATCH_KEY`. CLI: `cswallet.py … xmr-address --sub 0/1 --show`
and `xmr-watch-key`. The view key plus the primary address make a **view-only
wallet** in Monero GUI or Feather: it sees incoming funds but can't spend, and
can't see what was spent until it imports the device's key images (stage 2a, below).

## Spending (stage 2, designed, not built)

Monero signing is far more than "sign a hash":
- every input is a **CLSAG ring signature** over decoy outputs the host picks from
  the chain
- amounts are hidden in **Pedersen commitments**, with **Bulletproofs+** range proofs
- every output has a **one-time key** derived from a per-transaction secret

The device can't hold the blockchain, so a host builds the transaction. The device
must still be the one that **decides and shows** what is paid to whom. The design
follows the Trezor/Ledger split, which has held up for years.

### 2a. Key images (built)

A view-only wallet sees incoming outputs but not which are spent. Key images fix
that, and they can't move funds.

**Protocol:**
- `MSG_XMR_KI_SYNC` (account, number of outputs): the device shows a warning-level
  review ("your computer will see when this account's funds are spent").
- Approval opens a session for exactly that many outputs. Any other request ends it.
- Then one `MSG_XMR_KEY_IMAGE` per output. The host sends only public data: the
  transaction key `R` (the main one or the output's additional key), the output index,
  the subaddress, and the output key `P`.

**What the device does for each output:**
1. **Derives the one-time secret itself:** `x = Hs(8aR ‖ varint(i)) + b (+ m)`, where
   `m` is the subaddress scalar.
2. **Refuses unless `x·G == P`.** So the host can't get a key image or a proof for any
   scalar it likes, only for this account's real outputs.
3. **Returns `KI = x·Hp(P)` and its proof.** The proof is Monero's ring signature with
   one member and prefix hash = the key image, exactly what `wallet2`'s
   `export_key_images` makes and `import_key_images` checks.

**Proof hardening:**
- **Hedged nonce:** `k = Hs(domain ‖ x ‖ KI ‖ hardware randomness)`, so neither a weak
  RNG nor a repeated request exposes `x`.
- **Verified before release:** the device checks its own proof, so a fault can't leak
  a bad `r`.

**Built on ed25519-donna,** which is already vendored:
- `Hp` is ed25519-donna's `ge25519_fromfe_frombytes_vartime` plus a cofactor
  multiply. Hashing uses our Keccak.
- `USE_MONERO=1` adds one function (a double scalar multiplication); trezor's
  `monero/xmr.c` stays uncompiled.

**Tests:**
- **Every primitive against Monero's own `tests/crypto/tests.txt`** (v0.18.5.1,
  hash-checked, sampled by `tools/gen_xmr_ki_vectors.py`):
  - `hash_to_scalar`, `hash_to_point`, `hash_to_ec`, `generate_key_derivation`
    (including invalid points), `derive_secret_key`, `generate_key_image`;
  - all 218 ring signatures of size 1, including those that must fail.
- **The constant-time check under valgrind** covers the key-image path.
- **End to end with Monero itself** (`tools/xmr_regtest_test.py`, run by CI):
  - `monerod` runs on regtest; a throwaway wallet pays the device's primary address
    and two subaddresses (with additional transaction keys), and coinbase outputs
    are mined to it.
  - A view-only `monero-wallet-rpc` wallet built from the device's view key finds
    all 7 outputs.
  - The device signs 7 key images, and the wallet's `import_key_images` accepts every
    proof and reports the exact balance as unspent.
  - A tampered proof is rejected.

### 2b. Signing a transfer

The device, in order:
1. Receives the destinations (address + amount each) and the fee, **displays and
   requires approval of them first**. Addresses are checked as real Monero
   addresses (checksum, network byte); subaddress vs. standard changes the
   one-time-key math.
2. **Generates the transaction secret `r` itself** (hardware RNG), so it alone
   derives each output's one-time key `P = Hs(rA ‖ i)G + B` and the encrypted
   amount. A host can't redirect funds, because the device computes the outputs
   it signs.
3. For each input, receives the ring (public keys and commitments) and the real
   index. It checks the real member is an output it owns (re-derived from `a`, `b`
   and the subaddress index) and that its commitment opens to the claimed amount
   (decrypted with the view key). That catches a host lying about input amounts,
   Monero's version of the SegWit fee attack.
4. Checks the balance: Σ input commitments = Σ output commitments + fee·H, using
   commitment masks it generated. The fee goes through the same **fee guard** as
   every other chain (`docs/fees.md`): shown, warned on, refused above a hard limit.
5. Range proofs (Bulletproofs+): Trezor computes these on the device; Ledger lets
   the host compute them and the device verifies. Plan: **verify on the device**
   (cheaper than proving), and refuse on failure.
6. Signs each input with **CLSAG**, binding the full transaction prefix hash, which
   the device computed, not the host.
7. Remembers nothing secret afterwards. Change outputs go to its own subaddress
   (re-derived, shown as "change").

### Host side, and the open question

Monero GUI and Feather only talk to Ledger and Trezor devices, through their own
protocols. Options:
- **(a) Our own host tool:** builds transactions with a Monero library (decoys,
  BP+) and drives the device, plus a view-only Feather wallet for balance and
  history. Most control, most work.
- **(b) Offline-signing flow:** Feather exports an unsigned transaction set and
  imports the signed one; a bridge passes each step to the device. Reuses
  Feather's transaction building.

Recommendation: start with (b) for stage 2a (key images make the view-only
wallet's balance correct), then decide on (a) vs (b) for spending once
Feather's offline-signing format is studied.

### Test oracles for stage 2

- monero-python for derivations and key images
- Monero's own `tests/crypto` vectors (`hash_to_ec`, `derive_public_key`, …)
- a regtest/stagenet `monerod` to broadcast real signed transactions (a good job
  for the Beelink)
