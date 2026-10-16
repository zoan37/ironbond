# Monero

> **Status (2026-10-16): stages 1, 2a and 2b built.**
> - **Built:**
>   - keys, primary addresses and subaddresses, verified on the device screen;
>   - view-key export for a watch-only wallet (needs a hold-to-confirm);
>   - **key images with proofs (2a).** Monero's own wallet (`monero-wallet-rpc`)
>     accepts them in CI.
>   - **sending XMR (2b).** Monero's own daemon accepts and mines the device-signed
>     transactions in CI.
> - **Not built yet:** a privacy review of decoy selection before mainnet.
>
> To use it: `tools/xmr_wallet.py init | sync | balance | send ADDRESS AMOUNT`. It needs
> your own `monerod` and a `monero-wallet-rpc`.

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

### 2b. Signing a transfer (built)

**Split between the device and the host:**
- **The device** (`firmware/wallet/monero_tx.c`) decides and shows where the money goes,
  and signs.
- **The host** (`tools/xmr_tx.py`) does the public, heavy parts.

**What the device does:**
1. **Parses the uploaded request:** destinations (address and amount each), the fee, and
   each input with its 16-member ring.
   - Addresses must be real mainnet addresses (checksum, network byte, valid points):
     standard, subaddress or integrated.
   - Change must go to one of this account's own (sub)addresses, which the device
     re-derives.
2. **Checks every input:**
   - **It's this account's:** the device re-derives its one-time secret `x` and requires
     `x·G` to equal the claimed ring member.
   - **Its amount is real:** the commitment must open to the claimed amount with the
     mask the device derives itself; coinbase outputs use mask 1.
   - This catches a host lying about input amounts, Monero's version of the SegWit fee
     attack.
   - Key images must be sorted, as consensus requires.
3. **Checks the balance and fee:** inputs = outputs + fee, and the fee goes through the
   fee guard (`FEE_XMR`: warn above 0.001 XMR, danger above 0.01, refuse above 0.1; a
   normal fee is about 0.00006).
4. **Shows the review:** each destination and amount, the fee, and the change. Up to 5
   destinations.
5. **After approval, builds the transaction as wallet2 does:**
   - it generates the transaction secret `r` itself (hardware RNG, hedged);
   - it applies the subaddress rules (`R = r·D` for a single subaddress destination;
     per-output keys when standard and subaddress destinations mix) and derives each
     output's one-time key, view tag, encrypted amount and commitment;
   - it builds the extra field: tx key, additional keys, and the encrypted payment ID
     (an integrated address's, or a dummy, as wallet2 adds so transactions look alike);
   - it picks pseudo-output masks that balance the commitments.
6. **Computes the hashes itself:** the transaction prefix hash and the RingCT base hash.
   So **what the CLSAGs sign commits to exactly the outputs it showed.**
7. **Takes the range proof's hash from the host** and signs each input with **CLSAG**:
   - a port of Monero's `CLSAG_Gen`, with a hedged nonce;
   - each signature is verified on the device before it leaves;
   - one signature per input per approval.

**What the host does:** picks decoys (wallet2's gamma distribution, unlocked outputs
only), fetches rings from monerod, proves the range (Bulletproofs+, a port of Monero's
prover) over the masks the device returns, and serializes the transaction.

**Why the device doesn't verify the range proof** (the original plan): a bad proof
can't move money. It only makes the transaction invalid on chain, because the device
computed the outputs and commitments that the signatures cover. Ledger works the same
way.

**Limits for now:**
- 1–16 inputs and 1–16 outputs, of which at most 5 are non-change destinations.
- Mainnet addresses only.
- The transaction key isn't exported yet, so there are no payment proofs.

**Tests:**
- **Primitives** (`test_wallet.c`): address decoding (including testnet and garbage
  refused); outputs the receiver recognizes; CLSAG sign and verify at several ring
  positions, failing under tampering.
- **Constant time:** CLSAG signing is in the valgrind check.
- **End to end with Monero itself** (`tools/xmr_spend_regtest_test.py`, run by CI):
  - The device signs two transfers on regtest:
    - one input → standard address + change;
    - a coinbase input plus a subaddress input → standard + subaddress destinations
      (additional tx keys), with change to a subaddress.
  - **monerod accepts and mines both** (it verifies the CLSAGs, the range proofs and
    the balance), and the recipient's wallet receives the exact amounts.
  - An output key swapped after signing is rejected by monerod.
  - An inflated input amount and a 0.2 XMR fee are refused by the device.

**Before mainnet with real money:**
- **Decoy selection** needs a privacy review. It's a port of wallet2's gamma picker, not
  wallet2 itself, and a fingerprintable ring reveals the real input.
- **The wallet flow is a CLI** (`tools/xmr_wallet.py`): `init` makes a view-only wallet
  from the device's view key, `sync` imports the device's key images so the balance is
  exact, and `send` has the device review and sign. CI runs that whole flow too. A
  Rabby-like GUI would come later.

### Host side

- **Chosen: option (a), our own host tool** (`tools/xmr_tx.py`).
- **Not used: Feather's offline-signing format.** It is boost-serialized and
  version-specific, while our own tool reads and writes only plain Monero formats.
- **Scanning and balance:** a view-only `monero-wallet-rpc` wallet built from the
  device's view key, fed the device's key images (2a).

### Test oracles for stage 2

- monero-python for derivations and key images
- Monero's own `tests/crypto` vectors (`hash_to_ec`, `derive_public_key`, …)
- a regtest/stagenet `monerod` to broadcast real signed transactions (a good job
  for the Beelink)
