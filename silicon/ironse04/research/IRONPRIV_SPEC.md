# `IronPriv-256`: Zero-ECC Post-Quantum Private Blockchain & Rollup Specification (v0.2 Research Blueprint)

> **Status:** Working GPU-proved research prototype (`sw/ironpriv256.h`, `sw/irongpu_ironpriv256.hip`, `sw/irongpu_ironpriv_testnet.hip`) + Lean 4.20 machine-checked conservation proofs (`research/lean/IronPrivTheorems.lean`). **NOT audited for mainnet funds.**

---

## 1. Design Goal: Closing All Four Gaps of Existing Privacy Coins

| Property | Monero (RingCT) | Zcash (Orchard) | **`IronPriv-256` (This Spec)** |
| :--- | :---: | :---: | :---: |
| **Anonymity Set** | 16 decoys (FCMP++ → full chain) | Full shielded pool | **Full chain ($2^{20}$–$2^{32}$ note tree)** |
| **Elliptic Curves on Chain** | Ed25519 (Shor-broken) | Pasta / Halo 2 (Shor-broken) | **ZERO elliptic curves anywhere!** |
| **Silent Quantum Inflation** | Vulnerable (EC Pedersen) | Vulnerable (EC Pedersen) | **Immune (hash commitments + 60b range)** |
| **Harvest-Now-Decrypt-Later** | Vulnerable (ECDH stealth) | Vulnerable (ECDH note enc) | **Immune (`IronKEM-768` / ML-KEM-768)** |
| **Trusted Setup** | None | None (Halo 2) | **None (hash-based BaseFold PCS)** |
| **Amortized On-Chain Size** | `~2,500 B / tx` | `~2,000–3,500 B / tx` | **`~1,240–1,330 B / tx`** (`89 B/tx` block proof!) |
| **Light-Client Block Verify** | Linear in txs | Linear / Halo 2 | **`~38 ms` constant-time BaseFold check** |

---

## 2. Cryptographic Profiles (Swappable Hash / KEM Backends)

1. **Conservative Production Profile (Recommended for any real deployment):**
   - **KEM / Stealth:** NIST FIPS 203 **ML-KEM-768** (`1,088 B` CT, `1,184 B` PK)
   - **In-Circuit Hash:** **Poseidon2** over Goldilocks $\mathbb{F}_p$ ($P = 2^{64} - 2^{32} + 1$, `t = 16`, `R_F = 8, R_P = 22`)
   - **Out-of-Circuit Transport / KDF:** NIST **SHA-3 / SHAKE256**
2. **Experimental Zero-Global-Wire CA / IronBond Profile (Implemented in Prototype):**
   - **KEM / Stealth:** `IronStealth-256` (`IronKEM-768` + 16-bit view tag = `99.9985%` fast-skip)
   - **In-Circuit Hash:** `IronFoldCA-1024 v2` (14-round 100% uniform Open-Flystel $x^{1/7}$ + Double-Margolus `4×4` Goldilocks MDS — `112` power maps, `> 2^{63}` Round-1 degree!) / `v1` fast benchmark mode
   - **Hardware Custody:** Cold spend keys inside **`IronSE-04` (`sky130B` 130 nm)** 5-share laser-proof silicon (`IronSign-256-HW-ED4`).

---

## 3. State Model ("Sealed Envelope" Notes + Nullifier Set)

Every shielded UTXO ("note") is a tuple:
$$\text{Note} = (\text{amount} \in [0, 2^{60}-1],\; \text{pk}_{\text{spend}} \in \mathbb{F}_p^4,\; \text{blind} \in \mathbb{F}_p^4)$$

1. **Note Commitment (Appended to Global Merkle Tree $\mathcal{T}$):**
   $$\text{cm} = H(\texttt{DOM\_NOTE} \parallel \text{amount} \parallel \text{pk}_{\text{spend}} \parallel \text{blind}) \in \mathbb{F}_p^4$$
2. **Unlinkable Deterministic Nullifier (Inserted into Global Spent Set $\mathcal{N}$):**
   $$\text{nf} = H(\texttt{DOM\_NULL} \parallel \text{sk}_{\text{null}} \parallel \text{cm} \parallel \text{leaf\_idx}) \in \mathbb{F}_p^4$$
3. **Post-Quantum Stealth Delivery (`IronStealth-256`):**
   - Sender runs $(\text{ct}, \text{ss}) \leftarrow \text{KEM.Encaps}(\text{pk}_{\text{scan}})$, computes 16-bit `view_tag` and stream-encrypts $(\text{amount}, \text{blind})$ under $\text{XOF}(\text{ss})$.
   - Watch-only scanner holds **only** $\text{sk}_{\text{scan}}$ (zero spend power!), skips `99.9985%` of outputs via `view_tag`, and verifies decrypted $(\text{amount}, \text{blind})$ matches on-chain `cm`.

---

## 4. Block-Aggregated BaseFold Validity Statement

For a block containing $B$ shielded 2-in-2-out transactions ($B \in \{1024, 4096\}$), the block prover generates **ONE** Radix-4 BaseFold + Degree-3 Multilinear Sumcheck proof ($\mathbb{F}_{p^2} = \mathbb{F}_p[u]/(u^2-7)$, rate $1/8$ or $1/16$ + 24-bit PoW grinding → **`> 129`-bit PQ soundness**) proving:
1. **Merkle Membership:** Every spent note commitment $\text{cm}_{\text{in}}$ has a valid authentication path (degree-2 conditional swap `dir ∈ {0, 1}` + wired hash chain) terminating at a historical Merkle root $R_{\text{anchor}}$!
2. **Nullifier Correctness:** Every public $\text{nf}_j$ equals $H(\texttt{DOM\_NULL} \parallel \text{sk}_{\text{null}} \parallel \text{cm}_{\text{in}} \parallel \text{leaf\_idx})$ (and consensus rejects any duplicate $\text{nf} \in \mathcal{N}$).
3. **Zero Silent Inflation (Lean-4-Proved!):** Every input, output, and fee is decomposed into `60` Boolean bits $b_k(1-b_k) = 0$ enforcing $\text{amt} < 2^{60}$, and intra-tx `BlockNextEq_2` running balance starts at `0` and ends at `0` — by `IronPriv.goldilocks_no_wraparound_conservation` ($3 \cdot 2^{60} < P$), exact integer conservation $\text{in}_0 + \text{in}_1 = \text{out}_0 + \text{out}_1 + \text{fee}$ holds with **ZERO wraparound possible**!
4. **Output Commitment Binding:** Every public $\text{cm}_{\text{out}}$ matches the range-proved $\text{amount}_{\text{out}}$.

---

## 5. Network & Consensus Architecture

- **Validity:** 100% enforced by BaseFold math — even a 100% colluding validator/miner cartel **cannot** forge coins or break conservation.
- **Ordering & Liveness (Two Deployment Modes):**
  1. **ZK-Verified PQ Privacy Rollup / L2 (Fastest Path to Liquidity):** Sub-second GPU sequencer aggregates `1,024–4,096` shielded txs every `500 ms` (`~51 ms` prove on 1 consumer R9700 GPU) and posts `(new_root, nullifiers[], outputs[], 175 KB BaseFold proof)` to an existing L1 (Bitcoin/Ethereum/HyperEVM).
  2. **Sovereign PQ BFT / Hybrid PoW L1:** Validators sign block headers with post-quantum signatures (`ML-DSA-65` / `IronSign-256`) folded into the block proof; P2P gossip runs over mixnet / Dandelion++ with uniform-size padded envelopes.

---

## 6. `IronPriv-MASP` — Zero-ECC Multi-Asset Shielded Pool & Private Atomic Swaps

To shield **arbitrary assets (`IRON`, `sBTC`, `sUSDC`, `sETH`, `sHYPE`, ...)** inside ONE shared global Merkle tree **without** Zcash/Namada/Penumbra's Shor-broken elliptic-curve homomorphic asset generators ($v \cdot G_{\text{asset}}$), `IronPriv-MASP` adds one 64-bit Goldilocks `asset_id` to each note and uses **2-Phase Partial-Fraction Asset Conservation** (`research/lean/IronMaspTheorems.lean`, `sw/irongpu_ironpriv_masp.hip`):

1. **Phase 1 Commit (`root_base`, `64` cols):** Freezes every note's 60-bit range-checked `amount`, `sign ∈ {+1, -1}`, hidden `asset_id`, and `signed_amt = sign * amount`.
2. **Fiat-Shamir Challenge $\tau \in \mathbb{F}_{p^2}$ (`128`-bit challenge space):** Drawn *after* `root_base` is committed.
3. **Phase 2 Commit (`root_aux`, `8` cols):** Prover commits `inv_tag = (\tau - asset_id)^{-1}` (enforced via degree-2 `(\tau - asset_id) * inv_tag == 1`) and running partial-fraction balance `bal_out == bal_in + signed_amt * inv_tag`, with `bal_in[0] == 0` and `bal_out[3] == 0`:
   $$\sum_{j=0}^{3} \frac{\text{sign}_j \cdot \text{amount}_j}{\tau - \texttt{asset\_id}_j} = 0 \quad \text{in } \mathbb{F}_{p^2}$$
4. **Zero-ECC Soundness (Lean-4-Proved!):** By unique partial-fraction decomposition + Schwartz-Zippel ($3 / P^2 < 2^{-126}$), every distinct hidden asset conserves exact integers simultaneously — enabling **Private Post-Quantum Atomic Dark-Pool Swaps (`sBTC ↔ sUSDC`, `sETH ↔ sHYPE`)** with zero MEV, zero frontrunning, and zero elliptic curves!
