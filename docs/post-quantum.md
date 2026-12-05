# Ironbond Post-Quantum Architecture

Ironbond is designed from first principles to survive the transition to cryptanalytically
relevant quantum computers without abandoning classical chains or requiring custom
post-quantum secure element silicon.

## Why the existing hardware is already PQ-ready

Ironbond uses the Trezor Safe 7 split architecture:
- **Triple Secure Elements (`TROPIC01` + `OPTIGA Trust M` + `ATECC608`)** enforce PIN
  rate limits and release symmetric 256-bit secrets (`s1`, `s2`, `s3`). They never perform
  chain signatures, so ECC-only SE silicon does not bottleneck post-quantum cryptography.
- **STM32U585CIU6** (Cortex-M33 @ 160 MHz, 2 MB Flash, 768 KB SRAM, hardware AES/SAES/SHA-256)
  handles all parsing, UI, key derivation, and signing.

### Quantum security audit by layer

| Layer | Primitives | Quantum Status |
|---|---|---|
| Seed entropy | 99+ dice rolls + 4 TRNGs mixed with SHA-256 (256-bit) | **Safe** (~128-bit post-quantum) |
| Encrypted keystore (`IBKS`) | ChaCha20-Poly1305 (256-bit), PBKDF2-HMAC-SHA256, HKDF-SHA256, SAES DHUK, SE symmetric MAC/HMAC | **Safe** (~128-bit post-quantum) |
| Firmware verification (`IBFW` v2) | **Hybrid 2-of-3: BIP340 Schnorr + NIST FIPS 204 ML-DSA-65** | **Quantum-safe** (both must verify) |
| PQ user signing (primary) | **NIST FIPS 204 ML-DSA-65** (`pq-code-package/mldsa-native` v2.0.0, CBMC-verified C) | **Quantum-safe** (Category 3) |
| PQ user signing (hash backup) | **NIST FIPS 205 SLH-DSA-SHA2-128s** (pure SHA-256, zero lattice assumptions) | **Quantum-safe** (pure hash) |
| Classical chain signing | secp256k1 (BTC, DOGE, ETH, HL), Ed25519 (SOL, XMR) | Classical until base L1s upgrade |

> **Why stateless PQ only for user keys:** Stateful hash-based schemes (LMS / XMSS) fail
> catastrophically if a user restores from their 24-word seed backup and reuses a one-time
> leaf index. Ironbond restricts user keys to **stateless** NIST standards (`ML-DSA-65` and
> `SLH-DSA-SHA2-128s`), so restoring the same 24-word BIP39 seed is always safe.

## Algorithms & implementation choices

### 1. ML-DSA-65 (NIST FIPS 204)
- **Implementation:** Vendored [`pq-code-package/mldsa-native`](https://github.com/pq-code-package/mldsa-native)
  pinned at `v2.0.0` (`834a90d`, hash-checked in `firmware/third_party/MANIFEST.sha256`).
- **Configuration (`firmware/third_party/mldsa_native/mldsa_ironbond_config.h`):**
  - `MLD_CONFIG_PARAMETER_SET=65` (pk: 1,952 B, sk: 4,032 B, sig: 3,309 B)
  - `MLD_CONFIG_REDUCE_RAM` + `MLD_CONFIG_SERIAL_FIPS202_ONLY`: keeps peak working stack
    under ~18 KB on STM32U585 (16.4 KB Flash, 0 B static RAM).
  - `MLD_CONFIG_NO_RANDOMIZED_API`: zero hidden RNG calls; Ironbond supplies 32 bytes of
    hardware TRNG hedging explicitly via `hw_rng_fill()`.
  - `MLD_CONFIG_CUSTOM_ZEROIZE`: routes directly to `hw_zeroize()`.
  - `MLD_CONFIG_CT_TESTING_ENABLED`: verified constant-time under Valgrind (`ctime_tests`).
- **Fault hardening:** Every PQ signature is **self-verified twice** (`pq_verify`) before
  being staged for the host (`fault_detected()` on mismatch), blocking single-glitch attacks.

### 2. SLH-DSA-SHA2-128s (NIST FIPS 205)
- **Implementation:** Standalone, zero-`malloc`, constant-time C11 in `firmware/wallet/slh_dsa.c`
  built directly on our vendored SHA-256 (`trezor-crypto`).
- **Why include a second PQ family:** If a future mathematical break ever weakens module
  lattices (ML-DSA), Ironbond already has a NIST-standardized, pure SHA-256 signature scheme
  (pk: 32 B, sk: 64 B, sig: 7,856 B) with zero lattice assumptions.
- **Verification:** Byte-for-byte tested against official NIST ACVP FIPS 205 KeyGen,
  internal SigGen, external pure SigGen, and Verify test vectors (`firmware/tests/test_pq.c`).

## Deterministic key derivation & addresses

No second seed backup is needed. All PQ keys derive deterministically from the active
24-word BIP39 seed + optional passphrase via HKDF-SHA256:

```
path = "m/44'/9991'/<alg>'/<account>'/<index>'"   (all hardened; alg 1 = ML-DSA-65, 2 = SLH-DSA-128s)
seed = HKDF-SHA256(salt="ironbond/pq-derive/v1", ikm=bip39_seed_64, info=path)
```

- **ML-DSA-65:** 32-byte seed → `ML-DSA.KeyGen_internal(seed)`
- **SLH-DSA-SHA2-128s:** 48-byte seed (`SK.seed[16] || SK.prf[16] || PK.seed[16]`) → `SLH.KeyGen_internal`
- **Address format (`ibpq1...`):**
  `Bech32m(hrp = "ibpq", witver = alg, prog = SHA-256(alg_byte || pk))`
  - `ibpq1p...` → ML-DSA-65 (witness version 1, 256-bit quantum-safe key hash)
  - `ibpq1z...` → SLH-DSA-128s (witness version 2, 256-bit quantum-safe key hash)

## Clear-signing PQ intents (never blind-sign)

Large PQ public keys and signatures exceed the 1,024-byte single-frame limit, so Ironbond
stages them and serves them in verified chunks via `MSG_DOWNLOAD` (each response includes a
SHA-256 digest checked by the host).

Supported structured signing kinds (`MSG_PQ_SIGN`):
1. **PQ Message (`T_PQ_KIND = 1`):** Strictly printable single-line ASCII (`0x20..0x7E`,
   1..111 chars, zero truncation, control chars and binary blobs refused); domain context
   `"ironbond/pq-msg/v1"`. Shows signing `From` (`ibpq1...`), `Path`, and exact `Message`.
2. **PQ Smart-Account / Vault Transfer (`T_PQ_KIND = 2`):** Decodes and displays signing
   `From` (`ibpq1...`), `Path`, `Network`, verifying `Vault` contract address, `Amount`,
   `To`, and `Nonce`; signs canonical payload
   `v=1|chain=...|vault=...|to=...|asset=...|amount=...|nonce=...` under context
   `"ironbond/pq-vault/v1"`. Usable **today** with EVM ERC-4337 / Safe / HyperEVM PQ
   verifier contracts or custom Solana vaults without waiting for base-layer L1 forks.
3. **Firmware Release Authorization (`T_PQ_KIND = 3`):** Accepts the canonical 68-byte
   `IBFW` v2 header prefix (`T_RAW`), computes `fw_signing_hash()` **on-device** so the
   displayed version, full 40-hex git commit, and full 64-hex payload SHA-256 are
   cryptographically bound to the signature; requires `DANGER` hold-to-confirm and signs
   with ML-DSA-65 under context `"ironbond/fw/v2"`.

## Hybrid Post-Quantum Firmware Verification (`IBFW` v2)

See [`docs/firmware-updates.md`](firmware-updates.md). The bootloader header (`FW_HEADER_SIZE = 16384`,
VTOR-aligned) holds 3 hybrid signer slots, each carrying **both** a 64-byte BIP340 Schnorr
signature and a 3,309-byte ML-DSA-65 signature over `TaggedHash("ironbond/fw/v2", header)`.
A release requires **2 of 3 signers** where **both** classical and post-quantum signatures pass.

## Testing

```sh
# Official NIST FIPS 204 & FIPS 205 ACVP vectors + Valgrind constant-time + hybrid boot tests
cmake -S firmware/tests -B build/tests && cmake --build build/tests -j
ctest --test-dir build/tests --output-on-failure

# End-to-end PQ simulator test (cross-checked against independent pure-Python tools/mldsa65.py)
cmake -S firmware/ports/host -B build/host && cmake --build build/host -j
python3 tools/pq_sim_test.py
```
