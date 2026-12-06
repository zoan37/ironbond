# Firmware updates: signed, reproducible, no downgrades

> **Status (2026-12-06):**
> - **Built, formally verified, and live-tested on STM32U585 silicon:**
>   - Hybrid Format 2 image format and verifier (`firmware/boot/`)
>   - Offline signing tool (`tools/sign_firmware.py`) + reproducible-build check (`tools/repro_build.sh`)
>   - STM32U585 bootloader (`firmware/ports/stm32u585/boot_main.c`) with 2-of-3 hybrid BIP340 + ML-DSA-65 verification, Bank 1 page 15 dual-slot anti-rollback, W^X MPU, `boot_wrp_provisioned()` (`WRP1A 0..14`, `UNLOCK=0`, `SWAP_BANK=0`, `SRAM_RST=0`, `SRAM2_RST=0`)
>   - **Power-cut-safe A/B USB-C signed firmware updater** (`firmware/ports/stm32u585/{boot_stage.h,hw_fwupdate.c}`, `MSG_FW_UPLOAD`/`MSG_FW_COMMIT` in `firmware/ui/host.c`, `tools/ironbond.py fw-update`), formally verified in Lean 4 (`bootStageInstallOk`) + CBMC (`proof_lean_fwupdate.c`) and live-tested on STM32U585 silicon across 6 scenarios (including 64 KB Slot A wipe power-cut recovery, uncommitted stage ignore, downgrade refusal, and 1-bit tamper refusal).
> - **Deferred to final PCB:** `RDP Level 2`, `WRP1A` lock, and `HDP` secret hiding (kept reversible on dev breadboards).

## What this defends against

Anti-exfil (`docs/anti-exfil.md`) stops firmware from leaking keys *through
signatures*. This document is about keeping bad firmware off the device in the
first place:
- a malicious or bugged build
- a compromised build machine
- one coerced or careless key holder
- someone with physical access and a USB cable

| Layer | Stops |
|---|---|
| **Reproducible builds**: anyone can rebuild a release from its git commit and get the same SHA-256 | a build machine (or dependency download) that slips something in. Signers sign only a hash they rebuilt themselves |
| **2-of-3 hybrid signatures** (BIP340 Schnorr + NIST FIPS 204 ML-DSA-65) on every image | one stolen/coerced signing key, and any future quantum break of secp256k1 (or lattice break of ML-DSA) |
| **Immutable bootloader** that verifies every boot | a modified application image |
| **Anti-rollback**: version must be >= the highest ever installed | going back to an old version with a known bug |
| **Seed bound to the firmware key set** | firmware signed by *other* keys (or unsigned dev firmware) reading the existing seed |
| **Visible indicator** for non-release firmware, on every screen and the status page | silently running a dev build (see the no-silent-fallback rule) |

## Image format (built — Hybrid Post-Quantum Format 2)

```
[ header, 16 KB | payload: the application .bin, vector table first ]

header: "IBFW" | format 2 | sig_mask | 0 0 | version u32 | payload_size u32 |
        SHA-256(payload) | git commit (20) |
        3 x BIP340 signature (64) | 3 x ML-DSA-65 signature (3309) | 6197 zero bytes
signed message = TaggedHash("ironbond/fw/v2", header with sig_mask = 0 and all sigs zeroed)
```

- Valid means 2 signers from distinct keys of the bootloader's 3-key set where **both**
  the BIP340 Schnorr signature **and** the ML-DSA-65 signature (context `"ironbond/fw/v2"`)
  verify, no present-but-invalid signature, and all unused signature slots are zero.
- The 16 KB header keeps the payload's vector table cleanly aligned for VTOR on the U585.
- C verification uses vendored `libsecp256k1` (BIP340) and `mldsa-native` v2.0.0 (FIPS 204).
  Offline Python signing (`tools/sign_firmware.py`) uses independent pure-Python reference
  implementations (`bips/bip-0340/reference.py` + `tools/mldsa65.py`) with zero pip deps.

Tests (`firmware/tests/test_boot.c`):
- All 19 BIP340 vectors through libsecp256k1.
- A hybrid Format 2 image signed by Python verifies in C (`libsecp256k1` + `mldsa-native`).
- 14+ tampering cases must fail: payload flip, size mismatch, version bump, removed signer,
  BIP340 bit flip (with valid PQ sig), ML-DSA-65 bit flip (with valid BIP340 sig),
  garbage in unsigned PQ slots, moved signatures, reserved bytes, magic, format v1, truncation,
  wrong classical key, and wrong PQ key.
- Downgrade is blocked, and both verification passes are glitch-hardened.

## Who holds the keys

Three keys, any two sign a release. For this project:
- **Now:** three keys generated with `sign_firmware.py keygen` on three separate
  machines (or one offline machine and paper backups).
- **Better, and planned:** the keys live on **ironbond devices themselves**. A
  device signs a firmware hash at a dedicated BIP32 path, after showing the version,
  the git commit and the hash on its screen. Then releasing firmware needs 2 of 3
  physical devices, each of which shows exactly what it signs.

A signer's checklist:
1. `git checkout <commit>`
2. `tools/repro_build.sh` and note the `.bin` SHA-256.
3. Run `sign_firmware.py verify` on the candidate image and check that its payload
   hash is the same.
4. Only then sign.

**Operational key hygiene (important for personal boards):**
- Never keep 2 or more signing private keys (`key0..key2.hex`) on a daily-driver host once your board holds real funds. Move keys to separate offline backups (e.g., encrypted USB drives / air-gapped storage / printed hex) and securely delete them from the online laptop (`shred -u`).
- Even if a host holding keys were compromised, the device **still** requires a physical 3-second `OK` hold on the red `FIRMWARE` confirmation screen before installing any update — keeping `< 2` keys on any online host guarantees a compromised laptop cannot even construct a valid 2-of-3 image.

## Reproducible builds (built)

- `tools/repro_build.sh` builds the U585 firmware twice in two directories and
  requires identical `.bin` and `.elf` (source and build paths are mapped out with
  `-ffile-prefix-map`).
- It passes today with arm-none-eabi-gcc 16.2.0.
- Across machines, the toolchain must also match. Next step: a build container
  pinned by digest, run on the Beelink as CI. Each signer can run the same
  container and compare.

## STM32U585 A/B Bootloader & USB-C Signed Firmware Updater (built & live-verified)

- **Flash layout (2 MB STM32U585, 8 KB pages, `firmware/ports/stm32u585/boot_stage.h`):**
  - `0x08000000..0x0801DFFF` (120 KB, Bank 1 pages 0..14): `ironbond-boot` (`WRP1A` write-protected in prod)
  - `0x0801E000..0x0801FFFF` (8 KB, Bank 1 page 15): append-only dual-slot (`RBV1`/`RBV2`) anti-rollback page (256 version upgrades)
  - `0x08020000..0x080FDFFF` (888 KB, Bank 1 pages 16..126): **Slot A** active `IBFW v2` header (16 KB) + app payload (872 KB, `VTOR = 0x08024000`)
  - `0x08100000..0x081DDFFF` (888 KB, Bank 2 pages 0..110): **Slot B** staged `IBFW v2` header + payload
  - `0x081DE000..0x081DFFFF` (8 KB, Bank 2 page 111): **Slot B commit record** (`fw_stage_commit_t`, 48 B = `"IBUP" || version || payload_size || 0 || payload_hash[32]`)
  - `0x081E0000..0x081EFFFF` (64 KB, Bank 2 pages 112..119): unmapped guard gap before Bank 2 flashstore (`0x081F0000..0x081FFFFF`)
- **USB-C Update Flow (`python3 tools/ironbond.py /dev/ttyACM0 fw-update <signed.img>`):**
  1. The host streams the signed `IBFW v2` image in 1 KB chunks (`MSG_FW_UPLOAD = 0x60`) directly into Bank 2 Slot B (`0x08100000..`). `ironbond-app` caps staging to `FW_STAGE_MAX_ATTEMPTS = 3` per boot, skips already-erased pages, and never writes Bank 1 or the commit page during streaming.
  2. When the host sends `MSG_FW_COMMIT = 0x61`, `ironbond-app` verifies the staged image with the **same compiled-in 3 hybrid public keys** (`fw_verify()` + `fw_check_arm_vectors()` + rollback floor check) and opens a `RISK_DANGER` **3-second physical hold** screen showing `vOld -> vNew`, size, git commit, SHA-256 prefix, and signer indices.
  3. **Only after** the user completes the 3-second physical hold (`REQUIRE_APPROVED`), `ironbond-app` writes the 48-byte `fw_stage_commit_t` record to `0x081DE000`, replies `ST_OK`, scrubs RAM, and triggers `NVIC_SystemReset()`.
  4. On reboot, `ironbond-boot` dual-checks the commit marker against Hamming-distant `FW_COMMIT_VALID = 0x5A6996A5`, re-verifies Slot B's 2-of-3 hybrid signatures + ARM vectors + anti-rollback floor + rollback-log room, copies Slot B → Slot A, re-verifies Slot A byte-for-byte and cryptographically, advances the anti-rollback floor, and **only then** erases Slot B's commit marker and header.
  5. **Power-cut safety:** Cutting USB-C power during streaming leaves Slot A untouched and uncommitted Slot B ignored on reboot. Cutting power mid-copy (even with Slot A completely erased!) leaves Slot B + its commit marker intact so the next power-on automatically retries and finishes installing Slot B. Your PIN, triple-SE bindings, and Bank 2 flashstore (`0x081F0000..0x081FFFFF`) are untouched across updates.
  5. Raise the anti-rollback minimum only after the new image has booted and
     passed the self-test.
