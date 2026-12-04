# Firmware updates: signed, reproducible, no downgrades

> **Status (2026-10-15):**
> - **Built and tested:**
>   - image format and verifier (`firmware/boot/`)
>   - signing tool (`tools/sign_firmware.py`)
>   - reproducible-build check (`tools/repro_build.sh`)
> - **Not built yet:** the U585 bootloader itself (flash layout, write protection,
>   anti-rollback storage, the update protocol). It needs the boards. Items marked
>   **VERIFY** need RM0456 and a spare board first.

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

## Reproducible builds (built)

- `tools/repro_build.sh` builds the U585 firmware twice in two directories and
  requires identical `.bin` and `.elf` (source and build paths are mapped out with
  `-ffile-prefix-map`).
- It passes today with arm-none-eabi-gcc 16.2.0.
- Across machines, the toolchain must also match. Next step: a build container
  pinned by digest, run on the Beelink as CI. Each signer can run the same
  container and compare.

## Bootloader (to build on the U585, VERIFY everything)

- **Placement:**
  - First flash sectors.
  - Write-protected (WRP).
  - Its secrets hidden with HDP before it jumps to the application.
  - RDP level 1 during development. **Never RDP 2**: it's permanent and ends
    debugging.
- **Boot:**
  1. Verify the image in the application slot.
  2. Check the version against the anti-rollback minimum.
  3. Derive `K_fw = HMAC(device secret, "ironbond/fw-keys" || hash of the 3 public keys)`.
  4. Hand `K_fw` to the application in a fixed RAM area.
  5. HDP-hide the device secret.
  6. Jump.

  The keystore mixes `K_fw` into the seed key, so firmware from another key set
  can't decrypt the seed.
- **Anti-rollback storage**, two options:
  - **OTP "thermometer" bits:** one bit per release, irreversible, and survives
    everything.
  - **A monotonic counter in a secure element:** the ATECC608 and OPTIGA both
    have them, but the bootloader would then need an SE driver.

  Pick after reading RM0456's OTP section (**VERIFY**).
- **Unsigned or dev images:** they boot only after a hold-to-confirm on the
  device. They get no `K_fw`, so no seed. They show a permanent red
  "UNOFFICIAL FIRMWARE" banner.
- **Update:**
  1. The host streams the image into a staging slot (`MSG_UPLOAD`-style chunks,
     straight to flash).
  2. The device verifies it and shows the version, git commit and hash prefix, and
     which keys signed it.
  3. The user confirms with a hold.
  4. The bootloader verifies it again before swapping.
  5. Raise the anti-rollback minimum only after the new image has booted and
     passed the self-test.
