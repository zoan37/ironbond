# DIY Hardware Wallet — Project Handoff

> Imported 2026-10-14 from a planning session on claude.ai. This is the current plan; it
> replaces the Rev A PCB design, which is archived in `archive/rev-a-pcb/` (tag
> `archive/rev-a-pcb`). Phase 0 lives in `firmware/`.

Handoff from a planning session. Owner: David. Goal: replace a Ledger with a custom, self-built hardware wallet. This doc captures every decision made so far, the parts on order, and the build plan. Treat anything marked **VERIFY** as unconfirmed — check it against datasheets/source before relying on it.

---

## 1. Requirements (fixed)

- **Chains:** Hyperliquid, Bitcoin, Ethereum, Solana, Dogecoin, Monero.
- **Secure element(s):** yes — dual SE from different vendors.
- **USB connection** so it can sign from Chrome.
- **No WiFi, no Bluetooth** — not just disabled in firmware; the main MCU must have no radio on the die.
- **Self-contained device** (no smart cards / card slots).
- **Clear signing:** the device decodes and shows what is being signed; it never blind-signs.

## 2. Architecture

Trezor Safe 7 split-architecture model: secure elements guard the secret, the main MCU does parsing, UI, and signing.

```
Chrome extension ──WebHID──▶ STM32U585 (MCU) ──SPI──▶ TROPIC01 (SE #1)
                               │  │  │        └─I2C──▶ ATECC608 (SE #2)
                               │  │  └─SPI──▶ display
                               │  └─GPIO──▶ buttons (approve / reject / nav)
                               └─ hardware crypto: AES, SAES (chip-unique key), PKA (ECC)
```

### Roles
- **STM32U585 (MCU):** USB HID, transaction parsing, display/buttons, PIN entry on-device, key derivation and signing, TrustZone isolation. Hardware crypto: SAES binds encrypted data to the physical chip (derived hardware unique key); PKA does side-channel-hardened secp256k1. Ed25519 (Solana, Monero) runs in software.
- **TROPIC01 (primary SE):** open/auditable secure element (Tropic Square). Encrypted SPI session with the MCU (pairing keys). PIN-attempt limiting, secret storage, TRNG.
- **ATECC608 (secondary SE):** Microchip crypto-auth chip over I2C. Second independent secret + PIN gate. Different vendor = a flaw in one chip isn't enough.

### Seed protection scheme (dual SE)
- Seed is stored **encrypted** in MCU flash.
- Decryption key = KDF(PIN, secret_from_TROPIC01, secret_from_ATECC608), additionally bound to the U585 via SAES/DHUK.
- Each SE releases its secret only after its own PIN check; each enforces its own attempt limit.
- Attacker must break both SEs **and** the MCU (and get the PIN).
- Design the KDF/storage format for dual SE from day one, even if SE #2 is integrated second.
- To sign: PIN → both SEs release secrets → derive key → decrypt seed → derive child key → sign → **zeroize** all secrets immediately.

### Seed generation
- Mix entropy from **all** sources: U585 TRNG, TROPIC01 TRNG, ATECC608 RNG, and dice rolls (~120 rolls of regular dice; ~99 rolls = 256 bits with fair dice).
- Weak seed generation is a real-world failure mode (silent PRNG fallbacks target the generation step, not the SEs) — treat it as critical code.
- BIP39 24-word seed. One seed for all six chains.

## 3. Hardware on order

| Part | Qty | Source | Notes |
|---|---|---|---|
| WeAct STM32U585CIU6 core board | 3 | AliExpress (WeAct Studio official store) | Thumb-sized, USB-C, 2MB flash / 768KB RAM. Headers ship unsoldered. |
| WeAct Mini Debugger, **DAPLink-APM32** variant | 1 | AliExpress (WeAct) | CMSIS-DAP probe. Use with OpenOCD/pyOCD + VS Code Cortex-Debug (not STM32CubeIDE). |
| Secure Tropic Click (TROPIC01), MIKROE-6559 | 2 | DigiKey | mikroBUS footprint; wire to MCU SPI with jumpers. |
| Adafruit ATECC608 breakout (4314) | 2 | DigiKey | STEMMA QT / I2C. |
| Adafruit 4209 STEMMA QT → male header cable | 2 | DigiKey | One per ATECC608. |
| Adafruit 367 tactile buttons (20-pack) | 1 | DigiKey | Need 2–4. |
| HiLetgo 8ch 24MHz USB logic analyzer | 1 | Amazon | Use with PulseView (sigrok), not Saleae software. |
| Breadboard kit (4×830 + 4×400 + jumpers) | 1 | Amazon | |

### Already owned
- ESP32-S3 (N16R8) dev board + 2.8" ILI9341 SPI display (from a Game Boy side project) — **development stand-in only**.
- 2.8" ILI9341 SPI TFT (240×320) — dev display.
- 0.96" SSD1306 128×64 I2C OLED (5 pcs) — candidate compact display (Ledger Nano S Plus class).
- Soldering iron, jumper wires (incl. Dupont M-M/M-F/F-F), breadboards.
- Steel seed backup plate (from Keystone; tile-style, reusable). Old Keystone seed holds no funds.

### Final display decision
- **Chosen 2026-10-14: 2.0" 240×320 ST7789V IPS module** (AITRIP 2-pack, ordered). It has the same resolution as the dev ILI9341, so the UI carries over. One goes on the ESP32 dev setup, one in the case.
- Generic modules vary in board size, holes and pin order, so measure the real part before finishing the case.
- Fallbacks: the owned 2.8" ILI9341 (works now, makes a bigger case) or the 0.96" OLED (Ledger-size, more paging). The display layer stays abstract, so any of them works.

### Case (Phase 5)
- **Decided 2026-10-14: no case during development.** Develop on an open 830-point breadboard. The dev rig only ever holds throwaway seeds, so it doesn't need to be portable or tamper-evident, and a bare breadboard is the easiest to rewire.
- **The first case is the compact one** (pocket-sized, clear, screw-together), built once the wiring is final. Its board is a soldered perfboard or a custom carrier PCB, to be decided then. On that version the USB-C goes in the center.
- The roomy breadboard case (`case/roomy.scad`, laser-cut acrylic) is kept in the repo as an option and won't be built for now.
- The owner has no 3D printer, so cases go to print or laser-cut services (SendCutSend for acrylic). Dimensions come from caliper measurements (`docs/parts-dimensions.md`).

## 4. Development plan

### Phase 0 — ESP32-S3 stand-in (now, while parts ship)
The ESP32 is **dev-only** (it has radios on-die and a history of secure-boot fault-injection bypasses). Use throwaway seeds only.
1. ESP-IDF project; drive the ILI9341; read buttons.
2. Define a thin **portable HAL** (C): SPI, I2C, GPIO, display, USB/transport, RNG, delay, secure-zeroize. All wallet logic must sit above this layer so the port to U585 is ~200 lines of glue.
3. ESP32-S3 has built-in USB JTAG — debug over its USB-C via OpenOCD.

### Phase 1 — Secure elements (when DigiKey parts arrive)
1. TROPIC01 via **libtropic** (official SDK). First milestones: read chip ID, establish secure session with factory pairing key. Tropic Square lists an Espressif integration — **VERIFY** current ESP-IDF support.
2. ATECC608 via **cryptoauthlib** (Microchip; has ESP-IDF port).
3. Use the logic analyzer on SPI/I2C when a chip doesn't respond.

### Phase 2 — Wallet core (portable C)
- BIP39 (generation + entropy mixing), BIP32/SLIP-10 derivation.
- Strongly prefer porting **trezor-crypto** (from trezor-firmware) over writing primitives: secp256k1, ed25519/SLIP-10, BIP32/39, Monero support.
  - *Decided 2026-10-14:* never write the primitives ourselves; write the protocol layer (BIP39, BIP32, tx parsing) ourselves on top. secp256k1 comes from **libsecp256k1** v0.8.0, which Trezor also uses; trezor-crypto's ECDSA code drags in several unrelated hashes. trezor-crypto supplies only the hashes. Everything is pinned and hash-checked in `firmware/third_party/`.
- Order: ETH signing → Hyperliquid (EIP-712) → BTC/DOGE (PSBT) → Solana → Monero.
- Dual-SE seed storage + PIN flow.

### Phase 3 — Port to STM32U585 (when WeAct boards arrive)
- Port HAL; flash via USB DFU or the DAPLink probe.
- Enable TrustZone, SAES (hardware-unique-key binding), PKA for secp256k1.
- Solder headers on boards 1–2 for breadboard dev; keep board 3 bare for the enclosure build (wire directly to pads).

### Phase 4 — USB + Chrome
- USB HID only (no mass storage, no keyboard interface). Chrome talks to it via **WebHID**.
- Existing wallets (Rabby, MetaMask, Phantom, HL UI) only speak Ledger/Trezor/Keystone protocols and filter by their USB IDs. Plan: **write our own Chrome extension wallet** that injects `window.ethereum` (ETH + Hyperliquid) and registers via the Solana Wallet Standard, forwarding signing requests to the device over WebHID. Do **not** spoof Ledger's VID/PID.
- BTC/DOGE: HWI plugin so Sparrow can drive the device, or PSBT files.
- Monero: Feather only supports Ledger/Trezor over USB → use a view-only wallet in Feather + offline signing (file/QR), including key-image export/import.

### Phase 5 — Enclosure
- Breadboard until firmware is solid → hand-wired perfboard v1 in a 3D-printed case (print service, e.g. JLC3DP/Craftcloud; resin for small details) → custom PCB later with bare chips bought from authorized distributors.
- Measure the actual assembled boards before designing the case.

## 5. Per-chain details

| Chain | Curve | Path | Notes |
|---|---|---|---|
| BTC | secp256k1 | BIP84 etc. | PSBT. Must verify change outputs derive from our keys. |
| DOGE | secp256k1 | m/44'/3'/0' | Weak host-wallet support; may need a small companion script. |
| ETH | secp256k1 | m/44'/60'/0'/0/0 | |
| Hyperliquid | secp256k1 | same as ETH | EIP-712. See below. |
| Solana | ed25519 | m/44'/501'/0'/0' (SLIP-10) | |
| Monero | ed25519-based | Ledger scheme, coin type 128 | **VERIFY** exact Ledger derivation. |

### Hyperliquid policy
- Cold key signs **only** admin/user actions: `approveAgent`, withdrawals, `usdSend`, `spotSend`, transfers. These are EIP-712 with named typed fields → straightforward clear signing.
- Trading goes through an **agent/API wallet**, never the cold key. (L1 order actions sign a hash of a msgpack-encoded action — effectively blind unless the device decodes the msgpack and recomputes the hash. Out of scope unless needed.)

### Monero
- Derive from the same BIP39 seed using **Ledger's derivation exactly** so a Ledger can act as emergency recovery. Test: restore a throwaway seed on both this device and a real Ledger; Monero addresses must match. Ledger and Trezor derive Monero differently — pick Ledger's and never change it.
- CLSAG + Bulletproofs+ signing in software; RAM (768KB) should suffice — **VERIFY** with real tx sizes.

## 6. Clear-signing scope

Rule: **if the device can't fully decode it, it refuses to sign.** No blind-sign fallback, ever.

| Flow | Difficulty |
|---|---|
| ETH native transfers | Easy |
| Hyperliquid admin actions (EIP-712) | Easy |
| ERC-20 transfer/approve | Medium — token symbol/decimals from a compiled-in or signed token list, never from the host. Highlight approvals (especially unlimited). |
| BTC/DOGE PSBT | Medium — change verification is the tricky part. |
| Solana transfers / SPL tokens | Medium |
| Monero | Medium |
| Arbitrary DeFi contracts | Hard — reject as "unknown contract" (Ledger uses ERC-7730 descriptors). |

Display must show full addresses (paginate if needed), amounts with correct decimals, fees, chain/network, and the action type.

## 7. Security rules (non-negotiable)

- **Throwaway test seeds only** until the full device is done and reviewed. Never move real funds until the real seed is stamped in steel.
- **Never set STM32 RDP Level 2 during development** — it's irreversible and permanently locks debug. Final device only. Be careful toggling TZEN.
- **TROPIC01:** never invalidate the factory pairing-key slot during dev; don't write I-config (irreversible bits); back up any keys written to the chip; don't burn PIN-attempt slots in test loops.
- **ATECC608:** config-zone lock is permanent and required before use — get the config right first (we bought 2 for this reason).
- Host (PC/Chrome) is hostile: device parses everything itself; PIN entered on device buttons only; physical button press to approve every signature.
- Zeroize secrets immediately after use; keep signing sessions short.
- Firmware updates: signed images + on-device confirmation.
- Dev boards from marketplaces are fine for development; the final device uses chips from authorized distributors (DigiKey/Mouser) on our own PCB.
- Never carry the seed backup with the device.

## 8. Reference

- Comparable designs: **Trezor Safe 7** (TROPIC01 + OPTIGA Trust M + STM32U5 — closest to ours), **Keystone 3 Pro** (3 SEs).
- Possible upgrade: swap ATECC608 → Infineon OPTIGA Trust M (EAL6+, NDA-free; exactly Trezor's pairing) — same slot in the design.
- Tools: ESP-IDF, OpenOCD/pyOCD, VS Code + Cortex-Debug, PulseView, STM32CubeU5 HAL, libtropic, cryptoauthlib, trezor-crypto.

## 9. Suggested first task for Claude Code

Scaffold an ESP-IDF project for the ESP32-S3 with:
- `hal/` interface headers (spi, i2c, gpio, display, transport, rng, zeroize) + an ESP32 implementation.
- ILI9341 display driver behind the display interface; button input.
- Empty `wallet/` module (portable C, no platform includes) with a placeholder for BIP39/BIP32 via trezor-crypto.
- A README noting the dev-only status and the security rules above.

---

## Addendum (2026-10-15): considerations from first-principles research

Full report: `docs/research/hardware-wallet-first-principles.md`. Main finding: no verified 2022–2026
theft came from extracting a seed out of a genuine device. The real losses came from approving payloads the
signer couldn't read (Bybit), address poisoning and social engineering, and the device's own
trust base failing (silent PRNG fallback, CryptoBilis implant). The hardware here is already sound. The
biggest gains are in firmware. These are candidates, not commitments, ranked by impact:

1. **Decode the dangerous payloads:** approve, Permit/Permit2, setApprovalForAll, EIP-7702 delegations
   and Safe `operation`. Show distinct warning screens and require hold-to-confirm or a short delay.
2. **Address book built on the device:** entries created and confirmed on the device, MACed with a
   device key; warnings for first sends and lookalike addresses.
3. **Verifiable entropy:** show the chip RNG contribution as words before mixing, publish the mix
   function plus an offline recompute script, and fail closed on health tests. The ESP build check
   already exists; it needs an STM32 equivalent.
4. **Anti-exfil signing** for the secp256k1 chains through our own extension. **Done for EVM / HL /
   permits** (`docs/anti-exfil.md`): rebuilt on plain libsecp256k1's public API and matched byte for
   byte against secp256k1-zkp, which is used only as an out-of-tree test oracle, never vendored.
5. **Policy / co-signer mode:** BIP-388 wallet policies for BTC/DOGE, allowlists and limits created on
   the device, default-deny for delegatecall, unknown 7702 delegates and unlimited approvals.
6. **Cross-implementation test vectors** for all six chains, plus restore checks against a Ledger/Trezor.
7. **Hyperliquid:** keep the cold key on admin actions only. Give approveAgent its own warning, refuse
   re-approving a previously used agent, and decode or refuse SendMultiSig.
8. **Secure elements:** the TROPIC01 laser break (June 2026) doesn't change the design, because the KDF
   needs both SEs plus the PIN. The ATECC608 is the weaker chip; OPTIGA Trust M (HMAC/AES mode) or
   NXP SE050 are drop-in candidates. Encourage an 8+ digit PIN.
9. **Before units reach anyone else:** reference photos for inspecting the clear case, attestation
   checked by the extension against a published key list, reproducible builds, closed boot-ROM DFU,
   and a deliberate RDP2/OEM2KEY decision.
10. **Backups:** require re-entering the backup before setup finishes; codex32 as an optional format later.

### Triple secure element (decided 2026-10-15)
- Go beyond dual: **TROPIC01 (SPI) + OPTIGA Trust M (I2C) + ATECC608 (I2C)**, three vendors. Precedent: Keystone 3 Pro has 3 SEs.
- **All three required** to unlock: key = KDF(PIN, s_tropic, s_optiga, s_atecc), bound to the U585 via SAES/DHUK. Each SE releases its secret only after its own PIN check and retry counter.
- If any one chip dies or is bricked, restore from the seed backup. No 2-of-3 sharing across the chips; the backup already covers that failure.
- Don't burn retry counters or lock config in test loops, now for all three chips. A stronger third chip later: NXP SE050 in place of the ATECC608.

### Parts ordered 2026-10-15 (DigiKey)
- 2× OPTIGA Trust M breakout (1528-4351-ND), Adafruit 4209 STEMMA QT cable, Adafruit 1446 30 AWG wire-wrap wire,
  Jonard JIC-2030 stripper (20–30 AWG), Chip Quik CQ4LF flux pen, Chip Quik 2.0 mm solder wick,
  2× straight + 1× right-angle 40-pin header strips, Olimex 10 mm Kapton tape.
- Also ordered elsewhere: Hakko CHP-170 cutters, 6×6 tactile switch kit (4.3–13 mm), ELEGOO perfboard kit,
  ELEGOO 170-pt mini breadboards, AITRIP 2.0" ST7789V ×2, caliper.
- Still to buy, once the compact case is designed: M2/M3 standoffs/screws (Amazon assortment) and the acrylic (SendCutSend).
  Optional later: NXP SE050 kit (~$80) as a stronger third SE.

### Multisig (2-of-3) for real balances
Run this device as one key of a 2-of-3 with a commercial wallet and a backup key stored elsewhere,
so a bug in our firmware can't move funds alone. Costs: three keys to keep in three places, plus a
backup of the **wallet policy** (BTC descriptor / Safe address / Squads vault). Without the policy
backup, two seeds may not be enough to find the funds. Per chain: BTC (descriptor multisig, BIP-388),
EVM (Safe), Solana (Squads v4), Hyperliquid (native multisig). Monero has no safe option; keep it
single-sig with modest balances. Use multisig only once balances justify the upkeep.

---

### Shipped Feature (Dec 2026): Authenticated Device Erase / Clean-Slate Wipe
Implemented across `firmware/wallet/keystore.c`, `firmware/ui/security.c`, `firmware/wallet/policy.c`,
and `firmware/se/{se_atecc,se_optiga,hw_se}.c` with Lean 4 + CBMC proofs.

- **Access control:** Available on the `SECURITY` page **only while unlocked** (never reachable from
  the lock screen so a physical thief cannot wipe a stolen device). Requires re-entering the current
  PIN (gated by an independent volatile dual-latch auth token in `keystore_unlock()`) + a 3-second
  `DANGER` hold-to-confirm (`ERASE DEVICE`).
- **Exact wipe sequence (fail-closed, SWD-mass-erase safe):**
  1. Erase `"seed"` and `"ks_pend"` from Bank 2 flashstore **first** (preserving SE pairing records
     `optiga_pbs`, `atc_pair`, etc., so no secure element is ever orphaned).
  2. Wipe all 3 secure element secrets (`se_wipe(0..2)`), while intentionally **preserving** the
     seed-derived SE reset-key binding (never leaving `ATECC608B` Slot 5 at the plaintext-derivable
     bootstrap key so a subsequent SWD mass erase cannot orphan the chip; future seed rotation uses
     atomic `se_rebind(idx, old_reset_key, new_reset_key)`).
  3. Erase the base wallet's AEAD-encrypted policy books (`policy_erase_fingerprint(base_fp)`),
     clearing both base and any active 25th-word session policy state, and scrub all SRAM2 / RAM
     secret buffers (`clear_all_ram()`).
  4. Report `KS_PARTIAL_RESET` cleanly if flash seed erasure succeeded but an SE wipe or policy
     erase returned an error (never confusing partial wipe with wrong-PIN lockout).
- **Formal verification:** `formal/lean/IronbondProtocol.lean` (Theorems 12.3–12.6),
  `VerifiedCBridge.lean` (`B22a–B22d`), and `formal/cbmc/proof_lean_keystore_bisim.c` prove
  exact return-code & state bisimulation, locked-state refusal, flash-first non-stranding, and
  SWD-safe binding preservation.

### Shipped Feature (Dec 2026) & Remaining Backlog: Safe Generic EIP-712 Clear-Signer & Signed Metadata Blobs
Preserves the strict zero-blind-signing invariant while unblocking off-chain logins, votes, and
flat attestations.

1. **Safe Generic EIP-712 Clear-Signer (Scalar-Only Fallback — SHIPPED):**
   - **Scope:** Implemented in `firmware/wallet/eip712_generic.c` (`MSG_SIGN_EIP712`) and
     `extension/src/requests.js` (`genericTypedDataToRequest`), invoked only for EIP-712 typed-data
     schemas that do **not** match a dedicated clear-signing decoder (Hyperliquid, Permit, Permit2,
     Seaport, etc.).
   - **Strict scalar-only allowlist & anti-drainer bounds:** Accepts **only** flat scalar fields
     (`string`, `address`, canonical `uint8..uint256`, `int8..int256`, `bool`, 1..10 fields),
     requires every `address` field to equal the active signer address (blocking third-party drain
     schemas such as Aave `DelegationWithSig`, Compound III `Authorization`, 0x `OtcOrder`, and
     1inch `OrderRFQ`), caps integer values to 64-bit signed/unsigned range (`[0, 2^64-1]` /
     `[-2^63, 2^63-1]`), and refuses any contiguous run of `>= 32` hex characters anywhere in a
     string.
   - **Hard refusal of opaque bytes & high-risk schemas:** Strictly **refuses** `bytes`,
     `bytes1..bytes32`, arrays, nested structs, domain `salt`, primitive type names, and a
     case-insensitive substring denylist of high-risk primary types and domains (`permit`, `order`,
     `delegat`, `authorization`, `approve`, `withsig`, `operator`, `withdraw`, `transfer`, `swap`,
     `execute`, `safe`, `seaport`, `hyperliquid`, `metatx`, `forward`, `userop`, `dydx`, `aave`,
     `comet`, `zeroex`, `1inch`, `cow`, `blur`, etc.).
   - **UX & formal verification:** Renders unambiguous `"Domain name"` / `"Domain version"` /
     `"Domain chain"` / `"Domain contract"` headers, typed scalar values (`[uintN]`, `[intN]`,
     `[bool]`), and quoted `lay_exact` strings under **`RISK_DANGER` (3-second hold-to-confirm)**,
     verified by CBMC proof `[29/29]` (`formal/cbmc/proof_eip712_generic.c`).
2. **Signed ERC-7730 / Token-List Metadata Blobs (Planned):**
   - Allow adding new verified ERC-20 tokens (symbol, decimals, chain ID, contract address) and
     ERC-7730 contract call descriptors **without reflashing firmware** and without trusting the
     host.
   - Every metadata blob is verified on-device against the bootloader's compiled-in **2-of-3
     post-quantum signing keys** (`ML-DSA-65` + `SLH-DSA-128s`) before the device uses it to
     format token amounts or contract fields.

### Planned Hardware Build (Ready to Order): Ironbond v2 Custom Carrier PCB + 3D-Printed Enclosure
Complete KiCad project, DRC-verified JLCPCB Gerbers (`hardware/v2/gerbers/ironbond-v2-jlcpcb.zip`),
manifold OpenSCAD STLs (`case/v2/out/`), and interactive Three.js visualizer (`case/v2/preview.html`)
are checked in and ready whenever you decide to build a compact pocketable v2 using your spare parts
bin (~$25–$45 total at JLCPCB + JLC3DP, ~5–14 days shipping; keeps live v1 breadboard untouched).

- **Full BOM, assembly order & pre-order verification checklist:** see `hardware/v2/README.md`.
- **Must-do 3-minute check before clicking Order:**
  1. **Multimeter beep on spare Secure Tropic Click (`MIKROE-6559`):** confirm Click Snap Pin 1 vs Pin 2 (`GND` vs `NC`), confirm Pins 3–8 (`CS, SCK, SDO, SDI, 3V3, GPO`), and check Click Snap corner hole spacing.
  2. **Calipers on spare AITRIP 2.0" ST7789V LCD:** confirm PCB width × height, 8-pin header offset from bottom edge, 4× M2 corner hole spacing, and active-area vertical center (so the front bezel window frames the screen symmetrically).
  3. **Switch height:** sized for your Hilitchi `6×6×5.0 mm` switches under printed caps (or `10.0 mm` bare stems with no caps); WeAct uses 2× 15-pin headers (`Pins 1..15`) so `Y = 39..52 mm` stays clear for the one-handed 4-in-a-row buttons.
  4. If any measurement differs by > 0.2 mm, edit the constants at the top of `hardware/v2/generate_v2.py` and `case/v2/ironbond_v2.scad`, then re-run `python3 hardware/v2/generate_v2.py` and `tools/export_case_v2.sh`.

### Planned Production Silicon Lockdown (for Ironbond v2 / Future SWD Provisioning)
Items requiring one-time option-byte or secure-element provisioning (best applied when bringing up the fresh v2 board over SWD, without risking the live v1 breadboard):

1. **STM32U585 Bootloader & Debug Lockdown:**
   - Enable `TZEN=1` + `BOOT_LOCK=1` + `HDP1` (Hide Protection) or `WRP1A` write-protection on the bootloader flash sectors (`0x08000000..0x0801FFFF`) so even a compromised app cannot tamper with bootloader code or jump around secure boot.
   - Move from `RDP Level 1` to **`RDP Level 2`** (or `OEM2KEY`-gated lock) once final v2 firmware is verified, and gate `USART1` protocol transport behind a compile-time dev flag so production builds accept commands over USB-CDC only.
2. **TROPIC01 Production Pairing & Certificate Chain Verification:**
   - During v2 provisioning, generate a device-unique `sh0priv`/`sh0pub` pairing key in slot `0` and revoke the factory sample pairing key (`TR01_ENG_SAMPLE` / slot `0` default) so an attacker with SPI access cannot open a session with public factory keys.
   - Verify the TROPIC01 X.509 chip certificate chain against Tropic Square's root CA (supply-chain authenticity against cloned/interposed SEs).
3. **OPTIGA Trust M Lifecycle Lock (`LcsO = 0x07`):**
   - Lock OPTIGA Trust M application metadata (`LcsO = 0x07`) after initial provisioning on v2 so metadata/access conditions on the KDF secret and monotonic counter objects become immutable.
