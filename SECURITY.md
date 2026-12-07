# Ironbond Security Model & Operational Guide

This document explains how Ironbond generates seeds, prevents seed/key leakage, protects keys with three independent secure elements + MCU hardware binding, handles the 25th word (BIP39 passphrase), and draws clear operational boundaries between a **development breadboard (`RDP Level 1`)** and a **final soldered production PCB (`RDP Level 2`)**.

---

## 1. Seed Generation: Multi-Vendor Hardware TRNGs + Mandatory Physical Dice

Ironbond never relies on any single chip — or even on all silicon chips together — for seed entropy ([`firmware/ui/seedflow.c`](firmware/ui/seedflow.c), [`firmware/wallet/entropy.c`](firmware/wallet/entropy.c)).

1. **Independent silicon TRNGs (3,072 bytes on a brand-new board, up to 4,096 bytes once ATECC608B is config-locked):**
   - **STM32U585** NIST SP 800-90B hardware TRNG (`"mcu"`, `CONDRST` health-tested, fails closed on any seed/clock error)
   - **TROPIC01** hardware TRNG over its pinned X25519 + AES-GCM session (`"tropic01"`)
   - **OPTIGA Trust M** hardware TRNG (`"optiga"`)
   - **ATECC608B** hardware TRNG (`"atecc608"` — only available after its Config Zone is locked; because `NEW SEED` runs before initial PIN setup on a brand-new unlocked chip, initial seed creation mixes the 3 independent hardware TRNGs above = 3,072 raw bytes + 99–1,024 physical dice rolls)
   - Every source independently passes NIST SP 800-90B **Repetition Count Test** (RCT, cutoff 11) and **Adaptive Proportion Test** (APT, window 512, cutoff 178). Any hardware error or health-test failure aborts seed creation — **there is no fallback to software PRNG**.
   - Device entropy is hashed with explicit length-prefixed source names:
     ```text
     device = SHA-256("ironbond/device-entropy/v1" || len(name)||name||len(bytes)||bytes ...)
     ```
     All raw TRNG sample buffers are immediately zeroized (`hw_zeroize`), and `device` is shown as 24 optional **`DEVICE WORDS`**.

2. **Mandatory physical dice (99–1,024 rolls = ≥ 255.9 bits):**
   - You must roll physical dice at least **99 times** (up to **1,024 rolls** = ~2,647 bits).
   - `entropy_dice_sanity()` rejects fake/typed patterns (any face `< 3` times, runs of `8+` identical rolls, or `>50%` ascending `123456...` / descending `654321...` steps).
   - Final 256-bit BIP39 seed entropy:
     ```text
     seed_entropy = SHA-256("ironbond/seed-entropy/v2" || device[32] || u32_be(rolls) || dice_ascii)
     ```
   - **Defense-in-depth:** Even if all silicon TRNGs were compromised, 99 fair dice rolls alone provide ~256 bits of true entropy. Even if dice were biased, any single honest silicon TRNG provides 256 bits of hardware entropy.
   - **Offline verification:** Run `python3 tools/verify_seed.py` on an air-gapped machine with `DEVICE WORDS` + your dice rolls to confirm the device genuinely mixed your dice into the displayed device words.
   - **Mandatory backup check:** Raw `samples`, `dice`, and `device` bytes are zeroized immediately once the words are formatted; before activating the new seed, the device quizzes **all 24 words** in Fisher-Yates shuffled order and immediately wipes `device_words`, `seed_words`, and raw entropy from RAM.

---

## 2. How the Seed Phrase & Keys Are Prevented from Leaking

- **Zero USB / UART export commands:** [`firmware/ui/host.c`](firmware/ui/host.c) has no command to read the mnemonic, raw seed, `xprv`, or private keys. Host traffic is completely blocked (`host_set_blocked(true)`) while seed creation, PIN entry, restore, or passphrase entry owns the screen.
- **Never sent to the secure elements:** Neither your PIN nor your seed ever leaves the MCU to the 3 secure elements. Each chip holds an independent 32-byte random secret gated by chained proofs keyed through STM32U585's unreadable **SAES DHUK**:
  - `K = SAES_DHUK(PBKDF2(PIN, salt))`
  - `proof_i = HMAC(K, "ironbond/se-pin/v3/<i>" || s_1 || ... || s_{i-1})`
  - The seed is encrypted locally in Bank 2 flashstore under `ChaCha20-Poly1305` keyed by `HKDF(s_1 || s_2 || s_3 || DHUK(PIN))`.
  - After 10 wrong PINs, TROPIC01's hardware Mac-and-Destroy slots are spent and all three chips + the encrypted blob are wiped.
  - *Power-cut, authenticated erase & hardware wear boundaries:* `keystore_setup()` commits a durable `"ks_pend"` flash marker before mutating any SE and clears it only after the sealed blob lands; if power is cut mid-setup, subsequent boots refuse unlock with `SETUP INTERRUPTED` without spending SE attempts so you can restore your 24 words and re-set a PIN. `keystore_erase()` and authenticated `keystore_factory_reset()` (reachable only while unlocked via `SECURITY → ERASE DEVICE` after PIN re-verification + dual-latch auth check + 3-second `DANGER` hold) delete the flash seed blob first before wiping SE secrets and base policy books, while preserving SE pairing and SWD-safe chip binding. Hardware wear ceilings: OPTIGA Trust M's monotonic `Luc` counter reaches `0x7FFF` after ~32,767 PIN unlocks (~90 years at 1/day), and the bootloader's append-only 8 KB anti-rollback page supports 256 firmware version upgrades (256 × 32 B dual-slot records).
  - *Initial provisioning boundary:* Factory I2C pairing writes the ATECC608B (`pair`/`rk`/`boot`) and OPTIGA (`E140`) pairing secrets in plaintext on the I2C bus during first-time setup (and OPTIGA re-pairs after an MCU mass-erase). Always perform initial device setup in a trusted physical environment.
- **Anti-exfiltration on signatures:** Ironbond's browser extension and CLI (`tools/ironbond.py`) enforce sign-to-contract (`s2c`) ECDSA anti-exfiltration across EVM, EIP-712, Hyperliquid, SIWE, and non-Taproot Bitcoin/Dogecoin PSBTs: each ECDSA signature mixes a host-committed random nonce tweak (`R0`) into RFC 6979, and the host verifies the full `(r, s)` signature and expected pubkey against its own locally computed digest. (At the raw wire protocol level, anti-exfil is host-requested; PSBTs containing Taproot BIP340 Schnorr inputs disable ECDSA s2c anti-exfil with an explicit CLI warning.)
- **Constant-time critical paths & explicit zeroization:** BIP39 word lookup/encoding, PIN validation/confirmation, keystore pack/unpack, and P-256/secp256k1/ML-DSA paths are Valgrind constant-time checked (`ctest` `constant_time` + canary test). Temporary secrets are wiped with `hw_zeroize()`, and both `"OK lock now"` and `fault_detected()` wipe wallet keys, policy books, passphrase previews, and host session buffers from RAM.

---

## 3. The 25th Word (BIP39 Passphrase)

Ironbond supports an optional **25th word** (up to 64 printable ASCII characters) entered strictly on the device via `PASSPHRASE` ([`firmware/ui/passflow.c`](firmware/ui/passflow.c)):

- Standard BIP39 `PBKDF2-HMAC-SHA512("mnemonic" || passphrase, 2048)` — protects every chain (EVM, BTC, DOGE, SOL, XMR, ML-DSA-65, SLH-DSA-128s).
- **Typo protection:** Displays the **8-hex wallet fingerprint** and **first ETH address** before activating so a 1-character typo is caught immediately.
- **Plausible deniability:**
  - **Session-only by default** (never written to flash unless you explicitly opt in on the guarded `"Remember passphrase?"` screen when setting a PIN).
  - Neither `MSG_INFO` (`wallet_status()`) nor the plaintext keystore blob header (`blob[5]`) reveals whether a passphrase is active or saved inside the fixed-size encrypted blob.
  - The Chrome extension stores site-to-wallet approvals and WalletConnect sessions strictly in RAM-only `chrome.storage.session` (never written to the browser profile on disk), so hidden-wallet addresses are not persisted on your computer.
- **Isolated policy state (deniability tradeoff):** Base-wallet recipient lists and approved Hyperliquid agents are AEAD-encrypted (`ChaCha20-Poly1305`) in flash per `wallet_fingerprint()`. For 25th-word passphrase wallets, both recipient lists and approved Hyperliquid agents are kept **strictly in RAM (session-only)** so signing from a hidden wallet writes zero flash records — trading cross-reboot Hyperliquid agent-replay refusal for zero-flash deniability.

---

## 4. SRAM, SWD Debuggers, and RDP Level 1 vs. Level 2 (Read Carefully!)

Like every open-MCU hardware wallet (STM32U585 running auditable C instead of a closed NDA smartcard OS), Ironbond decrypts the seed into MCU **SRAM** *only while unlocked* so the CPU can derive keys and sign across classical and post-quantum curves.

| Device State | Can a PC over USB-C read the seed? | Can a wired SWD debugger read the seed? |
|---|---|---|
| **Unplugged / powered off** | No | No — SRAM is volatile (empty) and Flash is blocked by `RDP Level 1` |
| **Plugged in, LOCKED (PIN screen)** | No | No — SRAM holds no seed and Flash is blocked by `RDP Level 1` |
| **Plugged in, UNLOCKED, debugger unplugged** | **No** | No — no SWD probe attached |
| **Plugged in, UNLOCKED, debugger wired (`RDP 1`)** | No | **Transient stack only** — persistent secrets (`active_seed`, `active_mnemonic`, `active_passphrase`, `dice`, TRNG `samples`, `xtx`, policy books, OPTIGA session contexts) reside in **SRAM2 (`0x20030000..0x2003FFFF`)**, which is hardware-blocked from SWD at `RDP Level 1` and auto-erased on reset (`SRAM2_RST=0`), and verified by `tools/check_firmware.sh`. However, `RDP 1` still allows SWD reads of `SRAM1`/`SRAM3` (holding live call-stack signing temporaries), and full physical SWD lock-out requires `RDP Level 2`. |
| **Plugged in, UNLOCKED (final PCB at `RDP 2`)** | No | **No** — SWD/JTAG debug interface is permanently fused off forever |

### Mandatory operational rules on a breadboard (`RDP Level 1`)
1. **Disconnect the SWD / DAPLink debugger completely** after flashing firmware — **never** generate a real seed, type a real 24-word backup, or unlock a funded wallet while an SWD debugger is wired to `SWDIO`/`SWCLK`.
2. **Unplug USB-C** (or press `OK lock now` on `SECURITY`) as soon as you finish signing so SRAM is immediately wiped.
3. **Never ship or fund with `--test-keys`:** Always generate your own offline 2-of-3 hybrid Schnorr + ML-DSA-65 signing keys (`tools/sign_firmware.py keygen`) and build with `-DIRONBOND_BOOT_KEYS_HEADER=...`.
4. **Dress rehearsal safely (with your real seed, never a throwaway PIN):** Because `ATECC608B` Slot 5 binds permanently to the first seed you set a PIN with, **never** set a PIN with a throwaway seed on your real board. Instead, test your **real** 24-word backup BEFORE sending any funds: generate with 99+ dice → verify all 24 words → verify offline via `tools/verify_seed.py` (then destroy dice + device-words paper) → do a `RESTORE` dry-run & cancel → set PIN → power off → unlock → verify identical fingerprint & first address (and if using a 25th-word passphrase, verify it twice with `> verify 2x` and re-enter after locking).

### One-way silicon fuses intentionally deferred on dev breadboards
Three irreversible hardware locks are **deliberately left unburned on breadboards** so you can keep flashing and testing without permanently bricking or orphaning chips:

| One-way lock | What it blocks | Why it waits for a final soldered PCB |
|---|---|---|
| **STM32U585 `RDP Level 2` (`0xCC`)** | Physical SWD attach, live SRAM debug, glitching | Permanently kills SWD flashing forever |
| **STM32U585 `WRP1A` (`0..14`, `UNLOCK=0`) + `SWAP_BANK=0` + `SRAM_RST=0` / `SRAM2_RST=0`** | App-level overwrite of bootloader flash (`0x08000000..0x0801DFFF`), bank-swap WRP bypass, and warm-reset SRAM retention (`-DIRONBOND_REQUIRE_WRP=ON` enforces all five via `boot_wrp_provisioned()`) | Locks bootloader pages against routine dev reflashing |
| **TROPIC01 `SH0` invalidation** | Physical SPI bus attacker opening factory-key sessions (DoS) | Mass-erasing STM32 on RDP 1 → 0 reflash wipes the MCU's slot-1 key and orphans the TROPIC01 forever |
| **OPTIGA `LcsO = Operational`** | Physical I2C bus attacker overwriting pairing/policy metadata | Mass-erasing STM32 on reflash wipes the MCU's `E140` pairing secret |

---

## 5. Verification & Audits

Ironbond is audited continuously across multiple independent AI model families (Codex `gpt-6.1-sol`, Claude Opus 5.5, and Gemini 4 Neon High) alongside automated verification:

- `ctest --test-dir build/tests` (17 suites with Lean 4 + optional `tropic01_model` with `TVL_VENV`: official crypto vectors, Valgrind constant-time + canary, ~5,500 flashstore power-cut tests, bootloader rollback/ECC tests, triple-SE driver tests, host tools, Lean 4 ↔ C/JS conformance, extension tests)
- `python3 tools/sim_protocol_test.py` (end-to-end host protocol + anti-exfil)
- `python3 tools/vendor.py verify` (SHA-256 verification of all 304 vendored files in `MANIFEST.sha256`)
- `./tools/check_firmware.sh` (verifies hardware RNG, zero simulator symbols, zero `RWX` segments, and SRAM2 placement of persistent secrets on STM32U585)
- `./tools/repro_build.sh` (asserts byte-for-byte identical SHA-256 across all 6 ARM outputs)
- `./formal/cbmc/run_cbmc.sh` (29 CBMC bounded model checking proofs / 39 runs directly on `rlp.c`, `proto.c`, `u256.c`, `signflow.c`, `fwimage.c`/`rollback.c`, `entropy.c`, `feeguard.c`, `keystore.c`, `pq.c`/`bip32.c`, `seaport.c`, `evm.c`, `sol.c`, `message.c`, `permit.c`, `hyperliquid.c`, `btc.c`, `monero_tx.c`, `flashstore.c`, `bip39.c`/`eth.c`, `bech32.c`/`base58.c`, `slip10.c`, `policy.c`, `host.c`, `eip712_generic.c`, and STM32U585 `boot_gates.h`/`usb_cdc.c`/`boot_stage.h` — including symbolic `∀`-equivalence proofs against Lean-emitted `formal/cbmc/lean_spec_gen.h` across 18 core C modules plus the Chrome Extension JS bridge = 19 bridged modules total, and full-state single-step inductive bisimulations of `signflow.c`, `keystore.c`, `policy.c`, and `host.c`)
- `./formal/fuzz/run_fuzz.sh` & `node formal/fuzz/{fuzz_extension,fuzz_wc_bg,fuzz_rpc,fuzz_crypto_proto}.mjs` (Clang libFuzzer + ASan/UBSan across all 9 attack-surface parsers including `eip712_generic.c`, `flashstore.c` + AEAD `policy.c`, stateful USB `host.c` state-machine fuzzing, and hostile SPI/I2C Secure Element bus MITM fuzzing across `ATECC608B` + `OPTIGA` + `TROPIC01` + `se_secret_store.c` at 11.8M+ combined runs, plus adversarial Chrome Extension dApp, WalletConnect v2, hostile-RPC & crypto/USB-proto JS fuzzing across 153 targeted attacks + 70,000 randomized hostile payloads)
- `lean formal/lean/IronbondProtocol.lean`, `VerifiedCBridge.lean` & `python3 formal/lean/conformance.py` (100 machine-checked Lean 4 theorems with zero `sorry` — 61 protocol theorems + 39 deep-embedded C/JS AST soundness theorems emitting `formal/cbmc/lean_spec_gen.h` and `formal/lean/lean_spec_gen.mjs` — plus byte-for-byte freshness verification, extension `background.js` TOCTOU/deniability bridge, and 2,067 executable Lean 4 ↔ compiled C/JS checks across 13 subsystems)
- `python3 formal/diff/diff_test.py` (1,424 randomized 3-language C firmware vs. Chrome Extension JS vs. Python differential digest & refusal checks across 7 ecosystems)
- `./formal/analyze/run_static_analysis.sh` (Clang Static Analyzer across all 59 first-party C files with 0 warnings + ARM Cortex-M33 `-fstack-usage` audit across 1,568 functions + ARM ELF `hw_zeroize` survival check across 36 secret-handling functions / 137 live wipe sites + OPTIGA PRL `memset` under `-Os`)
- `python3 formal/analyze/test_mutants.py` (security mutation testing: 20/20 lethal security regressions killed by CBMC proofs)
- `python3 tools/faultsim.py --r0-glitch --double-skip` (Unicorn Cortex-M33 fault-injection simulation across 25 `fw_verify`, `rollback.c`/`fw_check_arm_vectors`, `signflow_tick`, Bellcore `secp.c`/`pq.c` (ML-DSA-65 & SLH-DSA-128s)/`sol.c`/`monero_wallet.c`, `keystore_unlock`/`open_key`/`keystore_pin_valid`, `se_secret_store_read`, `policy_recipient`, `entropy_health_check` & `fee_guard` attack scenarios: 58,975 single-skip, `R0`-flip, and 2-insn burst glitches, 0 bypasses)

## Reporting a Vulnerability

Please open a private security advisory on GitHub (`zoan37/ironbond`) or contact the maintainer directly before public disclosure.
