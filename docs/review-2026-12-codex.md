# External security review, December 2026 (Codex, gpt-6.1-sol, reasoning high)

Read-only adversarial review of commit `f6cbdd8` covering FIPS 205 `slh_dsa.c`,
`pq.c`, `mldsa-native` vendoring/config, hybrid PQ `fwimage.c`, `host.c` PQ
state machine, `tools/mldsa65.py` / `sign_firmware.py`, and UI review screens.

**Headline result:** Zero Critical issues, zero cryptographic forgery bugs,
zero hybrid-verification bypasses, and zero FIPS 204/205 mismatches. Six
concrete protocol, review-binding, cleanup, and fail-closed findings were
reported and all six were fixed immediately.

## Fixed

| Severity | Finding | Fix |
|---|---|---|
| **High** | Firmware release signing (`PQ_INTENT_FW_RELEASE`) took independent `digest`, `version`, and `commit` TLVs from the host without verifying that the displayed metadata matched the signed digest, and silently truncated high version bits. | Replaced with the canonical 68-byte `IBFW` v2 header prefix (`T_RAW`). Device validates magic/format/zero-mask/24-bit version/size, computes `fw_signing_hash()` on-device, and displays the **full** 64-hex payload SHA-256, 40-hex commit, version, and signer identity. |
| **High** | PQ vault transfer review omitted the signing account/path/address, allowing a malicious host to silently switch accounts. | Derive `ibpq1...` address **before** review, display **From** and **Path** on every PQ review screen, and verify the re-derived key matches the reviewed identity before signing. |
| **Medium** | PQ vault authorization (`chain\|to\|asset\|amount\|nonce`) lacked a verifying vault/contract address, allowing cross-vault replay on the same chain. | Added required `T_PQ_VAULT` (`vault=...`), bumped canonical format to `v=1\|chain=...\|vault=...\|to=...\|asset=...\|amount=...\|nonce=...`, and displayed **Vault** on screen. |
| **Low** | PQ messages permitted `\n`/`\t` (rendered as `?` by the ASCII bitmap font, colliding with literal `?`) and marked `Message` as `is_address = 1` (inserting 4-char spacing). | Restricted PQ messages to strictly printable single-line ASCII (`0x20..0x7E`, `1..111` chars with zero truncation) and rendered with `is_address = 0`. |
| **Low** | `pq_derive_keypair()` did not zeroize caller-supplied `sk` if `pq_format_address()` failed after keygen. | Unified error exit wipes both `local_sk` and caller-supplied `sk`/`pk` and clears output lengths. |
| **Low** | U585 kept running after a failed `wallet_selftest()`, and the PQ KAT checked only 12 bytes of the ML-DSA-65 public key. | `app_init()`/`app_tick()` now permanently latch `host_set_blocked(true)` and refuse all actions on self-test failure; `wallet_selftest()` now checks full 32-byte SHA-256 of ML-DSA-65 PK & SK, ML-DSA-65 sign/verify, and full SLH-DSA-128s ACVP PK. |
| **Info** | `test_ctime.c` covered ML-DSA-65 but not `wallet_derive_pq_seed()` or `slh128s_keygen_internal()`. | Added both to `test_ctime.c` and re-verified under Valgrind (`0 errors`). |

## Round 2 (commit `937ba23`, verifying Round 1 fixes + STM32U585 `hw_stm32.c`)

**Headline result:** **0 Critical, 0 High**, all High & Medium findings from Round 1 confirmed closed. Three STM32U585 hardware bring-up findings (Medium) and two minor PQ polish findings (Low) were reported and fixed immediately:

| Severity | Finding | Fix |
|---|---|---|
| **Medium** | `hw_device_bind()` used SAES DHUK without checking `FLASH->OPTR` RDP level; at RDP 0 DHUK is a shared dev key, and enabling RDP 1 later changes DHUK and locks out SE proofs. | Added `stm32_rdp_protected()` checking `FLASH->OPTR` (`RDP != 0xAA && RDP != 0x55`); both `hw_device_bind_is_hardware()` and `hw_device_bind()` fail closed at RDP 0/0.5. |
| **Medium** | `rng_init()` enabled `RNGEN` without ST's NIST SP 800-90B `CONDRST` conditioning reset / `HTCR` / `NSCR` configuration sequence. | Implemented ST's exact RM0456 `CONDRST` sequence with CMSIS `RNG_CR_NIST_VALUE`, `RNG_HTCR_MAGIC` + `RNG_HTCR_NIST_VALUE`, `RNG_NSCR_NIST_VALUE`, and error-free `DRDY` verification. |
| **Medium** | Polled USART1 RX with 5 ms main-loop sleep dropped bytes at 115200 baud (and during LCD/PQ ops) without clearing overrun (`ORE`). | Added interrupt-driven 2 KB RX ring buffer (`USART1_IRQHandler` + FIFO + `RXNEIE`), explicit `ORE`/`FE`/`NE`/`PE` clearing, and clean framing resync on overflow. |
| **Low** | `lay_wrapped()` swallowed spaces at line breaks, making distinct PQ messages with spaces at column 27 or trailing spaces look identical. | Rejected leading, trailing, and consecutive spaces in `PQ_INTENT_MESSAGE` and added byte-exact wrapping (`is_address == 2`, `lay_exact()`) in `review.c`. |
| **Low** | Early failures in `pq_derive_keypair()` (invalid path / no seed) returned before wiping caller buffers and lengths. | Added explicit `pk_cap`/`sk_cap` parameters, cleared all output metadata on entry, and routed every error path through unified zeroization. |

## Noted (already tracked)

- **U585 bootloader not yet flashed/enforced:** Tracked in `docs/firmware-updates.md`; bring-up starts once the STM32U585 boards are wired.
- **Python release signer (`sign_firmware.py`):** Intended for CI/testing and offline prototyping; production release signing is designed to move onto 2-of-3 physical Ironbond devices using the now header-bound `PQ_INTENT_FW_RELEASE` flow.
