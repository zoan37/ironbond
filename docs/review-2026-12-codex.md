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

## Round 3 (commit `6d25c34`, full SE drivers + STM32U585 `hw_stm32.c` + `keystore.c`)

**Headline result:** **0 Critical**, **2 High**, **7 Medium**, **3 Low** findings across `se_optiga.c`, `optiga_pal.c`, `se_atecc.c`, `atecc.c`, `keystore.c`, `hw_stm32.c`, and `host.c`. All 12 findings were fixed immediately with unit-test regressions:

| Severity | Finding | Fix |
|---|---|---|
| **High** | OPTIGA `AC_AND`/`AC_OR` opcodes were reversed (`0xFE`/`0xFD`), turning `Auto AND Conf` into `Auto OR Conf`. | Swapped to Infineon SRM values (`AC_AND = 0xFD`, `AC_OR = 0xFE`) and added byte-exact metadata assertions in `test_optiga.c`. |
| **High** | `optiga_pbs` and `atecc_pair` were written in plaintext to MCU flashstore. | Added `se_secret_store.c`: ChaCha20-Poly1305 AEAD encrypted under a domain-separated key derived from `hw_device_bind()` with magic/version/nonce/name AAD; fails closed on missing/tampered/plaintext records or bind failure. |
| **Medium** | `hw_device_bind()` never enabled STM32U585 SAES's `SHSI` kernel oscillator (`RCC_CR_SHSION`) and ignored initial `AES_SR_BUSY` timeout. | Enable `RCC_CR_SHSION` and wait for `RCC_CR_SHSIRDY` with timeout before enabling SAES; abort cleanly if `BUSY` times out. |
| **Medium** | `atecc_random()` sent 20 zero data bytes (Count 27) instead of Microchip §5.1.5's 0 data bytes (Count 7). | Fixed `atecc_random()` to pass `NULL, 0` and tightened `test_atecc.c`'s fake chip to reject non-zero `Random` payloads. |
| **Medium** | Different-seed `keystore_setup()` clobbered TROPIC01 before OPTIGA/ATECC returned `SE_BOUND`, breaking the existing PIN. | Added non-destructive `se_check_reset()` preflight across all SEs before mutating any chip; updated `security.c` generic error wording and added a regression test in `test_keystore.c`. |
| **Medium** | `opt_release()` called `optiga_util_update_count(1)` on top of `md_proof`'s linked `Luc` auto-increment, double-charging attempts and refusing the valid final attempt. | Removed manual increment, re-read `E120` counter after `prove()`, and distinguished auth mismatch / spent attempt from unrelated device errors. |
| **Medium** | `flash_wait()` checked `BSY` without waiting for `FLASH_NSSR_WDW` (RM0456 §7.3.7). | Wait for `WDW == 0` and `BSY == 0` with timeout plus `__DSB()` after quad-word writes before clearing `PG`/`PER`. |
| **Medium** | Unserviced single-bit flash ECC (`ECCC`) latched and masked future `ECCD` NMIs (RM0456 §7.3.2). | Enabled `FLASH_ECCR_ECCIE` + `FLASH_IRQHandler` to clear `ECCC` promptly, and added ICACHE/DCACHE1 invalidation + flag cleanup in `NMI_Handler`. |
| **Medium** | `store_erase()` and `NMI_Handler()` hardcoded Bank 2 (`BKER`/`BK_ECC`), failing when `FLASH_OPTR_SWAP_BANK=1`. | Derived physical store bank consistently from `FLASH->OPTR & FLASH_OPTR_SWAP_BANK` in both `store_erase()` and `NMI_Handler()`. |
| **Low** | Round-2 RDP check rejected valid RDP 1 value `0x55` when `TZEN == 0`. | Reject `0x55` only when `FLASH_OPTR_TZEN` is set. |
| **Low** | UART overflow injected `0x00`, which did not reset `proto_rx` mid-frame, and missed overflows during drain. | Return `-1` out-of-band on RX overflow (checked before, during, and after draining with saved `PRIMASK`), and call `proto_rx_init(&rx)` in `host_tick()`. |
| **Low** | `keystore.c:derive_key()` returned early without wiping `ikm` (96B of SE secrets) if `hw_device_bind()` failed. | Unified exit always calls `hw_zeroize(ikm, sizeof(ikm))`. |

## Round 4 (commit `39e24f9`, verifying Round 3 + Hyperliquid staking, Seaport 1.6, and generic ERC-721)

**Headline result:** **0 Critical**, **0 EIP-712 schema/typehash mismatches**, **0 bugs** in Hyperliquid staking/delegation/transfers/builder fee or generic ERC-721 `evm.c`, and **11/12 Round-3 fixes verified clean**. Five concrete findings (1 High, 3 Medium in `seaport.c`; 1 Low in `se_optiga.c`) were reported and all five were fixed immediately:

| Severity | Finding | Fix |
|---|---|---|
| **High** | Seaport `itemType=2` (ERC-721) accepted known ERC-20 contracts like USDC, allowing `transferFrom(from, to, identifier)` to drain USDC disguised as an NFT sale. | Rejected `SEAPORT_ERC721` and `SEAPORT_ERC1155` items whenever `find_token(chain_id, token)` matches a known ERC-20, and added an explicit ERC-20/ERC-721 warning for unverified NFT contracts. |
| **Medium** | Seaport `orderType` (full vs partial, open vs restricted), `zone`, `zoneHash`, and `conduitKey` were not disambiguated on screen, allowing distinct digests with byte-identical reviews. | Displayed `Order type`, `Conduit` (`Seaport direct` / `OpenSea conduit`), and `Zone (enforced)`; rejected unknown `conduitKey`, non-zero `zoneHash`, open orders with non-zero `zone`, and restricted orders with zero `zone`. |
| **Medium** | Seaport Dutch auctions (`startAmount != endAmount`) omitted `startTime` from the review, letting a host alter the price schedule under an identical review. | Displayed `Auction starts` (`format_utc(start_time)`) and explicit `start <A> -> end <B>` labels whenever any item has `startAmount != endAmount`. |
| **Medium** | `seaport.c:fmt_range()` used 48-byte decimal buffers and silently wrote `"(overflow)"` without failing closed (`intent.overflow` stayed 0). | Sized decimal buffers to full 256-bit capacity (`120` B), propagated formatting/truncation errors out of `fmt_range()` / `add_item_fields()` (and `evm.c`), and refused signing on any overflow. |
| **Low** | `se_optiga.c` defined `OPT_ERR_AUTH_FAIL = 0x26` instead of Infineon's `0x2F`, misclassifying `0x802F` as `SE_ERROR` with stale `attempts_left` if the post-failure counter reread failed. | Fixed `OPT_ERR_AUTH_FAIL = 0x2F` and conservatively decremented `left` on `0x802F` when rereading `E120` fails. |

## Noted (already tracked)

- **U585 bootloader not yet flashed/enforced:** Tracked in `docs/firmware-updates.md`; bring-up starts once the STM32U585 boards are wired.
- **Python release signer (`sign_firmware.py`):** Intended for CI/testing and offline prototyping; production release signing is designed to move onto 2-of-3 physical Ironbond devices using the now header-bound `PQ_INTENT_FW_RELEASE` flow.
