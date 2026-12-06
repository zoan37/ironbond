# Ironbond Formal Verification, Fuzzing & Programmatic Hardening

Six complementary programmatic verification layers covering Ironbond's C firmware, host protocol state machine, cross-language digest equivalence, compiled ARM Cortex-M33 machine code, and high-level security protocol:

## 1. CBMC Bounded Model Checking & Lean ↔ C Symbolic Equivalence (`formal/cbmc/`)
Formally verifies the **actual C firmware source code** (`23 / 23` proofs, `20,009` formal properties, `0` failed) against out-of-bounds memory access, pointer errors, signed/unsigned overflow, division by zero, undefined shifts, custom security assertions, and **machine-checked symbolic equivalence against Lean 4-generated [`lean_spec_gen.h`](cbmc/lean_spec_gen.h)** over **all** symbolic inputs:

- [`proof_rlp.c`](cbmc/proof_rlp.c) → `firmware/wallet/rlp.c`: cursor monotonicity, slice containment, strict single-byte and numeric canonicality.
- [`proof_proto.c`](cbmc/proof_proto.c) → `firmware/ui/proto.c`: TLV allowlist enforcement, duplicate-tag rejection, printable-ASCII NUL-termination.
- [`proof_u256.c`](cbmc/proof_u256.c) → `firmware/wallet/u256.c`: exact `u256_mul_u64` overflow checks, fail-closed `decimals > 24` unlimited approval rule, `u256_gte_u64` consistency.
- [`proof_signflow.c`](cbmc/proof_signflow.c) → `firmware/ui/signflow.c`: `ST_REFUSED` can never reach `FLOW_APPROVED`; 500 ms + button-release guard; multi-page and `RISK_WARN`/`RISK_DANGER` hold-duration invariants.
- [`proof_boot.c`](cbmc/proof_boot.c) → `firmware/boot/fwimage.c` + `firmware/boot/rollback.c`: 2-of-3 hybrid Schnorr + ML-DSA-65 threshold, pairwise-distinct keys, unused-slot zero check, monotonic downgrade refusal, and Cortex-M33 ARM vector-table bounds.
- [`proof_entropy.c`](cbmc/proof_entropy.c) → `firmware/wallet/entropy.c`: `< 99` dice refusal, non-`'1'..'6'` refusal, ascending/descending pattern refusal, and fail-closed TRNG source/RCT checks.
- [`proof_rollback.c`](cbmc/proof_rollback.c) → `firmware/boot/rollback.c`: dual-slot rollback monotonicity, symbolic ECC double-error handling, tampered committed-pair refusal, and trailing-garbage refusal.
- [`proof_feeguard.c`](cbmc/proof_feeguard.c) → `firmware/wallet/feeguard.c`: 64-bit fee refusal across all 5 chain limit structs, monotonic risk escalation, and warning buffer NUL-termination. *(Caught real uninitialized stack tail copy in `feeguard.c`.)*
- [`proof_keystore.c`](cbmc/proof_keystore.c) → `firmware/wallet/keystore.c`: exact 6–16 ASCII digit constant-time PIN validation.
- [`proof_pq.c`](cbmc/proof_pq.c) → `firmware/wallet/pq.c` + `firmware/wallet/bip32.c`: all-hardened `m/44'/9991'/<1|2>'/<acct>'/<idx>'` path validation, strict algorithm & index bounds (`acct < 100`, `idx < 1000`), and NIST FIPS 204 `ctx_len > 255` fail-closed guard.
- [`proof_seaport.c`](cbmc/proof_seaport.c) → `firmware/wallet/seaport.c`: OpenSea Seaport 1.6 anti-drainer proofs (offerer binding, conduit allowlist, strict zone/`zoneHash`, expiry monotonicity, criteria/unknown item refusal, ERC-20-disguised-as-NFT refusal, and mandatory `RISK_DANGER` escalation on free giveaways, long-lived orders, and suspicious `tokenId >= 10^9`).
- [`proof_evm.c`](cbmc/proof_evm.c) → `firmware/wallet/evm.c`: core "never blind-sign" EVM proofs (EIP-7702 & non-EIP-1559 refusal, allowlisted chains/no deployments/no access lists, strict 7-selector allowlist, zero ETH value on contract calls, and mandatory `RISK_DANGER` escalation on `setApprovalForAll(true)`, unlimited ERC-20 approvals, and suspicious `transferFrom` `tokenId >= 10^9`).
- [`proof_sol.c`](cbmc/proof_sol.c) → `firmware/wallet/sol.c`: Solana never-blind-sign proofs (legacy & v0 version checks, multi-signer & wrong-signer refusal, v0 Address Lookup Table & OOB index refusal, strict program allowlist, durable-nonce/0-lamport/self-transfer refusal, SPL/Token-2022 `TransferChecked` compiled-in mint & decimal verification with mandatory `RISK_WARN` on unproven destination owner, and 64-bit compute-budget priority-fee overflow & `FEE_SOL.refuse` refusal).
- [`proof_message.c`](cbmc/proof_message.c) → `firmware/wallet/message.c`: EIP-191 `personal_sign` & SIWE (EIP-4361) clear-signing proofs (empty/oversized refusal, binary/control/non-ASCII/RTL refusal, bare-hex `>= 40` raw-hash blind-sign refusal, mandatory `RISK_WARN` on plain messages, SIWE wrong-account refusal across all 40 symbolic hex digits, cross-origin URI host `RISK_WARN`, non-v1 refusal, and `Resources:` capability grant refusal).
- [`proof_permit.c`](cbmc/proof_permit.c) → `firmware/wallet/permit.c`: EIP-2612 Permit & Uniswap Permit2 `PermitSingle` anti-drainer proofs (unknown kind/chain/token refusal, EIP-2612 owner binding, Permit2 `uint160`/`uint48` field bounds, never `RISK_NONE`, and mandatory `RISK_DANGER` on unlimited allowances, `>1`-year expirations, or `deadline + YEAR_SECONDS` overflow). *(Caught unchecked `p->kind` enum & 64-bit deadline overflow in `permit.c`.)*
- [`proof_hyperliquid.c`](cbmc/proof_hyperliquid.c) → `firmware/wallet/hyperliquid.c`: all 9 Hyperliquid user-signed actions (unknown kind refusal, EIP-55 `approveAgent`, canonical lowercase string destinations, zero-`wei` refusal, agent/builder `RISK_WARN` & `has_agent`/`has_recipient` tracking, and bidirectional Mainnet `spotSend` token-ID/name anti-spoofing + unverified token `RISK_WARN`).
- [`proof_btc.c`](cbmc/proof_btc.c) → `firmware/wallet/btc.c` + `firmware/wallet/feeguard.c`: Bitcoin/Testnet/Dogecoin PSBT unsigned-tx & intent proofs (duplicate 36-byte prevout refusal, non-empty `scriptSig` refusal, `BTC_MAX_MONEY` cap, strict standard output-script allowlist blocking `OP_RETURN`, non-32-byte v1, unallocated SegWit v2..v16, and Dogecoin SegWit, `total_out > total_in` refusal, `FEE_BTC.refuse` cap, and `>300`/`>1000` sat/vB risk escalation).
- [`proof_monero_tx.c`](cbmc/proof_monero_tx.c) → `firmware/wallet/monero_tx.c` + `firmware/wallet/feeguard.c`: Monero RingCT `XMRTX1` spend proofs (magic & HF v12+ `n_out >= 2` bounds, trailing-byte refusal, wallet2 change-subaddress lookahead `major < 50 && minor < 200`, strict boolean `coinbase <= 1`, 16-member ring & strictly increasing offsets, strictly decreasing key images, integrated-address single-recipient rule, overflow-safe `sum_out + fee == sum_in` conservation, and `FEE_XMR.refuse` cap).
- [`proof_flashstore.c`](cbmc/proof_flashstore.c) → `firmware/hw/flashstore.c`: dual-bank flashstore proofs (equal-generation `g0 == g1` fail-closed refusal, higher-generation bank selection + superseded-bank retirement, damaged newer-bank mirror anti-rollback refusal, non-virgin garbage non-auto-format refusal, symbolic write/read + invalid-name refusal, tombstone erase persistence across reopen, and committed-record bit-flip fail-closed refusal).
- [`proof_bip39_eth.c`](cbmc/proof_bip39_eth.c) → `firmware/wallet/bip39.c` + `firmware/wallet/eth.c`: BIP39 & Ethereum address proofs (strict `0x` + 40-hex + NUL parsing, `eth_checksum_address` → `eth_parse_address` round-trip over all symbolic 20-byte addresses, single-letter case-flip mixed-case EIP-55 checksum rejection, invalid BIP39 entropy-length / NULL / word-length bounds refusal, and exact printable-ASCII `<= 256` B passphrase validation).
- [`proof_bech32_base58.c`](cbmc/proof_bech32_base58.c) → `firmware/wallet/bech32.c` + `firmware/wallet/base58.c`: SegWit v0/v1 Bech32/Bech32m & Base58Check proofs (witness version / program length / uppercase-or-empty HRP / buffer-cap refusal, lossless v0/v1 encode→decode round-trip, rejection of all 1,209 single-character BCH tamper mutations, wrong-HRP & mixed-case rejection at any symbolic position, and Base58/Base58Check length & leading-zero invariants).
- [`proof_slip10_bip32.c`](cbmc/proof_slip10_bip32.c) → `firmware/wallet/bip32.c` + `firmware/wallet/slip10.c`: BIP32 path parser & SLIP-10 Ed25519 derivation proofs (non-`'m'` / empty-component / trailing-slash / `>= 2^31` overflow / depth-limit refusal, exact boundary parsing at `2^31 - 1`, and strict hardened-only Ed25519 derivation enforcement).
- [`proof_lean_signflow_bisim.c`](cbmc/proof_lean_signflow_bisim.c) → `firmware/ui/signflow.c` ↔ Lean 4 `signStep`: **single-step inductive bisimulation** proving base-case (`signflow_start`) and arbitrary reachable-state single-step (`signflow_tick`) equivalence with Lean-emitted `lean_spec_sign_step_stage()`, lifting Lean 4's unbounded-trace clear-signing theorems to shipping `signflow.c` by induction. Alongside `proof_lean_signflow_bisim.c`, nine other harnesses (`proof_feeguard.c`, `proof_boot.c`, `proof_rollback.c`, `proof_entropy.c`, `proof_seaport.c`, `proof_permit.c`, `proof_hyperliquid.c`, `proof_message.c`, `proof_flashstore.c`) prove symbolic equivalence against their Lean-proved counterparts in [`lean_spec_gen.h`](cbmc/lean_spec_gen.h).

```sh
./formal/cbmc/run_cbmc.sh
```

## 2. Coverage-Guided, Stateful, SE-Bus MITM & Extension Fuzzing (`formal/fuzz/`)
Seeds a real vector corpus (`gen_corpus.py`) and builds four Clang **libFuzzer + AddressSanitizer + UndefinedBehaviorSanitizer** (`-fno-sanitize-recover=all`) C targets plus four adversarial Chrome Extension JS fuzzers (`8 / 8` total):
- [`fuzz_parsers.c`](fuzz/fuzz_parsers.c): all 8 attack-surface parsers (`proto.c`, `evm.c`/`rlp.c`, `btc.c` PSBT, `sol.c`, `monero_tx.c`, `seaport.c`, `message.c`/SIWE, `rollback.c`/ARM vectors).
- [`fuzz_storage.c`](fuzz/fuzz_storage.c): `flashstore.c` (corrupted/torn flash + ECC recovery) + `policy.c` (tampered AEAD policy books + passphrase zero-flash). *(Caught real misaligned ChaCha20-Poly1305 buffer UB across `policy.c`, `keystore.c`, and `se_secret_store.c`.)*
- [`fuzz_host_sm.c`](fuzz/fuzz_host_sm.c): **stateful USB host protocol state-machine fuzzer** driving real `host.c` + `signflow.c` + `review.c` + `wallet/*.c` over interleaved wire frames, raw bytes, clock jumps, button presses, `host_set_blocked()`, `host_clear_ram()`, and USB disconnects — asserting live wire-framing, `ST_BUSY`, physical approval + 500 ms review-guard, session-cancellation, and Monero key-image quota invariants. *(Caught real stale-UI state surviving `host_set_blocked(true)` in `host.c`.)*
- [`fuzz_se_bus.c`](fuzz/fuzz_se_bus.c): **hostile SPI/I2C Secure Element bus MITM fuzzer** injecting arbitrary malformed, truncated, NACKed, and valid-CRC-forged wire frames into `ATECC608B` (`atecc.c`/`se_atecc.c`), `OPTIGA Trust M` (`se_optiga.c`/`optiga_pal.c` + Infineon IFX-I2C/APDU), `TROPIC01` (`se_tropic01.c`/`tr01_port.c` + `libtropic` L1/L2/L3/DER), and `se_secret_store.c` (4.19M+ 16-core ASan/UBSan runs, 0 crashes/OOB/UB).
- [`fuzz_extension.mjs`](fuzz/fuzz_extension.mjs): **adversarial Chrome Extension JS dApp fuzzer** hammering shipping `extension/src/{requests,eip712}.js` with 25 targeted attacks (SIWE userinfo `@`/homoglyph/RTL/port phishing, Hyperliquid L1 `Exchange` + strict `verifyingContract`/field-types/boolean checks, prototype pollution, wrong owner/offerer/contract) + 25,000 randomized hostile JSON-RPC payloads. *(Caught real uncaught `BigInt` / JS coercion / unchecked Seaport `orderType` & `chainId` bugs in `extension/src/requests.js`.)*
- [`fuzz_wc_bg.mjs`](fuzz/fuzz_wc_bg.mjs): **adversarial WalletConnect v2 fuzzer** hammering shipping `extension/src/walletconnect.js` with 51 targeted attacks (non-object JSON envelopes, non-iterable namespace crashes, prototype-chain `TAGS[method]`, malformed `expiryTimestamp` bypass, cross-topic `wc_sessionDelete`/`wc_pairingDelete` isolation, `null`-proto URI handling) + 15,000 randomized hostile payloads. *(Caught and fixed real bugs across `walletconnect.js` and `background.js`.)*
- [`fuzz_rpc.mjs`](fuzz/fuzz_rpc.mjs): **adversarial hostile-RPC fuzzer** hammering shipping `extension/src/rpc.js` (`httpRpc`, `fillTx`) with 37 targeted hostile-RPC/dApp attacks (non-200 HTTP, invalid JSON, `null`/primitive/array RPC replies, `null`-proto strings, EIP-7702 `authorizationList`, non-EIP-1559 `tx.type`, giant `>256`-bit hex DoS, IEEE-754 `Number(BigInt)` chainId precision loss) + 15,000 randomized hostile inputs. *(Caught and fixed real crashes & validation gaps in `extension/src/rpc.js`.)*
- [`fuzz_crypto_proto.mjs`](fuzz/fuzz_crypto_proto.mjs): **adversarial USB transport, AEAD & anti-exfil fuzzer** hammering shipping `extension/src/{proto,chacha20poly1305,secp256k1,antiexfil}.js` with 40 targeted attacks (duplicate TLV tags, `>64 KB` TLV truncation, `DataView` subarray buffer over-reads, negative `pointFromX`, rogue-device anti-exfil responses) + 15,000 randomized iterations. *(Caught and fixed real bugs across all four modules.)*

```sh
./formal/fuzz/run_fuzz.sh 30 16   # fuzz 30s x 16 parallel workers
node formal/fuzz/fuzz_extension.mjs
node formal/fuzz/fuzz_wc_bg.mjs
node formal/fuzz/fuzz_rpc.mjs
node formal/fuzz/fuzz_crypto_proto.mjs
```

## 3. Lean 4 Protocol Theorems, Verified C Bridge & Conformance Oracle (`formal/lean/`)
Zero-dependency Lean 4 machine-checked proofs (`63` theorems total, `0 sorry`) split into:
1. [`IronbondProtocol.lean`](lean/IronbondProtocol.lean) (`53` protocol theorems, `0 sorry`) proving Ironbond's high-level security invariants; and
2. [`VerifiedCBridge.lean`](lean/VerifiedCBridge.lean) (`10` deep-embedded C99 expression-AST soundness theorems, `0 sorry`) proving that each emitted function in [`formal/cbmc/lean_spec_gen.h`](cbmc/lean_spec_gen.h) (generated by [`emit_c_spec.lean`](lean/emit_c_spec.lean)) is semantically identical to its Lean specification in `IronbondProtocol.lean`, closing the formal chain `Lean 4 theorems ↔ CExpr AST ↔ lean_spec_gen.h ↔ CBMC symbolic ∀-equivalence ↔ real shipping C firmware` (small TCB: Lean 4 kernel, CBMC SAT solver, ~25-line deterministic C99 syntax printer, C compiler, and bounded CBMC loops).
3. [`conformance.py`](lean/conformance.py) + [`lean_oracle.lean`](lean/lean_oracle.lean) + [`c_conformance.c`](lean/c_conformance.c) (`1,996` checks): recompiles both Lean files, asserts byte-for-byte freshness of `formal/cbmc/lean_spec_gen.h`, and cross-checks 13 compiled C subsystems against the executable Lean oracle:

- **Bootloader, WRP & rollback:** `boot_rejects_downgrade`, `boot_rejects_duplicate_keys`, `boot_pq_resilience`, `boot_rejects_tainted_slot0`, `rollback_monotonic`, `boot_wrp_and_sram_rst_required`, `fw_supply_chain_requires_hash_and_self_verify`
- **Clear-signing UI:** `signflow_refused_never_approves`, `signflow_danger_requires_warning_and_hold`
- **Triple-SE PIN, vault crash-safety, SLIP-10 & flashstore anti-rollback:** `wiped_never_unlocks`, `tenth_wrong_pin_wipes`, `chained_proof3_binds_prior_secrets`, `master_key_requires_all_four_factors`, `vault_interrupted_setup_spends_zero_attempts`, `vault_last_attempt_wrong_wipes`, `vault_erase_flash_first_no_strand`, `fs_equal_gen_fails_closed`, `fs_damaged_newer_refuses_rollback`, `slip10_requires_all_hardened`
- **Anti-exfil & USB-C session isolation:** `antiexfil_signature_unique`, `usb_session_epoch_blocks_stale_reply`
- **4-Chip TRNG + physical dice:** `dice_99_exceeds_255_bits` (`6^99 > 2^255`), `dice_ge_99_exceeds_255_bits`, `framePair_injective`, `seedgen_fails_closed_on_unhealthy_{mcu,tropic,optiga,atecc}`, `seedgen_success_guarantees`, `any_honest_chip_or_dice_changes_seed`
- **25th-word deniability & extension isolation:** `passphrase_policy_writes_zero_flash`, `extension_wallet_switch_hides_accounts`, `extension_wallet_switch_refuses_signing`, `extension_unapproved_origin_refused`
- **Glitch double-check & sentinel immunity:** `double_check_blocks_glitch_r1`, `double_check_blocks_glitch_r2`, `policy_sentinel_disjoint_from_args`
- **USB host protocol state machine, Seaport 1.6, Clear-Signing & Bellcore defense:** `host_blocked_always_busy`, `host_block_cancels_all_sessions`, `host_xmr_ki_quota_never_exceeded`, `host_no_sig_without_approval`, `bip39_bit_packing_exact`, `seaport_refuses_drainer_and_never_plain`, `seaport_giveaway_forces_danger`, `permit_refuses_invalid_and_never_plain`, `permit_unlimited_or_longlived_forces_danger`, `feeguard_refuses_above_cap`, `feeguard_monotonic_and_proportional_danger`, `bellcore_dual_sentinel_blocks_single_glitch`, `hl_spot_refuses_spoofed_known_name`, `sol_refuses_unknown_program_or_alt`, `msg_refuses_raw_hex_or_non_ascii`

```sh
lean formal/lean/IronbondProtocol.lean
python3 formal/lean/conformance.py
```

## 4. 3-Language Differential Equivalence Oracle (`formal/diff/`)
Cross-checks the **actual shipping C firmware** (`c_oracle.c`) against the **actual shipping Chrome Extension JS** (`extension/src/{eip712,requests,keccak}.js`) and **independent Python** encoders/sighash references across `1,424` randomized and boundary vectors (+ `11` refusal checks):
- All 9 Hyperliquid EIP-712 user actions (`270` vectors, C vs. JS)
- EIP-2612 Permit & Uniswap Permit2 `PermitSingle` (`200` vectors, C vs. JS)
- OpenSea Seaport 1.6 `OrderComponents` (`160` vectors, C vs. JS)
- EIP-1559 EVM transactions (`200` 3-way C vs. JS vs. Python vectors)
- EIP-191 `personal_sign` & SIWE (`200` vectors, C vs. JS)
- Bitcoin BIP84 SegWit, Bitcoin BIP86 Taproot & Dogecoin BIP44 PSBTs (`294` input sighashes, C vs. independent Python BIP-143/BIP-341/Legacy)
- Solana System & ComputeBudget transactions (`100` vectors, C vs. Python)

```sh
python3 formal/diff/diff_test.py
```

## 5. Clang Static Analyzer, ARM Stack Budget, ELF Zeroize Survival & Mutation Testing (`formal/analyze/`)
- Runs `clang --analyze` (`core,security,unix,deadcode`) over all **58 first-party firmware C files** using exact CMake `compile_commands.json` flags (`0` warnings, `0` errors). *(Caught real uninitialized read bugs in `atecc.c` and `host.c`.)*
- Builds STM32U585 firmware with `-fstack-usage` and audits all **1,513 ARM Cortex-M33 functions** (max frame `15,616 B <= 20,480 B` out of ~497 KB free SRAM; `0` first-party dynamic stack allocations).
- Disassembles the compiled ARM Cortex-M33 `ironbond-app.elf` and verifies all **33 secret-handling functions retain 113 live `hw_zeroize`/`memzero` wipe sites** under `-Os` (never dead-store eliminated).
- Runs **security mutation testing** (`python3 formal/analyze/test_mutants.py`): injects **20 lethal security regressions** (1-of-3 boot threshold, disabled anti-rollback, 50-roll dice minimum, 100 ms review guard, refused-screen approval, unhardened PQ path, dropped RLP canonicality, 4-digit PIN, unknown Seaport conduit, native value on EVM contract call, missing Solana program-ID check, dropped raw-hex blind-sign guard, unchecked Permit kind, spoofed Hyperliquid spot token name, duplicate Bitcoin prevout, unbalanced Monero input/output sum, equal-generation flashstore dual-bank ambiguity, skipped EIP-55 mixed-case checksum, mixed-case Bech32m bypass, and unhardened SLIP-10 Ed25519 derivation) and asserts **20 / 20 mutants killed (100%)**.

```sh
./formal/analyze/run_static_analysis.sh
python3 formal/analyze/test_mutants.py
```

## 6. Cortex-M33 Fault-Injection Simulation (`tools/faultsim.py`)
Compiles `fw_verify`, `rb_scan`/`rb_scan_once`/`rb_scan_ex`, `fw_check_arm_vectors`, `signflow_tick`, `secp.c`'s Bellcore post-sign verifiers (`check_ecdsa`, `check_schnorr`), `pq_verify_checked()` (`ML-DSA-65` & `SLH-DSA-128s`), `sol_verify_checked()` (`Ed25519`), `monero_wallet.c`'s Bellcore post-sign verifiers (`xmr_ring1_verify_checked`, `xmr_clsag_verify_checked`), `keystore_unlock()`/`open_key()`/`keystore_pin_valid()`, `se_secret_store_read()`, `policy_recipient()`, `entropy_health_check()`, and `fee_guard()` for Cortex-M33 and uses Unicorn across **25 attack scenarios** (4 bootloader + 3 rollback floor, tampered pair & ARM vector table + 4 approval UI incl. refused screen & 2,900 ms short hold + 7 Bellcore fault-signature attacks covering 100% of Ironbond's classical & PQ algorithms: ECDSA, Taproot Schnorr, ML-DSA-65, SLH-DSA-128s, Ed25519, Monero key-image proof, and Monero CLSAG + 5 vault/AEAD attacks across tampered keystore blob, wrong PIN, interrupted `ks_pend` setup, SE pairing store, and policy book + stuck-zero TRNG health check + drainer fee cap) under **3 glitch models**: single-instruction skips, call-return `R0` register flips, and 2-instruction burst skips — **58,975 total glitches, 0 bypasses**. *(Caught and hardened 12 real Cortex-M33 glitch weak spots across `signflow.c`, `secp.c`, `keystore.c`, `se_secret_store.c`, `policy.c`, `rollback.c`, `feeguard.c`, `host.c` PQ/Ed25519 Bellcore verifiers, and `monero_wallet.c`.)*

```sh
python3 tools/faultsim.py --r0-glitch --double-skip
```
