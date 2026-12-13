# IronSE-02 (Rev 2.7) — Zero-CPU, Post-Quantum Open-Silicon Hardware Wallet Secure Element

`IronSE-02` evolves `IronSE-01` from a single-die prototype into a **zero-CPU, zero-firmware, formally proved, GPU-laser-proved secure element** designed exclusively for hardware wallets. Every digital defense runs live today on a **Sipeed Tang Nano 20K FPGA** and is taped out to **GlobalFoundries `GF180MCU` (`gf180mcuD`, `wafer.space` `1x0p5`)** standard cells, while exposing clean hardware ports for foundry-specific analog tamper sensors and per-device OTP eFuses in Gen 2.

## Why Dedicated Hardware-Wallet Silicon?

Commercial secure elements include a general-purpose CPU and firmware/OS so they can sell across IoT, SIM, and payment markets. A split-architecture hardware wallet only needs a tiny, timeless security primitive: **rate-limited PIN gating + TRNG + PUF + encrypted host channel**. `IronSE-02` implements only that primitive in pure hardwired Verilog gates:

- **Zero CPU / Zero Firmware:** No instruction pointer, no RAM stack, no code execution, no ROP surface.
- **Post-Quantum Symmetric Core:** All bus encryption, session KDF, RNG conditioning, NVM sealing, and MAC-and-Destroy slot logic rely purely on **256-bit symmetric cryptography (FIPS 180-4 SHA-256 / RFC 2104 HMAC-SHA256)** — immune to Shor's algorithm from day 1.
- **Unbounded Formal Proof:** Core vault dual-rail lockstep, even-parity state codebook, 1-cycle total zeroization, protocol authorization, and reachability covers are mathematically proved using **SymbiYosys + Z3**.

---

## Wire-Exact Protocol Specification (Rev 2.7)

### 1. Mutual-Auth Post-Quantum Encrypted & Replay-Proof Host Session
Every sensitive command (`0x20..0x28`) **must** travel inside `CMD_ENC_WRAP` (`0x10`) — plaintext requests are refused fail-closed with `ST_NO_SESSION` (`0x06`):

1. **Mutual-Auth Handshake (`CMD_SESSION_INIT`, opcode `0x03`, `len = 32`):**
   - Host sends `host_nonce[16B] || host_auth[16B]` where `host_auth = HMAC-SHA256(pair_key, "SE02INIT" || host_nonce)[0..15]`.
   - Hardware verifies `host_auth` first (`ST_BAD_MAC` on failure — unauthenticated bus peers cannot disrupt an active session).
   - Hardware **clears prior PIN unlock (`unlk = 0`)** on every new/replacement session, draws `dev_nonce[16B]` from its live 8-RO TRNG, and derives `session_key = HMAC-SHA256(pair_key, "SE02SESS" || host_nonce || dev_nonce)`.
   - Returns `dev_nonce[16B] || auth_tag[16B]` where `auth_tag = HMAC-SHA256(session_key, "SE02_ACK" || host_nonce || dev_nonce)[0..15]`, and resets monotonic sequence counters `rx_seq = 1`, `tx_seq = 1`.
   - Production ASIC builds (`PRODUCTION_MODE = 1`) take `otp_pair_key` and `otp_dev_root_key` from foundry eFuse/OTP ports; FPGA dev builds (`PRODUCTION_MODE = 0`) report `production_mode = 0` in `CMD_INFO`.
2. **Encrypt-then-MAC AEAD (`CMD_ENC_WRAP`, opcode `0x10`, `len = 53`):**
   - Request frame: `{seq_u32 (4B), inner_opcode (1B), ciphertext (32B), mac_tag (16B)}`.
   - Hardware checks `seq_u32 == rx_seq` (strict anti-replay), recomputes `HMAC-SHA256(session_key, "SE02_MAC" || 0x01 || seq_u32 || inner_opcode || ciphertext)[0..15]`, and **rejects tampered frames before decrypting** (`ST_BAD_MAC`) without advancing `rx_seq` or burning a PIN slot.
   - Decrypts `plaintext = ciphertext ^ HMAC-SHA256(session_key, "SE02_CTR" || 0x01 || seq_u32)`.
   - Response frame (`53B`) uses direction byte `0x02` and `tx_seq` under `"SE02_CTR"` and `"SE02_MAC"`.
   - Sessions automatically expire (`sess = 0`, `unlk = 0`) before 32-bit counter wraparound (`>= 0xFFFFFFFE`).

### 2. Dual-Rail Lockstep Vault + Even-Parity Codebook (`ironse02_vault_lockstep`)
- Runs **66 physically disjoint dual-rail lockstep flip-flops** (`state_m/~state_s`, `att_m/~att_s`, `cur_inner_op/~cur_op_s`, `slot_idx/~slot_idx_s`, `target_slots/~target_slots_s`, `nvm_fail_m/~nvm_fail_s`, `prov`, `unlk`, `sess`, `prov_restore_mode`, `rel_auth_m/~rel_auth_s`), with physically separate shadow next-state cones for `unlk_s` and `rel_auth_s` so synthesis cannot SAT-sweep them into shared gates.
- All **26** valid 6-bit FSM states have **even parity** (minimum Hamming distance >= 2 between every state pair, zero distance-1 pairs), guarded by continuous dual-rail state-authorization traps (`auth_state_fault`, `prov_state_fault`), complementary dual-rail MAC comparators (`cmp_fault`), and 2-cycle fail-closed temporal MAC re-checks (`S_REL_CHK2`, `aead_verified_q`, `nvm_verified_q`, `sess_verified_q`).
- **Any 1-bit flip** in any dual-rail register — or any glitch/analog tamper trigger — asserts `fault_trip`, enters absorbing `S_TAMPER`, and **zeroizes all secret shares, all 10 LIFO slots, working buffers, PUF state, and queued SPI output in 1 clock cycle**.

### 3. Boolean Masking + Conditioned RO-TRNG + Random Cycle Jitter
- `master_secret` is derived via `HMAC(puf_key, trng_pool)`, stored as Boolean share pairs `master_a ^ master_b`, and continuously scrubbed on idle cycles.
- Boot gates secret capture (`vault_mask`, `puf_key`) on both `puf_raw_ready` AND healthy `trng_ready && trng_health_ok`.
- `CMD_RANDOM` returns HMAC-conditioned 256-bit entropy (`HMAC(puf_key, "SE02_RNG" || m128)`) — never exposing the raw internal `trng_pool`.
- `die_id` is derived under domain `"SE02_DID"` keyed by `puf_key` (in `PRODUCTION_MODE = 1` with 256-bit foundry OTP `otp_dev_root_key`, `CMD_INFO` leaks zero secret bits; in `PRODUCTION_MODE = 0` Rev-1 open-shuttle bring-up, `info_tail[31:16]` exposes raw 16-bit `puf_raw_bits` for silicon PUF characterization).
- `ironse02_ro_trng` uses 8 prime-length ring oscillators (3..23 stages), Von Neumann debiasing, primitive GF(2) LFSR polynomial `x^256 + x^10 + x^5 + x^2 + 1`, and NIST SP 800-90B RCT (`C=60`, false-alarm MTBF `> 14,000 years` at `1.25 MHz` continuous sampling) + overflow-free 7-bit APT (`12..52` over 2 consecutive 64-sample windows).
- `ironse02_sha256` injects TRNG-seeded random cycle jitter (`0..7` cycles/block).

### 4. All-Digital RO Glitch Canary + Tier-2 Analog Tamper Bus (`ironse02_glitch_canary`)
- Self-calibrates a **10-bit (`/1024`) async ripple prescaler** on a dedicated 25-stage ring oscillator over a fixed `WINDOW_CLKS` window (aliasing-free down to `< 1 MHz` across `3.0V–5.5V`); voltage brownouts, cryogenic/thermal tampering, or clock glitches push counts outside `[min_dyn, max_dyn]` and latch `canary_alarm`.
- Aggregates an 8-bit `tamper_analog[7:0]` bus (8-clock hardware debounced, for enclosure/foundry tamper sensors) plus live `fault_inject` input.

### 5. Selectable Hardware Transport: USB-UART or SPI Mode-0 Slave
- **FPGA build:** selects `ironse02_uart` (115200 8N1 over USB `/dev/ttyUSB1`) by default, or `ironse02_spi_slave` (hardware SPI Mode-0 on 3.3 V header pins 25–28) when compiled with `-DUSE_SPI_HOST`.
- **ASIC build (`ironse02_asic_top`):** instantiates `ironse02_spi_slave`.
- Both transports latch completed CRC-8 commands immutably under backpressure and cancel queued TX output on `wipe`.

### 6. Full 256-Bit PUF+PIN+Epoch-Authenticated NVM Seal & Restore
- `INNER_NVM_EXPORT` (`0x24`) + `INNER_NVM_EXPORT_META` (`0x26`): encrypts **all 256 bits** of `master_secret` with unique per-epoch, PIN-bound keystream `HMAC(puf_key, "SE02NVMS" || epoch || 0x00*7 || pin_bind)` (24 bytes) and authenticates the 46-byte record `("SE02NVMA" || 0x00000000 || epoch || attempts_left || (ct ^ {pin_bind[64b], 192'd0}))` under `K_PUF`, where `pin_bind = HMAC(pin_hash, "SE02NVMP")[0..7]`.
- `INNER_WIPE` (`0x23`, requires unlocked vault) advances `nvm_min_epoch` past `nvm_epoch`, blocking replay of pre-wipe blobs (`ST_REPLAY`).
- `INNER_NVM_IMPORT` (`0x25`) -> `INNER_NVM_IMPORT_PIN` (`0x28`) -> `INNER_NVM_IMPORT_COMMIT` (`0x27`): enforces `blob_epoch >= nvm_min_epoch`, verifies the PUF+PIN+epoch+attempts MAC with a **dual-rail 3-failure lockout (`S_LOCKED`)**, decrypts all 256 bits of `master_secret`, rebuilds `blob_att` LIFO slots, and **always restores LOCKED (`prov=1, unlk=0`)**, requiring `INNER_RELEASE` before any derivation.

---

## Command Table

| Opcode | Name | Session Required | Description |
|---|---|---|---|
| `0x01` | `CMD_INFO` | No | Returns `IRONSE02` magic, domain-separated 64-bit `die_id`, status flags, `attempts_left`, `nvm_epoch`, `hw_rev=3`, `production_mode` |
| `0x02` | `CMD_RANDOM` | No | Returns 32 bytes of HMAC-conditioned 8-RO TRNG entropy |
| `0x03` | `CMD_SESSION_INIT` | No (Host Auth) | Mutual-auth PQ session (`host_nonce[16] \|\| host_auth[16]` -> `dev_nonce[16] \|\| auth_tag[16]`); clears prior PIN unlock |
| `0x10` | `CMD_ENC_WRAP` | **Yes** | 53-byte Encrypt-then-MAC AEAD envelope carrying inner vault opcodes (`0x20..0x28`) |
| `0x20` | `INNER_PROVISION` | **Encrypted** | Arms 10 masked LIFO slots with KDF-derived `master_secret` (refused if already provisioned) |
| `0x21` | `INNER_RELEASE` | **Encrypted** | Spend-before-check PIN verification; refills 10/10 on match, burns 1 slot on miss, wipes all state on 10th |
| `0x22` | `INNER_HMAC_DERIVE` | **Encrypted** | Hardware `HMAC-SHA256(master_secret, label)` (unlocked + active session only) |
| `0x23` | `INNER_WIPE` | **Encrypted** | Zeroizes all secrets, slots, buffers & bumps `nvm_min_epoch` (unlocked only if provisioned) |
| `0x24` | `INNER_NVM_EXPORT` | **Encrypted** | Seals full 256-bit `master_secret` and returns 32B ciphertext |
| `0x26` | `INNER_NVM_EXPORT_META` | **Encrypted** | Returns `{nvm_tag[16B], nvm_epoch[1B], attempts_left[1B]}` |
| `0x25` | `INNER_NVM_IMPORT` | **Encrypted** | Stages 32B NVM ciphertext (unprovisioned vault only) |
| `0x28` | `INNER_NVM_IMPORT_PIN` | **Encrypted** | Stages candidate PIN hash & computes `pin_bind` |
| `0x27` | `INNER_NVM_IMPORT_COMMIT` | **Encrypted** | Verifies epoch + PUF+PIN MAC, restores full 256-bit `master_secret` & slots in **LOCKED** state |
