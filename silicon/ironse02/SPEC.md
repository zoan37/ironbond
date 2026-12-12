# IronSE-02 — Tier-2-Architected Open-Silicon Hardware Wallet Secure Element

`IronSE-02` evolves `IronSE-01` from a single-die prototype into a **Tier-2-architected, zero-CPU, formally proved secure element** designed exclusively for hardware wallets. Every digital defense runs live today on a **Sipeed Tang Nano 20K FPGA** and synthesizes to **SkyWater 130nm (`sky130_fd_sc_hd`)** standard cells, while exposing clean hardware hooks for foundry-specific analog tamper sensors and non-volatile memory.

## Why Dedicated Hardware-Wallet Silicon?

Commercial secure elements (`OPTIGA`, `ST33`, `EdgeLock`, `TROPIC01`) include a general-purpose CPU and firmware/OS so they can sell across IoT, SIM, and payment markets. A split-architecture hardware wallet only needs a tiny, timeless security primitive: **rate-limited PIN gating + TRNG + PUF + encrypted host channel**. `IronSE-02` implements only that primitive in pure hardwired Verilog gates:

- **Zero CPU / Zero Firmware:** No instruction pointer, no RAM stack, no code execution, no ROP surface.
- **Post-Quantum Symmetric Core:** All bus encryption, session KDF, and MAC-and-Destroy slot logic rely purely on **256-bit symmetric cryptography (SHA-256 / HMAC-SHA256 / SHA256-CTR)** — immune to Shor's algorithm from day 1.
- **Unbounded Formal Proof:** Core vault lockstep, zeroization, and session-gating invariants are mathematically proved over *all reachable states* using **SymbiYosys + Z3** *k*-induction.

---

## Six Architectural Upgrades Over `IronSE-01`

### 1. Post-Quantum Encrypted & Replay-Proof Host Session (`ironse02_aead`)
Every sensitive command (`PROVISION`, `RELEASE`, `HMAC_DERIVE`, `WIPE`, `NVM_EXPORT`, `NVM_IMPORT`) **must** travel over an authenticated, encrypted session — plaintext requests are refused fail-closed with `ST_NO_SESSION`:

1. **Handshake (`CMD_SESSION_INIT`):**
   - Host sends `host_nonce` (256-bit random).
   - `IronSE-02` draws `dev_nonce` (256-bit) from its live 8-RO TRNG.
   - Derives `session_key = HMAC-SHA256(pair_key, "IBSE02-SESS" || host_nonce || dev_nonce)`.
   - Returns `dev_nonce` + `auth_tag = HMAC-SHA256(session_key, "IBSE02-ACK" || host_nonce || dev_nonce)` and resets monotonic sequence counters `rx_seq = 1`, `tx_seq = 1`.
2. **Encrypt-then-MAC AEAD (`CMD_ENC_WRAP`):**
   - Frame carries `{seq_u32, inner_opcode, ciphertext[32B], mac_tag[32B]}`.
   - Hardware checks `seq_u32 == rx_seq` (strict anti-replay), recomputes `HMAC-SHA256(session_key, "IBSE02-C2D" || seq_u32 || inner_opcode || ciphertext)` in constant time, and **rejects tampered frames before decrypting** (`ST_BAD_MAC`).
   - Decrypts `plaintext = ciphertext ^ SHA256(session_key || "IBSE02-CTR" || seq_u32)`.
   - Response is symmetrically encrypted & MAC'd under `"IBSE02-D2C"` with `tx_seq`.

### 2. Dual-Rail Lockstep Vault (`ironse02_vault_lockstep`)
- Runs **two physically mirrored, bit-inverted state machines** (`state_m` and `state_s = ~state_m`, using Hamming-distant 6-bit state encodings) and **complementary attempt counters** (`att_m` and `att_s = ~att_m`).
- Every clock edge verifies `(state_m == ~state_s) && (att_m == ~att_s)` plus valid Hamming state membership.
- **Any 1-bit flip** in either copy — from a laser pulse, EM fault, or voltage glitch — immediately asserts `lockstep_fault`, transitions both rails into absorbing `S_TAMPER`, and **zeroizes all secret shares in 1 clock cycle (37 ns @ 27 MHz)**.

### 3. First-Order Boolean Masking + Random Cycle Jitter (DPA Resistance)
- Both `master_secret` and all **10 physical MAC-and-Destroy slot registers** are stored as **Boolean-masked share pairs** (`share_a`, `share_b` where `secret = share_a ^ share_b`), continuously refreshed with fresh mask entropy from the live RO-TRNG.
- `ironse02_sha256` injects **TRNG-controlled random idle cycles** (`0..7` cycles per block) to break power-trace horizontal alignment against side-channel oscilloscopes (ChipWhisperer).
- On tamper or 10th failed PIN, **both** `share_a` and `share_b` are simultaneously overwritten with `0` in a single clock cycle.

### 4. All-Digital RO Glitch Canary + Tier-2 Analog Tamper Bus (`ironse02_glitch_canary`)
- A dedicated free-running ring oscillator is counted against a fixed system-clock window (`WINDOW_CYCLES`).
- Under normal voltage and clock, the RO count stays strictly inside `[MIN_COUNT, MAX_COUNT]`. A **voltage brownout glitch** slows the RO below `MIN_COUNT`; a **clock-glitch overclock** cuts the window so counts fall outside bounds — tripping `canary_alarm` in pure digital CMOS!
- Aggregates an 8-bit `tamper_analog[7:0]` port (active top-metal mesh, optical/laser sensors, voltage/temp detectors for Tier-2 foundry integration) plus live fault-demo button `S2` on FPGA.

### 5. Dual Hardware Transport: SPI Mode-0 Slave + USB UART
- **`ironse02_spi_slave`:** Full-duplex hardware SPI Mode-0 slave (`SCK`, `MOSI`, `MISO`, `CS_N`) broken out to Tang Nano 20K 3.3 V header pins — ready for 5-wire direct hookup to Ironbond's STM32U585 `SPI2` bus.
- **`ironse02_uart`:** 115200 8N1 framed UART over USB (`/dev/ttyUSB1`) for instant live testing and demos.
- A deterministic arbiter grants bus access one command at a time without interrupting active crypto operations.

### 6. PUF-Wrapped Non-Volatile Persistence (`CMD_NVM_EXPORT` / `CMD_NVM_IMPORT`)
- Clean `nvm_if` boundary for Tier-2 on-chip ReRAM/Flash/OTP.
- On Tier-1 SRAM FPGAs, `CMD_NVM_EXPORT` emits a **Silicon-PUF-keyed AEAD blob** (`master_secret` + `attempts_left` + monotonic `epoch`), and `CMD_NVM_IMPORT` verifies the PUF MAC and restores the vault across power cycles while refusing blobs from any other silicon die!

---

## Command Table

| Opcode | Name | Session Required | Description |
|---|---|---|---|
| `0x01` | `CMD_INFO` | No | Returns `IRONSE02` magic, 64-bit PUF `die_id`, health/tamper/lockstep/session flags, `attempts_left` |
| `0x02` | `CMD_RANDOM` | No | Returns 32 bytes from live 8-RO TRNG (refused if SP 800-90B RCT fails or tampered) |
| `0x03` | `CMD_SESSION_INIT` | No | Establishes PQ-symmetric session (`host_nonce` → `dev_nonce` + `auth_tag`) |
| `0x10` | `CMD_ENC_WRAP` | **Yes** | Authenticated Encrypt-then-MAC envelope carrying any inner vault command (`0x20..0x25`) |
| `0x20` | `INNER_PROVISION` | **Encrypted** | Arms 10 Boolean-masked MAC-and-Destroy slots with PIN hash + TRNG secret |
| `0x21` | `INNER_RELEASE` | **Encrypted** | Spend-before-check PIN verification; refills 10/10 on match, burns 1 slot on miss (wipes on 10th) |
| `0x22` | `INNER_HMAC_DERIVE` | **Encrypted** | Constant-time hardware `HMAC-SHA256(master_secret, label)` (unlocked only) |
| `0x23` | `INNER_WIPE` | **Encrypted** | Cleanly zeroizes all secret shares & slots |
| `0x24` | `INNER_NVM_EXPORT` | **Encrypted** | Exports PUF-bound AEAD vault blob for power-cycle persistence |
| `0x25` | `INNER_NVM_IMPORT` | **Encrypted** | Verifies PUF MAC & restores vault blob onto the same silicon die |
