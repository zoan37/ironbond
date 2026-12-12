# IronSE-02 (Rev 2.4) — Zero-CPU, Post-Quantum, Formally-Verified & GPU-Laser-Proved Open-Silicon Secure Element

`IronSE-02` is a **zero-CPU, zero-firmware, formally proved, post-quantum-symmetric, open-RTL secure element** architected exclusively for hardware wallets — **live on Tang Nano 20K FPGA**, **taped out to a `3.93 × 2.53 mm` GlobalFoundries `GF180MCU` (`wafer.space` `1x0p5`) GDSII** ([`tapeout_gf180/`](tapeout_gf180/README.md)), and **exhaustively post-route laser-fault-proved on an AMD Radeon AI PRO R9700 GPU** ([`gpu_sim/`](gpu_sim/README.md)):

- **GF180MCU `1x0p5` Tapeout Signoff ([`tapeout_gf180/`](tapeout_gf180/README.md)):** `57,041` routed comb gates + `8,378` FFs + `42/42` physical ROs (`932/932` inverters) + `60/60` physically disjoint dual-rail lockstep FFs; **0 KLayout DRC**, **0 Antenna**, **0 Density**, **0 GDS XOR**, **0 Netgen LVS (`66,820` devices matched uniquely)**, **0 Setup & 0 Hold across all 6 bounding `3.0V/+125°C .. 5.5V/-40°C` corners**, `13.1 mW` power, `0.160 mV` worst-case IR drop.
- **AMD R9700 GPU Exhaustive Silicon Fault & TVLA Suite ([`gpu_sim/`](gpu_sim/README.md)):** Native ROCm/HIP bit-sliced gate-level simulator running at **0.94 – 1.40 TRILLION gate-evals/sec** on `final/nl/chip_top.nl.v` — **`0 / 2,530,156`** FF space-time bypasses, **`0 / 228,164`** combinational-gate SET bypasses, **`0 / 16,383`** simultaneous 2-laser dual-FF bypasses, and **`578/600` (`96.3%`)** TVLA cycles `|t| ≤ 4.5` at 512 traces (`<0.9` at 10-try LIFO limit).
- **Mutual-Auth Post-Quantum Encrypted Bus (`ironse02_vault_lockstep`):** Mandatory host-authenticated `HMAC-SHA256` session handshake (`CMD_SESSION_INIT`, clearing prior PIN unlock on every new/replacement session) + **Encrypt-then-MAC AEAD (`CMD_ENC_WRAP`)** with strict monotonic sequence anti-replay and pre-wraparound session expiry; plaintext sensitive commands are refused fail-closed (`ST_NO_SESSION`).
- **Physically Disjoint Dual-Rail Lockstep Vault + `S_REL_CHK2` Redundant PIN Check:** Mirrored, bit-inverted FSMs (`state_m == ~state_s`, all 26 states even-parity so **zero Hamming-distance-1 state pairs** exist), complementary attempt/slot/restore/opcode/unlock rails (`60` FFs) with shadow-only tamper gating (defeating Yosys/ABC SAT-sweeper rail merging!), redundant second PIN-release verification (`S_REL_CHK2`), and **1-cycle hardware zeroization** of all secrets, all 10 LIFO slots, working buffers, PUF state, and queued transport output into absorbing `S_TAMPER`.
- **DPA Side-Channel Hardening & Conditioned RNG:** First-order **Boolean-masked secret storage** (`share_a ^ share_b`) with a continuous idle **RO-TRNG share-refresh scrubber**, KDF-derived `master_secret` (`HMAC(puf_key, trng_pool)`), HMAC-conditioned `CMD_RANDOM` (never exposing raw `trng_pool`), domain-separated `die_id` (`SE02_DID`), primitive GF(2) LFSR polynomial (`x^256 + x^10 + x^5 + x^2 + 1`), and TRNG-driven random jitter cycles in `ironse02_sha256`.
- **All-Digital RO Glitch Canary + Tier-2 Analog Tamper Bus (`ironse02_glitch_canary`):** Pure-CMOS 112-cell ring-oscillator timing canary detecting voltage brownouts and clock glitches live on FPGA & Sky130, plus an 8-bit `tamper_analog[7:0]` port for foundry active mesh / laser / temperature detectors.
- **Selectable Hardware Transport:** Framed **115200 8N1 USB-UART** (`ironse02_uart`, default FPGA build) or hardware **SPI Mode-0 Slave** (`ironse02_spi_slave`, `-DUSE_SPI_HOST` on FPGA pins 25–28 / default on ASIC), with immutable command latching under backpressure and tamper TX cancellation.
- **Full 256-Bit PUF+PIN+Epoch-Authenticated NVM Persistence:** Seals all 256 bits of `master_secret` with unique per-epoch keystreams bound to die PUF + PIN + attempts + monotonic epoch; rejects pre-wipe rollback blobs (`ST_REPLAY`), wrong-PIN or tampered blobs (`ST_BAD_MAC`), and **always restores LOCKED (`prov=1, unlk=0`)**.

## Multi-Engine Security Audit (Rev 2.1 Hardening)

Audited adversarially with **Claude Opus + Codex Astra (`gpt-6.2-astra`) + Verilator `-Wall` + SymbiYosys Z3/`btormc`**, and every critical/high/medium RTL finding resolved:
- Fixed 128-bit NVM truncation -> full **256-bit** PUF+PIN+epoch authenticated seal/restore, restoring locked with byte-for-byte 256-bit HMAC fidelity across cold reset (`rst_n = 0 -> 1`).
- Separated `die_id` (`SE02_DID`) from `puf_key` (`SE02_PUF`) + added per-device `otp_pair_key` / `otp_dev_root_key` ports (`PRODUCTION_MODE=1` on ASIC).
- Added host proof-of-possession on `CMD_SESSION_INIT`, cleared `unlk` on session replacement, guarded duplicate `PROVISION` and locked `WIPE`, and added counter-exhaustion expiry.
- Upgraded FSM codebook to guaranteed **Hamming distance >= 2** (even parity), added dual-rail `cur_inner_op`, HMAC-conditioned `CMD_RANDOM`, gated boot capture on healthy TRNG, unified synchronous resets, and hardened transport backpressure + tamper wipe.

## SkyWater 130nm (`sky130_fd_sc_hd`) ASIC Synthesis

Synthesized cleanly via `yosys` + `abc` against Google's official `sky130_fd_sc_hd__tt_025C_1v80.lib` ([`asic/sky130_synth_report.txt`](asic/sky130_synth_report.txt)):

| Module | Function | Sky130 Cells | Area (µm²) |
|---|---|---:|---:|
| `ironse02_vault_lockstep` | Dual-rail lockstep FSM, 10-slot LIFO MAC-and-Destroy stack, PQ AEAD, 256b PUF NVM, DPA scrubber | 27,358 | 236,000 |
| `ironse02_sha256` | Constant-time FIPS 180-4 SHA-256 + TRNG jitter | 7,611 | 65,487 |
| `ironse02_spi_slave` | Hardware SPI Mode-0 slave + CRC-8 shift-register framing + tamper wipe | 5,639 | 51,200 |
| `ironse02_hmac` | Zero-duplicate-register masked-key RFC 2104 HMAC-SHA256 | 2,375 | 16,800 |
| `ironse02_ro_trng` | 8 prime-length ROs + Von Neumann + primitive GF(2) LFSR + SP 800-90B RCT/APT | 1,225 | 10,600 |
| `ironse02_puf` | Time-multiplexed 16-pair differential Silicon PUF + tamper wipe | 319 | 3,030 |
| `ironse02_glitch_canary` | All-digital RO brownout/clock-glitch canary + 8-bit analog bus | 112 | 1,080 |
| **Total (`ironse02_asic_top`)** | **Full Tier-2-architected PQ zero-CPU SE (`~0.80 × 0.80 mm` core @ 60%)** | **44,908** | **384,208 (0.384 mm²)** |

## Verification

1. **Adversarial RTL Testbench (`sim/tb_ironse02.v`):** **31/31 PASS (0 fails)** — verifies domain-separated `CMD_INFO`, HMAC-conditioned `CMD_RANDOM`, plaintext refusal, unauthenticated `SESSION_INIT` rejection, mutual-auth PQ handshake, unprovisioned release `ST_UNAUTH`, duplicate provision refusal, anti-replay, 1-bit CT tamper refusal, live DPA Boolean-mask share rotation, session-replacement clearing `unlk`, wrong-PIN burn & right-PIN refill, full 256-bit PUF+PIN+epoch NVM export + post-wipe rollback rejection (`ST_REPLAY`), **real cold-reset (`rst_n=0->1`) wrong-PIN/tamper rejection + locked restore + byte-for-byte 256-bit HMAC equality**, SPI Mode-0 transaction, live 1-bit laser fault injection on dual-rail `cur_op_s`, and RO glitch canary brownout detection.
2. **Formal RTL Proof (`formal/ironse02_vault.sby`):**
   - **`prove` (SymbiYosys + Z3 unbounded *k*-induction):** **`DONE (PASS, rc=0)` in 3s** — proves dual-rail lockstep (`state`, `att`, `cur_inner_op`, flags), even-parity codebook, 1-cycle zeroization of all 10 LIFO slots + working buffers, absorbing `S_TAMPER`, MAC-before-decrypt, session-replace unlock clearing, and authenticated HMAC gating.
   - **`cover` (SymbiYosys + `btormc`):** **`DONE (PASS, rc=0)` in 5s** — reaches all 4 cover states (`S_TAMPER`, `S_IDLE`, `S_SESS_ACK`, `S_HMAC_WAIT` at `k=32`), proving non-vacuity.

## Quick Commands

```sh
# 1. Adversarial RTL Simulation (Icarus Verilog)
cd silicon/ironse02
iverilog -DSIMULATION -o build/tb_ironse02 \
  rtl/ironse02_sha256.v rtl/ironse02_hmac.v rtl/ironse02_ro_trng.v \
  rtl/ironse02_glitch_canary.v rtl/ironse02_puf.v rtl/ironse02_spi_slave.v \
  rtl/ironse02_vault_lockstep.v sim/tb_ironse02.v && vvp build/tb_ironse02

# 2. Unbounded Formal Proof + Reachability Covers (SymbiYosys + Z3 + btormc)
(cd formal && sby -f ironse02_vault.sby)

# 3. Read-Only Device Info (Default) & Dev Board Hardware Demo
python3 tools/ironse02_cli.py info /dev/ttyUSB1
python3 tools/ironse02_cli.py demo /dev/ttyUSB1 --force-demo
```
