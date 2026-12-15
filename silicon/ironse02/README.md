# IronSE-02 (Rev 2.7 Golden) — Zero-CPU, Post-Quantum, Formally-Verified & 23-Tool GPU-EDA-Proved Open-Silicon Secure Element

`IronSE-02` is a **zero-CPU, zero-firmware, formally proved, post-quantum-symmetric, open-RTL secure element** architected exclusively for hardware wallets — **live on Tang Nano 20K FPGA**, **taped out to a `3.93 × 2.53 mm` GlobalFoundries `GF180MCU` (`wafer.space` `1x0p5`) GDSII** ([`tapeout_gf180/`](tapeout_gf180/README.md)), **exhaustively verified by our native AMD ROCm/HIP & NVIDIA CUDA GPU-EDA suite ([`IronGPU-EDA`](https://github.com/zoan37/irongpu-eda))** ([`gpu_sim/`](gpu_sim/README.md)), and backed by a transparent **Gen 1 (Open Shuttle) vs. Gen 2 (Commercial Foundry)** roadmap ([`GEN2_ROADMAP.md`](GEN2_ROADMAP.md)):

- **GF180MCU `1x0p5` Tapeout Signoff ([`tapeout_gf180/`](tapeout_gf180/README.md)):** `134 MB` GDSII (SHA-256 `b97fb5ce436d3857d6e10dfda9eaeff18c722002be9831d4df44a0dda7e27359`), `59,591` routed comb gates + `8,386` sync FFs + `48` async ripple FFs + `42/42` physical ROs (`932/932` inverters, ~`1.33M` MOSFETs) + **`66/66` physically disjoint dual-rail lockstep FFs (`unlk_m ↔ unlk_s = 423.5 µm`)**; **0 KLayout DRC**, **0 Antenna**, **0 Density**, **0 GDS XOR**, **0 Netgen LVS (`69,353` devices matched uniquely)**, **0 Setup & 0 Hold across all 6 bounding `3.0V/+125°C .. 5.5V/-40°C` corners with real ±5% OCV derating at our `10.00 MHz` board oscillator**, `36.48 mW` power (`+0.774 °C` peak self-heating), `0.153 mV` worst-case IR drop.
- **23-Tool AMD R9700 & NVIDIA GB10 GPU-EDA Suite ([`gpu_sim/`](gpu_sim/README.md)):** Native ROCm/HIP bit-sliced gate-level simulator running at **`1.07 – 1.50 TRILLION` gate-evals/sec** on final routed `rev27_golden_1x0p5`: **`0 / 2,574,502`** FF space-time bypasses, **`0 / 238,364`** 3,500-cycle comb-gate SET bypasses, **`45,760 / 45,760` (`100.00%`)** simultaneous 3-beam laser triples caught (`0` bypasses), **`0 / 357,546`** AuthAudit bypasses, **`0 / 50,316`** physical `2..250 µm` multi-FF laser-spot bypasses, **`0 / 16,384`** 268M-cycle chaos-fuzz bypasses, **640-probe Micro-EM 10-try LIFO Peak `|t| = 2.17`** (`0/640 > 4.5`), **`0 / 8`** red-team CPA bytes recovered, **`2.06 ms`** 16-round WL LVS (`0` diff), **`89.6%`** 1 µm FIB lockstep occlusion (`0.2%` M5), **`0`** silent bypasses across **21M cosmic-ray chip-years**, and **`100.0000%`** 100-year BTI/HCI transistor survival (`>1.8M yr` EM MTTF)!
- **Mutual-Auth Post-Quantum Encrypted Bus (`ironse02_vault_lockstep`):** Mandatory host-authenticated `HMAC-SHA256` session handshake (`CMD_SESSION_INIT`, clearing prior PIN unlock & mid-NVM-import state on every new/replacement session) + **Encrypt-then-MAC AEAD (`CMD_ENC_WRAP`)** with strict monotonic sequence anti-replay and pre-wraparound session expiry; plaintext sensitive commands are refused fail-closed (`ST_NO_SESSION`).
- **Physically Disjoint Dual-Rail Lockstep Vault + `rel_auth_m/s` & `S_REL_CHK2`:** Mirrored, bit-inverted FSMs (`state_m == ~state_s`, all states even-parity so **zero Hamming-distance-1 state pairs** exist), `66` complementary security FFs (including physically disjoint PIN-release authorization token `rel_auth_m/s` and continuous `prov_state_fault(_s)` traps), shadow-only tamper gating (defeating Yosys/ABC SAT-sweeper rail merging!), and **1-cycle hardware zeroization** (including same-cycle `hmac_wipe_in`) into absorbing `S_TAMPER`.
- **DPA Side-Channel Hardening & SP 800-90B TRNG (`RCT C=60`, MTBF `>14,000 yr`):** First-order **Boolean-masked secret storage** (`share_a ^ share_b`) with a continuous idle **RO-TRNG share-refresh scrubber**, KDF-derived `master_secret` (`HMAC(puf_key, trng_pool)`), HMAC-conditioned `CMD_RANDOM` (never exposing raw `trng_pool`), domain-separated `die_id` (`SE02_DID`), primitive GF(2) LFSR polynomial (`x^256 + x^10 + x^5 + x^2 + 1`), and TRNG-driven random jitter cycles in `ironse02_sha256`.
- **All-Digital RO Glitch Canary + Tier-2 Analog Tamper Bus (`ironse02_glitch_canary`):** Pure-CMOS ring-oscillator timing canary detecting voltage brownouts and clock glitches live on FPGA & GF180MCU, plus an 8-bit `tamper_analog[7:0]` port for Gen-2 foundry active mesh / laser / temperature detectors.
- **Selectable Hardware Transport:** Framed **115200 8N1 USB-UART** (`ironse02_uart`, default FPGA build) or hardware **SPI Mode-0 Slave** (`ironse02_spi_slave`, default on ASIC), with immutable command latching under backpressure, true High-Z `MISO` when `cs_n=1` or in reset, and tamper TX cancellation.
- **Full 256-Bit PUF+PIN+Epoch-Authenticated NVM Persistence:** Seals all 256 bits of `master_secret` with unique per-epoch keystreams bound to die PUF + PIN + attempts + monotonic epoch; rejects pre-wipe rollback blobs (`ST_REPLAY`), wrong-PIN or tampered blobs (`ST_BAD_MAC`, with 3-strike NVM lockout), and **always restores LOCKED (`prov=1, unlk=0`)**.

## Multi-Engine Adversarial Audits (Rev 2.1 → Rev 2.7 Golden)

Audited across multiple independent rounds with **Antigravity + Claude Code + Codex (`gpt-6.2-astra` / `gpt-6.3-astra`) + Verilator + SymbiYosys Z3/`btormc` + `IronGPU-EDA`**:
- **Rev 2.4:** Broke Yosys/ABC SAT-sweeping dual-rail tautology caught by `IronGPU-Sim` in `575 ms` (`16 → 0` immediate comb-gate bypasses).
- **Rev 2.6:** Eliminated 2 delayed-unlock `S_RESP_PREP → S_PROV_FILL` comb-gate bypasses caught by `IronGPU-Sim`'s 3,500-cycle sweep via dual-rail `rel_auth_m/s` + `prov_state_fault(_s)` (`0 / 238,364`).
- **Rev 2.7 Golden:** Fixed real-world SP 800-90B `RCT C=41 → 60` (`>14,000 yr` MTBF), cleared mid-NVM-import staging registers on session replace/expire, wired same-cycle `hmac_wipe_in`, moved PUF `pair_sel_q` advance into `PH_CLEAR` (glitch-free), bumped `info_tail` rev byte to `0x27`, added floating-point ±5% OCV SDC delays, and documented dedicated `10–12 MHz` oscillator clocking (`PA8` is `BTN_APPROVE` on Ironbond v3).

## Verification

1. **Adversarial & Audit RTL Suites (`sim/tb_ironse02.v`, `tapeout_gf180/sim/tb_rev25_audit_fixes.v`, `tb_rev23_security.v`, `tb_spi_fuzz.v`):** **ALL PASS (`0 fails`)** — covers 31 core adversarial tests, `rev=0x27`, mid-NVM-import session-replace scrub, `S_PROV_FILL` jump trap, 3-fail NVM lockout, 60 SPI chaos iters + 10-miss LIFO lock, and `2,005/2,005` differential Kogge-Stone SHA-256/HMAC vectors vs Python `hashlib`.
2. **Formal RTL Proof (`formal/ironse02_vault.sby`):**
   - **`prove` (SymbiYosys + Z3 unbounded *k*-induction):** **`DONE (PASS, rc=0)` in `14 s`**.
   - **`cover` (SymbiYosys + `btormc`):** **`DONE (PASS, rc=0)` in `8 s`**.
3. **Honest Gen 1 vs. Gen 2 Scope:** See [`GEN2_ROADMAP.md`](GEN2_ROADMAP.md) and [`tapeout_gf180/README.md`](tapeout_gf180/README.md) for the exact open-shuttle Gen-1 boundaries (no on-die Flash, shared public `PAIR_KEY`, 16-bit characterization PUF) and how Gen 1 provides genuine defense-in-depth inside Ironbond's multi-SE split-key chain.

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
