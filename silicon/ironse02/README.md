# IronSE-02 — Tier-2-Architected Open-Silicon Hardware Wallet Secure Element

`IronSE-02` is a **zero-CPU, formally proved, post-quantum-symmetric, open-RTL secure element** architected exclusively for hardware wallets. Unlike general-purpose commercial SEs (`OPTIGA`, `ST33`, `EdgeLock`, `TROPIC01`) that embed a programmable CPU + firmware/OS for IoT and smartcard markets, `IronSE-02` implements **only** the minimal hardware-wallet security primitive in hardwired Verilog gates:

- **Post-Quantum Symmetric Encrypted Bus (`ironse02_vault_lockstep`):** Mandatory `HMAC-SHA256` session handshake (`CMD_SESSION_INIT`) + **Encrypt-then-MAC AEAD (`CMD_ENC_WRAP`)** with strict monotonic sequence anti-replay; plaintext sensitive commands are hard-refused (`ST_NO_SESSION`).
- **Dual-Rail Lockstep Vault:** Mirrored, bit-inverted Hamming-distant FSMs (`state_m == ~state_s`), complementary attempt counters (`att_m == ~att_s`), and dual-rail security flags checked every clock edge — any 1-bit flip triggers **1-cycle (37 ns) hardware zeroization** into absorbing `S_TAMPER`.
- **DPA Side-Channel Hardening:** First-order **Boolean-masked secret storage** (`share_a ^ share_b`) for `master_secret`, `session_key`, `puf_key`, and all **10 physical MAC-and-Destroy slots**, with a continuous idle **RO-TRNG share-refresh scrubber** plus TRNG-driven random jitter cycles in `ironse02_sha256`.
- **All-Digital RO Glitch Canary + Tier-2 Analog Tamper Bus (`ironse02_glitch_canary`):** Pure-CMOS ring-oscillator timing canary detecting voltage brownouts and clock glitches live on FPGA & Sky130, plus an 8-bit `tamper_analog[7:0]` port for foundry active mesh / laser / temperature detectors.
- **Dual Transport:** Hardware **SPI Mode-0 Slave** (`ironse02_spi_slave`, pins 25–28 for direct 5-wire hookup to Ironbond's STM32U585 `SPI2`) + framed **115200 8N1 USB-UART** (`ironse02_uart`).
- **Silicon-PUF-Wrapped NVM Persistence:** `INNER_NVM_EXPORT` / `INNER_NVM_IMPORT` seal and restore vault state bound to this chip's unextractable Silicon PUF (rejecting tampered or cross-die blobs with `ST_BAD_MAC`).

## SkyWater 130nm (`sky130_fd_sc_hd`) ASIC Synthesis

Synthesized cleanly via `yosys` + `abc` against Google's official `sky130_fd_sc_hd__tt_025C_1v80.lib` ([`asic/sky130_synth_report.txt`](asic/sky130_synth_report.txt)):

| Module | Function | Sky130 Cells | Area (µm²) |
|---|---|---:|---:|
| `ironse02_vault_lockstep` | Dual-rail lockstep FSM, 10-slot LIFO MAC-and-Destroy stack, PQ AEAD, PUF NVM, DPA scrubber | 22,742 | 243,000 |
| `ironse02_sha256` | Constant-time FIPS 180-4 SHA-256 + TRNG jitter | 7,706 | 65,000 |
| `ironse02_spi_slave` | Hardware SPI Mode-0 slave + CRC-8 shift-register framing | 5,634 | 52,200 |
| `ironse02_hmac` | Zero-duplicate-register masked-key RFC 2104 HMAC-SHA256 | 2,193 | 16,100 |
| `ironse02_ro_trng` | 8 prime-length ROs + Von Neumann + NIST SP 800-90B RCT (`C=41`) & APT | 1,226 | 10,500 |
| `ironse02_puf` | Time-multiplexed 16-pair differential Silicon PUF | 316 | 3,030 |
| `ironse02_glitch_canary` | All-digital RO brownout/clock-glitch canary + 8-bit analog bus | 104 | 1,180 |
| **Total (`ironse02_asic_top`)** | **Full Tier-2-architected PQ zero-CPU SE (`~0.81 × 0.81 mm` core @ 60%)** | **40,190** | **391,109 (0.391 mm²)** |

## Live Hardware Verification (Tang Nano 20K `GW2AR-LV18QN88C8/I7`)

Synthesized & routed cleanly with `yosys` (`-abc9 -nowidelut`) + `nextpnr-himbaechel` (`--router router2`) + `gowin_pack`:
- **Utilization:** `LUT4: 16,413 / 20,736 (79%)` · `DFF: 8,092 / 15,552 (52%)` · `ALU: 826 / 15,552 (5%)`
- **Live 11-step hardware demo (`tools/ironse02_cli.py demo`):** Verified live on silicon — `IRONSE02` rev 2, unique PUF `die_id`, SP 800-90B `trng_ok=True`, plaintext hard refusal (`NO_SESSION`), PQ symmetric mutual-auth session handshake (`auth_tag=OK`), encrypted 10-slot provision, anti-replay (`REPLAY`), wrong-PIN burn (`9/10`), right-PIN recovery & refill (`10/10`), encrypted HW-HMAC derivation, and PUF NVM export / tamper refusal (`BAD_MAC`) / same-die restore (`OK`).

## Verification

1. **Adversarial RTL Testbench (`sim/tb_ironse02.v`):** **21/21 PASS (0 fails)** — verifies PQ session handshake, plaintext hard-refusal, replay refusal, 1-bit ciphertext tamper refusal, live DPA Boolean-mask share rotation, wrong-PIN burn & right-PIN refill, PUF NVM export/wipe/tamper-reject/restore, hardware SPI Mode-0 transaction, live 1-bit lockstep fault injection (1-cycle zeroize), and all-digital RO glitch canary brownout detection.
2. **Formal RTL Proof (`formal/ironse02_vault.sby`):** **SymbiYosys + Z3 unbounded *k*-induction — `DONE (PASS, rc=0)` in 3s**, mathematically proving lockstep parity, 1-cycle zeroization of all masked shares, absorbing `S_TAMPER`, and zero unauthenticated HMAC derivation across all reachable states.

## Quick Commands

```sh
# 1. Adversarial RTL Simulation (Icarus Verilog)
cd silicon/ironse02
iverilog -g2012 -DSIMULATION -o build/tb_ironse02 \
  rtl/ironse02_sha256.v rtl/ironse02_hmac.v rtl/ironse02_ro_trng.v \
  rtl/ironse02_glitch_canary.v rtl/ironse02_puf.v rtl/ironse02_spi_slave.v \
  rtl/ironse02_vault_lockstep.v sim/tb_ironse02.v && vvp build/tb_ironse02

# 2. Unbounded Formal Proof (SymbiYosys + Z3)
(cd formal && sby -f ironse02_vault.sby)

# 3. Live 11-Step Encrypted PQ-AEAD Hardware Demo on Tang Nano 20K
python3 tools/ironse02_cli.py demo /dev/ttyUSB1
```
