# IronSE-01 — Open-Silicon MAC-and-Destroy Secure Element

`IronSE-01` is a zero-CPU, open-RTL hardware secure element written in pure synthesizable Verilog for Ironbond. It runs live on a **Sipeed Tang Nano 20K** (`GW2AR-LV18QN88C8/I7`) using a 100% open-source FPGA toolchain (`yosys` + `nextpnr-himbaechel` + `gowin_pack` + `openFPGALoader`) and is formally verified by **SymbiYosys + Z3** via unbounded *k*-induction.

> **Security boundary note:** On a volatile SRAM FPGA (like Tang Nano 20K), `IronSE-01` is a transparent, inspectable **co-SE prototype** and hardware-wallet silicon testbed — not a replacement for hardened physical-tamper silicon (active mesh, optical/laser sensors, potted die). In Ironbond's multi-vendor defense-in-depth architecture, it can act as an auditable 4th element alongside `TROPIC01` + `OPTIGA Trust M` + `ATECC608B`, or serve as the RTL baseline for an open-silicon ASIC tape-out (Sky130 / Tiny Tapeout).

## Architecture (Zero-CPU Hardwired Logic)

No microcontroller, no firmware, no instruction pointer, and no ROP/buffer-overflow surface:

| Module | File | Function |
|---|---|---|
| **SHA-256** | [`rtl/ironse_sha256.v`](rtl/ironse_sha256.v) | Constant-time FIPS 180-4 hardware compression core (shared by HMAC, PUF, and Vault) |
| **HMAC-SHA256** | [`rtl/ironse_hmac.v`](rtl/ironse_hmac.v) | Constant-time RFC 2104 MAC / KDF core |
| **RO-TRNG** | [`rtl/ironse_ro_trng.v`](rtl/ironse_ro_trng.v) | 8 prime-length ring oscillators (3..23 stages) + 2-FF sync + Von Neumann debiaser + hardware NIST SP 800-90B Repetition Count Test (`health_ok`) |
| **Silicon PUF** | [`rtl/ironse_puf.v`](rtl/ironse_puf.v) | 16 differential ring-oscillator pairs capturing die-unique manufacturing skew, stretched via SHA-256 into a per-chip `die_id` & `puf_key` |
| **MAC-and-Destroy Vault** | [`rtl/ironse_vault.v`](rtl/ironse_vault.v) | 10 physical 128-bit slot registers (`spend-before-check`), Hamming-distant 6-bit FSM, dual-redundant counter (`attempts_left` + `~attempts_left`), 1-cycle tamper zeroization (`S_TAMPER`), embedded SymbiYosys formal assertions |
| **UART Bridge** | [`rtl/ironse_uart.v`](rtl/ironse_uart.v) | 115200 8N1 framed host interface (`0xA5 0x5A ... crc8` → `0x5A 0xA5 ... crc8`) |
| **Board Top** | [`rtl/ironse_top.v`](rtl/ironse_top.v) | Tang Nano 20K top-level (27 MHz, UART TX=69 / RX=70, S1=88 reset, S2=87 live fault-injection demo, 6 status LEDs) |

## Tang Nano 20K Utilization (Verified Live)

Synthesized & routed for `GW2AR-LV18QN88C8/I7` (`GW2A-18C`):

- **LUT4:** `10,944 / 20,736` (**52%**)
- **DFF:** `8,013 / 15,552` (**51%**)
- **ALU:** `702 / 15,552` (**4%**)

### On-Board LEDs & Buttons

| I/O | Pin | Meaning |
|---|---|---|
| **LED0** | 15 | Heartbeat (~1.6 Hz) |
| **LED1** | 16 | `trng_health_ok` (SP 800-90B RCT green) |
| **LED2** | 17 | `puf_ready` (Silicon PUF settled) |
| **LED3** | 18 | `provisioned` (Vault armed with 10/10 slots) |
| **LED4** | 19 | `unlocked` (Valid PIN verified) |
| **LED5** | 20 | `tamper_alarm` (Fast blink — 1-cycle hardware zeroization triggered!) |
| **Button S1** | 88 | Hardware reset |
| **Button S2** | 87 | **Live glitch / tamper demo** — injects a hardware fault into `ironse_vault`, zeroizing all secrets in 1 clock cycle (37 ns) and latching `S_TAMPER` |

## Verification

### 1. RTL Simulation (Icarus Verilog)

```sh
cd silicon/ironse
iverilog -g2012 -DSIMULATION -o build/tb_ironse \
  rtl/ironse_sha256.v rtl/ironse_hmac.v rtl/ironse_ro_trng.v \
  rtl/ironse_puf.v rtl/ironse_vault.v rtl/ironse_uart.v sim/tb_ironse.v
vvp build/tb_ironse
```

Verifies NIST FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, PUF boot, RO-TRNG, provisioning, wrong-PIN lockout, right-PIN recovery & refill, and live glitch zeroization (0 fails).

### 2. Formal RTL Proof (SymbiYosys + Z3)

```sh
cd silicon/ironse/formal
sby -f ironse_vault.sby
```

Unbounded *k*-induction (`DONE (PASS, rc=0)` in ~1 s) proving across **all reachable states**:
- `attempts_left` and its redundant complement `attempts_inv` never diverge outside `S_TAMPER`.
- `fault_inject` or illegal FSM encodings force 1-cycle transition into `S_TAMPER` with `master_secret == 0` and `unlocked == 0`.
- `S_TAMPER` is absorbing until hardware reset; `CMD_HMAC_DERIVE` can never execute while locked or unauthenticated.

### 3. Build, Flash & Live Hardware Demo (Tang Nano 20K)

```sh
cd silicon/ironse
mkdir -p build
yosys -q -p "read_verilog rtl/ironse_sha256.v rtl/ironse_hmac.v rtl/ironse_ro_trng.v \
  rtl/ironse_puf.v rtl/ironse_vault.v rtl/ironse_uart.v rtl/ironse_top.v; \
  synth_gowin -top ironse_top -family gw2a -json build/ironse.json"
nextpnr-himbaechel --ignore-loops --no-tmdriv --json build/ironse.json \
  --write build/ironse_pnr.json --device GW2AR-LV18QN88C8/I7 \
  --vopt family=GW2A-18C --vopt cst=boards/tangnano20k/tangnano20k.cst
gowin_pack -d GW2A-18C -o build/ironse_tangnano20k.fs build/ironse_pnr.json

openFPGALoader -b tangnano20k build/ironse_tangnano20k.fs
python3 tools/ironse_cli.py demo
```

Interactive CLI commands:

```sh
python3 tools/ironse_cli.py info       # Show die_id, PUF/TRNG health, attempts_left, tamper flag
python3 tools/ironse_cli.py random     # Pull 32 bytes from the live RO-TRNG
python3 tools/ironse_cli.py provision  # Arm 10 MAC-and-Destroy slots
python3 tools/ironse_cli.py release    # Test PIN release against hardware slots
python3 tools/ironse_cli.py derive     # Hardware HMAC-SHA256 key derivation
python3 tools/ironse_cli.py wipe       # Zeroize vault
```
