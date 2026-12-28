# Ironbond

![Ironbond v1 breadboard prototype: STM32U585CIU6 + 2.0" ST7789V display + TROPIC01 + OPTIGA Trust M + ATECC608B + 4 tactile buttons](docs/ironbond-v1-breadboard.jpg)

An open-source **post-quantum hardware wallet** that never blind-signs. Built on an
**STM32U585** (USB-only, zero radios) + **triple secure elements** (`TROPIC01` +
`OPTIGA Trust M` + `ATECC608`), combining classical multi-chain custody with
**NIST FIPS 204 ML-DSA-65** and **NIST FIPS 205 SLH-DSA-SHA2-128s** signatures and
**hybrid post-quantum firmware verification**.

- **Post-quantum native ([`docs/post-quantum.md`](docs/post-quantum.md)):**
  - **ML-DSA-65 (FIPS 204)** via formally verified, hash-pinned `mldsa-native` v2.0.0
    (hedged TRNG signing, Valgrind constant-time checked, double post-sign self-verification).
  - **SLH-DSA-SHA2-128s (FIPS 205)** pure SHA-256 hash-based backup (zero lattice assumptions).
  - Stateless keys derived deterministically from the same 24-word BIP39 seed (`ibpq1...` Bech32m).
  - Clear-signing for PQ messages, PQ smart-account / vault transfers, and on-device PQ firmware signing.
  - **Hybrid 2-of-3 bootloader verification (`IBFW` v2):** every firmware release requires
    **both** BIP340 Schnorr and ML-DSA-65 from 2 of 3 signers.
- **Clear signing across classical chains:** Bitcoin (SegWit + Taproot PSBTs), Ethereum / EVM
  (EIP-1559, permits, SIWE), Hyperliquid (`withdraw`, `usdSend`, `spotSend`, `approveAgent`),
  Solana, Dogecoin, and Monero (key images + CLSAG spends).
- **Danger screens and refusals:** unlimited approvals, NFT operator grants, and firmware
  signing get red warnings and hold-to-confirm. Unknown contracts, binary blobs, and EIP-7702 are refused.
- **Verifiable 4-chip + dice seed creation:** 99+ physical dice rolls mixed with all 4 independent hardware TRNGs (STM32U585 + TROPIC01 + OPTIGA Trust M + ATECC608B, each SP 800-90B health-tested), independently verifiable offline with `tools/verify_seed.py`, plus a mandatory backup check and optional deniable **25th-word BIP39 passphrase**.
- **Triple-SE PIN keystore (`IBKS`):** seed encrypted under ChaCha20-Poly1305 keyed by
  chained PIN proofs across TROPIC01 + OPTIGA Trust M + ATECC608 + STM32U585 SAES DHUK
  (already quantum-resistant symmetric crypto).
- **Custom open-silicon secure elements ([`silicon/ironse02/`](silicon/ironse02/README.md), [`silicon/ironse03/`](silicon/ironse03/SPEC.md), [`silicon/ironse04/`](silicon/ironse04/EXPERIMENTS.md)) & GPU-accelerated EDA ([`zoan37/irongpu-eda`](https://github.com/zoan37/irongpu-eda)):**
  - **`IronSE-02` / `IronSE-03` (`GF180MCU`):** Zero-CPU, zero-firmware post-quantum symmetric Verilog secure elements running on a physical **Tang Nano 20K FPGA**, formally verified with **SymbiYosys + Z3/Bitwuzla/PDR**, taped out to GlobalFoundries **GF180MCU** open-shuttle GDSII, and verified with our 42-engine native AMD ROCm/HIP, NVIDIA CUDA & Apple Metal GPU-EDA suite ([`IronGPU-EDA`](https://github.com/zoan37/irongpu-eda)).
  - **`IronSE-04` (`sky130B` 130 nm + `HfO_x` ReRAM + 12-Pillar Post-Quantum Stack, [`EXPERIMENTS.md`](silicon/ironse04/EXPERIMENTS.md)):**
    - **Foundry-Ready `sky130B` Caravel Tapeout (`IronSE-04 v4`):** `1.95 × 1.95 mm` `IronPerm-640-ED4` macro + `2.92 × 3.52 mm` Caravel wrapper — **Netgen LVS `Circuits match uniquely.` ✅, `0` Magic DRC ✅, `0` KLayout DRC ✅, `0` IronGPU-EDA GPU DRC ✅ (3-way parity!), `0` XOR ✅, 9/9 PVT STA `0` setup/hold violations** — powered by **`IronPerm-640 v2`** (`512`-bit PQ capacity, 7-AND Gold APN/AB S-box, `d=3` 3D-Cube & `d=4` 5-share Fano Plane `STS(7)×K_5` masking, `0 / 23,322` laser-escape `ED3/ED4`, `16/16` Lean 4 proofs, `5.52×` Zen 5 AVX-512 SIMD) + **256-cell 1T1R ReRAM Fail-Closed PIN Counter** (`0 / 4M` Monte Carlo breaches).
    - **Ready-to-Ship Production `IronSE-05` Full-Vault & Official ChipFoundry Caravel Shuttle Bundle ([`SHUTTLE_MANIFEST_SE05.md`](silicon/ironse04/caravel/SHUTTLE_MANIFEST_SE05.md), [`ironse05_caravel_die_shot.jpg`](silicon/ironse04/caravel/ironse05_caravel_die_shot.jpg)):** Zero-CPU `sky130B` production secure element (`2,450 × 2,450 µm` `ironse05_top` macro + `560 × 180 µm` Wishbone bridge + `984 × 121.6 µm` 59-FET 5V HV ReRAM periphery inside ChipFoundry's `2,920 × 3,520 µm` `user_project_wrapper`, **`0` wrapper stdcells**, **`48.21 MB` gzipped shuttle GDSII**) powered by 16-round zero-global-wire **`IronCA-640 v3`** (`4`-cycle row-pair MDS, `15.61 m` wire, `0/0/0` congestion) + `IronDOM-CycleNull` + 40-XOR Column-Parity + Lean-4-proved Hamming(7,4) Vault FSM + SymbiYosys `abc pdr` unbounded-proved 240-cell Caterpillar ReRAM + 16-cell Monotonic Wipe-Epoch + transistor-level `sky130_fd_sc_hd__and2_1` hard-cell masking clamps. **Strict zero-waiver foundry signoff:** `0` Antenna (`ironse05_top`), `0` Magic DRC, `0` KLayout DRC, **`0` `IronGPU-EDA` `67/67` GPU DRC (3-way exact parity!)**, `0` XOR, `0` Netgen LVS, `0` PDN, `0` 9-corner setup/hold violations; verified `23/23` adversarial E2E (including refill-replay kill & 4/4 live lasers) + post-route R9700 GPU proof (**`0 / 21,276` single-bit laser escapes `100.000%`**, **`0 / 28,368` `2–5 µm` NIR escapes**, and **`1.535 TRILLION`** gate-eval 2-seed Glitch-Extended TVLA passing 1st–3rd order `|t_1| ≤ 2.69, |t_2| ≤ 3.40, |t_3| ≤ 1.89`!). Plus our full pure-HIP GPU physical-design stack on real `ironse05_top` (`IronGPU-Place` `0.92 s` / `69.7×`, `IronGPU-Route` `0.35 s` / `>3,750×`, `IronGPU-DRT` `2.25 s` / `~530×`, `IronGPU-STA` 9-corner `11.43 ms` / `~10,500×`).
    - **Gold-Master `IronSE-05N v3` (`"IS5N"`) — Pin-for-Pin Encrypted-SPI Drop-In & 6-Macro ChipFoundry Caravel Shuttle ([`SHUTTLE_MANIFEST_SE05N.md`](silicon/ironse04/caravel/SHUTTLE_MANIFEST_SE05N.md), [`ironse05n_caravel_die_shot.png`](silicon/ironse04/caravel/ironse05n_caravel_die_shot.png)):** Upgrades `IronSE-05` with **`IronNoise-CA`** 256-bit PQ duplex-AEAD encrypted SPI (`0` plaintext bytes across `3,630` sniffed wire bytes), **`IronGlitchCanary`** (24-stage calibrated `sky130B` delay sensor), **`IronJitter`**, **`IronTRNG-Health`** (NIST SP 800-90B `RCT=64/Freeze=48/APT=256`, `MTBF > 370k yr`), recovery-word `reset_key` lock, and a real **561-FET parasitic-extracted (`ext2spice cthresh 0`) 5V-HV ReRAM subsystem** (`81`-FET on-chip `8 µA/1.5 µA` mirrors & clamp + `256`-FET row mux + `224`-FET zero-disturb col mux + `256`-cell 1T1R array, **3/3 PVT `ngspice` PASS, `0.000 nm` neighbor disturb**). Hardened through **3 rounds of external Codex (`gpt-6.3-astra`) + Claude Code audits**: `ironse05n_top` (`run_ironse05n_v3`, `686,860` cells, `12,545` FFs, `29.8 mW`) achieves **0 Magic DRC, 0 KLayout DRC, 0 XOR, 0 LVS, 0 Route DRC, 0 Antenna, 0 PDN, 0 9-corner Setup/Hold violations**; 6-macro Caravel `v2` (`0` wrapper stdcells) passes **0 DRC/XOR/LVS/PDN + TRUE 9-corner per-corner Liberty Setup/Hold WNS = `0.000 ns`**; AMD R9700 GPU whole-chip post-route proof (`701.20B` gate-evals on `run_ironse05n_v3`): **`0 / 21,348` single-bit laser escapes (`100.000%`), `0 / 28,464` `2–5 µm` NIR escapes, and `|t_1..3| ≤ 3.81` across ALL 64×3 EM probes & Glitch-TVLA!**
    - **`IronSE-07` Next-Gen Tier-2 Physical Defenses ([`silicon/ironse07/README.md`](silicon/ironse07/README.md)):** Continuous idle 4-share refresh (`50.0%` duty cycle blinding static backside LLSI), 4-corner spatial quad-canary (`NW/NE/SW/SE`), 3-PVT `ngspice`-verified `~10 µs` leaky-cap clock-stall watchdog (wipes all `1,024` share FFs with zero clock edges), and a real `30 × 30 µm` `sky130B` backside `nwell/psub` optical photodiode (**0 Magic DRC**, `10–16 ns` NIR trip + clockless sticky latch).
    - **14-Pillar Post-Quantum Software, Privacy & GPU-ZK Suite (`158` standalone silicon/PQ/ZK Lean 4 theorems + `100` firmware = `258` total with `0 sorry`, constant-time `-Werror` C99 + AMD R9700 GPU):** `IronSign-256` (`1.64 KB` PQ signatures + ReRAM Write-Before-Sign), `IronMulti-256` (`t-of-n` PQ treasury multisig), `IronSplit-256` (zero-ECC verifiable secret sharing, `19.04M` rec/s GPU), `IronXPub-256` (`96 B` watch-only PQ xpub, `1.45B` addrs/s GPU), `IronLink-512` (forward-secret duplex AEAD + SIV, `31.17 GB/s` GPU), `IronKEM-768` (ML-KEM-768 lattice KEM on `IronPerm-640`, `1.15M` handshakes/s GPU), `IronStealth-256` (zero-ECC PQ silent payments, `99.9985%` 16b view-tag skip), `IronZK-256` (KKW MPC-in-the-Head, `134.6 KB`, `> 132b` PQ soundness), `IronFold-256` (Zero-LogUp Goldilocks $\mathbb{F}_{p^2}$ Sumcheck + Radix-4 BaseFold PCS, `65,536` Gold APN S-boxes in `36.47 ms` GPU), **Self-Proving Cellular Automaton** `IronFoldCA-1024 v2` / **`IronMerkleFold-v2`** (`16R` cryptographically wired uniform Open-Flystel $x^{1/7}$ CA, `> 2^{63}` Round-1 degree both ways, **`41,304` full 16R wired PQ H/s GPU**, `237 KB` `K=14` / `65 B/hash` `K=16` proofs), **`IronPriv-256` ([`IRONPRIV_SPEC.md`](silicon/ironse04/research/IRONPRIV_SPEC.md))** (`1,024` full 2-in-2-out shielded PQ txs in `411.50 ms` = **`2,488.5` full private PQ tx/s**, `64.34 ms` CPU verify, `1,838 B/tx` < Monero, `5/5` live attacks caught!), and **`IronPriv-MASP`** (zero-ECC multi-asset shielded dark-pool swaps via 2-phase partial-fraction conservation, **`69,114` swaps/s GPU**, `3/3` attacks caught!). *(Novel symmetric/CA/ZK/privacy primitives in `silicon/ironse04/` are research prototypes requiring third-party cryptanalysis prior to production custody or funds.)*

**Security Model & Operational Rules:** [`SECURITY.md`](SECURITY.md) *(seed randomness, non-leakage guarantees, 25th word, SRAM/debugger & RDP 1 vs 2 rules)*  
**Live showcase & architecture write-up:** [`zoan.space/ironbond/`](https://zoan.space/ironbond/)  
**GPU-Accelerated EDA Suite:** [`github.com/zoan37/irongpu-eda`](https://github.com/zoan37/irongpu-eda) *(native ROCm/HIP, CUDA & Metal DRC, LVS, placement, ASIC/FPGA routing, 157× faster signoff precheck, and 7.07T gate-evals/s security fault simulation)*  
**Docs:** [`SECURITY.md`](SECURITY.md) · [`IronSE-04`](silicon/ironse04/EXPERIMENTS.md) · [`IronSE-03 SPEC`](silicon/ironse03/SPEC.md) · [`IronSE-02`](silicon/ironse02/README.md) · [`IronGPU-EDA`](https://github.com/zoan37/irongpu-eda) · [`docs/post-quantum.md`](docs/post-quantum.md) · [`docs/anti-exfil.md`](docs/anti-exfil.md) · [`docs/plan.md`](docs/plan.md) · [`docs/key-storage.md`](docs/key-storage.md) · [`docs/wiring.md`](docs/wiring.md) · [`docs/firmware-updates.md`](docs/firmware-updates.md) · [`docs/secure-elements.md`](docs/secure-elements.md)

## Hardware status (verified live on STM32U585 silicon — Dec 2026)

Every major hardware subsystem is live and verified on a physical **WeAct STM32U585CIU6** breadboard build (zero radios, zero heap, byte-identical reproducible ELF):

- **MCU, bootloader & lockdown:** STM32U585CIU6 @ **160 MHz** PLL1 + 2-stage hybrid PQ bootloader (`IBFW v2`, 2-of-3 BIP340 + ML-DSA-65, `48.6 KB` Flash) + persistent monotonic anti-rollback floor + Cortex-M33 `W^X` MPU + `MSPLIM` + reversible **`RDP Level 1` (`0xBB`)** + live **SAES DHUK** hardware binding.
- **TRNG & crypto self-test:** 4-vendor hardware TRNG seed mixing (STM32U585 NIST SP 800-90B + TROPIC01 + OPTIGA + ATECC608B) + power-on KAT passing live on silicon (BIP39 + BIP32 + secp256k1 + **ML-DSA-65** + **SLH-DSA-SHA2-128s**).
- **Display & UI:** 2.0" ST7789V 240×320 IPS TFT (`SPI1`) + 4 tactile buttons (`< > X OK` on `PA1/PA2/PA3/PA8`) + Bank 2 power-cut-safe `flashstore` (`0x081F0000`).
- **Native USB-C:** Minimal register-level `USB_OTG_FS` CDC-ACM driver (`PA11`/`PA12`, `HSI48` + `CRS` SOF auto-trim) working live with both `tools/ironbond.py` and Chrome Web Serial.
- **Triple-vendor Secure Elements verified live (under RDP Level 1 + SAES DHUK):**
  ```json
  {
    "status": "ok",
    "message": "ironbond 0.2-pq on stm32u585 (usb-cdc), no seed [TR01:ok(fw=3.1.0,cert,x25519,rng=ok) | OPTG:ok(uid=27B,e140_lcso=01,rng=ok) | 608B:ok(sn=01..ee,lock=00/00,rng=trng)]"
  }
  ```
  - **TROPIC01** (`SPI2`): RISC-V FW `3.1.0`, X.509 certificate store read, pinned X25519 + AES-GCM session, hardware Mac-and-Destroy, and hardware TRNG verified.
  - **OPTIGA Trust M** (`I2C1` `0x30`): Infineon IFX-I2C + zero-heap PAL, 27-byte UID, shielded-I2C pairing, P-256 ECDH-OPRF + Protected Update counter, and hardware TRNG verified.
  - **ATECC608B** (`I2C1` `0x60`): >60 µs wake pulse + CRC16 frame, config/data locked (`00/00`), CheckMac + monotonic counter, and live hardware TRNG verified.
- **Security verification:** Multiple rounds of independent multi-model adversarial security audits (Codex `gpt-6-astra`, Claude Opus 5.5, and Gemini 4 Neon), **16/16** host CTest suites + **29** CBMC formal proofs + **100** Lean 4 theorems (0 `sorry`) + **20/20** CBMC mutation tests + Unicorn Cortex-M33 glitch simulation (`0` bypasses) + 11.8M+ libFuzzer ASan/UBSan runs + byte-identical reproducible ARM builds (`tools/repro_build.sh`).
- **Clear signing:** Bitcoin (SegWit + Taproot PSBTs, anti-exfil), Dogecoin, Ethereum / EVM (EIP-1559, ERC-20, generic ERC-721 NFT transfers, EIP-2612 & Permit2, SIWE, **OpenSea Seaport 1.6**, and a hardened **safe generic scalar-only EIP-712** fallback under 3-second `RISK_DANGER` hold), **Hyperliquid** (`withdraw`, `usdSend`, `spotSend`, `approveAgent`, `cDeposit`, `cWithdraw`, `tokenDelegate`, `usdClassTransfer`, `approveBuilderFee`, `acceptTerms`, `sendAsset`), Solana (Ed25519/SPL), Monero (CLSAG), and Post-Quantum **ML-DSA-65** / **SLH-DSA-128s** vaults.
- **Authenticated device erase:** Unlocked-only `ERASE DEVICE` flow on the `SECURITY` screen (PIN re-auth with dual-latch glitch hardening + 3-second `RISK_DANGER` hold) erases flash seed, base policy books, SE secrets, and RAM while preserving SE pairing and SWD-safe binding.

> **Read [`SECURITY.md`](SECURITY.md) before putting real funds on a breadboard:** Always unplug the SWD/DAPLink debugger before generating a real seed or unlocking a funded unit (at reversible `RDP Level 1`, Flash is blocked over SWD, but an attached debugger can still inspect live `SRAM1` while unlocked). One-way fuses (`RDP Level 2`, TROPIC01 `SH0` burn, OPTIGA `LcsO = Operational`) are intentionally deferred until moving to a dedicated soldered PCB.

## Custom Open-Silicon Secure Element (`IronSE-02`)

Most commercial secure elements embed a programmable CPU + firmware/OS and use classical elliptic curves on the host bus. Alongside Ironbond's commercial triple-SE architecture, [`silicon/ironse02/`](silicon/ironse02/README.md) (evolving from [`silicon/ironse/`](silicon/ironse/)) implements **`IronSE-02` (Rev 2.1)** — a **zero-CPU, zero-firmware, 100% post-quantum symmetric** Verilog secure element built exclusively for hardware wallets:

- **Protocol & vault ([`SPEC.md`](silicon/ironse02/SPEC.md)):** Mutual-auth `HMAC-SHA256` session + Encrypt-then-MAC AEAD (`CMD_ENC_WRAP`, zero ECC on the wire), 10-slot LIFO MAC-and-Destroy PIN counter, full 256-bit PUF+PIN+epoch-authenticated external NVM persistence, and selectable UART / SPI Mode-0 hardware transports.
- **Physical & side-channel hardening:** Dual-rail lockstep FSM (`state_m == ~state_s`, even-parity codebook with zero Hamming-distance-1 state pairs) triggering **1-cycle (37 ns) hardware zeroization** into absorbing `S_TAMPER`, first-order Boolean-masked secret shares scrubbed by an 8-RO TRNG (SP 800-90B RCT/APT), 16-pair differential Silicon PUF, and an all-digital RO voltage/clock glitch canary + 8-bit analog tamper bus.
- **Verification & silicon synthesis:**
  - **Physical FPGA:** Built and tested live on a **Sipeed Tang Nano 20K** (`GW2AR-LV18QN88C8/I7`) with 100% open tooling (`yosys` + `nextpnr-himbaechel`).
  - **Formal RTL proofs ([`formal/ironse02_vault.sby`](silicon/ironse02/formal/ironse02_vault.sby)):** **SymbiYosys + Z3** unbounded *k*-induction (`prove` PASS) + **`btormc`** reachability covers (`cover` PASS), plus **31/31** adversarial RTL simulation tests ([`sim/tb_ironse02.v`](silicon/ironse02/sim/tb_ironse02.v)) and multi-engine security audit (Claude Opus + Codex Astra + Verilator `-Wall`).
  - **SkyWater 130nm ASIC ([`asic/sky130_synth_report.txt`](silicon/ironse02/asic/sky130_synth_report.txt)):** Synthesized to **44,908** `sky130_fd_sc_hd` standard cells (`0.384 mm²` cell area, `~0.80 × 0.80 mm` core @ 60% density).

## Quick try (simulator + PQ CLI)

```sh
cmake -S firmware/ports/host -B build/host && cmake --build build/host -j
IRONBOND_SIM_PORT=7777 build/host/sim-window &

# Inspect PQ addresses & clear-sign a PQ vault transfer
python3 tools/ironbond.py tcp:127.0.0.1:7777 pq-address --alg mldsa65 --show
python3 tools/ironbond.py tcp:127.0.0.1:7777 pq-address --alg slh128s
python3 tools/ironbond.py tcp:127.0.0.1:7777 pq-sign-vault --chain Ethereum \
    --vault 0x1111111111111111111111111111111111111111 \
    --to 0x7a16ff8270133f063aab6c9977183d9e72835428 --asset ETH --amount 1.25 --nonce 1
```

## Hardware bring-up checklist (STM32U585 + parts)

1. **Build the U585 firmware & check safety invariants:**
   ```sh
   cmake -S firmware/ports/stm32u585 -B build/u585 \
       -DCMAKE_TOOLCHAIN_FILE=$PWD/firmware/ports/stm32u585/toolchain-arm.cmake
   cmake --build build/u585 -j && tools/check_firmware.sh build/u585/ironbond-u585.elf
   tools/repro_build.sh
   ```
2. **Wire the breadboard** following [`docs/wiring.md`](docs/wiring.md):
   - WeAct STM32U585CIU6 + 2.0" ST7789V display (SPI1) + 4 tactile buttons (`<`, `>`, `X`, `OK`).
   - Connect the WeAct DAPLink-APM32 SWD probe (`SWDIO`, `SWCLK`, `GND`, `3V3`).
3. **Flash via OpenOCD / pyOCD** and confirm the **Ironbond** home screen boots with `KAT: PASS (PQ+ECC)` and `RNG` green.
4. **Attach secure elements one at a time** (use spare breakouts first — see [`docs/secure-elements.md`](docs/secure-elements.md) before locking any config!):
   - `OPTIGA Trust M` (I2C, `0x30`) → `OPTG` pill turns green on the home screen.
   - `ATECC608` (I2C, `0x60`) → `608B` pill turns green.
   - `TROPIC01` Click (SPI) → verify pairing session without burning irreversible I-config bits.

> **The ESP32-S3 build is for development only.** The S3 has radios on-die and a
> history of secure-boot fault-injection bypasses. Use throwaway seeds only, and
> never put real funds on anything until the full STM32U585 device is tested and reviewed.

## Layout

```
firmware/
  hw/              portable hardware interface (gpio, spi, i2c, display, transport, rng, time, zeroize)
  lcd/             ILI9341 / ST7789 SPI driver, written against hw/ only
  wallet/          wallet core: BIP39/32, entropy, EVM (RLP, EIP-1559, EIP-712), Hyperliquid, intents
  ui/              review/warning/refusal screens, signing flow, seed flow, host protocol (proto.c, host.c)
  third_party/     pinned, hash-checked outside code (libsecp256k1, trezor-crypto hashes, BIP data)
  tests/           host tests: official vectors, known addresses, entropy safeguards
  ports/esp32s3/   ESP-IDF project: hw/ implementation + menuconfig pin map
  ports/host/      simulator: same code in a window (SDL3) or headless screenshots
tools/
  vendor.py        fetch/verify third_party/ against pinned commits + MANIFEST.sha256
  ironbond.py      host CLI for the device protocol (TCP to the simulator, or serial)
  verify_seed.py   recompute a seed offline from the device words + dice
  gen_signing_vectors.py   EVM/HL vectors from eth-account + the Hyperliquid SDK
  sim_protocol_test.py     end-to-end protocol test against the simulator
  check_firmware.sh  device ELF: hardware RNG linked, no simulator code, no eFuse burning
  qemu_test.sh     boot the real firmware in QEMU and check self-test, pages, crashes, memory
  gen_wordlist.py, gen_vectors.py   BIP39 wordlist / test-vector generators
  gen_font.py      PSF console font -> C table (Terminus, OFL)
  ppm2png.py       simulator screenshots -> PNG
extension/         Chrome extension skeleton (EIP-1193/6963 provider, Web Serial device tab)
silicon/
  ironse02/        IronSE-02 Rev 2.1: zero-CPU, zero-firmware PQ secure element (RTL, Z3 proofs, Sky130 ASIC, FPGA)
  ironse/          IronSE-01 initial FPGA prototype
hardware/          KiCad PCBs (v2 carrier + v3.2 4-layer SMT monolith)
case/              OpenSCAD enclosures (v2 SLA resin + v3.2 pocket monolith)
docs/plan.md       the plan
docs/key-storage.md  PIN + three secure elements: unlock KDF, counters, flash format
docs/secure-elements.md  SE library vetting and the three chip drivers' PIN schemes
docs/ci.md         tools/ci.sh (every check) and CI on the Beelink: per push, nightly fuzzing
docs/walletconnect.md  using the device from Rabby (WalletConnect bridge in the extension)
docs/research/     first-principles hardware wallet research report
archive/rev-a-pcb/ old KiCad design + docs (tag archive/rev-a-pcb)
```

Only the `ports/` folders include platform headers. `ports/stm32u585/` is the target
MCU port (~280 KB flash, ~262 KB RAM, zero heap): 160 MHz PLL1 + ICACHE, NIST SP 800-90B
TRNG, register-level USB-C CDC-ACM (`USB_OTG_FS`), continuous-mode SPI1/SPI2, I2C1,
power-cut-safe Bank 2 `flashstore`, and SAES DHUK device binding (gated on RDP >= 1).

```sh
sudo pacman -S arm-none-eabi-gcc arm-none-eabi-newlib      # once
cmake -S firmware/ports/stm32u585 -B build/u585 -DCMAKE_TOOLCHAIN_FILE=$PWD/firmware/ports/stm32u585/toolchain-arm.cmake
cmake --build build/u585 && tools/check_firmware.sh build/u585/ironbond-u585.elf
tools/repro_build.sh      # two builds in different directories must be byte-identical
```

## ESP32-S3 wiring (defaults)

All pins can be changed in `idf.py menuconfig` → *ironbond dev board*. The defaults
avoid the N16R8's PSRAM pins (35–37), the USB pins (19/20) and the strapping pins (0, 3, 45, 46).

| Part | Pin | ESP32-S3 GPIO |
|---|---|---|
| LCD (ILI9341 2.8" or ST7789) | SCK / MOSI (SDI) / CS / DC / RST | 12 / 11 / 10 / 9 / 14 |
| | (AITRIP 2.0" labels: SCL = SCK, SDA = MOSI; its pin order is GND VCC SCL SDA RST DC CS BL) | |
| | LED / BL | 21 (or tie to 3V3) |
| | VCC / GND | 3V3 / GND |
| Buttons, each to GND | Left / Right / Reject / Approve | 4 / 5 / 6 / 7 |
| ATECC608 (Phase 1, STEMMA QT) | SDA / SCL | 1 / 2 |
| TROPIC01 Click (Phase 1, enable in menuconfig) | SCK / MOSI / MISO / CS | 40 / 41 / 42 / 39 |

For an ST7789 panel, pick it under *LCD controller* in menuconfig. The color-inversion
default changes with it; if red and blue come out swapped, toggle *BGR*. The backlight is
switched fully on, never PWM-dimmed.

## Build and flash (ESP32-S3)

```sh
. ~/esp/esp-idf-v6.0.2/export.sh
cd firmware/ports/esp32s3
idf.py menuconfig                 # optional: pins, panel type
idf.py build flash monitor        # use the board's native "USB" port
```

The console and JTAG share that USB port, so `idf.py openocd` and gdb work over the same cable.

## Simulator

Runs the same UI and wallet code on your PC, with no board needed.

```sh
cmake -S firmware/ports/host -B build/host && cmake --build build/host
build/host/sim-window             # live window (needs SDL3); add "320 240" for landscape
```

Keys: ←/A and →/D for left/right, X or Backspace to reject, Enter/Space/O to approve,
Esc/Q to quit. You can also click the buttons drawn under the screen.

Headless screenshots (for docs or checks):

```sh
mkdir -p shots && build/host/sim shots rro    # keys: l r x(reject) o(approve)
python3 tools/ppm2png.py shots/*.ppm
```

The simulator's "TRNG" is a plain PRNG. Never use it for a real seed.

## Tests

```sh
cmake -S firmware/tests -B build/tests && cmake --build build/tests && ctest --test-dir build/tests
tools/check_firmware.sh firmware/ports/esp32s3/build/ironbond-dev.elf   # after an ESP build
tools/qemu_test.sh       # boots the real ESP32-S3 firmware in QEMU (no board needed)
```

`qemu_test.sh` builds a QEMU variant of the firmware and boots it in Espressif's QEMU.
That variant swaps the LCD for a RAM framebuffer, moves the console to UART0, and presses
the buttons from a script. The test then checks the power-on self-test, every page and
button path, that nothing crashes or trips the watchdog, and how much heap and stack are
left. One-time setup: `python $IDF_PATH/tools/idf_tools.py install qemu-xtensa`.

The device runs the same self-test at every boot (seed → known address) and shows the
result on the status page.

**Can this brick the S3?** Not by flashing: the first-stage bootloader is in ROM, and
BOOT+RESET always gets you back to download mode. The only real risks are burning eFuses
and wiring mistakes, like 5 V on a GPIO pin. `check_firmware.sh` fails if any eFuse-writing
code, secure boot, flash encryption or download-mode lockout ends up in the build.

The tests cover:
- the official BIP39 vectors (24) and BIP32 vectors (17)
- EVM, Hyperliquid and permit signatures against eth-account and the Hyperliquid SDK
- anti-exfil signing against secp256k1-zkp (an out-of-tree oracle only), including tampered signatures
- the extension's RLP and signed transactions against eth-account, and its Keccak and EIP-712 hashing
- Bitcoin: BIP350/84/143 vectors from the pinned BIP documents, PSBTs signed identically to embit, refusals (`docs/bitcoin.md`)
- personal_sign / SIWE against eth-account
- Solana: SLIP-10 vectors from the pinned spec, Phantom's address, messages and token transfers signed identically to solders (`docs/solana.md`)
- Monero: Trezor's own device-test addresses and view keys (pinned), subaddresses against monero-python, key-image primitives against Monero's own `tests/crypto` vectors (`docs/monero.md`)
- secure-element drivers: TROPIC01 against Tropic Square's chip model, OPTIGA and ATECC608 without hardware (`docs/secure-elements.md`)
- fee guard: every chain warns, escalates and refuses absurd fees (`docs/fees.md`)
- firmware images: BIP340 vectors, an image signed by `tools/sign_firmware.py` verified by the C bootloader code, tampering (`docs/firmware-updates.md`)
- risk levels and refusals
- strict RLP and the protocol framing (log noise, corrupt frames, duplicate TLVs)
- seed mixing against the independent Python verifier
- the vendored files being unchanged

End to end:

```sh
python3 tools/sim_protocol_test.py          # CLI -> protocol -> on-screen flow -> signature
node extension/test/protocol.test.mjs       # extension codec, HL/permit/SIWE mapping, anti-exfil flow
node extension/test/browser.test.mjs        # the real extension in headless Chromium, against the simulator
/tmp/vec/bin/python tools/btc_sim_test.py   # PSBTs through the simulator, checked with embit
/tmp/vec/bin/python tools/sol_sim_test.py   # Solana messages through the simulator, checked with solders
/tmp/vec/bin/python tools/faultsim.py       # glitch simulation: skip each instruction, nothing may get through
python3 tools/xmr_sim_test.py               # Monero addresses, subaddresses, view key through the simulator
```

**Against real chain software** (CI runs these on every push; see `docs/ci.md`):
- `tools/btc_regtest_test.py`: Bitcoin Core builds, finalizes and mines the device's
  signed PSBTs.
- `extension/test/anvil.test.mjs`: a mainnet fork, where the real USDC and Permit2
  contracts accept the device's transfers and permits.
- `tools/xmr_regtest_test.py`: monerod plus a view-only `monero-wallet-rpc` wallet
  import the device's key images.
- `tools/xmr_spend_regtest_test.py`: the device signs Monero transfers, and monerod
  accepts and mines them.

`tools/ci.sh` runs everything above.

Try it by hand:

```sh
IRONBOND_SIM_PORT=7777 build/host/sim-window &
tools/ironbond.py tcp:127.0.0.1:7777 sign-hl withdraw --to 0x7a16ff8270133f063aab6c9977183d9e72835428 --amount 25
```

That request then shows up on the simulator screen for you to approve or reject. Add
`IRONBOND_SIM_STATE=some/dir` to keep the PIN and the encrypted seed across simulator restarts.

## Randomness rules

These rules defend against silent RNG-fallback bugs, where a firmware build quietly uses a weak
PRNG for seeds.

- A seed always mixes at least 99 dice rolls with every chip RNG. The dice alone carry ~256 bits.
- Each chip RNG sample has to pass health tests (repetition count, adaptive proportion), or
  seed creation stops with an error. There is no fallback.
- `hw_rng_is_hardware()` is false in the simulator, and the UI marks the RNG as SIMULATED.
- `tools/check_firmware.sh` checks that the device ELF links the hardware RNG and no simulator
  or trezor-crypto `rand.c` code.
- All our code builds with `-Wundef`, so `#if SOME_TYPO` is an error instead of silently 0.

## License

To be decided. Vendored code is MIT/BSD (see `firmware/third_party/README.md`). The Terminus font is under the OFL.
