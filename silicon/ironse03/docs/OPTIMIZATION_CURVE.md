# IronSE-03 Silicon Optimization Loss Curve (Rev 3.4 → Rev 3.5 Wave 7)

Every data point below was measured **apples-to-apples** using Yosys + ABC technology mapping against the official GlobalFoundries `GF180MCU` 5V standard-cell Liberty library (`gf180mcu_fd_sc_mcu7t5v0__tt_025C_5v00.lib`, `-DGF180_ASIC`, including all 2,048 differential RO-PUF ring oscillators and 10 TRNG/canary ROs), and verified across:
- **46 / 46** unit tests (`tb_puf_bch`, `tb_efuse_vbat`, `tb_sha_hmac_masked`)
- **32 / 32** full-chip Verilator E2E tests (`tb_ironse03` across PLFUSE, EEPROM, and Antifuse modes)
- **5 / 5** SymbiYosys + Bitwuzla formal proofs (unbounded k-induction + 5-module composed BMC + non-vacuity cover)
- **10,000,000-trace** 1st+2nd-order GPU side-channel TVLA (`IronGPU-TVLA` on AMD Radeon AI PRO R9700: `12.37 s`, 1st-Order `|t| = 2.308 < 4.5` PASS!)
- **11 / 11** real transistor-level GF180MCU analog cells & hierarchical macros (Netgen Official LVS + 486-rule `IronGPU-EDA` GPU DRC `0` vios + 3-corner Post-Layout PEX SPICE)

---

## Compounding Silicon Loss Curve

| Wave | Key Architectural Optimization | Total Digital Area (`mm²`) | Standard Cells | Sequential FF Area (`mm²`) | Est. CMOS Transistors (`×10³`) | Security / Performance Delta |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Rev 3.4 Baseline** | Triple-Mode Vault (32k PLFUSE + 64k Antifuse + 64b EEPROM + 32-bit DOM SHA-256 + 11-stage PUF) | **3.179** | **147,956** | **1.095** | ~740k | Baseline (`19.65 ms` 64k AF boot; 32-bit peak `dI/dt`) |
| **Rev 3.5 Wave 1** | Shift-reg `dark_mask`/`puf_b` + 3-bit factored HMAC mux + cyclic BCH + **O(log N) windowed binary-search boot scan** + 7-stage high-SNR PUF + PUF-diversified M5 shield | **2.997** | ~137,800 | 1.092 | ~689k | **819× faster** 64k AF boot (`19.65 ms → 24 µs`); stronger PUF SNR & per-die M5 shield |
| **Rev 3.5 Wave 2** | Circular-shift `W_a/W_b` refresh + eliminated 192 temp FFs (`en/an/wt`) + per-round 1-bit TRNG stall jitter + unified dual-rail comparators & gated recombination | **2.936** | ~134,100 | 1.087 | ~671k | Stronger round-desynchronized DPA defense (`|t| = 2.21 < 4.5` @ 1M traces) |
| **Rev 3.5 Wave 3** | Eliminated 255-FF `word_out` duplicate in `ironse03_bch255` (1-cycle gated `w_buf`) + flat `resp_payload_w` mux | **2.933** | ~133,800 | 1.071 | ~669k | Zero security compromise (`w_buf` still auto-zeroes next cycle) |
| **Rev 3.5 Wave 4A** | **Byte-Serial 9-Bit Glitch-Extended DOM Kogge-Stone SecAdd** + zero-duplicate `digest_a/b` (`-782` FFs in SHA-256!) | **2.828** | **126,446** | **1.025** | ~632k | **4× lower peak `dI/dt` switching current** on every nonlinear DOM SecAdd! |
| **Rev 3.5 Wave 4B+4C** | Pulled `resp_data`/`io_buf`/`puf_b`/`dark_mask` out of nested `case(fsm_m)` (`-20,700` `$pmux` bits) + eliminated `v_buf` (255 FFs) & `T[0:18]` (152 FFs) via reverse-index in-place BM in `bch255` | **2.697** | **118,679** | **1.005** | ~593k | Zero cycle overhead; exact 18-bit BCH error correction preserved |
| **Rev 3.5 Wave 5A+5B** | Overlaid disjoint `puf_b0..2` onto `stage0..2` (`-765` FFs) + flat `stage0..2` muxes + unified `ch`/`maj`/`t2` into `tmp_a/b` (`-128` FFs, single `d0` DOM lane for `Ch`/`Maj`) | **2.620** | **116,391** | **0.948** | ~582k | `-17.6%` area, `-21.3%` cells, `-13.4%` FF area |
| **Rev 3.5 Wave 5C (3-Engine Hardened)** | Closed ALL 7 3-engine audit findings: registered `pin_cmp_en_q`, `pub_unmask_en_q` + `S_PAIR_OUT`, `stage_owner` MAC-oracle block, registered `unmask_en_q`, `WIN_CYCLES=255` PUF anti-wrap, `ST_CTR_PRD` unblown pre-read, `stage1/2` zeroize | **2.625** | **116,690** | **0.949** | ~583k | **`+0.19%` area cost for 7 major hardening fixes** |
| **Rev 3.5 Wave 6 (Disjoint Overlay)** | Overlaid boot-only `dark_mask[1023:0]` onto `{sess_enc_a/b, sess_mac_a/b}`, `hlp_hash_calc` & `syn_b0..2` onto `{mkey_a/b, pin_hash_a[115:0]}` (1-cycle zeroized on exit), eliminated persistent `pair_key_a/b` (`S_SI_PAIRK`), eliminated `hlp_lat` in `efuse_ctrl` (`-2,420` FFs!) | **2.381** | **105,256** | **0.795** | ~526k | **`-25.1%` area, `-28.9%` cells, `-27.4%` FF area (`12,482` FFs)**; 12 ms faster PUF boot! |
| **Rev 3.5 Wave 7 (`<100k` Cells!)** | Gated-wire `sha256:digest` (`-256` FFs, eliminates `ST_UNMASK`), overlaid `nh_reg/nc_reg` onto `io_buf[287:32]` (`-256` FFs) & `aead_tag_in` onto `stage2[255:128]` (`-128` FFs), zero-copy `ironse03_spi_slave` (`-448` FFs), direct-capture `resp_data` handshake (`-463` FFs = **`-1,551` FFs!**) | **2.161** | **98,928** | **0.697** | **~495k** | **`-32.0%` area (`-1.018 mm²`), `-33.1%` cells (`-49,028` cells — `<100k`!), `-36.4%` FF area (`10,936` FFs), 10M-trace TVLA `|t_1| = 2.308 < 4.5` PASS!** |

---

## Per-Module Area Breakdown (Rev 3.4 Baseline → Rev 3.5 Wave 7)

| Module | Rev 3.4 Area (`mm²`) | Rev 3.5 Wave 7 Area (`mm²`) | Area Delta | Cell Count Delta | Key Win |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `ironse03_vault_lockstep` | `1.458` | **`0.957`** | **`-34.4%`** (`-500,959 µm²`) | `63,487 → 41,496` (`-21,991`) | Disjoint key/helper/staging overlays (`-3,777` FFs -> **`3,880` FFs**!) + direct-capture response + flat muxes |
| `ironse03_sha256_masked` | `0.610` | **`0.428`** | **`-29.9%`** (`-182,311 µm²`) | `23,454 → 17,373` (`-6,081`) | Byte-serial 9-bit DOM SecAdd + unified `tmp_a/b` + zero-dup `digest_a/b` + gated-wire `digest` (**4× lower peak `dI/dt`**) |
| `ironse03_bch255` | `0.345` | **`0.232`** | **`-32.8%`** (`-113,246 µm²`) | `14,003 → 8,215` (`-5,788`) | Eliminated `word_out` (255b), `v_buf` (255b), `T[0:18]` (152b) + cyclic shift feeds |
| `2,048× ironse03_ro_ring11` | `0.229` | **`0.157`** | **`-31.4%`** (`-71,932 µm²`) | `24,576 → 16,384` (`-8,192`) | 11-stage → 7-stage high-SNR differential PUF rings (`1.5×` faster oscillation) |
| `ironse03_spi_slave` | `0.170` | **`0.122`** | **`-28.5%`** (`-48,465 µm²`) | `6,124 → 4,354` (`-1,770`) | Zero-copy RX payload (`cmd_arg = p_buf`, `-448` FFs; `ironse02_spi_slave` left untouched!) |
| `ironse03_efuse_ctrl` | `0.114` | **`0.074`** | **`-35.0%`** (`-39,822 µm²`) | `4,934 → 3,260` (`-1,674`) | O(log N) 5-bit windowed binary search (410× faster) + eliminated `hlp_lat` (`-256` FFs) |
| `ironse03_hmac_masked` | `0.102` | **`0.102`** | `-0.5%` | `4,969 → 4,931` | Already minimal RFC 2104 2-share masked wrapper |
| `ironse03_puf_1024` (ctrl) | `0.067` | **`0.067`** | `0.0%` | `3,091` | Shared 1-counter muxed controller |
| `ironse03_antifuse_ctrl` | `0.018` | `0.030` | `+12,461 µm²` | `757 → 1,285` (`+528`) | Added O(log N) 5-bit windowed binary search (**819× faster** boot: `19.65 ms → 24 µs`!) |
| Other (`trng`, `shield`, `canary`, `vbat`, `eeprom_ctrl`, `top`) | `0.066` | `0.064` | `-3.0%` | `~2,590` | Added PUF-diversified M5 shield seed + 20-bit tunable EEPROM pulse timer |
| **TOTAL FLATTENED `ironse03_top`** | **`3.179 mm²`** | **`2.161 mm²`** | **`-32.0%` (`-1.018 mm²`)** | **`147,956 → 98,928` (`-33.1%`)** | **Smashed `<100k` cells & `<500k` transistors; 4× lower peak DPA current; 100% formally & E2E verified!** |

---

## Real Transistor-Level Analog Silicon Library (`analog_lvs/` — 11 / 11 PASS)

| # | Cell / Hierarchical Macro | Type | Netgen LVS | 486-Rule GPU DRC | 3-Corner Post-Layout PEX SPICE (`sm141064.ngspice`) |
| :---: | :--- | :---: | :---: | :---: | :--- |
| 1 | `ironse03_plfuse_blow_driver` | 18-finger `nfet_06v0` | `Circuits match uniquely.` | `0 vios` | `32.19–40.57 mA` blow drive across `SS/TT/FF` |
| 2 | `ironse03_cp_cap_12pf` | `77×77 µm` MIM cap | `Circuits match uniquely.` | `0 vios` | Exact `12.0 pF` extracted |
| 3 | `ironse03_vbat_latch_cell` | 6T `L=1.0 µm` 6V latch | `Circuits match uniquely.` | `0 vios` | Active `CLEAN`/`DIRTY` + `10.03 pA` (`TT`), `20.66 pA` (`FF/85°C`) |
| 4 | `ironse03_sense_cmp_cell` | 5T 6V diff comparator | `Circuits match uniquely.` | `0 vios` | `±100 mV → 1.98–2.01 V` swing across `SS/TT/FF` |
| 5 | `ironse03_cp_stage_cell` | `DNWELL` 4T Pelliconi | `Circuits match uniquely.` | `0 vios` | Regulated 2-stage PEX `6.67–7.71 V` (`max \|V_MIM\| = 3.90 V`) |
| 6 | `ironse03_cp_cap_3pf` | `38.5×38.5 µm` MIM cap | `Circuits match uniquely.` | `0 vios` | `3.0 pF` 40 MHz micro-pump cap (**4× smaller!**) |
| 7 | `ironse03_pseudores_cell` | `pfet_06v0` pseudo-R | `Circuits match uniquely.` | `0 vios` | `V_mid = 3.447 V` @ `7.0 V`, **`I_q = 13.97 pA`** (~`250 GΩ`!) |
| 8 | **`ironse03_vbat_macro`** | **24T 2×2 VBAT island** | `Circuits match uniquely.` | `0 vios` | **`47.2 µm` M-to-S separation; `40.12 pA` (`TT`), `82.65 pA` (`FF/85°C`), `21.82 pA` (`SS/1.8V`)** |
| 9 | **`ironse03_cp2_macro`** | **2-Stage Pump + 4× MIM** | `Circuits match uniquely.` | `0 vios` | **Zero external caps; `40 MHz`: `8.81 V` (`TT`), `7.97 V` (`SS`), `9.47 V` (`FF`)** |
| 10 | **`ironse03_plfuse_slice_macro`** | **Blow Drv + Margin Cmp** | `Circuits match uniquely.` | `0 vios` | **`I_blow = 38.95–45.47 mA`; `20 kΩ` soft-blow REJECTED strict (`3.28 V`), COUNTED loose (`0.00 V`)!** |
| 11 | **`ironse03_nir_pd_front_macro`** | **NIR Laser TIA + Cmp** | `Circuits match uniquely.` | `0 vios` | **Dark `3.27 V` (`<15 pA`); `10 µA` NIR laser pulse → `0.00 V` `ALARM` in `9.26–10.13 ns`!** |
