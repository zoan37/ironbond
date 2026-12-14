# IronSE-03 Silicon Optimization Loss Curve (Rev 3.4 → Rev 3.5 Wave 5)

Every data point below was measured **apples-to-apples** using Yosys + ABC technology mapping against the official GlobalFoundries `GF180MCU` 5V standard-cell Liberty library (`gf180mcu_fd_sc_mcu7t5v0__tt_025C_5v00.lib`, `-DGF180_ASIC`, including all 2,048 differential RO-PUF ring oscillators and 10 TRNG/canary ROs), and verified across:
- **46 / 46** unit tests (`tb_puf_bch`, `tb_efuse_vbat`, `tb_sha_hmac_masked`)
- **32 / 32** full-chip Verilator E2E tests (`tb_ironse03` across PLFUSE, EEPROM, and Antifuse modes)
- **5 / 5** SymbiYosys + Bitwuzla formal proofs (unbounded k-induction + 5-module composed BMC + non-vacuity cover)
- **1,000,000-trace** GPU side-channel TVLA (`IronGPU-TVLA` on AMD Radeon AI PRO R9700)
- **7 / 7** transistor-level GF180MCU analog cells (Netgen LVS + 486-rule `IronGPU-EDA` GPU DRC + Post-Layout PEX SPICE)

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
| **Rev 3.5 Wave 5A+5B** | Overlaid disjoint `puf_b0..2` onto `stage0..2` (`-765` FFs) + flat `stage0..2` muxes + unified `ch`/`maj`/`t2` into `tmp_a/b` (`-128` FFs, single `d0` DOM lane for `Ch`/`Maj`) | **2.620** | **116,391** | **0.948** | **~582k** | **`-17.6%` area, `-21.3%` cells (`-31,565` cells), `-13.4%` FF area**, **1M-trace TVLA `|t| = 2.447 < 4.5` PASS** |
| **Rev 3.5 Wave 5C (3-Engine Hardened)** | Closed ALL 3-engine audit findings: registered `pin_cmp_en_q`, registered `pub_unmask_en_q` + `S_PAIR_OUT`, `stage_owner` MAC-oracle block, `ST_UNMASK` registered `unmask_en_q`, `WIN_CYCLES=255` PUF anti-wrap (2× faster PUF scan!), `ST_CTR_PRD` unblown pre-read check + 4-bit `dud_retries`, zeroized `stage1/2` on exit | **2.625** | **116,690** | **0.949** | **~583k** | **`+0.19%` area cost for 7 major hardening fixes** (`-17.4%` net vs Rev 3.4); **46/46 unit, 32/32 E2E, 5/5 formal, 1M-trace TVLA `|t| = 2.004 < 4.5` PASS!** |

---

## Per-Module Area Breakdown (Rev 3.4 Baseline → Rev 3.5 Wave 5)

| Module | Rev 3.4 Area (`mm²`) | Rev 3.5 Wave 5 Area (`mm²`) | Area Delta | Cell Count Delta | Key Win |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `ironse03_vault_lockstep` | `1.458` | **`1.246`** | **`-14.5%`** (`-211,488 µm²`) | `63,487 → 51,479` (`-12,008`) | `puf_b`/`stage` overlay (`-765` FFs) + flat post-case muxes + 3-bit HMAC factoring |
| `ironse03_sha256_masked` | `0.610` | **`0.448`** | **`-26.6%`** (`-162,511 µm²`) | `23,454 → 18,035` (`-5,419`) | Byte-serial 9-bit DOM SecAdd + unified `tmp_a/b` + zero-dup `digest_a/b` (**4× lower peak `dI/dt`**) |
| `ironse03_bch255` | `0.345` | **`0.231`** | **`-33.0%`** (`-114,043 µm²`) | `14,003 → 8,205` (`-5,798`) | Eliminated `word_out` (255b), `v_buf` (255b), `T[0:18]` (152b) + cyclic shift feeds |
| `2,048× ironse03_ro_ring11` | `0.229` | **`0.157`** | **`-31.4%`** (`-71,932 µm²`) | `24,576 → 16,384` (`-8,192`) | 11-stage → 7-stage high-SNR differential PUF rings (`1.5×` faster oscillation) |
| `ironse03_efuse_ctrl` | `0.114` | **`0.102`** | **`-10.2%`** (`-11,599 µm²`) | `4,934 → 4,262` (`-672`) | O(log N) 5-bit windowed binary-search boot scan (**410× faster** on 32k PLFUSE) |
| `ironse03_antifuse_ctrl` | `0.018` | `0.030` | `+11,608 µm²` | `757 → 1,280` (`+523`) | Added O(log N) 5-bit windowed binary search (**819× faster** boot: `19.65 ms → 24 µs`!) |
| `ironse02_spi_slave` | `0.170` | `0.170` | `0.0%` | `6,124` | Untouched golden SPI framing |
| `ironse03_hmac_masked` | `0.102` | `0.102` | `-0.4%` | `4,969` | Already minimal RFC 2104 wrapper |
| `ironse03_puf_1024` (ctrl) | `0.067` | `0.067` | `0.0%` | `3,085` | Shared 1-counter muxed controller |
| Other (`trng`, `shield`, `canary`, `vbat`, `eeprom_ctrl`, `top`) | `0.066` | `0.067` | `+0.8%` | `~3,170` | Added PUF-diversified M5 shield seed + 20-bit tunable EEPROM pulse timer |
| **TOTAL `ironse03_top`** | **`3.179 mm²`** | **`2.620 mm²`** | **`-17.6%` (`-559,510 µm²`)** | **`147,956 → 116,391` (`-21.3%`)** | **Smaller, faster, 4× lower peak DPA current, 100% formally & E2E verified!** |

---

## Analog Transistor-Level Cell Verification (7 / 7 PASS)

| # | Cell | Dimensions | Netgen LVS | 486-Rule GPU DRC | Post-Layout PEX SPICE |
| :---: | :--- | :---: | :---: | :---: | :--- |
| 1 | `ironse03_plfuse_cell` | `1.84×5.95 µm` | `Circuits match uniquely.` | `0 vios` | Blow/margin curves verified |
| 2 | `ironse03_antifuse_cell` | `3.3V thin-ox` | `Circuits match uniquely.` | `0 vios` | `7.5V` TDDB breakdown verified |
| 3 | `ironse03_sp_eeprom_cell` | `Single-poly FG` | `Circuits match uniquely.` | `0 vios` | Inverted fail-closed FN tunneling |
| 4 | `ironse03_nir_pd_cell` | `DNWELL/P-sub` | `Circuits match uniquely.` | `0 vios` | Backside NIR photocurrent alarm |
| 5 | `ironse03_vbat_iso_cell` | `Isolated DNWELL` | `Circuits match uniquely.` | `0 vios` | Zero-leak VDD-off clamp |
| 6 | `ironse03_cp_cap_3pf` | `38.5×38.5 µm` | `Circuits match uniquely.` | `0 vios` | `3.0 pF` 40 MHz Micro-Pump MIM cap (4× smaller!) |
| 7 | `ironse03_pseudores_cell` | `6.6×2.9 µm` | `Circuits match uniquely.` | `0 vios` | **`V_mid = 3.447 V` @ `7.0 V`, `I_q = 13.97 pA` (~250 GΩ!)** |
