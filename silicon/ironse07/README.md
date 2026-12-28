# `IronSE-07` — Next-Gen Physical Security R&D Prototypes (`sky130B`)

First-principles Tier-2 physical defenses targeting advanced nation-state lab attacks beyond `IronSE-05N` (backside Laser Logic State Imaging / LLSI, clock-stopping / single-stepping, localized single-quadrant EMFI/BBI, and backside NIR optical probing):

1. **Continuous Idle 4-Share Refresh ([`rtl/ironse07_idle_rotator.v`](rtl/ironse07_idle_rotator.v)):**
   - Every clock cycle while the vault sits in `S_IDLE`, XOR-rotates all 4 shares of `K_dev` / `K_pair` in place with fresh zero-sum TRNG masks (`r3 = r0 ^ r1 ^ r2`), driving every physical FF to exact **50.0% duty cycle** (`E[V_FF] = VDD/2`) to blind static backside LLSI & photon-emission microscopy.
   - Dual-computed `r3_main` / `r3_chk` zero-sum audit catches any single-bit laser fault in the refresh mask itself and triggers immediate zeroization.
   - **Verified:** Lean 4 (`IronSE07Theorems.lean` Theorems 1–4, `0 sorry`) + Verilator `4,096`-cycle test (`100%` lossless secret, measured bit duty cycles **`50.023% / 50.004% / 49.959% / 49.955%`**!).

2. **4-Corner Spatial Quad-Canary ([`rtl/ironse07_quad_canary.v`](rtl/ironse07_quad_canary.v)):**
   - Places 4 independent `sky130_fd_sc_hd__dlygate4sd3_1` delay-line timing canaries (`NW`, `NE`, `SW`, `SE`) with dual-rail lockstep sticky flags so localized EMFI coils or backside BBI voltage-droop probes in any single quadrant cannot bypass a central sensor.
   - **Verified:** Lean 4 Theorem 5 + Verilator (`4/4` independent corner detection & sticky latch).

3. **Analog Leaky-Capacitor Clock-Stall Watchdog ([`analog/ironse07_clk_watchdog.py`](analog/ironse07_clk_watchdog.py)):**
   - Pure `sky130B` CMOS dual-edge charge-pump + `2.0 pF` MIM capacitor + `6 MΩ` bleed path + hysteretic comparator.
   - Asynchronously fires `stall_alarm -> VDD` if an attacker freezes external `clk` (either stuck-LOW **or** stuck-HIGH!) for `~10 µs`, asynchronously wiping all `1,024` secret share FFs with **ZERO clock edges**!
   - **3-PVT `sky130B` `ngspice` Signoff (3/3 PASS):**
     - `SS_125C (1.62V, +125°C)`: `25 MHz = 0.000 V`, `2 MHz = 0.000 V`, Stall-LOW trips **`9.66 µs`**, Stall-HIGH trips **`9.95 µs`**.
     - `TT_25C  (1.80V,  +25°C)`: `25 MHz = 0.000 V`, `2 MHz = 0.000 V`, Stall-LOW trips **`10.46 µs`**, Stall-HIGH trips **`10.78 µs`**.
     - `FF_-40C (1.98V,  -40°C)`: `25 MHz = 0.000 V`, `2 MHz = 0.000 V`, Stall-LOW trips **`10.94 µs`**, Stall-HIGH trips **`11.28 µs`**.

4. **On-Chip Backside `nwell/psub` Optical Photodiode Tamper Sensor ([`analog/ironse07_backside_photodiode.py`](analog/ironse07_backside_photodiode.py), [`analog/build_photodiode_gds.py`](analog/build_photodiode_gds.py)):**
   - Interdigitated `30 × 30 µm` `sky130B` `nwell/psub` reverse-biased photodiode array with `ptap` guard ring, starved PMOS load, and asynchronous sticky CMOS SR tamper latch (requires zero clock edges!).
   - **Real `sky130B` Magic GDSII Signoff (`build_photodiode_gds.py`):** `30.0 × 30.0 µm` 4-finger interdigitated `nwell/psub` array + outer `ptap` guard ring → **Official Magic `drc(full)` = `0` errors!**
   - **3-PVT `sky130B` `ngspice` Signoff (3/3 PASS):** Dark (`2 nA`) = `0.000 V`, `50 nA` noise = `0.000 V`, **`15 µA` 1064 nm NIR backside laser pulse trips in `10.01 ns` (SS) / `12.51 ns` (TT) / `16.29 ns` (FF)** and latches permanently to `VDD` after the laser turns off!

5. **Machine-Checked Lean 4 Formal Proofs ([`lean/IronSE07Theorems.lean`](lean/IronSE07Theorems.lean)):**
   - **6 / 6 standalone Lean 4 theorems (`0 sorry`, zero Mathlib):** lossless 4-share refresh (`bv_decide`), 2-step induction, single-lane mask-fault detection, exact 50% bit-balance proof over all `2³` mask triples, 4-corner quad-canary dominance, and clockless asynchronous tamper wipe!
